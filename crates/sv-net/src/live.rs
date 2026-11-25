//! Live byte accounting for flows that are still open.
//!
//! The relay used to book a flow's bytes only when it ended, so a long transfer
//! contributed nothing until it closed. Every data-copy branch registers a
//! [`LiveBytes`] here and wraps the client side in [`Counted`], which bumps the
//! atomics as bytes pass through. The control plane adds [`totals`] to its
//! cumulative counters and `unregister` drops the flow at the same moment the
//! final `Runtime::record` publishes it, so nothing is counted twice.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(windows)]
use std::pin::Pin;
#[cfg(windows)]
use std::task::{Context, Poll};
#[cfg(windows)]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Per-flow counters. `from_client` is client → upstream and `to_client` is
/// upstream → client, matching the relay's existing naming.
///
/// The counters are their own `Arc`s so [`Counted`] can share them: the
/// registry owns the flow record, the copy wrapper owns the same two atomics.
#[derive(Debug, Default)]
pub struct LiveBytes {
    pub from_client: Arc<AtomicU64>,
    pub to_client: Arc<AtomicU64>,
}

impl LiveBytes {
    fn new() -> Self {
        Self::default()
    }

    /// Bytes in both directions for this flow.
    pub fn totals(&self) -> (u64, u64) {
        (
            self.from_client.load(Ordering::Relaxed),
            self.to_client.load(Ordering::Relaxed),
        )
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Arc<LiveBytes>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<u64, Arc<LiveBytes>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Registers one open flow and returns its id plus the shared counters. Pair
/// this with [`unregister`]; [`LiveGuard`] does that on drop.
pub fn register() -> (u64, Arc<LiveBytes>) {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let live = Arc::new(LiveBytes::new());
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, live.clone());
    (id, live)
}

/// Drops a flow's counters so it stops contributing to [`totals`].
pub fn unregister(id: u64) {
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
}

/// Sum of every currently open flow: (from client, to client).
pub fn totals() -> (u64, u64) {
    let map = registry().lock().unwrap_or_else(|e| e.into_inner());
    map.values().fold((0, 0), |(from, to), live| {
        let (f, t) = live.totals();
        (from + f, to + t)
    })
}

/// Unregisters its flow when dropped, so every early return and panic unwind
/// is covered without hand-written cleanup at each exit.
#[derive(Debug)]
pub(crate) struct LiveGuard {
    id: u64,
}

impl LiveGuard {
    pub(crate) fn new(id: u64) -> Self {
        Self { id }
    }
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        unregister(self.id);
    }
}

/// Counts bytes as they pass through the client side of a relay flow.
///
/// Reads come from the client (`from_client`); writes go to the client
/// (`to_client`). The inner stream is otherwise untouched.
#[cfg(windows)]
pub struct Counted<S> {
    inner: S,
    from_client: Arc<AtomicU64>,
    to_client: Arc<AtomicU64>,
}

#[cfg(windows)]
impl<S> Counted<S> {
    pub fn new(inner: S, from_client: Arc<AtomicU64>, to_client: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            from_client,
            to_client,
        }
    }
}

#[cfg(windows)]
impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let me = self.get_mut();
        let polled = Pin::new(&mut me.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &polled {
            let n = buf.filled().len().saturating_sub(before) as u64;
            if n > 0 {
                me.from_client.fetch_add(n, Ordering::Relaxed);
            }
        }
        polled
    }
}

#[cfg(windows)]
impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        let polled = Pin::new(&mut me.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &polled {
            if *n > 0 {
                me.to_client.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// The registry is process-wide, so tests that mutate it must not race.
    static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn totals_reflect_a_flow_and_drop_after_unregister() {
        let _guard = lock();
        let base = totals();
        let (id, live) = register();
        live.from_client.fetch_add(3, Ordering::Relaxed);
        live.to_client.fetch_add(7, Ordering::Relaxed);
        let now = totals();
        assert_eq!((now.0 - base.0, now.1 - base.1), (3, 7));
        unregister(id);
        assert_eq!(totals(), base);
    }

    #[test]
    fn two_registered_flows_sum() {
        let _guard = lock();
        let base = totals();
        let (a, la) = register();
        let (b, lb) = register();
        la.from_client.fetch_add(11, Ordering::Relaxed);
        la.to_client.fetch_add(22, Ordering::Relaxed);
        lb.from_client.fetch_add(33, Ordering::Relaxed);
        lb.to_client.fetch_add(44, Ordering::Relaxed);
        let now = totals();
        assert_eq!((now.0 - base.0, now.1 - base.1), (44, 66));
        unregister(a);
        unregister(b);
        assert_eq!(totals(), base);
    }

    #[cfg(windows)]
    struct Mem {
        read: Vec<u8>,
        pos: usize,
        written: Vec<u8>,
    }

    #[cfg(windows)]
    impl Mem {
        fn new(read: &[u8]) -> Self {
            Self {
                read: read.to_vec(),
                pos: 0,
                written: Vec::new(),
            }
        }
    }

    #[cfg(windows)]
    impl AsyncRead for Mem {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let me = self.get_mut();
            let rest = &me.read[me.pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            me.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(windows)]
    impl AsyncWrite for Mem {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let me = self.get_mut();
            me.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn counted_increments_the_direction_that_moved() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let from = Arc::new(AtomicU64::new(0));
        let to = Arc::new(AtomicU64::new(0));
        let mut counted = Counted::new(Mem::new(b"hello"), from.clone(), to.clone());

        let mut got = Vec::new();
        counted.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        assert_eq!(from.load(Ordering::Relaxed), 5);
        assert_eq!(to.load(Ordering::Relaxed), 0);

        counted.write_all(b"abcdef").await.unwrap();
        assert_eq!(from.load(Ordering::Relaxed), 5);
        assert_eq!(to.load(Ordering::Relaxed), 6);
    }
}
