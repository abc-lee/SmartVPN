//! Live byte accounting for flows that are still open.
//!
//! The relay used to book a flow's bytes only when it ended, so a long transfer
//! contributed nothing until it closed. Every data-copy branch registers a
//! [`LiveBytes`] here and wraps the client side in [`Counted`], which bumps the
//! atomics as bytes pass through. The control plane adds [`totals`] to its
//! cumulative counters and `unregister` drops the flow at the same moment the
//! final `Runtime::record` publishes it, so nothing is counted twice.
//!
//! The raw counters are the wrong question for a stalled flow: a TLS handshake,
//! an alert, a session ticket or a half-read record header are bytes the peer
//! sent, not an answer to what the client asked. So [`Counted`] also counts
//! **application payload**, per direction, through [`TlsSniff`], and stamps when
//! each direction last carried any. That is what the watchdog judges B by.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

#[cfg(any(windows, target_os = "macos"))]
use std::pin::Pin;
#[cfg(any(windows, target_os = "macos"))]
use std::task::{Context, Poll};
#[cfg(any(windows, target_os = "macos"))]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Per-flow counters. `from_client` is client → upstream and `to_client` is
/// upstream → client, matching the relay's existing naming.
///
/// The registry owns the record and the copy wrapper holds the same
/// `Arc<LiveBytes>`, so a flow's numbers are read while it is still running.
///
/// `*_app` are the same two directions counted as application payload only —
/// what the client actually asked for and what the peer actually answered with.
/// A flow whose raw side keeps moving and whose application side has been silent
/// for a minute is stalled, and that is the difference those counters draw.
#[derive(Debug, Default)]
pub struct LiveBytes {
    pub from_client: AtomicU64,
    pub to_client: AtomicU64,
    pub from_client_app: AtomicU64,
    pub to_client_app: AtomicU64,
    /// When each direction last carried application payload; `None` while it
    /// never has. A request with no answer keeps its request clock running from
    /// the moment its payload left, whatever protocol bytes arrived after it.
    client_app_at: Mutex<Option<Instant>>,
    upstream_app_at: Mutex<Option<Instant>>,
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

    /// Application payload in both directions: the bytes a response to the
    /// client's own request would consist of.
    pub fn app_totals(&self) -> (u64, u64) {
        (
            self.from_client_app.load(Ordering::Relaxed),
            self.to_client_app.load(Ordering::Relaxed),
        )
    }

    /// (last client payload, last upstream payload) as instants, `None` for a
    /// direction that has never carried any.
    pub fn app_times(&self) -> (Option<Instant>, Option<Instant>) {
        let client = *self.client_app_at.lock().unwrap_or_else(|e| e.into_inner());
        let upstream = *self.upstream_app_at.lock().unwrap_or_else(|e| e.into_inner());
        (client, upstream)
    }

    /// Records that `n` bytes of application payload left the client at `at`.
    pub fn note_app_from_client(&self, n: u64, at: Instant) {
        self.note_app(&self.from_client_app, &self.client_app_at, n, at);
    }

    /// Records that `n` bytes of application payload reached the client at `at`.
    pub fn note_app_to_client(&self, n: u64, at: Instant) {
        self.note_app(&self.to_client_app, &self.upstream_app_at, n, at);
    }

    /// A write of zero payload says nothing about this direction, so it must not
    /// move its clock: a handshake record is traffic, not a request and not an
    /// answer, and an unanswered request is the thing B exists to find.
    fn note_app(&self, counter: &AtomicU64, clock: &Mutex<Option<Instant>>, n: u64, at: Instant) {
        if n == 0 {
            return;
        }
        counter.fetch_add(n, Ordering::Relaxed);
        *clock.lock().unwrap_or_else(|e| e.into_inner()) = Some(at);
    }
}

/// The content type of a TLS record that carries payload.
const APPLICATION_DATA: u8 = 23;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Kind {
    #[default]
    Undecided,
    Tls,
    Plain,
}

/// One stream direction's worth of "which of these bytes are application
/// payload".
///
/// The tunnel carries the payload from its first byte: the proxy handshake is
/// consumed before the tunnel opens, and the bytes the SNI peek took are put
/// back by [`crate::flow_identity::Prefixed`]. So a TLS flow shows up here as TLS
/// records — five header bytes (content type, version, length) followed by the
/// body — and only a body with content type 23 (`application_data`) is payload.
/// 20 (change cipher spec), 21 (alert) and 22 (TLS 1.2 handshake) are protocol
/// noise: a node that answers a request with nothing but those never lifts a
/// stall, and must not look as if it had. TLS 1.3 post-handshake records
/// (NewSessionTicket, KeyUpdate) are outer type 23 and are indistinguishable
/// here; they count as payload, which is a known limitation.
///
/// A stream whose first two bytes are not `0x14..=0x17` and version 3 is
/// plaintext, and every byte of a plaintext stream is payload.
///
/// Known limitation, the same one the flow-level watchdog already accepts for
/// HTTP/2: a SETTINGS, PING or WINDOW_UPDATE frame sits *inside*
/// `application_data`, so it is counted as payload here and can keep B quiet.
#[derive(Debug, Default)]
pub struct TlsSniff {
    kind: Kind,
    /// The first byte, held back while the stream is still undecided: one byte
    /// cannot tell a TLS record from plaintext.
    lead: Option<u8>,
    /// The record header being filled (TLS only).
    head: [u8; 5],
    head_len: usize,
    /// The record whose body is still arriving: its content type, and how many
    /// body bytes of it are left.
    body_left: usize,
    body_is_app: bool,
}

impl TlsSniff {
    /// How many bytes of `buf` are application payload. Record headers and the
    /// bodies of non-payload records contribute nothing; a record split across
    /// any number of writes is still followed exactly.
    pub fn app_bytes(&mut self, buf: &[u8]) -> usize {
        let mut counted = 0usize;
        let mut i = 0usize;
        while i < buf.len() {
            if self.kind == Kind::Undecided {
                // Two bytes classify the stream: the content type, then the
                // version's major byte. A lone first byte is held back until the
                // second one arrives, and those two bytes are also the first two
                // bytes of the record header they belong to.
                let held = self.lead.take();
                let first = held.unwrap_or(buf[i]);
                let second_at = if held.is_some() { i } else { i + 1 };
                let Some(&second) = buf.get(second_at) else {
                    self.lead = Some(first);
                    return counted;
                };
                if matches!(first, 0x14..=0x17) && second == 3 {
                    self.kind = Kind::Tls;
                    self.head[0] = first;
                    if held.is_some() {
                        // `second` is the byte in front of us; the header loop
                        // picks it up.
                        self.head_len = 1;
                    } else {
                        self.head[1] = second;
                        self.head_len = 2;
                        i = second_at + 1;
                    }
                } else {
                    self.kind = Kind::Plain;
                    // Not a record after all: the held byte was payload, and the
                    // rest of this write is too.
                    if held.is_some() {
                        counted += 1;
                    }
                }
                continue;
            }
            if self.kind == Kind::Plain {
                return counted + (buf.len() - i);
            }
            if self.head_len < 5 {
                self.head[self.head_len] = buf[i];
                self.head_len += 1;
                i += 1;
                if self.head_len == 5 {
                    self.body_left = ((self.head[3] as usize) << 8) | self.head[4] as usize;
                    self.body_is_app = self.head[0] == APPLICATION_DATA;
                }
                continue;
            }
            if self.body_left == 0 {
                // This record is over; the bytes in front of us open the next.
                self.head_len = 0;
                continue;
            }
            let take = (buf.len() - i).min(self.body_left);
            if self.body_is_app {
                counted += take;
            }
            self.body_left -= take;
            i += take;
        }
        counted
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
/// (`to_client`). The inner stream is otherwise untouched. Each direction also
/// runs through its own [`TlsSniff`], so the same bytes are booked a second time
/// as application payload, with the instant they passed: that is the pair the
/// watchdog needs to tell "the peer is chatting" from "the peer answered".
#[cfg(any(windows, target_os = "macos"))]
pub struct Counted<S> {
    inner: S,
    live: Arc<LiveBytes>,
    read_sniff: TlsSniff,
    write_sniff: TlsSniff,
}

#[cfg(any(windows, target_os = "macos"))]
impl<S> Counted<S> {
    pub fn new(inner: S, live: Arc<LiveBytes>) -> Self {
        Self {
            inner,
            live,
            read_sniff: TlsSniff::default(),
            write_sniff: TlsSniff::default(),
        }
    }
}

#[cfg(any(windows, target_os = "macos"))]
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
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                me.live.from_client.fetch_add(n as u64, Ordering::Relaxed);
                let app = me.read_sniff.app_bytes(&buf.filled()[before..]) as u64;
                if app > 0 {
                    me.live.note_app_from_client(app, Instant::now());
                }
            }
        }
        polled
    }
}

#[cfg(any(windows, target_os = "macos"))]
impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        let polled = Pin::new(&mut me.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &polled {
            let n = *n;
            if n > 0 {
                me.live.to_client.fetch_add(n as u64, Ordering::Relaxed);
                let app = me.write_sniff.app_bytes(&buf[..n]) as u64;
                if app > 0 {
                    me.live.note_app_to_client(app, Instant::now());
                }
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
    use std::time::Duration;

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

    /// One TLS record: content type, version 0x0303, body length, body.
    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let n = body.len() as u16;
        let mut v = vec![kind, 0x03, 0x03, (n >> 8) as u8, (n & 0xff) as u8];
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn a_tls_record_counts_only_its_application_data_body() {
        let mut sniff = TlsSniff::default();
        // TLS 1.2 handshake (22), change cipher spec (20) and alert (21) are
        // bytes the peer sent, never an answer.
        assert_eq!(sniff.app_bytes(&record(22, b"hello")), 0);
        assert_eq!(sniff.app_bytes(&record(20, &[0x01])), 0);
        assert_eq!(sniff.app_bytes(&record(21, &[0x01, 0x00])), 0);
        // 23 is application data: the body counts, the five header bytes do not.
        assert_eq!(sniff.app_bytes(&record(23, b"GET /")), 5);
    }

    #[test]
    fn tls13_post_handshake_records_are_counted_as_application_data() {
        // Known limitation: TLS 1.3 encrypts NewSessionTicket/KeyUpdate inside
        // outer application_data. We cannot separate them without TLS
        // termination, so they still lift B for that request.
        let mut sniff = TlsSniff::default();
        assert_eq!(sniff.app_bytes(&record(23, b"ticket")), 6);
    }

    #[test]
    fn a_tls_record_header_split_across_writes_is_still_parsed() {
        let mut sniff = TlsSniff::default();
        let rec = record(23, b"abcd");
        // One byte cannot classify the stream yet, so nothing is claimed.
        assert_eq!(sniff.app_bytes(&rec[..1]), 0);
        assert_eq!(sniff.app_bytes(&rec[1..3]), 0);
        assert_eq!(sniff.app_bytes(&rec[3..4]), 0);
        assert_eq!(sniff.app_bytes(&rec[4..]), 4);
    }

    #[test]
    fn a_tls_record_body_split_across_writes_is_counted_once() {
        let mut sniff = TlsSniff::default();
        // A four-byte body delivered two bytes at a time: every body byte of an
        // application_data record counts exactly once, and the record header in
        // the middle of a write does not.
        let rec = record(23, b"wxyz");
        assert_eq!(sniff.app_bytes(&rec[..7]), 2);
        assert_eq!(sniff.app_bytes(&rec[7..]), 2);
        assert_eq!(sniff.app_bytes(&record(22, b"z")), 0);
        assert_eq!(sniff.app_bytes(&record(23, b"q")), 1);
    }

    #[test]
    fn a_held_leading_byte_is_still_payload_once_the_stream_is_plaintext() {
        let mut sniff = TlsSniff::default();
        assert_eq!(sniff.app_bytes(&[0x16]), 0, "one byte decides nothing");
        // Version 0x02 is not a TLS record, so the held byte and both new ones
        // are ordinary payload.
        assert_eq!(sniff.app_bytes(&[0x02, b'x']), 3);
    }

    #[test]
    fn a_plaintext_stream_counts_every_byte() {
        let mut sniff = TlsSniff::default();
        let req = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(sniff.app_bytes(req), req.len());
        assert_eq!(sniff.app_bytes(b"more"), 4);
    }

    #[test]
    fn app_counters_and_times_follow_the_direction_that_carried_payload() {
        let live = LiveBytes::default();
        let at = Instant::now();
        assert_eq!(live.app_totals(), (0, 0));
        assert_eq!(live.app_times(), (None, None));
        live.note_app_from_client(7, at);
        assert_eq!(live.app_totals(), (7, 0));
        assert_eq!(live.app_times(), (Some(at), None));
        live.note_app_to_client(3, at + Duration::from_millis(500));
        assert_eq!(live.app_totals(), (7, 3));
        assert_eq!(live.app_times().1, Some(at + Duration::from_millis(500)));
        // The raw totals the flow record books are untouched by any of this.
        assert_eq!(live.totals(), (0, 0));
    }

    #[test]
    fn a_write_of_zero_app_bytes_stamps_no_clock() {
        let live = LiveBytes::default();
        let at = Instant::now();
        live.note_app_from_client(0, at);
        live.note_app_to_client(0, at);
        assert_eq!(live.app_totals(), (0, 0));
        assert_eq!(live.app_times(), (None, None));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn counted_app_counters_ignore_a_tls_handshake_answer() {
        use tokio::io::AsyncWriteExt;

        let live = Arc::new(LiveBytes::default());
        let mut counted = Counted::new(Mem::new(b""), live.clone());
        // A TLS 1.3 post-handshake ticket/KeyUpdate is outer type 23 and is
        // counted as payload by design; see the TlsSniff limitation note.
        // A TLS 1.3 server that only ever answers with handshake, ticket and
        // alert records: the raw side moved, the application side did not.
        let answer = [record(22, b"ServerHello"), record(20, &[0x01]), record(21, &[0x01, 0x00])].concat();
        counted.write_all(&answer).await.unwrap();
        assert_eq!(live.totals(), (0, answer.len() as u64), "raw bytes are still booked");
        assert_eq!(live.app_totals(), (0, 0), "a handshake is not an answer");
        assert_eq!(live.app_times(), (None, None));

        counted.write_all(&record(23, b"HTTP/1.1 200 OK")).await.unwrap();
        assert_eq!(live.app_totals(), (0, 15), "application data is an answer");
        assert!(live.app_times().1.is_some(), "the answer has a clock");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn counted_reads_stamp_the_request_only_for_app_payload() {
        use tokio::io::AsyncReadExt;

        let live = Arc::new(LiveBytes::default());
        let hello = [record(22, b"ClientHello"), record(23, b"GET /")].concat();
        let mut counted = Counted::new(Mem::new(&hello), live.clone());
        let mut got = Vec::new();
        counted.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, hello);
        assert_eq!(live.totals(), (hello.len() as u64, 0));
        assert_eq!(live.app_totals(), (5, 0), "only the application record counts");
        assert!(live.app_times().0.is_some());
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

        let live = Arc::new(LiveBytes::default());
        let mut counted = Counted::new(Mem::new(b"hello"), live.clone());

        let mut got = Vec::new();
        counted.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        assert_eq!(live.totals(), (5, 0));

        counted.write_all(b"abcdef").await.unwrap();
        assert_eq!(live.totals(), (5, 6));
    }
}
