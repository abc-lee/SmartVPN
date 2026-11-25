// Per-flow watchdog: B (no upstream byte after a client request), C
// (in-flight bytes frozen), and sustained RTT above the mode threshold.

use crate::live::LiveBytes;
use crate::tcpinfo::{established, TcpSample};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::windows::io::RawSocket;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};

pub const NO_PROGRESS: Duration = Duration::from_secs(60);
pub const RTT_SUSTAIN: Duration = Duration::from_secs(30);
pub const IP_ONLY_RTT_MS: u32 = 300;

/// One reset pass never closes more than this many flows: a stall that is
/// really the peer's fault must not take the whole tunnel down at once.
pub const RESET_CAP: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode { Node, SmartDirect, IpDirect }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger { None, NoResponse, InFlightStall, RttSustained, ResetRequested }

#[derive(Debug, Clone)]
pub struct Watchdog {
    // Read by the reset path (Task 3) to pick the recovery action per mode.
    #[allow(dead_code)]
    mode: Mode,
    threshold_ms: u32,
    last_client_at: Option<Instant>,
    last_upstream_at: Option<Instant>,
    last_from_client: u64,
    last_to_client: u64,
    last_in_flight: u32,
    last_bytes_in: u64,
    last_bytes_out: u64,
    progress_at: Instant,
    rtt_since: Option<Instant>,
}

impl Watchdog {
    pub fn new(mode: Mode, threshold_ms: u32, now: Instant) -> Self {
        Self {
            mode, threshold_ms,
            last_client_at: None, last_upstream_at: None,
            last_from_client: 0, last_to_client: 0,
            last_in_flight: 0, last_bytes_in: 0, last_bytes_out: 0,
            progress_at: now, rtt_since: None,
        }
    }

    pub fn note_bytes(&mut self, from_client: u64, to_client: u64, now: Instant) {
        if from_client > self.last_from_client {
            self.last_client_at = Some(now);
        }
        if to_client > self.last_to_client {
            self.last_upstream_at = Some(now);
        }
        self.last_from_client = from_client;
        self.last_to_client = to_client;
    }

    pub fn observe(&mut self, sample: &TcpSample, now: Instant) -> Trigger {
        if !established(sample) {
            return Trigger::None;
        }
        // B: a request was sent and the client has stopped sending.
        if let Some(c) = self.last_client_at {
            let outstanding = match self.last_upstream_at {
                Some(u) => c > u,
                None => true,
            };
            if outstanding && now.duration_since(c) >= NO_PROGRESS {
                return Trigger::NoResponse;
            }
        }
        // C: in-flight bytes and cumulative bytes are all frozen.
        if sample.bytes_in_flight > 0
            && sample.bytes_in_flight == self.last_in_flight
            && sample.bytes_in == self.last_bytes_in
            && sample.bytes_out == self.last_bytes_out
        {
            if now.duration_since(self.progress_at) >= NO_PROGRESS {
                return Trigger::InFlightStall;
            }
        } else {
            self.progress_at = now;
            self.last_in_flight = sample.bytes_in_flight;
            self.last_bytes_in = sample.bytes_in;
            self.last_bytes_out = sample.bytes_out;
        }
        // RTT: sustained, not one spike.
        if sample.rtt_us > self.threshold_ms.saturating_mul(1000) {
            let since = *self.rtt_since.get_or_insert(now);
            if now.duration_since(since) >= RTT_SUSTAIN {
                return Trigger::RttSustained;
            }
        } else {
            self.rtt_since = None;
        }
        Trigger::None
    }
}

// ---- Flow registry, reset scope, reset gate, guarded copy ----

/// What a flow is, as far as recovery is concerned. `id` is filled in by
/// [`register_flow`]; callers pass 0 and never choose it themselves, so the
/// registry can never be keyed by a placeholder.
#[derive(Debug, Clone)]
pub struct FlowMeta {
    pub id: u64,
    pub key: String,
    pub domain: Option<String>,
    pub state: Option<sv_smart::State>,
    pub node: Option<String>,
    pub endpoint_fp: u64,
    pub peer: Option<SocketAddr>,
    pub target: SocketAddr,
    pub via: &'static str,
}

/// The set of flows a reset may disturb. A node reset names the exact endpoint
/// (node + fingerprint + peer), so a second connection to a different node or a
/// different IP on the same node is untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetScope {
    Node { node: String, endpoint_fp: u64, peer: SocketAddr },
    Smart { domain: String, state: sv_smart::State },
    Target(SocketAddr),
}

impl FlowMeta {
    pub fn matches(&self, scope: &ResetScope) -> bool {
        match scope {
            ResetScope::Node { node, endpoint_fp, peer } =>
                self.node.as_deref() == Some(node.as_str())
                    && self.endpoint_fp == *endpoint_fp
                    && self.peer == Some(*peer),
            ResetScope::Smart { domain, state } =>
                self.domain.as_deref() == Some(domain.as_str())
                    && self.state == Some(*state),
            ResetScope::Target(addr) => self.target == *addr,
        }
    }
}

/// Cancellation handle for one open flow.
pub struct FlowControl {
    pub meta: FlowMeta,
    cancel_tx: watch::Sender<bool>,
    /// Keep one receiver alive so `send(true)` always updates the value: a
    /// `watch` channel with no receivers refuses the send and the flag would
    /// never stick for a flow nobody is watching yet.
    _cancel_rx: watch::Receiver<bool>,
}

impl FlowControl {
    /// Resolves once the flow has been cancelled (also if that already happened).
    pub async fn cancelled(&self) {
        let mut rx = self.cancel_tx.subscribe();
        if *rx.borrow() { return; }
        let _ = rx.changed().await;
    }

    pub fn cancel(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

/// A flow's request that something upstream be reset. The CLI coordinator
/// (Task 6) confirms with a probe before acting, and the [`ResetGate`] bounds
/// how often the same scope may be reset.
#[derive(Debug, Clone)]
pub enum ResetIntent {
    Node(ResetScope),
    Smart(ResetScope),
    Target(ResetScope),
}

#[derive(Default)]
pub struct ResetGate {
    inner: Mutex<HashMap<String, (Instant, u32)>>,
}

impl ResetGate {
    /// Allows a reset for `key`, then backs off 60s, 120s, 240s and 300s.
    pub fn allow(&self, key: &str, now: Instant) -> bool {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (last, streak) = m.get(key).copied().unwrap_or((now, 0));
        let wait = Duration::from_secs((60u64 << streak.saturating_sub(1).min(3)).min(300));
        if streak > 0 && now.duration_since(last) < wait { return false; }
        m.insert(key.to_string(), (now, streak.saturating_add(1)));
        true
    }
}

static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(1);
static INTENTS: OnceLock<mpsc::Sender<ResetIntent>> = OnceLock::new();

/// Installs the channel the CLI coordinator reads. Call once at startup.
pub fn set_intent_sender(tx: mpsc::Sender<ResetIntent>) {
    let _ = INTENTS.set(tx);
}

pub fn intents() -> mpsc::Sender<ResetIntent> {
    INTENTS.get().expect("watchdog intent channel not installed").clone()
}

fn registry() -> &'static Mutex<HashMap<u64, Arc<FlowControl>>> {
    static R: OnceLock<Mutex<HashMap<u64, Arc<FlowControl>>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Registers one open flow and returns its id plus its cancellation handle.
pub fn register_flow(mut meta: FlowMeta) -> (u64, Arc<FlowControl>) {
    let id = NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed);
    meta.id = id;
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let c = Arc::new(FlowControl { meta, cancel_tx, _cancel_rx: cancel_rx });
    registry().lock().unwrap_or_else(|e| e.into_inner()).insert(id, c.clone());
    (id, c)
}

pub fn unregister_flow(id: u64) {
    registry().lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
}

/// Cancels at most `cap` flows in `scope` and reports how many were told.
pub fn cancel_scope(scope: &ResetScope, cap: usize) -> usize {
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values().filter(|c| c.meta.matches(scope)).cloned().collect();
    let n = hits.len().min(cap);
    for c in hits.into_iter().take(n) { c.cancel(); }
    n
}

#[derive(Debug)]
pub enum CopyOutcome {
    /// The copy finished on its own (EOF or error).
    Done(std::io::Result<(u64, u64)>),
    /// The watchdog's flow was cancelled; the caller closes the flow.
    Stopped(Trigger),
}

/// Copies both directions while sampling TCP_INFO once a second. A stall that
/// the watchdog confirms becomes a [`ResetIntent`], at most one per
/// [`NO_PROGRESS`] window, and the copy keeps running until the reset path
/// cancels it or the transfer ends.
pub async fn copy_with_watchdog<C, U>(
    client: &mut C,
    upstream: &mut U,
    socket: RawSocket,
    source: &dyn crate::tcpinfo::TcpInfoSource,
    live: Arc<LiveBytes>,
    mut watchdog: Watchdog,
    control: Arc<FlowControl>,
    intents: &mpsc::Sender<ResetIntent>,
) -> CopyOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let copy = tokio::io::copy_bidirectional(client, upstream);
    tokio::pin!(copy);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut intent_sent_at: Option<Instant> = None;
    loop {
        tokio::select! {
            r = &mut copy => return CopyOutcome::Done(r),
            _ = control.cancelled() => return CopyOutcome::Stopped(Trigger::ResetRequested),
            _ = tick.tick() => {
                let now = Instant::now();
                let (from, to) = live.totals();
                watchdog.note_bytes(from, to, now);
                if let Ok(sample) = source.sample(socket) {
                    if let Trigger::NoResponse | Trigger::InFlightStall | Trigger::RttSustained =
                        watchdog.observe(&sample, now)
                    {
                        let intent = match control.meta.via {
                            "node" => ResetIntent::Node(ResetScope::Node {
                                node: control.meta.node.clone().unwrap_or_default(),
                                endpoint_fp: control.meta.endpoint_fp,
                                peer: control.meta.peer.unwrap_or(control.meta.target),
                            }),
                            _ if control.meta.domain.is_some() && control.meta.state.is_some() =>
                                ResetIntent::Smart(ResetScope::Smart {
                                    domain: control.meta.domain.clone().unwrap(),
                                    state: control.meta.state.unwrap(),
                                }),
                            _ => ResetIntent::Target(ResetScope::Target(control.meta.target)),
                        };
                        if intent_sent_at.map_or(true, |at| now.duration_since(at) >= NO_PROGRESS) {
                            let _ = intents.send(intent).await;
                            intent_sent_at = Some(now);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveBytes;
    use crate::tcpinfo::TcpInfoSource;
    use std::net::SocketAddr;
    use std::os::windows::io::RawSocket;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    fn sample(rtt_us: u32, in_flight: u32, bytes_in: u64, bytes_out: u64) -> TcpSample {
        TcpSample { state: 4, rtt_us, bytes_in_flight: in_flight,
            bytes_retrans: 0, timeout_episodes: 0, bytes_in, bytes_out }
    }

    #[test]
    fn b_triggers_after_sixty_seconds_without_an_upstream_byte() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::IpDirect, 300, t0);
        w.note_bytes(10, 0, t0);
        assert_eq!(w.observe(&sample(1000, 0, 0, 10), t0 + Duration::from_secs(59)), Trigger::None);
        assert_eq!(w.observe(&sample(1000, 0, 0, 10), t0 + Duration::from_secs(60)), Trigger::NoResponse);
    }

    #[test]
    fn b_clears_when_the_upstream_answers() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::IpDirect, 300, t0);
        w.note_bytes(10, 0, t0);
        w.note_bytes(10, 1, t0 + Duration::from_secs(5));
        assert_eq!(w.observe(&sample(1000, 0, 1, 10), t0 + Duration::from_secs(70)), Trigger::None);
    }

    #[test]
    fn idle_flow_does_not_trigger_b() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.note_bytes(0, 10, t0);
        assert_eq!(w.observe(&sample(1000, 0, 10, 0), t0 + Duration::from_secs(3600)), Trigger::None);
    }

    #[test]
    fn c_needs_in_flight_and_no_byte_progress_for_sixty_seconds() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        let stuck = sample(10_000, 8192, 100, 200);
        assert_eq!(w.observe(&stuck, t0), Trigger::None);
        assert_eq!(w.observe(&stuck, t0 + Duration::from_secs(59)), Trigger::None);
        assert_eq!(w.observe(&stuck, t0 + Duration::from_secs(60)), Trigger::InFlightStall);
    }

    #[test]
    fn c_clears_when_bytes_progress() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        w.observe(&sample(10_000, 8192, 100, 200), t0);
        w.observe(&sample(10_000, 8192, 101, 200), t0 + Duration::from_secs(30));
        assert_eq!(w.observe(&sample(10_000, 8192, 101, 200), t0 + Duration::from_secs(80)), Trigger::None);
    }

    #[test]
    fn rtt_must_stay_above_the_threshold_for_thirty_seconds() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        assert_eq!(w.observe(&sample(600_000, 0, 0, 0), t0), Trigger::None);
        assert_eq!(w.observe(&sample(600_000, 0, 0, 0), t0 + Duration::from_secs(29)), Trigger::None);
        assert_eq!(w.observe(&sample(600_000, 0, 0, 0), t0 + Duration::from_secs(30)), Trigger::RttSustained);
    }

    // ---- Task 3: flow registry, reset scope, reset gate, guarded copy ----

    fn node_meta(fp: u64, node: &str) -> FlowMeta {
        let target: SocketAddr = "203.0.113.7:443".parse().unwrap();
        FlowMeta {
            id: 0, key: "flow".into(), domain: None, state: None,
            node: Some(node.into()), endpoint_fp: fp, peer: Some(target),
            target, via: "node",
        }
    }

    fn node_scope(fp: u64, node: &str) -> ResetScope {
        ResetScope::Node {
            node: node.into(), endpoint_fp: fp,
            peer: "203.0.113.7:443".parse().unwrap(),
        }
    }

    /// A source that always answers with the same sample and counts the calls.
    struct FixedSource {
        sample: TcpSample,
        calls: AtomicU64,
    }

    impl FixedSource {
        fn new(sample: TcpSample) -> Self {
            Self { sample, calls: AtomicU64::new(0) }
        }
        fn calls(&self) -> u64 {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl TcpInfoSource for FixedSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.sample)
        }
    }

    #[test]
    fn reset_scope_matches_only_the_actual_node() {
        let t = "1.1.1.1:443".parse().unwrap();
        let a = FlowMeta { id: 1, key: "a".into(), domain: None, state: None,
            node: Some("hk".into()), endpoint_fp: 7, peer: Some(t), target: t, via: "node" };
        let b = FlowMeta { id: 2, ..a.clone() };
        let scope = ResetScope::Node { node: "hk".into(), endpoint_fp: 7, peer: t };
        assert!(a.matches(&scope));
        assert!(b.matches(&scope));
        let other = ResetScope::Node { node: "jp".into(), endpoint_fp: 7, peer: t };
        assert!(!a.matches(&other));
    }

    #[test]
    fn smart_scope_requires_the_same_old_state() {
        let m = FlowMeta { id: 1, key: "d".into(), domain: Some("example.com".into()),
            state: Some(sv_smart::State::Free), node: None, endpoint_fp: 0,
            peer: None, target: "1.1.1.1:443".parse().unwrap(), via: "direct" };
        assert!(m.matches(&ResetScope::Smart { domain: "example.com".into(), state: sv_smart::State::Free }));
        assert!(!m.matches(&ResetScope::Smart { domain: "example.com".into(), state: sv_smart::State::Tunnel }));
    }

    #[test]
    fn target_scope_matches_the_flow_target_only() {
        let m = FlowMeta { id: 1, key: "d".into(), domain: None, state: None, node: None,
            endpoint_fp: 0, peer: None, target: "1.1.1.1:443".parse().unwrap(), via: "direct" };
        assert!(m.matches(&ResetScope::Target("1.1.1.1:443".parse().unwrap())));
        assert!(!m.matches(&ResetScope::Target("1.1.1.2:443".parse().unwrap())));
    }

    #[test]
    fn reset_gate_doubles_then_caps() {
        let now = Instant::now();
        let g = ResetGate::default();
        assert!(g.allow("n:hk", now));
        assert!(!g.allow("n:hk", now + Duration::from_secs(59)));
        assert!(g.allow("n:hk", now + Duration::from_secs(60)));
        assert!(!g.allow("n:hk", now + Duration::from_secs(179)));
        assert!(g.allow("n:hk", now + Duration::from_secs(180)));
    }

    #[test]
    fn reset_gate_holds_the_cap_after_the_fourth_reset() {
        let now = Instant::now();
        let g = ResetGate::default();
        for secs in [0u64, 60, 180, 420] {
            assert!(g.allow("n:hk", now + Duration::from_secs(secs)));
        }
        assert!(!g.allow("n:hk", now + Duration::from_secs(420 + 299)));
        assert!(g.allow("n:hk", now + Duration::from_secs(420 + 300)));
    }

    #[test]
    fn register_flow_assigns_its_own_id() {
        let (id1, c1) = register_flow(node_meta(9001, "hk"));
        let (id2, c2) = register_flow(node_meta(9001, "hk"));
        assert_ne!(id1, id2);
        assert_eq!(c1.meta.id, id1);
        assert_eq!(c2.meta.id, id2);
        unregister_flow(id1);
        unregister_flow(id2);
        assert_eq!(cancel_scope(&node_scope(9001, "hk"), RESET_CAP), 0);
    }

    #[tokio::test]
    async fn cancel_is_sticky_without_a_live_waiter() {
        // No receiver exists yet, so a bare `send` would be refused by the
        // channel and the flag would never stick; the retained receiver is
        // what makes cancel() observable to a later cancelled().
        let (id, c) = register_flow(node_meta(9002, "hk"));
        c.cancel();
        assert!(tokio::time::timeout(Duration::from_millis(50), c.cancelled()).await.is_ok());
        unregister_flow(id);
    }

    #[tokio::test]
    async fn cancel_wakes_a_waiter_that_is_already_waiting() {
        let (id, c) = register_flow(node_meta(9003, "hk"));
        let (tx, mut rx) = mpsc::channel::<()>(1);
        let waiter = {
            let c = c.clone();
            tokio::spawn(async move { c.cancelled().await; let _ = tx.send(()).await; })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        c.cancel();
        assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.is_ok());
        waiter.abort();
        unregister_flow(id);
    }

    #[tokio::test]
    async fn cancel_scope_stops_matching_flows_up_to_the_cap() {
        let mut kept = Vec::new();
        for _ in 0..(RESET_CAP + 8) {
            kept.push(register_flow(node_meta(9004, "hk")).1);
        }
        let stray = register_flow(node_meta(9004, "jp")).1;
        assert_eq!(cancel_scope(&node_scope(9004, "hk"), RESET_CAP), RESET_CAP);

        let mut survivors = 0;
        for c in &kept {
            if tokio::time::timeout(Duration::from_millis(10), c.cancelled()).await.is_err() {
                survivors += 1;
            }
        }
        assert_eq!(survivors, 8, "the cap must leave the rest of the flows running");
        assert!(tokio::time::timeout(Duration::from_millis(10), stray.cancelled()).await.is_err());
    }

    #[tokio::test]
    async fn guarded_copy_returns_when_the_transfer_ends() {
        let (mut client, mut client_peer) = tokio::io::duplex(64);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(64);
        let (id, control) = register_flow(node_meta(9005, "hk"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let healthy = FixedSource::new(sample(10_000, 0, 0, 0));

        let feed = tokio::spawn(async move {
            upstream_peer.write_all(b"hello").await.unwrap();
            upstream_peer.shutdown().await.unwrap();
            let mut got = [0u8; 5];
            client_peer.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
            client_peer.shutdown().await.unwrap();
        });

        let outcome = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &healthy,
            Arc::new(LiveBytes::default()),
            Watchdog::new(Mode::Node, 500, Instant::now()),
            control.clone(), &tx,
        )
        .await;

        feed.await.unwrap();
        match outcome {
            CopyOutcome::Done(Ok((to_upstream, to_client))) => {
                assert_eq!((to_upstream, to_client), (0, 5));
            }
            other => panic!("expected a finished copy, got {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "a healthy flow must not emit an intent");
        unregister_flow(id);
    }

    #[tokio::test]
    async fn guarded_copy_samples_every_second_and_sends_one_intent_per_window() {
        // Seed the watchdog so the stall is already older than NO_PROGRESS:
        // the first real tick then triggers, and every later tick does too.
        let t0 = Instant::now();
        let stuck = sample(10_000, 8192, 100, 200);
        let mut w = Watchdog::new(Mode::Node, 500, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(60));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (id, control) = register_flow(node_meta(9006, "hk"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let source = FixedSource::new(stuck);

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), w, control.clone(), &tx,
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(2200)) => {}
        }

        assert!(source.calls() >= 3, "expected a sample about every second, got {}", source.calls());
        match rx.try_recv().expect("the stall must emit an intent") {
            ResetIntent::Node(ResetScope::Node { node, endpoint_fp, peer }) => {
                assert_eq!(node, "hk");
                assert_eq!(endpoint_fp, 9006);
                assert_eq!(peer, "203.0.113.7:443".parse::<SocketAddr>().unwrap());
            }
            other => panic!("a node flow must emit a node intent, got {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "one intent per 60s window at most");

        control.cancel();
        match copy.await {
            CopyOutcome::Stopped(Trigger::ResetRequested) => {}
            other => panic!("cancel must stop the copy, got {other:?}"),
        }
        unregister_flow(id);
    }
}
