//! Scoped TCP relay over TUN: proves the M1 path end to end without touching
//! the default route. Only 203.0.113.0/24 is captured; every accepted TCP
//! stream is forwarded through a real trojan node.

use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Default)]
pub struct RelayReport {
    pub ok: bool,
    pub admin: bool,
    pub adapter_created: bool,
    pub captured_packets: u64,
    /// Packets the Wintun reader had to drop because the bounded hand-off to
    /// netstack was full. Non-zero means netstack could not keep up: the queue
    /// is capped on purpose, so backpressure costs packets instead of memory.
    pub rx_dropped: u64,
    /// New-flow SYNs the pre-netstack entry gate refused. Non-zero means the
    /// machine had `FLOW_GATE_CAP` flows open and further connections were
    /// refused before they could cost the stack a socket buffer.
    pub syn_dropped: u64,
    pub accepted: u32,
    pub proxied_ok: u32,
    pub direct_ok: u32,
    pub rejected: u32,
    pub last_response_head: Option<String>,
    pub last_direct_head: Option<String>,
    pub decisions: Vec<String>,
    pub k1_filter_id: Option<u64>,
    pub bytes_from_client: u64,
    pub bytes_to_client: u64,
    pub exempt_ids: Vec<u64>,
    pub cleanup_ok: bool,
    pub notes: Vec<String>,
}

/// Capacity of the Wintun → netstack hand-off, in packets. The wintun API has
/// no async readiness hook, so a blocking reader thread feeds the stack through
/// a channel; unbounded meant that every packet netstack could not drain stayed
/// resident. Under an outage-shaped backlog that is how a relay turns into a
/// memory/CPU spiral instead of a slow link. Bounded means the backlog is
/// capped at a fixed number of frames and the excess is dropped and counted.
pub const RX_QUEUE_CAPACITY: usize = 2048;

/// Packets dropped by that hand-off since this process started. Cumulative on
/// purpose: a supervised relay restart must not hide the fact that the previous
/// run was dropping.
static RX_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Concurrent accepted flows. Each one owns a netstack socket with its own TCP
/// buffers, so this is the second memory ceiling: the socket buffers are small,
/// but "small × unbounded" is still unbounded. A refused flow costs the client a
/// reconnect, not the machine.
pub(crate) const MAX_CONCURRENT_FLOWS: usize = 512;

/// What the panel reads through `/api/state`: how many captured frames never
/// reached netstack.
pub fn rx_dropped() -> u64 {
    RX_DROPPED.load(Ordering::Relaxed)
}

/// Hard entry cap **in front of** netstack, counted in flows, not packets.
/// netstack allocates a TCP socket buffer per SYN — before accept, before any
/// flow task exists — so a limit enforced after accept is already too late for
/// memory: the backlog that matters is the one sitting in the stack's own SYN
/// path. This gate decides on the raw frame: a SYN for a flow it has never seen
/// past the cap never reaches the stack at all. The accept-side
/// `MAX_CONCURRENT_FLOWS` semaphore stays as the second line of defence.
pub(crate) const FLOW_GATE_CAP: usize = MAX_CONCURRENT_FLOWS;

/// How long a gate entry lives without another SYN for it. Far past any honest
/// retransmission burst, short enough that a flow which ended quietly (no FIN or
/// RST visible, e.g. the client was killed) stops holding a slot.
pub(crate) const FLOW_GATE_TTL: Duration = Duration::from_secs(120);

/// New SYNs the gate refused, since this process started. Cumulative like
/// `RX_DROPPED`: a supervised relay restart must not hide the previous run.
static SYN_DROPPED: AtomicU64 = AtomicU64::new(0);

/// What the panel reads through `/api/state`: how many new flows never entered
/// netstack because the entry cap was already reached.
pub fn syn_dropped() -> u64 {
    SYN_DROPPED.load(Ordering::Relaxed)
}

/// TCP bits the gate reads. `SYN && !ACK` is a client opening a flow; FIN/RST is
/// a flow ending.
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

/// The pre-netstack flow gate. Owned by the single Wintun reader thread, so the
/// map needs no lock; only the counter it bumps is process-wide, because that is
/// what the panel and the report read.
#[derive(Default)]
pub(crate) struct FlowGate {
    /// flow_key → the last time a SYN for it was admitted.
    active: std::collections::BTreeMap<String, Instant>,
    /// Rate gate for the refusal line: one per second, carrying the total.
    last_log: Option<Instant>,
}

impl FlowGate {
    /// True when the frame may be handed to netstack.
    ///
    /// Only a *new* flow's SYN can be refused. Anything belonging to a flow that
    /// is already admitted — a retransmitted SYN, data, FIN — passes untouched,
    /// which is the whole point: the cap must starve new connections, never
    /// break the ones the machine already has.
    pub(crate) fn admit(
        &mut self,
        c: &Captured,
        dropped: &AtomicU64,
        now: Instant,
        log: &dyn Fn(&str),
    ) -> bool {
        if c.proto != 6 || c.ext {
            // Not TCP, or netstack could not reach the header anyway.
            return true;
        }
        let key = flow_key(c.dst, c.dport, c.sport);
        if c.flags & (TCP_FIN | TCP_RST) != 0 {
            // The flow is done: give the slot back now instead of waiting out the
            // TTL. The frame itself still goes through, so the peer sees the close.
            self.active.remove(&key);
            return true;
        }
        if c.flags & TCP_SYN == 0 || c.flags & TCP_ACK != 0 {
            return true;
        }
        if let Some(at) = self.active.get_mut(&key) {
            // Retransmission of an admitted flow: refresh, never refuse.
            *at = now;
            return true;
        }
        self.prune(now);
        if self.active.len() >= FLOW_GATE_CAP {
            let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;
            let stale = match self.last_log {
                Some(at) => now.saturating_duration_since(at) >= Duration::from_secs(1),
                None => true,
            };
            if stale {
                self.last_log = Some(now);
                log(&format!(
                    "relay: {FLOW_GATE_CAP} flows already in the stack; SYN for \
                     [{dst}]:{dport}|{sport} refused ({total} refused in total)",
                    dst = c.dst,
                    dport = c.dport,
                    sport = c.sport
                ));
            }
            return false;
        }
        self.active.insert(key, now);
        true
    }

    /// Forgets entries that have not been refreshed for `FLOW_GATE_TTL`.
    fn prune(&mut self, now: Instant) {
        self.active
            .retain(|_, at| now.saturating_duration_since(*at) < FLOW_GATE_TTL);
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.active.len()
    }
}

/// Forwarder progress, bumped whenever a run starts or a teardown step finishes.
/// The watchdog on the CLI side watches *movement*, not wall time since the stop
/// request: the relay's own teardown is bounded but not fast (several 3 s route
/// commands plus a 1.5 s adapter wait), and a start/backoff phase is not a hang.
/// A thread parked in the kernel is the one thing that stops bumping this.
static PROGRESS: AtomicU64 = AtomicU64::new(0);

pub fn note_progress() {
    PROGRESS.fetch_add(1, Ordering::Relaxed);
}

pub fn progress() -> u64 {
    PROGRESS.load(Ordering::Relaxed)
}

/// What one Wintun→netstack hand-off attempt did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    Sent,
    Dropped,
    /// The netstack side is gone. That is not backpressure: the data plane is
    /// over and the run must end so teardown runs.
    Closed,
}

/// Hands one captured frame to the bounded queue. A full queue drops the frame,
/// bumps the counter, and logs at most once a second with the running total.
/// The owned copy is only made when there is room: dropping under backpressure
/// must not pay for an allocation it is about to throw away.
pub(crate) fn offer_captured(
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    dropped: &AtomicU64,
    last_log: &Mutex<Option<Instant>>,
    now: Instant,
    pkt: &[u8],
    log: &dyn Fn(&str),
) -> Offer {
    let counted_drop = |dropped: &AtomicU64| {
        let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;
        let mut gate = last_log.lock().unwrap_or_else(|e| e.into_inner());
        let due = match *gate {
            None => true,
            Some(at) => now.saturating_duration_since(at) >= Duration::from_secs(1),
        };
        if due {
            *gate = Some(now);
            log(&format!(
                "relay: wintun→netstack queue full ({RX_QUEUE_CAPACITY} packets), dropped {total} so far"
            ));
        }
    };
    if tx.capacity() == 0 {
        counted_drop(dropped);
        return Offer::Dropped;
    }
    match tx.try_send(pkt.to_vec()) {
        Ok(()) => Offer::Sent,
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            counted_drop(dropped);
            Offer::Dropped
        }
        // The stack already went away: not backpressure, and not counted as a
        // drop — it is the data plane dying.
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Offer::Closed,
    }
}

/// Cap for the "what did the adapter actually receive" diagnostic map. It is a
/// debugging aid, not a flow table: a spoofed flood must not be able to grow it
/// without bound. Past the cap new keys are counted in `overflow` instead of
/// inserted, and the run says so in its notes.
pub(crate) const SEEN_CAP: usize = 2048;

/// Counts one captured flow key. Returns false when the map is full and this
/// key was not recorded.
pub(crate) fn note_seen(
    seen: &mut BTreeMap<String, u32>,
    overflow: &AtomicU64,
    key: String,
) -> bool {
    if let Some(n) = seen.get_mut(&key) {
        *n += 1;
        return true;
    }
    if seen.len() >= SEEN_CAP {
        overflow.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    seen.insert(key, 1);
    true
}

/// The watcher's rule for an out-of-band edit of the policy file: the pipeline
/// may move only when the file still names the group the engine routes.
///
/// `active:` in the file is not the live pair. Installing another group's rules
/// because a hand-edit moved that line would run B's pipeline under **A's** smart
/// profile — A's probe rows, pins and hosts records all stay, and the routing
/// snapshot would then hold a pair no activation ever decided. Moving the live
/// pair is `POST /api/activate` (or a restart), which swaps both halves in one
/// write. An empty live profile means there is no pair to protect: startup, or an
/// engine that never resolved a group, still follows the file.
///
/// The watcher only exists where the relay does (Windows), so the pair is built
/// for that build and for the test that pins the rule.
#[cfg(any(windows, test))]
fn watcher_may_install(policy: &sv_rules::policy::Policy, live_profile: &str) -> bool {
    if live_profile.is_empty() {
        return true;
    }
    policy
        .groups
        .get(policy.active)
        .map(|group| group.name.trim())
        .unwrap_or("")
        == live_profile
}

/// One policy-watcher tick: re-read the file and, when it still names the live
/// group, install its pipeline through the routing snapshot — the same call the
/// reload API uses, so an out-of-band edit bumps the epoch an agent polls.
/// `None` means nothing was installed: the file cannot be read, it has no active
/// group, or it moved `active:` to a group the engine does not route.
#[cfg(any(windows, test))]
fn apply_watched_policy(path: &std::path::Path) -> Option<u64> {
    let policy = sv_rules::policy::Policy::load(path)?;
    let live = crate::routing::routing_snapshot();
    if !watcher_may_install(&policy, &live.profile) {
        let named = policy
            .groups
            .get(policy.active)
            .map(|group| group.name.clone())
            .unwrap_or_default();
        tracing::warn!(
            "policy: {} now names group {named:?} but the engine routes {:?}; the pipeline stays as it is — 切换活动组请用 POST /api/activate，或重启引擎",
            path.display(),
            live.profile
        );
        return None;
    }
    let pipeline = policy.active_pipeline()?.clone();
    Some(crate::install_routing(crate::RoutingUpdate::Pipeline(
        std::sync::Arc::new(pipeline),
    )))
}

/// One watcher tick, lock included. The read, the comparison against the live
/// profile and the install run inside one `with_config_lock` region, exactly as
/// the smart watcher's tick does: an activation is a single read-modify-write of
/// the policy and the routing snapshot, and a tick that interleaves with it
/// installs the outgoing group's rules over the incoming pair.
#[cfg(any(windows, test))]
fn watch_policy_tick(path: &std::path::Path) -> Option<u64> {
    sv_model::config_lock::with_config_lock(|| apply_watched_policy(path))
}

/// The node groups a relay run starts with: the file's, or the three built-in
/// groups when the file is missing, empty or broken. `tunnel N` decisions, the
/// tun relay's selector and the acceptance proxies all resolve a group index
/// through these, so an empty group set left every tunnel flow with nowhere to
/// dial while the panel still showed its three groups. The hot-reload watcher
/// below deliberately keeps the opposite rule: an empty edit never clears what
/// is installed.
#[cfg(any(windows, test))]
fn install_startup_groups(path: &std::path::Path) -> usize {
    let mut groups = crate::groups::load(path);
    if groups.is_empty() {
        tracing::warn!(
            "node groups: {} is empty or unreadable; installing the built-in groups",
            path.display()
        );
        groups = crate::groups::defaults();
    }
    let n = groups.len();
    crate::select::install_groups(groups);
    n
}

/// How long one `run_relay` call may live before it tears the machine back down
/// on its own. The whole contract of the `seconds` argument, stated once:
///
/// - `0` — **no deadline.** The run ends only on a real event: an explicit stop
///   (`quit` → `stop_requested`), the caller's own traffic ceiling (`max_mb`), a
///   data-plane failure (Wintun receive error, netstack stopped consuming or
///   sending), the accept stream closing, or a setup failure before there is
///   anything to forward. This is what the resident engine passes.
/// - nonzero — a bounded run. The window is evaluated at the top of every
///   accept-loop iteration and on every idle tick, so a machine that keeps
///   handing out new connections cannot carry the run past it. That is what the
///   one-shot `tun-relay` harness relies on: a hand-run probe cannot leave the
///   machine captured. (`tun-smoke` does not come through here: `sv_net::run`
///   owns its own, tighter 30 s window.)
///
/// A timer here is not a safety net for the engine: the deadline ends the accept
/// loop, and the tail teardown deletes every route and drops every live flow.
/// The engine used to pass 3600, so the machine was rebuilt once an hour and
/// every connection in flight died with it; anything shorter was worse (a 120 s
/// budget looked like periodic disconnects while browsing). `0` must never be
/// turned into a one-second or otherwise clamped budget — a clamped zero makes
/// the engine flap its routes dozens of times a minute.
pub fn relay_run_budget(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

/// Whether the accept loop must stop taking work **this iteration**: an explicit
/// quit, the caller's traffic ceiling, a dead data plane, or the caller's own
/// window having elapsed (`None` = no window was asked for).
///
/// The loop asks twice per iteration — before waiting for the next stream, and
/// again on the idle tick — because the arm that *received* a stream is the busy
/// one. At `406f180` this condition lived only in the timeout arm, so a machine
/// that produced a new connection every iteration never evaluated it: a
/// `tun-relay --seconds N` window overran under load, and a quit waited on the
/// packet path draining rather than on the loop. Asking up front bounds the
/// delay to one accept wait (500 ms) plus teardown, with no new timer, thread or
/// allocation. The data-plane flag is also checked after an accepted stream, so
/// a dead device still stops the loop without waiting for the next tick.
///
/// `T` is the loop's clock type, which keeps the rule testable without a runtime.
fn relay_run_over<T: PartialOrd + Copy>(
    stop: bool,
    quit: bool,
    data_plane_failed: bool,
    now: T,
    deadline: Option<T>,
) -> bool {
    stop || quit || data_plane_failed || deadline.is_some_and(|d| now >= d)
}

#[cfg(test)]
mod run_budget_tests {
    use super::{relay_run_budget, relay_run_over};
    use std::time::{Duration, Instant};

    /// The engine's value. Zero means "run until someone says stop": nothing in
    /// this process may delete the routes on a clock.
    #[test]
    fn zero_seconds_arms_no_deadline() {
        assert_eq!(
            relay_run_budget(0),
            None,
            "0 must mean no deadline, not a clamped one-second run"
        );
    }

    /// The one-shot command keeps its bounded window: `tun-relay --seconds 20`
    /// still comes back on its own, and so does the old hourly value if anyone
    /// asks for it by hand.
    #[test]
    fn nonzero_seconds_stay_bounded() {
        assert_eq!(relay_run_budget(1), Some(Duration::from_secs(1)));
        assert_eq!(relay_run_budget(6), Some(Duration::from_secs(6)));
        assert_eq!(relay_run_budget(20), Some(Duration::from_secs(20)));
        assert_eq!(relay_run_budget(3600), Some(Duration::from_secs(3600)));
    }

    /// The arm that **received** a stream used to consult nothing but the
    /// data-plane flag (false below), so a busy machine — a new TUN connection
    /// every iteration, which is exactly what a live browser does — never
    /// evaluated the window, the quit, or the traffic ceiling. The predicate the
    /// loop now asks at the top of every iteration must answer "over" there.
    #[test]
    fn a_busy_accept_iteration_still_honours_window_and_stop() {
        let t0 = Instant::now();
        let window = Some(t0 + Duration::from_secs(20));
        assert!(
            relay_run_over(false, false, false, t0 + Duration::from_secs(25), window),
            "25 s into a 20 s window: the iteration that got a stream must end the run"
        );
        assert!(
            relay_run_over(false, true, false, t0, window),
            "a quit while accepts keep arriving must end the run"
        );
        assert!(
            relay_run_over(true, false, false, t0, window),
            "the caller's traffic ceiling must end the run whatever the accept stream is doing"
        );
        assert!(
            relay_run_over(false, false, true, t0, None),
            "a dead data plane ends the run even with no window"
        );
        // And the answers must not be "always yes": the engine has no window at
        // all, and a bounded run must not end before its window.
        assert!(
            !relay_run_over(false, false, false, t0 + Duration::from_secs(86_400), None),
            "the engine runs until someone says stop"
        );
        assert!(
            !relay_run_over(false, false, false, t0 + Duration::from_secs(19), window),
            "19 s into a 20 s window: a bounded run keeps going"
        );
    }
}

#[cfg(not(windows))]
pub fn run_relay(
    _sub: &str,
    _node: &str,
    _seconds: u64,
    _report_path: Option<String>,
    _k1: bool,
    _exempt: bool,
    _any: bool,
    _app: Option<String>,
    _local_port: Option<u16>,
    _permit_self: bool,
    _block_not_self: bool,
    _suicide_after: Option<u64>,
    _max_mb: Option<u64>,
) -> RelayReport {
    RelayReport {
        notes: vec!["TUN relay is Windows-only".into()],
        ..Default::default()
    }
}

#[cfg(windows)]
pub fn run_relay(
    sub: &str,
    node: &str,
    seconds: u64,
    report_path: Option<String>,
    k1_probe: bool,
    exempt_probe: bool,
    exempt_any: bool,
    exempt_app: Option<String>,
    exempt_local_port: Option<u16>,
    permit_self: bool,
    block_not_self: bool,
    suicide_after: Option<u64>,
    max_mb: Option<u64>,
) -> RelayReport {
    imp::run_relay(
        sub,
        node,
        seconds,
        report_path,
        k1_probe,
        exempt_probe,
        exempt_any,
        exempt_app,
        exempt_local_port,
        permit_self,
        block_not_self,
        suicide_after,
        max_mb,
    )
}

/// The engine's explicit "nothing to relay" signal, passed as the sub path by
/// `serve` when no usable subscription exists. A sentinel rather than an empty
/// string: `tun-relay --sub ""` is a caller that forgot its argument, and it has
/// to keep failing like any other unreadable profile instead of quietly
/// capturing a machine it was told to relay through a node.
pub const DIRECT_ONLY_SUB: &str = "\u{0}direct-only";

/// Whether this run was told to come up direct-only. Only the sentinel counts.
fn no_subscription(sub_path: &str) -> bool {
    sub_path == DIRECT_ONLY_SUB
}

/// Whether a takeover may be attempted with this node list. A profile that
/// carries only the provider's placeholder nodes is a configuration error the
/// panel has to see; a subscription-less run is a supported state, so it
/// proceeds with zero nodes and every tunnel decision degrades to direct.
fn takeover_may_start(direct_only: bool, usable: &[sv_model::Node]) -> bool {
    direct_only || !usable.is_empty()
}

#[cfg(windows)]
mod imp {
    use super::RelayReport;
    use futures_util::{SinkExt, StreamExt};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const ADAPTER_NAME: &str = "SmartVPN-Smoke";
    const TUNNEL_TYPE: &str = "SmartVPN";
    const TEST_ADDR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const TEST_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    /// Private (fc00::/7) v6 address on the TUN: real networks never use it, so
    /// nothing else can own the source or destination of a captured v6 flow.
    const V6_ADDR: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x53, 0, 0, 0, 0, 0, 1);
    const V6_PREFIX_LEN: u8 = 64;
    /// Self-check destination: in our own /64, so only a packet that went into
    /// the TUN can complete a handshake with it.
    const V6_CANARY: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x53, 0, 0, 0, 0, 0, 2);
    const V6_CANARY_PORT: u16 = 80;
    // 4 MiB per direction is plenty for a relay and keeps the resident
    // footprint near 20 MB instead of 150 MB with MAX_RING_CAPACITY.
    const RING_CAPACITY: u32 = 4 * 1024 * 1024;
    /// The selected node is always the first candidate; this only bounds the
    /// fallbacks after a dial fails, so it can never hide the current node.
    const MAX_FLOW_NODE_ATTEMPTS: usize = 6;

    /// Owns the adapter and every route this run installed. Teardown is not
    /// tied to the end of `run_relay`: the tail calls `teardown` to fill the
    /// report, and every other way out — an early `return` after the routes are
    /// already installed, or a panic on the way out — gets the same
    /// unconditional, bounded teardown from `Drop`. Routes never depend on the
    /// adapter reference count, which is exactly what a wedged reader thread
    /// used to cost: the old guard skipped the delete and the half-defaults
    /// stayed on a device nobody was driving.
    struct Cleanup {
        adapter: Option<Arc<wintun::Adapter>>,
        routes: Vec<super::TrackedRoute>,
    }

    /// The real adapter delete: ours to take, or a report of who still holds a
    /// reference.
    fn delete_adapter(arc: Arc<wintun::Adapter>) -> super::AdapterDelete<Arc<wintun::Adapter>> {
        match Arc::try_unwrap(arc) {
            Ok(adapter) => {
                if adapter.delete().is_ok() {
                    super::AdapterDelete::Deleted
                } else {
                    super::AdapterDelete::Failed
                }
            }
            Err(arc) => super::AdapterDelete::Busy(arc),
        }
    }

    /// Polls until the session handles drop, up to `budget`. A thread parked in
    /// `try_receive` holds the session, and the session holds the adapter.
    fn wait_adapter_free(adapter: &Arc<wintun::Adapter>, budget: Duration) -> bool {
        let deadline = std::time::Instant::now() + budget;
        while Arc::strong_count(adapter) > 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            super::note_progress();
        }
        Arc::strong_count(adapter) == 1
    }

    impl Cleanup {
        /// Runs `f` with a log sink that also lands in the report, so every
        /// teardown step is visible in the tracing log and in `notes`.
        fn logged(&mut self, notes: &mut Vec<String>, f: impl FnOnce(&mut Self, &dyn Fn(&str))) {
            let logged = std::cell::RefCell::new(Vec::<String>::new());
            f(self, &|m| {
                tracing::warn!("{m}");
                logged.borrow_mut().push(m.to_string());
            });
            notes.extend(logged.into_inner());
        }

        /// The routing half: every tracked route, unconditionally. Always the
        /// first thing the exit path does.
        fn teardown_routes(&mut self, notes: &mut Vec<String>) -> (usize, Vec<String>) {
            let mut out = (0usize, Vec::new());
            self.logged(notes, |c, _log| {
                out = super::teardown_routes(&mut c.routes, &super::delete_route)
            });
            if !out.1.is_empty() {
                tracing::error!(
                    "teardown: {} route(s) still installed: {}",
                    out.1.len(),
                    out.1.join(", ")
                );
            }
            out
        }

        /// The device half: one bounded wait for the last reference, one retry.
        fn teardown_adapter(&mut self, notes: &mut Vec<String>) -> super::AdapterOutcome {
            let mut out = super::AdapterOutcome::default();
            self.logged(notes, |c, log| {
                out = super::teardown_adapter(
                    &mut c.adapter,
                    &delete_adapter,
                    &wait_adapter_free,
                    log,
                )
            });
            out
        }

        /// Both halves in order — what `Drop` and the early error paths run.
        fn teardown(&mut self, notes: &mut Vec<String>) -> super::Teardown {
            let mut out = super::Teardown::default();
            self.logged(notes, |c, log| {
                out = super::teardown(
                    &mut c.routes,
                    &mut c.adapter,
                    &super::delete_route,
                    &delete_adapter,
                    &wait_adapter_free,
                    log,
                )
            });
            out
        }
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            if self.adapter.is_none() {
                // Either there never was an adapter, or `teardown` already ran.
                return;
            }
            // Any way out that is not the tail: same order, same bound. There is
            // no report left to fill on this path, so the log carries it.
            let mut notes = Vec::new();
            let td = self.teardown(&mut notes);
            for n in &notes {
                tracing::warn!("teardown(drop): {n}");
            }
            tracing::error!(
                "teardown(drop): {} route(s) removed, {} stuck, adapter deleted={} after {} attempt(s)",
                td.routes_removed,
                td.routes_stuck.len(),
                td.adapter_deleted,
                td.adapter_attempts
            );
        }
    }

    /// Asks the driver whether the device still exists. `Adapter::delete()` only
    /// drops our handle, so "the call returned Ok" is not evidence the adapter
    /// is gone; the teardown verifies the state instead of trusting the call.
    fn adapter_present(wintun: &wintun::Wintun) -> bool {
        wintun::Adapter::open(wintun, ADAPTER_NAME).is_ok()
    }

    /// The full abort path for a run that installed routes but never reached the
    /// tail: routes, then the adapter address, then the device, then the two
    /// status flags — the same sequence the tail runs, so an early `return`
    /// cannot leave a v6 address, a stranded device, or a "captured" status
    /// behind. `Drop` is the backstop if this is skipped.
    fn abort_teardown(
        cleanup: &mut Cleanup,
        v6_addr_present: bool,
        wintun: &wintun::Wintun,
        report: &mut RelayReport,
    ) {
        let (removed, stuck) = cleanup.teardown_routes(&mut report.notes);
        if v6_addr_present {
            let gone = remove_v6_address();
            report
                .notes
                .push(format!("ipv6: adapter address removed={gone}"));
        }
        let adapter = cleanup.teardown_adapter(&mut report.notes);
        let present = adapter_present(wintun);
        report.notes.push(format!(
            "teardown: {removed} route(s) removed, adapter deleted={} after {} attempt(s), still present after delete = {present}",
            adapter.deleted, adapter.attempts
        ));
        crate::mark_takeover(false);
        crate::set_v6_status(false, "未接管");
        report.cleanup_ok = adapter.deleted && stuck.is_empty() && !present;
    }

    /// Adds the two IPv6 half-defaults on-link through the TUN and registers
    /// them next to the v4 pair, so the existing teardown deletes them. IPv6
    /// has no `route.exe`, hence netsh; the on-link form is the `::` gateway.
    fn install_v6_routes(
        dry_run: bool,
        tun_idx: &str,
        tracked: &mut Vec<super::TrackedRoute>,
        notes: &mut Vec<String>,
    ) -> bool {
        let mut both = true;
        for (dest, prefix) in [("::", "1"), ("8000::", "1")] {
            if dry_run {
                notes.push(format!(
                    "takeover(dry-run): would add ipv6 {dest}/{prefix} on-link if {tun_idx}"
                ));
                both = false;
                continue;
            }
            let ok = {
                // Delete first: a crashed run leaves this exact prefix on a
                // reused adapter, and a plain `add` then fails with "already
                // exists" — the route would keep running but stay untracked, so
                // teardown would leave it behind. Best-effort; the add below
                // decides success.
                let _ = super::delete_route(super::RouteFamily::V6, dest, prefix, tun_idx);
                let args: Vec<String> = super::add_v6_route_cmd(dest, prefix, tun_idx)
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                // Bounded like every other routing command: a wedged `netsh` in
                // the setup path must not hang the run before the teardown can
                // remove what is already installed.
                super::run_bounded("netsh", &args, super::ROUTE_CMD_BUDGET)
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            };
            if ok {
                tracked.push((
                    super::RouteFamily::V6,
                    dest.to_string(),
                    prefix.to_string(),
                    tun_idx.to_string(),
                ));
            } else {
                // `add` may have created the route and still reported failure;
                // an untracked `::/1` is a machine-wide v6 blackhole, so undo
                // the prefix rather than trusting the exit code alone.
                let _ = super::delete_route(super::RouteFamily::V6, dest, prefix, tun_idx);
                both = false;
            }
            notes.push(format!(
                "takeover: ipv6 {dest}/{prefix} on-link if {tun_idx} -> {ok}"
            ));
        }
        both
    }

    /// One trace line per flow whose v6 packets carry extension headers.
    /// netstack only reads the base Next Header and drops them, so the reader
    /// must not record them as captured flows. Rate-limited by flow key and by
    /// the same 10-line cap the other traces use.
    fn trace_ext_drop(
        traces: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        reported: &mut std::collections::HashSet<String>,
        key: String,
        src: std::net::IpAddr,
        dst: std::net::IpAddr,
    ) {
        if reported.len() > 4096 {
            reported.clear();
        }
        if reported.insert(key) {
            let mut t = traces.lock().unwrap();
            if t.len() < 10 {
                t.push(format!("IPv6 扩展头不受支持，已丢弃 {src} → {dst}"));
            }
        }
    }

    /// Deletes tracked routes and keeps the entries whose delete failed, so the
    /// caller can retry them at teardown and report what stayed. The returned
    /// descriptions are for the report, not for parsing.
    fn delete_tracked(
        tracked: &mut Vec<super::TrackedRoute>,
        only_v6: bool,
    ) -> (usize, Vec<String>) {
        super::drop_tracked(tracked, only_v6, &super::delete_route)
    }

    /// Removes only the v6 half of the takeover. A v6 failure must never cost
    /// the working IPv4 capture, so the v4 routes stay in the tracked list.
    fn rollback_v6(tracked: &mut Vec<super::TrackedRoute>) -> (usize, Vec<String>) {
        delete_tracked(tracked, true)
    }

    /// All-or-nothing v6 teardown: delete the routes that were installed, drop
    /// the adapter address, publish the status, and say what could not be
    /// removed. Failed deletes stay in the tracked list for teardown/repair.
    fn fail_v6(
        tracked: &mut Vec<super::TrackedRoute>,
        addr_present: &mut bool,
        note: String,
        notes: &mut Vec<String>,
    ) {
        let (removed, left) = rollback_v6(tracked);
        let addr_note = if *addr_present {
            *addr_present = false;
            format!("address removed={}", remove_v6_address())
        } else {
            "address already absent".to_string()
        };
        let left_note = if left.is_empty() {
            String::new()
        } else {
            format!(
                "；{} route(s) still installed: {}",
                left.len(),
                left.join(", ")
            )
        };
        notes.push(format!(
            "takeover: {note}；removed {removed} ipv6 route(s), {addr_note}{left_note}"
        ));
        if !left.is_empty() {
            notes.push(format!(
                "takeover: ipv6 delete failed, kept tracked for repair: {}",
                left.join(", ")
            ));
        }
        let status_note = if left.is_empty() {
            note
        } else {
            format!("{note}（部分 IPv6 路由删除失败，仍驻留）")
        };
        tracing::warn!("{status_note}");
        crate::set_v6_status(false, status_note);
    }

    /// Drops the adapter's v6 address explicitly. The address is added
    /// `store=active`, but Windows keeps a just-added address "tentative" while
    /// DAD runs; deleting it on every exit path is what keeps a killed run from
    /// leaving a half-configured v6 interface behind.
    fn remove_v6_address() -> bool {
        let args = vec![
            "interface".to_string(),
            "ipv6".to_string(),
            "delete".to_string(),
            "address".to_string(),
            format!("\"{ADAPTER_NAME}\""),
            V6_ADDR.to_string(),
        ];
        // Teardown path: bounded, and a timeout counts as "not removed" so the
        // report says the address stayed rather than hanging the exit.
        super::run_bounded("netsh", &args, super::ROUTE_CMD_BUDGET)
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn is_admin() -> bool {
        let mut command = std::process::Command::new("fltmc");
        crate::no_window(&mut command);
        command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    static RELAY_HELD: std::sync::Mutex<Option<isize>> = std::sync::Mutex::new(None);

    pub(super) fn already_running() -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let mut held = RELAY_HELD.lock().unwrap_or_else(|e| e.into_inner());
        if held.is_some() {
            return true;
        }
        unsafe {
            // `Local\` works for any elevated session; `Global\` needs
            // SeCreateGlobalPrivilege and would fail for normal admins.
            let lock = std::env::var("SMARTVPN_LOCK_NAME")
                .unwrap_or_else(|_| "Local\\SmartVPN-Relay".into());
            let name: Vec<u16> = format!("{lock}\0").encode_utf16().collect();
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                return false;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return true;
            }
            *held = Some(handle as isize);
            false
        }
    }

    /// Releases our claim so a supervised restart in the same process can take
    /// the name again; otherwise every retry sees "already running".
    fn release_lock() {
        use windows_sys::Win32::Foundation::CloseHandle;
        let taken = RELAY_HELD.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = taken {
            unsafe {
                CloseHandle(h as *mut std::ffi::c_void);
            }
        }
    }

    struct LockGuard;
    impl Drop for LockGuard {
        fn drop(&mut self) {
            release_lock();
        }
    }

    pub fn run_relay(
        sub_path: &str,
        node_name: &str,
        seconds: u64,
        report_path: Option<String>,
        k1_probe: bool,
        exempt_probe: bool,
        exempt_any: bool,
        exempt_app: Option<String>,
        exempt_local_port: Option<u16>,
        permit_self: bool,
        block_not_self: bool,
        suicide_after: Option<u64>,
        max_mb: Option<u64>,
    ) -> RelayReport {
        // A run starting is progress: the watchdog must not read a slow startup
        // (adapter reuse, session retry, route install) as a hung teardown.
        super::note_progress();
        let mut report = RelayReport {
            admin: is_admin(),
            ..Default::default()
        };
        if !report.admin {
            report.notes.push("needs an elevated process (UAC)".into());
            return report;
        }
        if already_running() {
            report
                .notes
                .push("another relay instance is already running; refusing to start".into());
            return report;
        }
        let _lock = LockGuard;
        let Some(dll) = crate::imp::ensure_dll(&mut report.notes) else {
            return report;
        };
        let Ok(wintun) = (unsafe { wintun::load_from_path(&dll) }) else {
            report.notes.push("load_from_path failed".into());
            return report;
        };

        // Direct-only mode: the engine started with no subscription at all, so
        // there is nothing to dial. The adapter, the routes, the loopback check
        // and direct forwarding still come up; only the node canary is replaced
        // by a direct one, and every tunnel decision degrades to direct.
        let direct_only = super::no_subscription(sub_path);
        if direct_only {
            report
                .notes
                .push("direct-only: no subscription; every tunnel decision goes direct".into());
        }
        // Resolve the node before touching the network.
        let subscription = if direct_only {
            // An empty profile, so every later use (exemptions, the dial list,
            // the v6 guard) sees zero nodes.
            sv_model::Subscription {
                nodes: Vec::new(),
                groups: Vec::new(),
                meta: Default::default(),
                base_rules: Vec::new(),
                fetched_at: "direct-only".into(),
            }
        } else {
            let text = if sub_path.starts_with("http://") || sub_path.starts_with("https://") {
                match reqwest::blocking::get(sub_path).and_then(|r| r.text()) {
                    Ok(body) => body,
                    Err(e) => {
                        report.notes.push(format!("fetch failed: {e}"));
                        return report;
                    }
                }
            } else {
                match std::fs::read_to_string(sub_path) {
                    Ok(t) => t,
                    Err(_) => {
                        report.notes.push(format!("cannot read {sub_path}"));
                        return report;
                    }
                }
            };
            match sv_sub::parse::parse_subscription(&text, "relay") {
                Ok(s) => s,
                Err(_) => {
                    report.notes.push(if text.contains("订阅过于频繁") {
                        "配置是服务商的限流占位节点（订阅过于频繁）：请在 Clash Verge 里手动刷新订阅后再启动"
                            .into()
                    } else {
                        "订阅配置解析失败：文件里没有可用的节点".into()
                    });
                    return report;
                }
            }
        };
        // Placeholders point at loopback; a mixed profile must never select one.
        // The fake node is loopback on purpose; only real profiles are filtered.
        let fake = sub_path.contains("smartvpn-fake-sub");
        let usable: Vec<_> = subscription
            .nodes
            .iter()
            .filter(|n| fake || (n.server.trim() != "127.0.0.1" && n.server.trim() != "localhost"))
            .cloned()
            .collect();
        if !super::takeover_may_start(direct_only, &usable) {
            report.notes.push(
                "配置里只有占位节点（服务商限流）：请先在 Clash Verge 里手动刷新订阅，再点启动"
                    .into(),
            );
            return report;
        }
        // `tun-relay` and `serve --fake-node` never install a subscription in
        // the engine; seed the selector with this run's list so the one
        // selection authority still has nodes to rank. Direct-only has none to
        // rank, and seeding an empty list would blank a profile the panel just
        // installed.
        if !direct_only {
            crate::seed_selector_if_empty(&usable);
        }
        // The takeover canary is a real dial. Use the selector's order, not the
        // subscription's first line: a refresh can put a dead node first, and a
        // single failed canary used to leave the machine uncaptured forever.
        let candidates: Vec<sv_model::Node> = if direct_only {
            Vec::new()
        } else if node_name.trim().is_empty() {
            let mut ordered = crate::select::flow_order_from(0, &usable);
            if ordered.is_empty() {
                ordered = usable.clone();
            }
            ordered
        } else {
            usable
                .iter()
                .filter(|n| n.name.contains(node_name))
                .cloned()
                .collect()
        };
        let node = candidates.first().cloned();
        if node.is_none() && !direct_only {
            report.notes.push(format!(
                "node `{node_name}` not found; {} nodes in subscription (pass an ASCII substring such as hk-example-1)",
                subscription.nodes.len()
            ));
            return report;
        }

        let adapter = match wintun::Adapter::open(&wintun, ADAPTER_NAME)
            .or_else(|_| wintun::Adapter::create(&wintun, ADAPTER_NAME, TUNNEL_TYPE, None))
        {
            Ok(a) => a,
            Err(e) => {
                report.notes.push(format!("adapter creation failed: {e:?}"));
                return report;
            }
        };
        report.adapter_created = true;
        eprintln!("relay: adapter ready");
        let mut cleanup = Cleanup {
            adapter: Some(adapter),
            routes: Vec::new(),
        };
        let adapter = cleanup.adapter.as_ref().expect("adapter just installed");

        let adapter_name = adapter
            .get_name()
            .unwrap_or_else(|_| ADAPTER_NAME.to_string());
        if let Err(e) = crate::set_adapter_v4_address(&adapter_name, TEST_ADDR, TEST_MASK) {
            report.notes.push(format!("set address failed: {e}"));
            return report;
        }
        // IPv6 needs a v6 address on the same device: it is the source every
        // captured v6 flow is answered from, and Windows will not use an
        // interface that has none. wintun's set_network_addresses_tuple speaks
        // `netsh interface ipv6 set address`, which cannot *create* an address
        // (nor take a prefix length), so the address is added here instead.
        // DAD is disabled first, otherwise the address sits "tentative" for
        // seconds and early v6 traffic is dropped.
        //
        // A *global* IPv6 resolver is the one hard blocker: its address lives
        // inside ::/1 or 8000::/1, so the half-defaults would pull the queries
        // into the TUN, where UDP is not forwarded, and every lookup would hang.
        // The same is true for the engine's own node dials when a node has a
        // global v6 address: they are not pinned to the physical NIC. Fail
        // safe: install neither the address nor the routes and say why.
        // Link-local resolvers are on-link on their own /64 and are unaffected.
        let v6_guard = if direct_only {
            // Nothing dials out over IPv6 in this session, so the only thing
            // that can block v6 capture is a global resolver on the machine.
            super::v6_capture_guard(&[])
        } else {
            super::v6_capture_guard(&{
                // The subscription may already have been replaced by a refresh;
                // the relay dials whichever list is live, so check both.
                let mut nodes = subscription.nodes.clone();
                nodes.extend(crate::live_nodes());
                nodes
            })
        };
        let v6_blocked = v6_guard.is_some();
        let mut v6_addr_present = if let Some(note) = v6_guard {
            report.notes.push(format!("takeover: {note}"));
            tracing::warn!("{note}");
            crate::set_v6_status(false, note);
            false
        } else {
            let iface = format!("\"{adapter_name}\"");
            let prefix = format!("{V6_ADDR}/{V6_PREFIX_LEN}");
            let dad_off = super::run_bounded(
                "netsh",
                &[
                    "interface".into(),
                    "ipv6".into(),
                    "set".into(),
                    "interface".into(),
                    iface.clone(),
                    "dadtransmits=0".into(),
                    "store=active".into(),
                ],
                super::ROUTE_CMD_BUDGET,
            )
            .map(|o| o.status.success())
            .unwrap_or(false);
            // A reused adapter from a previous run already owns the address;
            // `add` then fails with "already exists", which is not an error.
            let added = super::run_bounded(
                "netsh",
                &[
                    "interface".into(),
                    "ipv6".into(),
                    "add".into(),
                    "address".into(),
                    iface,
                    prefix.clone(),
                    "store=active".into(),
                ],
                super::ROUTE_CMD_BUDGET,
            )
            .map(|o| o.status.success())
            .unwrap_or(false)
                || adapter
                    .get_addresses()
                    .map(|list| list.contains(&IpAddr::V6(V6_ADDR)))
                    .unwrap_or(false);
            report.notes.push(format!(
                "ipv6: adapter address {prefix} present={added} dad-disabled={dad_off}"
            ));
            added
        };
        // K1 probe: block ALE connects whose local interface is the TUN on the
        // test port. Dynamic session, so it dies with this process.
        let k1 = if k1_probe {
            let luid = unsafe { adapter.get_luid().Value };
            match sv_wfp::block_on_interface(luid, 80) {
                Ok(g) => {
                    report.k1_filter_id = g.ids().first().copied();
                    report
                        .notes
                        .push(format!("k1 filter installed on luid {luid} for port 80"));
                    Some(g)
                }
                Err(rc) => {
                    report
                        .notes
                        .push(format!("k1 filter add failed: win32={rc}"));
                    None
                }
            }
        } else {
            None
        };

        // Exemption probe: block 1.1.1.1:80 for everyone except a permit that
        // matches either our app id or a dedicated source port.
        let exempt = if exempt_probe {
            let exe = std::env::current_exe().unwrap_or_default();
            let exe_str = exe.to_string_lossy().to_string();
            let app: Option<String> = if exempt_any {
                None
            } else {
                let p = exempt_app.clone().unwrap_or(exe_str);
                Some(sv_wfp::normalized_app_path(&p).unwrap_or(p))
            };
            let installed = match exempt_local_port {
                Some(_p) => sv_wfp::probe_exemption(app.as_deref(), None, [1, 1, 1, 1], 80),
                None if block_not_self => {
                    sv_wfp::block_not_engine(app.as_deref().unwrap_or_default(), [1, 1, 1, 1], 80)
                }
                None if permit_self => {
                    sv_wfp::probe_exemption(app.as_deref(), None, [1, 1, 1, 1], 80)
                }
                None if exempt_any => sv_wfp::probe_exemption(None, None, [1, 1, 1, 1], 80),
                None => {
                    // Discriminator mode: BLOCK by app-id instead of permitting.
                    // If the engine is blocked, the blob matches our process.
                    sv_wfp::probe_appid_block(app.as_deref().unwrap_or_default(), [1, 1, 1, 1], 80)
                }
            };
            match installed {
                Ok(g) => {
                    report.exempt_ids = g.ids();
                    report.notes.push(format!(
                        "exemption probe: app={:?} local_port={:?} ids={:?}",
                        app, exempt_local_port, report.exempt_ids
                    ));
                    Some(g)
                }
                Err(rc) => {
                    report
                        .notes
                        .push(format!("exemption probe failed: win32={rc}"));
                    None
                }
            }
        } else {
            None
        };

        // Full takeover is opt-in via SMARTVPN_SCOPE=all: two half-default
        // routes send everything into the adapter, while the node's own address
        // and the DNS servers keep a host route through the physical gateway so
        // the tunnel cannot loop into itself and name resolution still works.
        // (family, destination, mask or prefix, ifindex). The interface index is
        // part of the identity: deleting by destination alone also removes
        // another VPN's half-defaults, which is how a rival TUN gets knocked off
        // the machine. Both families are tracked in the guard so one teardown
        // path undoes exactly what the takeover installed, on every way out:
        // the list lives in `cleanup.routes`, not in a local the tail owns.
        // True only when both v6 half-defaults went in. The canary alone
        // cannot prove that: its target lives in 8000::/1, so a missing ::/1
        // would still let the probe complete.
        let mut v6_routes_full = false;
        // Direct dials must leave through the physical NIC: with the half-
        // default routes installed, a plain connect() from this process would
        // be routed straight back into our own TUN.
        let mut egress_if: u32 = 0;
        if std::env::var("SMARTVPN_SCOPE")
            .map(|v| v == "all")
            .unwrap_or(false)
        {
            // No PowerShell here: under SYSTEM in session 0 it can block
            // forever on a pipe, which looked exactly like "capture never
            // starts". IP Helper calls answer the same questions directly.
            let tun_idx = super::tun_index(&adapter)
                .map(|i| i.to_string())
                .unwrap_or_default();
            let egress = super::best_route([1, 1, 1, 1])
                .map(|(gw, idx)| format!("{} {}", gw, idx))
                .unwrap_or_default();
            eprintln!("relay: egress={egress:?} tun_idx={tun_idx:?}");
            let parts: Vec<&str> = egress.split_whitespace().collect();
            if parts.len() == 2 && !tun_idx.is_empty() {
                let (gw, phy_idx) = (parts[0].to_string(), parts[1].to_string());
                egress_if = phy_idx.parse().unwrap_or(0);
                crate::set_egress_if(egress_if);
                crate::set_exempt_target(&gw, &phy_idx);
                // A dry run prints the intended table without touching it, so
                // the takeover can be rehearsed while a live connection exists.
                let dry_run = std::env::var("SMARTVPN_TAKEOVER_DRYRUN")
                    .map(|v| v == "1")
                    .unwrap_or(false);
                let mut add = |dest: &str, mask: &str, via: &str, idx: &str, tag: &str| -> bool {
                    if dry_run {
                        report.notes.push(format!(
                            "takeover(dry-run): would add {tag} {dest}/{mask} via {via} if {idx}"
                        ));
                        return false;
                    }
                    let ok = super::run_bounded(
                        "route",
                        &[
                            "add".into(),
                            dest.to_string(),
                            "mask".into(),
                            mask.to_string(),
                            via.to_string(),
                            "if".into(),
                            idx.to_string(),
                            "metric".into(),
                            "1".into(),
                        ],
                        super::ROUTE_CMD_BUDGET,
                    )
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                    if ok {
                        cleanup.routes.push((
                            super::RouteFamily::V4,
                            dest.to_string(),
                            mask.to_string(),
                            idx.to_string(),
                        ));
                    }
                    report.notes.push(format!(
                        "takeover: {tag} {dest}/{mask} via {via} if {idx} -> {ok}"
                    ));
                    ok
                };
                // Exemptions: the node we dial and the resolvers we ask. Build
                // this list first — a hostname node resolved after the
                // half-defaults are installed would have its lookup captured by
                // our own TUN (which has no session yet, so it would just hang).
                let mut skipped_loopback: Vec<String> = Vec::new();
                // Every node we might dial, not just the CLI-chosen one: with
                // an empty member list the selector can pick any of them, and a
                // dial to a node without an exempt route loops into our own TUN.
                let mut exempt: Vec<String> = subscription
                    .nodes
                    .iter()
                    .map(|n| n.server.clone())
                    .collect();
                if let Some(node) = &node {
                    exempt.push(node.server.clone());
                }
                // A node may be given as a hostname: exempt the addresses it
                // resolves to, or our own dial to it loops into the TUN.
                for n in subscription.nodes.iter().take(64) {
                    if n.server.parse::<Ipv4Addr>().is_ok() {
                        continue;
                    }
                    if let Ok(addrs) =
                        std::net::ToSocketAddrs::to_socket_addrs(&(n.server.as_str(), n.port))
                    {
                        for a in addrs.filter(|a| a.is_ipv4()).take(4) {
                            exempt.push(a.ip().to_string());
                        }
                    }
                }
                // Under SYSTEM in session 0 PowerShell can block forever, so
                // resolver exemptions fall back to a fixed list plus whatever
                // the profile gives us.
                exempt.extend(crate::relay::system_dns_v4());
                let dns = std::env::var("SMARTVPN_DNS")
                    .unwrap_or_else(|_| "114.114.114.114 202.99.160.68".into());
                exempt.extend(dns.split_whitespace().map(|s| s.to_string()));

                // Only now touch the table.
                add("127.0.0.0", "255.0.0.0", "127.0.0.1", "1", "loopback");
                add("0.0.0.0", "128.0.0.0", "0.0.0.0", &tun_idx, "half-default");
                add(
                    "128.0.0.0",
                    "128.0.0.0",
                    "0.0.0.0",
                    &tun_idx,
                    "half-default",
                );

                for ip in exempt {
                    if ip.parse::<Ipv4Addr>().is_err() {
                        continue;
                    }
                    // Never route a loopback address out of the machine: a DNS
                    // entry of 127.0.0.1 must stay local.
                    if ip.starts_with("127.") {
                        skipped_loopback.push(ip.clone());
                        continue;
                    }
                    if add(&ip, "255.255.255.255", &gw, &phy_idx, "exempt") {
                        crate::note_exempt(&ip);
                    }
                }

                for ip in &skipped_loopback {
                    report
                        .notes
                        .push(format!("takeover: exempt {ip} skipped (loopback)"));
                }

                // IPv6 half-defaults, symmetric to the v4 pair above. Only these
                // two longer prefixes move: `::1/128` stays on loopback and the
                // system's own default v6 route is never touched, so removing
                // them hands v6 back exactly as it was. `install_v6_routes`
                // registers them in the same list as the v4 routes, which is
                // what lets the existing teardown delete them.
                if v6_addr_present {
                    let both =
                        install_v6_routes(dry_run, &tun_idx, &mut cleanup.routes, &mut report.notes);
                    v6_routes_full = both;
                    if !both {
                        // Capture is all-or-nothing: a half-installed pair
                        // would leave part of the v6 space silently direct (or
                        // blackholed) while the panel says "not captured".
                        fail_v6(
                            &mut cleanup.routes,
                            &mut v6_addr_present,
                            "IPv6 半默认路由未全部安装，未接管 IPv6".into(),
                            &mut report.notes,
                        );
                    }
                } else if !v6_blocked {
                    crate::set_v6_status(false, "适配器没有 IPv6 地址，未接管 IPv6");
                    report
                        .notes
                        .push("takeover: ipv6 skipped, the adapter has no v6 address".into());
                }

                // Hard self-check with our own listener: a probe to a port
                // that merely refuses proves nothing, because a broken
                // loopback also "refuses" once the packet has been tunnelled.
                let mut probe_ok = false;
                if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
                    if let Ok(addr) = listener.local_addr() {
                        std::thread::spawn(move || {
                            let _ = listener.accept();
                        });
                        probe_ok = std::net::TcpStream::connect_timeout(
                            &addr,
                            std::time::Duration::from_millis(800),
                        )
                        .is_ok();
                    }
                }
                let forced_fail = std::env::var("SMARTVPN_TAKEOVER_PROBE")
                    .map(|v| v == "force-fail")
                    .unwrap_or(false);
                if forced_fail {
                    report
                        .notes
                        .push("takeover: probe forced to fail (rollback rehearsal)".into());
                }
                let loopback_ok = probe_ok && !forced_fail;
                report
                    .notes
                    .push(format!("takeover: loopback probe ok={loopback_ok}"));
                // Fail open: capture without forwarding is an outage. Prove both
                // legs work before the routes are allowed to stay.
                let mut canary = false;
                let mut canary_why = String::new();
                if direct_only {
                    // Nothing to dial: the direct leg is the only one left that
                    // can black-hole the machine, so it is probed on its own and
                    // still gates the routes.
                    match super::direct_canary() {
                        Ok(ms) => {
                            canary = true;
                            report.notes.push(format!("takeover: direct canary ok ({ms}ms)"));
                        }
                        Err(e) => canary_why = e,
                    }
                    if !canary {
                        report
                            .notes
                            .push(format!("takeover: direct canary failed: {canary_why}"));
                    }
                } else {
                    for cand in candidates.iter().take(6) {
                        match super::canary(cand) {
                            Ok(ms) => {
                                canary = true;
                                // Feed the working node back as evidence: otherwise
                                // the selector still lists it unverified and the
                                // first user flow may try the dead candidate again.
                                crate::health::note_ok(
                                    &cand.name,
                                    crate::health::endpoint_fp(cand),
                                    ms as f64,
                                );
                                report.notes.push(format!(
                                    "takeover: canary ok via {} ({ms}ms)",
                                    cand.name
                                ));
                                break;
                            }
                            Err(e) => {
                                // A node that cannot even be dialled must stop
                                // leading the selector; otherwise every takeover
                                // retry picks the same dead line.
                                crate::health::note_fail(
                                    &cand.name,
                                    crate::health::endpoint_fp(cand),
                                );
                                canary_why = e;
                            }
                        }
                    }
                    if !canary {
                        report.notes.push(format!(
                            "takeover: canary failed on 6 candidate(s): {canary_why}"
                        ));
                    }
                }
                report.notes.push(format!("takeover: canary ok={canary}"));
                if !canary {
                    let (removed, stuck) = delete_tracked(&mut cleanup.routes, false);
                    report.notes.push(format!(
                        "takeover: rolled back {removed} route(s), forwarding does not work"
                    ));
                    if !stuck.is_empty() {
                        report.notes.push(format!(
                            "takeover: rollback could not delete: {}",
                            stuck.join(", ")
                        ));
                    }
                }
                // "Captured" must mean the routes exist: a dry run or a
                // rejected `route add` left nothing behind, and claiming
                // otherwise made the panel say on while traffic went direct.
                let half_defaults = ["0.0.0.0", "128.0.0.0"]
                    .iter()
                    .all(|d| cleanup.routes.iter().any(|(_, dest, _, _)| dest == d));
                if !half_defaults {
                    report.notes.push(
                        "takeover: half-default routes not installed; not claiming capture".into(),
                    );
                }
                crate::mark_takeover(loopback_ok && canary && half_defaults);
                if !crate::takeover_up() {
                    // Not captured means this session cannot forward anything
                    // useful: return with the concrete reason so the engine's
                    // retry loop backs off and reports it in the panel, instead
                    // of sitting "running" with an empty tun_note forever.
                    for note in &report.notes {
                        tracing::warn!("takeover: {note}");
                    }
                    report.ok = false;
                    return report;
                }
                if !loopback_ok {
                    let (removed, stuck) = delete_tracked(&mut cleanup.routes, false);
                    report.notes.push(format!(
                        "takeover: rolled back {removed} route(s), local services unreachable"
                    ));
                    if !stuck.is_empty() {
                        report.notes.push(format!(
                            "takeover: rollback could not delete: {}",
                            stuck.join(", ")
                        ));
                    }
                }
            } else {
                report
                    .notes
                    .push("takeover: cannot resolve the physical egress; skipped".into());
            }
        }

        // Capture is all-or-nothing: never leave the v6 address or v6 routes
        // behind while the panel says "not captured". This also covers a
        // scoped (non-takeover) run, where the address used to survive until
        // teardown despite nothing ever using it.
        if !crate::takeover_up()
            && (v6_addr_present
                || cleanup
                    .routes
                    .iter()
                    .any(|(f, ..)| *f == super::RouteFamily::V6))
        {
            v6_routes_full = false;
            fail_v6(
                &mut cleanup.routes,
                &mut v6_addr_present,
                "IPv4 接管未成立，未接管 IPv6".into(),
                &mut report.notes,
            );
        }

        // A previous run's adapter can still be tearing down when we start;
        // the session then refuses. Retry briefly instead of claiming failure.
        eprintln!("relay: routes done, starting session");
        super::note_progress();
        let mut session = None;
        for _ in 0..6 {
            if let Ok(s) = adapter.start_session(RING_CAPACITY) {
                session = Some(Arc::new(s));
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(700));
            super::note_progress();
        }
        let Some(session) = session else {
            report
                .notes
                .push("start_session failed (适配器仍被上一个进程占用，请稍后重试)".into());
            // The takeover routes are already installed: putting the machine
            // back is not something this path gets to skip.
            abort_teardown(&mut cleanup, v6_addr_present, &wintun, &mut report);
            return report;
        };

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                report.notes.push(format!("runtime: {e}"));
                // Same rule as above: routes exist by now, so they go back —
                // and so does the address, the device, and the status flags.
                abort_teardown(&mut cleanup, v6_addr_present, &wintun, &mut report);
                return report;
            }
        };

        if let Some(secs) = suicide_after {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(secs));
                // Simulate a crash: no cleanup, no report write.
                std::process::exit(3);
            });
        }

        let captured = Arc::new(AtomicU64::new(0));
        let from_client = Arc::new(AtomicU64::new(0));
        let to_client = Arc::new(AtomicU64::new(0));

        let accepted = Arc::new(AtomicU64::new(0));
        let proxied = Arc::new(AtomicU64::new(0));
        let direct = Arc::new(AtomicU64::new(0));
        let rejected = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        // The data plane can die underneath everything else: if the Wintun
        // receive call fails, netstack, the accept loop and the half-default
        // routes all stay up, and the machine keeps capturing into a device that
        // answers nothing — a total blackhole whose panel still says "captured".
        // The reader thread sets this so the accept loop ends and teardown runs.
        let data_plane_failed = Arc::new(AtomicBool::new(false));
        // Flows refused by the concurrency cap; reported at teardown.
        let flow_refused = Arc::new(AtomicU64::new(0));
        // Hard ceiling: a runaway loop would otherwise burn quota silently.
        // It signals a normal shutdown so the cleanup path still runs.
        if let Some(mb) = max_mb {
            let fc = from_client.clone();
            let tc = to_client.clone();
            let stop2 = stop.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                if fc.load(Ordering::Relaxed) + tc.load(Ordering::Relaxed) > mb * 1024 * 1024 {
                    stop2.store(true, Ordering::Relaxed);
                    break;
                }
            });
        }

        let last_head: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let last_direct: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let traces: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        // Diagnostics: what the adapter actually received, before netstack sees
        // it. Distinguishes "blocked upstream" from "dropped by the stack".
        // Capped (`SEEN_CAP`): it is a debugging aid, not a flow table, and a
        // spoofed flood must not be able to grow it. What falls off the cap is
        // counted in `seen_overflow` and reported.
        let seen: Arc<std::sync::Mutex<std::collections::BTreeMap<String, u32>>> =
            Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
        let seen_overflow = Arc::new(AtomicU64::new(0));

        match sv_rules::cn::load_default() {
            Some(n) => report.notes.push(format!("cn ranges: {n} loaded")),
            None => report
                .notes
                .push("cn ranges: not found; GEOIP,CN rules will not match".into()),
        }

        // The pipeline comes from SMARTVPN_PIPELINE when set, otherwise from the
        // standard location; an unreadable file falls back to domestic-direct.
        let pipeline_path = sv_rules::policy::resolve_path();
        let active_pipeline = || {
            sv_rules::policy::Policy::load(&pipeline_path)
                .and_then(|p| p.active_pipeline().cloned())
        };
        let pipeline_from_disk = active_pipeline().unwrap_or_else(|| {
            report.notes.push(format!(
                "pipeline: {} unreadable, using the built-in default",
                pipeline_path.display()
            ));
            sv_rules::pipeline::Pipeline {
                first: sv_rules::pipeline::Gate {
                    name: "白名单".into(),
                    mode: sv_rules::pipeline::Mode::Blacklist,
                    entries: Vec::new(),
                },
                second: sv_rules::pipeline::Gate {
                    name: "黑名单".into(),
                    mode: sv_rules::pipeline::Mode::Blacklist,
                    entries: Vec::new(),
                },
                decide: sv_rules::pipeline::Decide {
                    name: "分流".into(),
                    entries: vec![(
                        sv_rules::Conditions {
                            geo: Some(sv_rules::Geo::Cn),
                            ..Default::default()
                        },
                        sv_rules::pipeline::Decision::Direct,
                        "GEOIP: CN".into(),
                    )],
                    default: sv_rules::pipeline::Decision::Tunnel(0),
                },
                miss: sv_rules::pipeline::Decision::Direct,
            }
        });
        // One write to the routing snapshot: the policy half, with the smart
        // profile the engine already installed carried over. The file watcher
        // below keeps out-of-band edits working through the same call.
        let pipeline = Arc::new(pipeline_from_disk);
        crate::install_routing(crate::RoutingUpdate::Pipeline(Arc::clone(&pipeline)));
        {
            // Live edits: the file is polled once a second while the run lasts.
            let watch_path = pipeline_path.clone();
            let stop_watch = stop.clone();
            std::thread::spawn(move || {
                let mut stamp = std::fs::metadata(&watch_path)
                    .and_then(|m| m.modified())
                    .ok();
                while !stop_watch.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(1));
                    let now = std::fs::metadata(&watch_path)
                        .and_then(|m| m.modified())
                        .ok();
                    if now == stamp {
                        continue;
                    }
                    stamp = now;
                    // Go through the routing snapshot so an out-of-band edit
                    // bumps the same epoch the reload API reports; an agent
                    // polling it must be able to see this path too. The tick
                    // refuses an edit that moved `active:` to another group:
                    // only an activation may move the live pair. The whole
                    // read-compare-install is one config-lock region, so it can
                    // neither read the outgoing group and then install it over a
                    // confirmed pair nor cut across an activation's own swap.
                    super::watch_policy_tick(&watch_path);
                }
            });
        }
        {
            let pipeline = pipeline.as_ref();
            report.notes.push(format!(
                "pipeline: {}({}) → {}({}) → {} from {}",
                pipeline.first.name,
                if pipeline.first.mode == sv_rules::pipeline::Mode::Whitelist {
                    "白名单"
                } else {
                    "黑名单"
                },
                pipeline.second.name,
                if pipeline.second.mode == sv_rules::pipeline::Mode::Whitelist {
                    "白名单"
                } else {
                    "黑名单"
                },
                pipeline.decide.name,
                pipeline_path.display()
            ));
        }

        {
            let path = std::env::var("SMARTVPN_NODEGROUPS")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| {
                    // The panel edits the machine-wide file; reading the
                    // per-user one under SYSTEM meant the relay saw empty
                    // groups while the UI showed 58 members.
                    if let Ok(pd) = std::env::var("PROGRAMDATA") {
                        let shared = std::path::PathBuf::from(pd)
                            .join("SmartVPN")
                            .join("nodegroups.json");
                        if shared.exists() {
                            return shared;
                        }
                    }
                    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
                    std::path::PathBuf::from(base)
                        .join("SmartVPN")
                        .join("nodegroups.json")
                });
            let installed = super::install_startup_groups(&path);
            report
                .notes
                .push(format!("node groups: {installed} from {}", path.display()));
            // Hot reload: the panel writes this file, and a restart to change
            // the order or the threshold is not something a user expects. An
            // empty/broken file never clears the installed groups.
            let watch_path = path.clone();
            std::thread::spawn(move || {
                let mut stamp = std::fs::metadata(&watch_path)
                    .and_then(|m| m.modified())
                    .ok();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let now = std::fs::metadata(&watch_path)
                        .and_then(|m| m.modified())
                        .ok();
                    if now.is_none() || now == stamp {
                        continue;
                    }
                    stamp = now;
                    let fresh = crate::groups::load(&watch_path);
                    if !fresh.is_empty() {
                        crate::select::install_groups(fresh);
                    }
                }
            });
        }
        let live_now = crate::live_nodes();
        let all_nodes = std::sync::Arc::new(if live_now.is_empty() {
            subscription.nodes.clone()
        } else {
            live_now
        });

        // IPv6 takeover self-check destination. The default is a placeholder in
        // our own ULA /64: nothing else on this machine can answer for it, so a
        // completed handshake proves the SYN went into the TUN and netstack
        // handled it. `SMARTVPN_V6_CANARY=off` disables the check and any
        // `addr:port` replaces the target (the spec's configurable probe).
        let canary_v6: Option<SocketAddr> = match std::env::var("SMARTVPN_V6_CANARY") {
            Ok(v) if v.trim().eq_ignore_ascii_case("off") => {
                report
                    .notes
                    .push("takeover: ipv6 canary disabled by SMARTVPN_V6_CANARY=off".into());
                None
            }
            Ok(v) => match v.trim().parse::<SocketAddr>() {
                Ok(addr) => Some(addr),
                Err(_) => {
                    report.notes.push(format!(
                        "takeover: cannot parse SMARTVPN_V6_CANARY={v}; using the default"
                    ));
                    Some(SocketAddr::from((V6_CANARY, V6_CANARY_PORT)))
                }
            },
            Err(_) => Some(SocketAddr::from((V6_CANARY, V6_CANARY_PORT))),
        };

        runtime.block_on(async {
            let (stack, runner, _udp, tcp_listener) = match netstack_smoltcp::StackBuilder::default()
                .enable_tcp(true)
                .enable_icmp(true)
                .enable_udp(false)
                // 1280 is the IPv6 minimum: a TUN-side sender never sees an
                // ICMPv6 "packet too big", so a larger MTU silently blackholes
                // big v6 packets (PMTUD has nothing to work with). The v4 path
                // simply advertises a smaller MSS, which costs nothing.
                .mtu(1280)
                .stack_buffer_size(1024)
                // The real memory ceiling of the forwarder. These per-socket
                // TCP buffers are allocated when netstack answers the SYN —
                // before the flow is ever accepted — and the crate default is
                // ~327 KiB per direction, so a handful of half-open flows is
                // already gigabytes. The bounded Wintun queue cannot hold that
                // down: it caps the packet path, not the socket path. 64 KiB per
                // direction is an ordinary broadband BDP; it costs a little
                // throughput on a fat pipe and never the machine.
                .tcp_buffer_size(1024)
                .tcp_recv_buffer_size(64 * 1024)
                .tcp_send_buffer_size(64 * 1024)
                .build()
            {
                Ok(v) => v,
                Err(e) => {
                    report.notes.push(format!("netstack: {e}"));
                    return;
                }
            };
            let Some(mut listener) = tcp_listener else {
                report.notes.push("netstack returned no tcp listener".into());
                return;
            };
            if let Some(runner) = runner {
                tokio::spawn(runner);
            }
            let (mut stack_sink, mut stack_stream) = stack.split();

            // Wintun -> netstack. A blocking read loop feeds a channel because
            // the wintun API has no async readiness hook. The channel is
            // bounded: an unbounded one turned "netstack cannot drain" into an
            // unbounded backlog of owned frames, which is how a dead uplink
            // became a memory/CPU spiral instead of a slow link. Past the
            // capacity the packet is dropped and counted.
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(super::RX_QUEUE_CAPACITY);
            // dst ip:port + client source port -> client source IP. The accepted
            // stream only knows the TUN-side address, so the captured packet is
            // the only place the real source is visible; both families are read
            // here, or a v6 flow could only be attributed by its destination.
            let client_addrs: std::sync::Arc<
                std::sync::Mutex<std::collections::HashMap<String, std::net::IpAddr>>,
            > = Default::default();
            {
                let addrs = client_addrs.clone();
                let session = session.clone();
                let stop = stop.clone();
                let captured = captured.clone();
                let seen = seen.clone();
                let seen_overflow = seen_overflow.clone();
                let data_plane_failed = data_plane_failed.clone();
                let traces = traces.clone();
                // One trace line per flow whose v6 packets carry extension
                // headers: netstack reads only the base Next Header and drops
                // them, so they must not be recorded as captured flows.
                let mut reported_ext: std::collections::HashSet<String> = Default::default();
                // Owned by this thread: the only sender, so the rate-limit gate
                // needs no sharing.
                let drop_log = std::sync::Mutex::new(None::<std::time::Instant>);
                // The entry gate in front of netstack. Thread-local on purpose:
                // this thread is the only one that sees the raw captured frames,
                // so the flow set needs no lock and no shared mutable state.
                let mut gate = super::FlowGate::default();
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) && !crate::stop_requested() {
                        match session.try_receive() {
                            Ok(Some(pkt)) => {
                                captured.fetch_add(1, Ordering::Relaxed);
                                let bytes = pkt.bytes();
                                let frame = super::parse_captured(bytes);
                                match &frame {
                                    Some(c) if c.ext => {
                                        let key = super::flow_key(c.dst, c.dport, c.sport);
                                        trace_ext_drop(&traces, &mut reported_ext, key, c.src, c.dst);
                                    }
                                    Some(c) if c.proto == 6 || c.proto == 17 => {
                                        if let Ok(mut m) = addrs.lock() {
                                            if m.len() > 4096 {
                                                m.clear();
                                            }
                                            m.insert(
                                                super::flow_key(c.dst, c.dport, c.sport),
                                                c.src,
                                            );
                                        }
                                        let mut s = seen.lock().unwrap();
                                        super::note_seen(
                                            &mut s,
                                            &seen_overflow,
                                            format!(
                                                "[{}]:{} p{}",
                                                c.dst, c.dport, c.proto
                                            ),
                                        );
                                    }
                                    _ => {
                                        // The base header is an extension header
                                        // but no transport header was reachable
                                        // (fragment chain, over-long chain):
                                        // netstack drops it, so report it once
                                        // instead of leaving a silent blackhole.
                                        if let Some((src, dst)) =
                                            super::v6_ext_endpoints(bytes)
                                        {
                                            let key = super::flow_key(dst, 0, 0);
                                            trace_ext_drop(
                                                &traces,
                                                &mut reported_ext,
                                                key,
                                                src,
                                                dst,
                                            );
                                        }
                                    }
                                }
                                // Hard entry cap, decided *before* the frame can
                                // cost netstack a socket buffer: a SYN for a new
                                // flow past the cap is dropped here and counted,
                                // and never enters the stack at all. Traffic for
                                // an already-admitted flow always passes.
                                if let Some(c) = &frame {
                                    if !gate.admit(
                                        c,
                                        &super::SYN_DROPPED,
                                        std::time::Instant::now(),
                                        &|m| tracing::warn!("{m}"),
                                    ) {
                                        continue;
                                    }
                                }
                                // Bounded hand-off: a full queue drops this
                                // frame, bumps the counter, and logs at most
                                // once a second with the running total. The
                                // copy is only made when there is room.
                                match super::offer_captured(
                                    &tx,
                                    &super::RX_DROPPED,
                                    &drop_log,
                                    std::time::Instant::now(),
                                    bytes,
                                    &|m| tracing::warn!("{m}"),
                                ) {
                                    super::Offer::Closed => {
                                        // netstack stopped reading: the routes
                                        // are still installed and the panel
                                        // still says "captured", but nothing can
                                        // be forwarded. End the run.
                                        data_plane_failed.store(true, Ordering::Relaxed);
                                        tracing::error!(
                                            "relay: netstack stopped reading; ending the run"
                                        );
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                            Err(e) => {
                                // Silent death is the worst failure this process
                                // can have: routes stay installed, nothing is
                                // forwarded. Report it and let the accept loop
                                // end so teardown runs.
                                data_plane_failed.store(true, Ordering::Relaxed);
                                tracing::error!("relay: wintun receive failed: {e}");
                                break;
                            }
                        }
                    }
                });
            }
            let bridge_flag = data_plane_failed.clone();
            tokio::spawn(async move {
                while let Some(pkt) = rx.recv().await {
                    if stack_sink.send(pkt).await.is_err() {
                        // The stack stopped consuming frames: the routes are
                        // still installed and the panel still says "captured",
                        // but nothing can be forwarded. Same silent blackhole as
                        // a dead receive side, so same treatment.
                        bridge_flag.store(true, Ordering::Relaxed);
                        tracing::error!("relay: netstack stopped consuming captured frames");
                        break;
                    }
                }
            });

            // netstack -> Wintun.
            {
                let session = session.clone();
                let outboard_flag = data_plane_failed.clone();
                tokio::spawn(async move {
                    while let Some(Ok(frame)) = stack_stream.next().await {
                        let Ok(mut pkt) = session.allocate_send_packet(frame.len() as u16) else {
                            continue;
                        };
                        pkt.bytes_mut().copy_from_slice(&frame);
                        session.send_packet(pkt);
                    }
                    // The outbound side ended on its own: replies to captured
                    // connections can no longer reach the machine. End the run
                    // rather than keep a live accept loop over a dead device.
                    outboard_flag.store(true, Ordering::Relaxed);
                    tracing::error!("relay: the netstack→wintun side ended");
                });
            }

            // IPv6 canary, run now that the stack can answer: a dial to the
            // placeholder can only complete if the installed v6 routes pushed
            // the SYN into the TUN and netstack replied. On failure only the v6
            // half is rolled back — a v6 problem must not cost a working v4
            // takeover — and the v4 routes in `cleanup.routes` stay untouched.
            let v6_live = cleanup
                .routes
                .iter()
                .any(|(family, ..)| *family == super::RouteFamily::V6);
            if let Some(target) = canary_v6.filter(|_| v6_live) {
                let probe = tokio::task::spawn_blocking(move || {
                    std::net::TcpStream::connect_timeout(
                        &target,
                        std::time::Duration::from_millis(1500),
                    )
                    .is_ok()
                });
                let ok = tokio::time::timeout(Duration::from_millis(2500), probe)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(false);
                if ok && v6_routes_full && crate::takeover_up() {
                    crate::set_v6_status(true, "");
                    report
                        .notes
                        .push(format!("takeover: ipv6 canary ok ({target} captured)"));
                } else if ok {
                    // Defensive: the probe passed but something else is
                    // missing. Never claim capture in that state.
                    v6_routes_full = false;
                    fail_v6(
                        &mut cleanup.routes,
                        &mut v6_addr_present,
                        "IPv6 接管状态不完整，未接管 IPv6".into(),
                        &mut report.notes,
                    );
                } else {
                    v6_routes_full = false;
                    fail_v6(
                        &mut cleanup.routes,
                        &mut v6_addr_present,
                        format!("IPv6 自检失败（{target} 未捕获），未接管 IPv6；IPv4 捕获保留"),
                        &mut report.notes,
                    );
                }
            } else if v6_live {
                // Routes are in place but the canary was disabled, so capture
                // is unproven. All-or-nothing: take v6 back out.
                v6_routes_full = false;
                fail_v6(
                    &mut cleanup.routes,
                    &mut v6_addr_present,
                    "IPv6 自检已禁用（SMARTVPN_V6_CANARY=off），未接管 IPv6".into(),
                    &mut report.notes,
                );
            }

            // The caller's run length, in one place: `0` arms no deadline at all,
            // nonzero arms a bounded window. Nothing below may reintroduce a
            // clock — when the deadline fires the tail deletes every route and
            // drops every connection that was still carrying traffic, which is
            // exactly the periodic disconnect the engine must never do.
            let deadline =
                super::relay_run_budget(seconds).map(|b| tokio::time::Instant::now() + b);
            // The one question that ends this loop: an explicit quit
            // (`stop_requested()` — without it the shutdown tail waited while the
            // routes stayed installed, a captured machine with no visible app),
            // the caller's traffic ceiling (`stop`), a dead data plane, and the
            // caller's own window when it asked for one (the engine passes 0, so
            // for it that term is never true). Asked at the top of every
            // iteration **and** on the idle tick: the arm that received a stream
            // is the busy one, so checking only when the accept wait times out
            // would let a machine that keeps producing new connections postpone a
            // quit and overrun a bounded window. Worst case now: one 500 ms
            // accept wait, then teardown.
            let run_over = || {
                super::relay_run_over(
                    stop.load(Ordering::Relaxed),
                    crate::stop_requested(),
                    data_plane_failed.load(Ordering::Relaxed),
                    tokio::time::Instant::now(),
                    deadline,
                )
            };
            let mut next_v6_dns_check = tokio::time::Instant::now() + Duration::from_secs(5);
            // Concurrent flows are the other half of the memory ceiling: every
            // accepted socket carries its own TCP buffers, so an unbounded
            // accept loop is an unbounded allocation even with small buffers.
            // Past the cap a new stream is refused rather than spawned.
            let flow_slots = Arc::new(tokio::sync::Semaphore::new(super::MAX_CONCURRENT_FLOWS));
            let refuse_log = std::sync::Mutex::new(None::<std::time::Instant>);
            loop {
                // Ask before waiting for the next stream, or a stream that never
                // idles would postpone the answer indefinitely.
                if run_over() {
                    break;
                }
                // Poll in slices so a traffic-ceiling stop can end the loop and
                // let the normal cleanup path run.
                let accept =
                    tokio::time::timeout(Duration::from_millis(500), listener.next()).await;
                // DHCPv6 can install a global resolver at any time. Once v6 is
                // captured, such a resolver's queries would enter a TUN that
                // does not forward UDP, so re-check on the same tick and hand
                // v6 back if one appears. IPv4 capture keeps running.
                let now = tokio::time::Instant::now();
                if now >= next_v6_dns_check {
                    next_v6_dns_check = now + Duration::from_secs(5);
                    if crate::v6_status().0 {
                        match super::system_dns_v6() {
                            Ok(dns) if !dns.is_empty() => {
                                v6_routes_full = false;
                                fail_v6(
                                    &mut cleanup.routes,
                                    &mut v6_addr_present,
                                    format!(
                                        "检测到全局 IPv6 DNS {}，已回滚 IPv6（UDP 不转发，接管会导致解析中断）",
                                        dns.join(" ")
                                    ),
                                    &mut report.notes,
                                );
                            }
                            Err(e) => {
                                v6_routes_full = false;
                                fail_v6(
                                    &mut cleanup.routes,
                                    &mut v6_addr_present,
                                    format!(
                                        "IPv6 解析器枚举失败（{e}），已回滚 IPv6（无法确认 DNS 是否会被捕获）"
                                    ),
                                    &mut report.notes,
                                );
                            }
                            _ => {}
                        }
                    }
                }
                let stream = match accept {
                    Ok(Some((stream, _a, _b))) => stream,
                    // The accept stream closed by itself (netstack stopped handing
                    // out streams): nothing further can be accepted, so the run
                    // ends and the tail puts the machine back. This is not a
                    // clock — with `seconds == 0` there is no deadline to reach.
                    Ok(None) => break,
                    Err(_) => {
                        // Idle tick: the same question as at the top of the loop
                        // (`run_over` — quit, traffic ceiling, dead data plane,
                        // and the caller's own window when it asked for one).
                        if run_over() {
                            break;
                        }
                        continue;
                    }
                };
                if data_plane_failed.load(Ordering::Relaxed) {
                    // Nothing can be forwarded any more; stop taking work.
                    break;
                }
                // Cap the concurrency before allocating another socket pair:
                // the permit lives in the flow task and returns when it ends.
                let permit = match flow_slots.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        let total = flow_refused.fetch_add(1, Ordering::Relaxed) + 1;
                        // Same rate limit as the drop log: at the cap every new
                        // connection is refused, and the log must not become the
                        // flood.
                        let mut gate = refuse_log.lock().unwrap_or_else(|e| e.into_inner());
                        let now = std::time::Instant::now();
                        let due = match *gate {
                            None => true,
                            Some(at) => now.saturating_duration_since(at) >= Duration::from_secs(1),
                        };
                        if due {
                            *gate = Some(now);
                            tracing::warn!(
                                "relay: {} flows already running, refusing new ones ({total} refused so far)",
                                super::MAX_CONCURRENT_FLOWS
                            );
                        }
                        continue;
                    }
                };
                accepted.fetch_add(1, Ordering::Relaxed);
                let nodes = all_nodes.clone();
                let proxied = proxied.clone();
                let direct = direct.clone();
                let rejected = rejected.clone();
                let last_head = last_head.clone();
                let last_direct = last_direct.clone();
                let traces = traces.clone();
                let captured = captured.clone();
                let from_client = from_client.clone();
                let to_client = to_client.clone();
                let accepted_c = accepted.clone();
                let client_addrs = client_addrs.clone();
                let path = report_path.clone();
                tokio::spawn(async move {
                    // The slot is held for the whole flow: this is what keeps
                    // the number of live sockets bounded.
                    let _permit = permit;
                    let mut stream = stream;
                    // netstack exposes the accepted stream from its own side:
                    // local_addr() is our TUN-side socket, remote_addr() is the
                    // address the client dialed (the flow's destination).
                    let client_src = *stream.local_addr();
                    let target = *stream.remote_addr();
                    // Self-check traffic: the handshake through the TUN was
                    // already the proof, so the placeholder is closed here
                    // instead of burning a node dial on an address nobody
                    // owns. A user-supplied canary target is left to the normal
                    // pipeline, because that one is a real destination.
                    if target.ip() == IpAddr::V6(V6_CANARY) {
                        let mut t = traces.lock().unwrap();
                        if t.len() < 10 {
                            t.push(format!("{target} => 自检（v6 捕获已打通）"));
                        }
                        return;
                    }
                    // Passive sampling needs one total for this flow; every
                    // existing timer starts at a dial attempt, not at accept.
                    let t_flow = std::time::Instant::now();
                    // One routing snapshot for this flow: the policy rules and
                    // the smart model are exactly the pair that was installed
                    // together, and each half keeps its `Arc` for the flow's
                    // life (no `Pipeline` or `Smart` clone).
                    let routing = crate::routing::routing_snapshot();
                    let smart = routing
                        .smart
                        .has_entries()
                        .then(|| Arc::clone(&routing.smart));
                    let (wants_domains, wants_apps) = (
                        routing.pipeline.uses_domains() || smart.is_some(),
                        routing.pipeline.uses_processes(),
                    );
                    // A domain rule needs the name *before* the decision, which
                    // means reading the first client bytes (the ClientHello).
                    // Only paid for when the policy actually keys on a domain —
                    // or when smart routing has any entry, learned or not.
                    let mut early: Vec<u8> = Vec::new();
                    let mut domain: Option<String> = None;
                    let mut from_table = false;
                    if wants_domains {
                        // Fast path: this address already answered for a name the
                        // policy or the smart list cares about. Skip the
                        // ClientHello wait, which matters when a page opens
                        // dozens of connections.
                        domain = crate::names_for_ip(&target.ip().to_string())
                            .into_iter()
                            .find(|n| {
                                routing.pipeline.domain_rule_matches(n)
                                    || smart.as_deref().is_some_and(|s| s.matches(n).is_some())
                            });
                        from_table = domain.is_some();
                        if domain.is_none() {
                            early = super::peek_head(&mut stream, target).await;
                            domain = super::sni_of(&early)
                                .or_else(|| super::http_host_of(&early))
                                .map(|s| s.to_string());
                        }
                        if let Some(n) = domain.as_deref() {
                            crate::note_name(&target.ip().to_string(), n);
                        }
                        // The peek can fail (IP literal, non-HTTP protocol).
                        // Smart routing cannot act without a name; count it so
                        // the blind spot is visible instead of implied.
                        if domain.is_none() && smart.is_some() {
                            crate::smart::note_domain_unknown();
                        }
                    }
                    // Same for a process rule: resolve the owner of the client
                    // socket before evaluating.
                    // The client's socket wears the TUN address here, so match
                    // the app's real socket by source port + destination. The
                    // captured source is an IpAddr, not a string: `fd00::5:443`
                    // does not parse as a socket address, only `[fd00::5]:443`
                    // does (SocketAddr::new does the bracketing for us).
                    let real_src = client_addrs
                        .lock()
                        .ok()
                        .and_then(|m| {
                            m.get(&super::flow_key(
                                target.ip(),
                                target.port(),
                                client_src.port(),
                            ))
                            .copied()
                        })
                        .map(|ip| SocketAddr::new(ip, client_src.port()));
                    // Prefer the socket whose source matches the captured
                    // packet, then any established one to that destination.
                    // pid 0/4 are kernel rows and carry no useful name.
                    let mut candidates: Vec<_> = sv_netinfo::snapshot()
                        .into_iter()
                        .filter(|c| c.remote == Some(target) && c.pid > 4)
                        .collect();
                    candidates.sort_by_key(|c| c.state != sv_netinfo::TcpState::Established);
                    let by_src = real_src.and_then(|s| candidates.iter().find(|c| c.local == s));
                    let app = by_src
                        .or_else(|| candidates.first())
                        .and_then(|c| c.process.as_ref().map(|p| p.to_string()))
                        .unwrap_or_else(|| "unknown".into());
                    // Smart routing is decided in front of the pipeline: a hit
                    // owns the flow, so the gates never run. A direct-state hit
                    // is answered outright; a tunnel-state hit evaluates stage 3
                    // alone. The returned trace carries `smart` so accounting
                    // still shows the row.
                    let smart_hit = match (smart.as_deref(), domain.as_deref()) {
                        (Some(model), Some(name)) => crate::smart::hit(model, name),
                        _ => None,
                    };
                    // The hit already resolved the entry; keep its exact
                    // configured name so passive samples key the window the
                    // way a reload expects.
                    let smart_entry = match (smart_hit.as_ref(), smart.as_deref()) {
                        (Some(hit), Some(model)) => model.domains.get(hit.entry),
                        _ => None,
                    };
                    let passive_domain = smart_entry.map(|entry| entry.domain.clone());
                    let flow = sv_rules::FlowCtx {
                        dst: Some(target),
                        src: Some(client_src),
                        proto: sv_rules::Proto::Tcp,
                        domain: domain.clone(),
                        app_name: if wants_apps { Some(app.clone()) } else { None },
                        ..Default::default()
                    };
                    let mut trace = super::route_flow(
                        smart_hit,
                        || routing.pipeline.eval(&flow),
                        || routing.pipeline.eval_decide(&flow),
                    );
                    // Make the inputs visible: a rule "matched" means little if
                    // we cannot see which name it saw.
                    if from_table {
                        trace.steps.push("域名来自已学地址表（未等首包）".into());
                    }
                    trace.steps.push(format!(
                        "输入 域名={} 进程={app} src={} cand={}",
                        domain.as_deref().unwrap_or("-"),
                        real_src.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                        candidates.len()
                    ));
                    // A refresh may have replaced every node (names, passwords,
                    // ports) while this flow was opening. The dial path dials the
                    // live subscription, so the decision is made against the same
                    // list: a group the startup capture cannot serve may be
                    // perfectly dialable now, and deciding on the stale list
                    // would send the flow out directly.
                    let nodes = super::dial_nodes(&nodes);
                    let groups = crate::select::installed_groups();
                    let mut action = super::resolve_action(&trace.decision, &nodes, &groups);
                    if action == sv_rules::Action::Direct
                        && matches!(trace.decision, sv_rules::pipeline::Decision::Tunnel(_))
                    {
                        super::degrade_to_direct(&mut trace);
                    }
                    // The effective action is what matters: a tunnel decision
                    // that degraded to direct must still honour the selected
                    // families. Tunnel-only rows have no family selection and
                    // are never rejected here.
                    if action == sv_rules::Action::Direct {
                        if let Some(entry) = smart_entry {
                            let exits = entry.exit_set();
                            if !exits.families.is_empty()
                                && !super::smart_family_selected(entry, target)
                            {
                                trace.steps.push(format!(
                                    "智能路由: 目标 {} 未勾选 → 拒绝",
                                    if target.is_ipv4() { "IPv4" } else { "IPv6" }
                                ));
                                trace.decision = sv_rules::pipeline::Decision::Block;
                                if let Some(smart) = trace.smart.as_mut() {
                                    smart.decision = sv_rules::pipeline::Decision::Block;
                                }
                                action = sv_rules::Action::Reject;
                            }
                        }
                    }
                    // No accounting here: the flow has not transferred a byte
                    // yet, and `from_client`/`to_client` are session totals, so
                    // recording them per flow inflated the dashboard (one early
                    // smart flow could claim gigabytes). The single record at
                    // flow end uses the per-flow `piped_*` values.
                    {
                        let mut t = traces.lock().unwrap();
                        if t.len() < 10 {
                            t.push(format!(
                                "{client_src} -> {target} => {action:?} [{}]",
                                trace.steps.join(" | ")
                            ));
                        }
                    }

                    let mut piped_in = 0u64;
                    let mut piped_out = 0u64;

                    match action {
                        sv_rules::Action::Proxy(group) => {
                            // Real tunnel: the destination the client dialled,
                            // through the group's first reachable node. `nodes`
                            // is the live list the action was decided against,
                            // so the order cannot be built from a subscription
                            // the decision already rejected.
                            // The selector owns the order: first candidate is
                            // the selected node (or `next_to_try` when nothing
                            // is verified yet). Parked nodes are never dialled.
                            let picks =
                                crate::select::flow_order_from(group as usize, &nodes);
                            let max_ms = crate::select::group_max_ms(group as usize);
                            let mut connected = false;
                            let mut last_dial_ms: u32 = 0;
                            for chosen in picks.iter().take(MAX_FLOW_NODE_ATTEMPTS) {
                                // The node dial is a plain connect, not pinned to
                                // the physical NIC. With the half-defaults in place,
                                // a node address that has no /32 host route on that
                                // NIC sends its SYN straight back into our own TUN:
                                // the handshake "succeeds" against our netstack and
                                // the flow dies with a node that looks healthy.
                                // Resolve, exempt and dial the *same* address: the
                                // helper returns the A record it put the route for,
                                // and that address goes into the endpoint, so a
                                // second DNS lookup (multi-A, TTL rotation, a
                                // poisoned local resolver) cannot pick one nobody
                                // exempted. If no address can be made safe, this
                                // node is not dialled at all — dialling into our own
                                // TUN is worse than skipping a candidate. Off the
                                // runtime, because the check shells out to `route.exe`.
                                let node = chosen.clone();
                                let pinned = tokio::time::timeout(
                                    Duration::from_millis(2500),
                                    tokio::task::spawn_blocking(move || {
                                        crate::ensure_node_addr(&node, Duration::from_millis(2000))
                                    }),
                                )
                                .await;
                                let addr = match pinned {
                                    Ok(Ok(ok)) => ok,
                                    Ok(Err(_)) => {
                                        Err("the exempt worker died".to_string())
                                    }
                                    Err(_) => Err("exempt check timed out".to_string()),
                                };
                                let addr = match addr {
                                    Ok(Some(addr)) => Some(addr),
                                    Ok(None) => None,
                                    Err(why) => {
                                        let mut t = traces.lock().unwrap();
                                        if t.len() < 10 {
                                            t.push(format!(
                                                "{client_src} -> {target} node {} skipped: {why}",
                                                chosen.name
                                            ));
                                        }
                                        tracing::warn!(
                                            "relay: node {} not dialled, its address is not exempt: {why}",
                                            chosen.name
                                        );
                                        continue;
                                    }
                                };
                                let ep = sv_out::Endpoint {
                                    server: &chosen.server,
                                    // The address the /32 host route was verified
                                    // for, when there is one to pin.
                                    addr,
                                    port: chosen.port,
                                    sni: &chosen.sni,
                                    password: &chosen.password,
                                    skip_cert_verify: chosen.skip_cert_verify,
                                };
                                // Prefer the name: the node resolves it with its
                                // own (clean) DNS. Connecting by a poisoned
                                // local address makes Google answer 000 even
                                // though the tunnel is healthy.
                                let tgt = match domain.as_deref() {
                                    Some(name) if !name.is_empty() => {
                                        sv_out::Target::Domain(name.to_string(), target.port())
                                    }
                                    _ => sv_out::Target::Ip(target),
                                };
                                let t_dial = std::time::Instant::now();
                                // A black-holed node must not eat the client's
                                // whole request: bound the dial and move on to
                                // the next candidate in the same flow.
                                let dial_ms_budget = std::env::var("SMARTVPN_DIAL_MS")
                                    .ok()
                                    .and_then(|v| v.parse::<u64>().ok())
                                    .unwrap_or(4000);
                                let dialed = tokio::time::timeout(
                                    std::time::Duration::from_millis(dial_ms_budget),
                                    sv_out::open_tunnel(&ep, &tgt),
                                )
                                .await;
                                // The timeout becomes an Err here and is counted
                                // once, in the `Err` arm below. Counting it in
                                // both places parked a node after a single dial.
                                match dialed.unwrap_or_else(|_| {
                                    Err(std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "dial timed out",
                                    ))
                                }) {
                                    Ok(mut upstream) => {
                                        let dial_ms = t_dial.elapsed().as_millis() as u32;
                                        let token = crate::health::endpoint_fp(chosen);
                                        crate::health::note_ok(&chosen.name, token, dial_ms as f64);
                                        crate::health::note_flow_latency(
                                            &chosen.name,
                                            token,
                                            dial_ms,
                                            max_ms,
                                        );
                                        // Publish the dial cost now: a long-lived
                                        // flow must show its latency while it is
                                        // still open, not only after it closes.
                                        let at = std::time::Instant::now();
                                        crate::flows::note(
                                            target.to_string(),
                                            crate::flows::FlowStat {
                                                dial_ms: Some(dial_ms),
                                                via: "node",
                                                ttfb_ms: None,
                                                outcome: "open",
                                                at,
                                                // A node tunnel is not our TCP
                                                // endpoint, so there is no
                                                // kernel sample to report.
                                                rtt_ms: None, retrans: None, in_flight: None,
                                                last_activity: at, state: "open", reset_reason: None,
                                            },
                                        );
                                        proxied.fetch_add(1, Ordering::Relaxed);
                                        *last_head.lock().unwrap() =
                                            Some(format!("tunnel via {}", chosen.name));
                                        trace.steps.push(format!("节点 {}", chosen.name));
                                        // Peek only once the upstream is open: a
                                        // server-first protocol must not wait on
                                        // our SNI read, and 60ms is enough for a
                                        // ClientHello that is already in flight.
                                        let head = if early.is_empty() {
                                            super::peek_head(&mut stream, target).await
                                        } else {
                                            std::mem::take(&mut early)
                                        };
                                        // Publish the bytes while they are still
                                        // moving; the flow-end record below is
                                        // far too late for a long download.
                                        let (live_id, live) = crate::live::register();
                                        let _live = crate::live::LiveGuard::new(live_id);
                                        let mut stream = crate::live::Counted::new(
                                            super::Prefixed::new(head, stream),
                                            live.clone(),
                                        );
                                        // The node leg is a real TCP connection
                                        // we own: the TLS stream sits on top of
                                        // it, and its TCP_INFO is the only kernel
                                        // evidence there is about the node. The
                                        // handle is read before the copy takes the
                                        // stream: it is a plain integer, so the
                                        // sampler can keep querying it while the
                                        // transfer owns both ends.
                                        use std::os::windows::io::AsRawSocket;
                                        let node_sock = upstream.get_ref().0.as_raw_socket();
                                        // The endpoint this flow actually dialled,
                                        // never the group it was routed through: a
                                        // reset may only disturb this node, this
                                        // config fingerprint, this peer address.
                                        // `peer_addr` cannot fail on a socket that
                                        // is already carrying bytes; the fallback
                                        // reports the flow's own target rather than
                                        // inventing a peer.
                                        let peer =
                                            upstream.get_ref().0.peer_addr().unwrap_or(target);
                                        let meta = super::node_meta(
                                            &chosen.name,
                                            token,
                                            peer,
                                            target,
                                            smart_entry,
                                            Some(group as u32),
                                            &routing.profile,
                                        );
                                        let (_flow_guard, control) =
                                            crate::watchdog::register_flow(meta);
                                        // The node's own RTT budget is the group's
                                        // slowest verified dial: staying above it
                                        // for 30 s is evidence about this endpoint,
                                        // not about one slow packet.
                                        let mut watchdog = crate::watchdog::Watchdog::new(
                                            crate::watchdog::Mode::Node,
                                            max_ms,
                                            std::time::Instant::now(),
                                        );
                                        // The coordinator's channel belongs to
                                        // Task 6; until it is installed there is
                                        // nobody to ask for a reset, and a node
                                        // flow must still carry bytes.
                                        let intents = crate::watchdog::intents();
                                        let outcome = crate::watchdog::copy_with_watchdog(
                                            &mut stream,
                                            &mut upstream,
                                            node_sock as _,
                                            &crate::tcpinfo::WindowsTcpInfo,
                                            live.clone(),
                                            &mut watchdog,
                                            control,
                                            intents.as_ref(),
                                        )
                                        .await;
                                        // One finalize for both endings. The bytes
                                        // come from `live`, not from the copy: a
                                        // watchdog stop has no byte tuple of its
                                        // own, and this is the last moment the
                                        // streams are still open to be counted.
                                        let (a, b) = live.totals();
                                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
                                        piped_in = a;
                                        piped_out = b;
                                        connected = true;
                                        let (flow_state, flow_outcome, reset_reason) =
                                            super::flow_verdict(&outcome, a, b);
                                        // A copy error is recorded, not blamed: a
                                        // browser closing the tab also surfaces as
                                        // a broken pipe, and parking a healthy node
                                        // costs far more than missing one bad flow.
                                        // Turning a watchdog stop into a node
                                        // verdict is the coordinator's job (Task 6)
                                        // and it confirms with a probe first; the
                                        // relay only reports what it saw.
                                        if let crate::watchdog::CopyOutcome::Done(Err(e)) = &outcome
                                        {
                                            trace.steps.push(format!(
                                                "节点 {} 传输中断：{e}",
                                                chosen.name
                                            ));
                                        }
                                        if super::node_blames_endpoint(&outcome, a, b) {
                                            // Connected, closed cleanly, and
                                            // nothing moved: the node answered
                                            // and then failed. A copy error or a
                                            // watchdog stop never reaches here.
                                            crate::health::note_fail(&chosen.name, token);
                                            crate::health::bump_trouble_for(&chosen.name);
                                        }
                                        // The copy kept the last TCP_INFO it was
                                        // shown: this is the only moment the panel
                                        // gets the node leg's real RTT, retransmits
                                        // and in-flight bytes. A leg that never
                                        // answered TCP_INFO reports nothing, not
                                        // zeroes.
                                        let sample = watchdog.last_sample();
                                        let at = std::time::Instant::now();
                                        crate::flows::note(
                                            target.to_string(),
                                            crate::flows::FlowStat {
                                                dial_ms: Some(dial_ms),
                                                via: "node",
                                                ttfb_ms: None,
                                                outcome: flow_outcome,
                                                at,
                                                rtt_ms: sample.map(|s| s.rtt_us / 1000),
                                                retrans: sample.map(|s| s.bytes_retrans),
                                                in_flight: sample.map(|s| s.bytes_in_flight),
                                                last_activity: at,
                                                state: flow_state,
                                                reset_reason,
                                            },
                                        );
                                        super::note_passive(
                                            passive_domain.as_deref(),
                                            crate::probe::now_ms(),
                                            dial_ms,
                                            super::elapsed_ms(t_flow),
                                            a,
                                            b,
                                            false,
                                        );
                                        // The flow stops counting towards the probe
                                        // gate when this scope ends: the registry
                                        // guard goes with it, whatever path the arm
                                        // took to get here, and the live-byte guard
                                        // goes last so the cumulative counters never
                                        // see the same bytes twice.
                                        drop(_live);
                                        break;
                                    }
                                    Err(_) => {
                                        last_dial_ms = t_dial.elapsed().as_millis() as u32;
                                        crate::health::note_fail(
                                            &chosen.name,
                                            crate::health::endpoint_fp(chosen),
                                        );
                                        crate::health::bump_trouble_for(&chosen.name);
                                        continue;
                                    }
                                }
                            }
                            if !connected {
                                *last_head.lock().unwrap() = Some("no node reachable".into());
                                // The branch that used to return silently: every
                                // candidate's dial failed, so the flow is a real
                                // path rejection for this domain.
                                super::note_passive(
                                    passive_domain.as_deref(),
                                    crate::probe::now_ms(),
                                    last_dial_ms,
                                    super::elapsed_ms(t_flow),
                                    0,
                                    0,
                                    true,
                                );
                            }
                        }
                        sv_rules::Action::Direct => {
                            // Real direct: dial the destination the client asked
                            // for. TEST-NET-3 has no listener by design, so the
                            // scoped test dials a known-good host instead.
                            let test_target = matches!(target.ip(), std::net::IpAddr::V4(v4) if v4.octets()[..3] == [203, 0, 113]);
                            let dial_addr = if test_target {
                                std::net::SocketAddr::from(([1, 1, 1, 1], 80))
                            } else {
                                target
                            };
                            // The pin must never silently fall back to a plain
                            // connect: that path loops straight back into our
                            // own TUN, and for v6 it would land in our own
                            // netstack, which would evaluate this same policy
                            // and dial again. Both the pinned and the unpinned
                            // path are bounded: a dead edge must not hold the
                            // client for the OS SYN timeout (~21 s).
                            let budget = super::direct_dial_budget();
                            let t_dial = std::time::Instant::now();
                            let pinned = super::dial_direct(egress_if, dial_addr, budget).await;
                            match pinned {
                                Ok(mut upstream) => {
                                    // Capture the dial cost now; everything after
                                    // this is transfer time, not latency.
                                    let dial_ms = t_dial.elapsed().as_millis() as u32;
                                    let at = std::time::Instant::now();
                                    crate::flows::note(
                                        target.to_string(),
                                        crate::flows::FlowStat {
                                            dial_ms: Some(dial_ms),
                                            via: "direct",
                                            ttfb_ms: None,
                                            outcome: "open",
                                            at,
                                            // Nothing sampled yet: the flow has
                                            // only just been dialled.
                                            rtt_ms: None, retrans: None, in_flight: None,
                                            last_activity: at, state: "open", reset_reason: None,
                                        },
                                    );
                                    direct.fetch_add(1, Ordering::Relaxed);
                                    *last_direct.lock().unwrap() =
                                        Some(format!("direct to {dial_addr}"));
                                    let head = if early.is_empty() {
                                        super::peek_head(&mut stream, target).await
                                    } else {
                                        std::mem::take(&mut early)
                                    };
                                    let (live_id, live) = crate::live::register();
                                    let live_guard = crate::live::LiveGuard::new(live_id);
                                    let mut stream = crate::live::Counted::new(
                                        super::Prefixed::new(head, stream),
                                        live.clone(),
                                    );
                                    // A direct flow is the one path where we are
                                    // the TCP endpoint *and* there is no node to
                                    // blame, so it is the flow worth watching:
                                    // B (the client asked, nothing came back), C
                                    // (in-flight bytes frozen) and a sustained
                                    // RTT above this route's own budget.
                                    let mode = if passive_domain.is_some() {
                                        crate::watchdog::Mode::SmartDirect
                                    } else {
                                        crate::watchdog::Mode::IpDirect
                                    };
                                    // The route identity comes from the row this
                                    // decision matched, not from a fresh lookup:
                                    // a name alone does not identify a route (two
                                    // profiles can hold one, and a pin refresh
                                    // moves where the name goes without moving its
                                    // state), and a reset may only disturb the
                                    // route this flow is actually using.
                                    // §13: the same snapshot stamps the identity
                                    // every intent carries. The five user-owned
                                    // fields and the resolved name come from the
                                    // row this decision matched; a flow with no
                                    // row carries its own target and no rev, so
                                    // the coordinator has nothing to compare and
                                    // no round to wait on. The scope fields below
                                    // are derived **from** that identity, so the
                                    // two cannot describe different requests.
                                    let identity = match smart_entry {
                                        Some(row) => crate::watchdog::ProbeIdentity::for_row(
                                            row,
                                            &routing.profile,
                                            None,
                                            None,
                                            0,
                                        ),
                                        None => crate::watchdog::ProbeIdentity::unmanaged(
                                            &routing.profile,
                                            target,
                                            None,
                                            0,
                                        ),
                                    };
                                    let meta = crate::watchdog::FlowMeta {
                                        id: 0,
                                        key: target.to_string(),
                                        domain: (!identity.domain.is_empty())
                                            .then(|| identity.domain.clone()),
                                        state: smart_entry.map(|entry| entry.state),
                                        profile: identity.profile.clone(),
                                        route: identity.route,
                                        node: None,
                                        endpoint_fp: 0,
                                        peer: upstream.peer_addr().ok(),
                                        target,
                                        via: "direct",
                                        identity,
                                    };
                                    let (_flow_guard, control) =
                                        crate::watchdog::register_flow(meta);
                                    use std::os::windows::io::AsRawSocket;
                                    // The handle is read before the copy takes
                                    // the stream: it is a plain integer, so the
                                    // sampler can keep querying it while the
                                    // transfer owns both ends.
                                    let raw = upstream.as_raw_socket();
                                    // The coordinator's channel belongs to
                                    // Task 6; until it is installed there is
                                    // nobody to ask for a reset, and a direct
                                    // flow must still carry bytes.
                                    let intents = crate::watchdog::intents();
                                    // Borrowed, not moved: the last TCP_INFO the
                                    // copy read is the flow's RTT/in-flight
                                    // record, and the copy owns the watchdog for
                                    // the whole transfer.
                                    let mut watchdog = crate::watchdog::Watchdog::new(
                                        mode,
                                        super::direct_threshold(passive_domain.as_deref()),
                                        std::time::Instant::now(),
                                    );
                                    let outcome = crate::watchdog::copy_with_watchdog(
                                        &mut stream,
                                        &mut upstream,
                                        raw as _,
                                        &crate::tcpinfo::WindowsTcpInfo,
                                        live.clone(),
                                        &mut watchdog,
                                        control,
                                        intents.as_ref(),
                                    )
                                    .await;
                                    // One finalize for both endings. The bytes
                                    // come from `live`, not from the copy: a
                                    // watchdog stop has no byte tuple of its own,
                                    // and this is the last moment the streams are
                                    // still open to be counted.
                                    let (a, b) = live.totals();
                                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
                                    piped_in = a;
                                    piped_out = b;
                                    let (flow_state, flow_outcome, reset_reason) =
                                        super::flow_verdict(&outcome, a, b);
                                    // The copy kept the last TCP_INFO it was
                                    // shown; this is the only moment the panel
                                    // gets the real RTT/in-flight numbers for
                                    // this flow. A leg that never answered
                                    // TCP_INFO reports nothing, not zeroes.
                                    let sample = watchdog.last_sample();
                                    let at = std::time::Instant::now();
                                    crate::flows::note(
                                        target.to_string(),
                                        crate::flows::FlowStat {
                                            dial_ms: Some(dial_ms),
                                            via: "direct",
                                            ttfb_ms: None,
                                            outcome: flow_outcome,
                                            at,
                                            rtt_ms: sample.map(|s| s.rtt_us / 1000),
                                            retrans: sample.map(|s| s.bytes_retrans),
                                            in_flight: sample.map(|s| s.bytes_in_flight),
                                            last_activity: at,
                                            state: flow_state,
                                            reset_reason,
                                        },
                                    );
                                    super::note_passive(
                                        passive_domain.as_deref(),
                                        crate::probe::now_ms(),
                                        dial_ms,
                                        super::elapsed_ms(t_flow),
                                        a,
                                        b,
                                        false,
                                    );
                                    // The flow stops counting towards the probe
                                    // gate when this scope ends: the registry guard
                                    // goes with it, whatever path the arm took to
                                    // get here, and the live-byte guard goes last so
                                    // the cumulative counters never see the same
                                    // bytes twice.
                                    drop(live_guard);
                                }
                                Err(e) => {
                                    // The policy said direct: no tunnel fallback.
                                    // Surface the real error in the runtime trace
                                    // instead of a generic "failed".
                                    let reason =
                                        format!("direct dial {dial_addr} failed: {e}");
                                    trace.steps.push(reason.clone());
                                    *last_direct.lock().unwrap() = Some(reason);
                                    let dial_ms = t_dial.elapsed().as_millis() as u32;
                                    let at = std::time::Instant::now();
                                    crate::flows::note(
                                        target.to_string(),
                                        crate::flows::FlowStat {
                                            dial_ms: Some(dial_ms),
                                            via: "direct",
                                            ttfb_ms: None,
                                            outcome: "dial_failed",
                                            at,
                                            // The dial never completed, so there
                                            // is no connection to describe.
                                            rtt_ms: None, retrans: None, in_flight: None,
                                            // The flow is over: nothing is open
                                            // here to stall or to reset.
                                            last_activity: at, state: "closed", reset_reason: None,
                                        },
                                    );
                                    // No relay happened, but the flow still
                                    // ended on a real path failure; a smart
                                    // domain's window must see it.
                                    super::note_passive(
                                        passive_domain.as_deref(),
                                        crate::probe::now_ms(),
                                        dial_ms,
                                        super::elapsed_ms(t_flow),
                                        0,
                                        0,
                                        true,
                                    );
                                }
                            }
                        }
                        sv_rules::Action::Reject => {
                            rejected.fetch_add(1, Ordering::Relaxed);
                            let at = std::time::Instant::now();
                            crate::flows::note(
                                target.to_string(),
                                crate::flows::FlowStat {
                                    dial_ms: None,
                                    via: "reject",
                                    ttfb_ms: None,
                                    outcome: "rejected",
                                    at,
                                    rtt_ms: None, retrans: None, in_flight: None,
                                    // Blocked before a socket existed: the flow
                                    // ended without ever opening.
                                    last_activity: at, state: "closed", reset_reason: None,
                                },
                            );
                        }
                    }
                    from_client.fetch_add(piped_in, Ordering::Relaxed);
                    to_client.fetch_add(piped_out, Ordering::Relaxed);
                    if let Some(rt) = crate::runtime() {
                        rt.record(
                            &trace,
                            "unknown",
                            &target.to_string(),
                            1,
                            piped_in,
                            piped_out,
                        );
                    }
                    // Flush a snapshot now: the final write happens only after
                    // the accept window closes, which is far too late for a
                    // script that wants to show results immediately.
                    let snapshot = RelayReport {
                        admin: true,
                        adapter_created: true,
                        captured_packets: captured.load(Ordering::Relaxed),
                        rx_dropped: super::RX_DROPPED.load(Ordering::Relaxed),
                        syn_dropped: super::SYN_DROPPED.load(Ordering::Relaxed),
                        accepted: accepted_c.load(Ordering::Relaxed) as u32,
                        proxied_ok: proxied.load(Ordering::Relaxed) as u32,
                        direct_ok: direct.load(Ordering::Relaxed) as u32,
                        rejected: rejected.load(Ordering::Relaxed) as u32,
                        last_response_head: last_head.lock().unwrap().clone(),
                        last_direct_head: last_direct.lock().unwrap().clone(),
                        decisions: traces.lock().unwrap().clone(),
                        bytes_from_client: from_client.load(Ordering::Relaxed),
                        bytes_to_client: to_client.load(Ordering::Relaxed),
                        ..Default::default()
                    };
                    flush(path.as_deref(), &snapshot);
                });
            }
        });

        stop.store(true, Ordering::Relaxed);
        let _ = session.shutdown();
        // Let the wintun reader thread and the runtime's tasks release their
        // Session/Adapter Arcs before we try to delete the adapter.
        std::thread::sleep(Duration::from_millis(200));
        drop(session);
        // Dropping a multi-thread runtime waits for worker threads; a bridge
        // task parked on a channel could otherwise hang teardown forever.
        runtime.shutdown_timeout(Duration::from_millis(500));
        report.captured_packets = captured.load(Ordering::Relaxed);
        report.bytes_from_client = from_client.load(Ordering::Relaxed);
        report.bytes_to_client = to_client.load(Ordering::Relaxed);
        report.accepted = accepted.load(Ordering::Relaxed) as u32;
        report.proxied_ok = proxied.load(Ordering::Relaxed) as u32;
        report.direct_ok = direct.load(Ordering::Relaxed) as u32;
        report.rejected = rejected.load(Ordering::Relaxed) as u32;
        report.last_response_head = last_head.lock().unwrap().clone();
        report.last_direct_head = last_direct.lock().unwrap().clone();
        report.decisions = traces.lock().unwrap().clone();
        {
            let seen = seen.lock().unwrap();
            if !seen.is_empty() {
                let mut empty = Vec::new();
                let listing: Vec<String> = seen
                    .iter()
                    .map(|(k, v)| {
                        empty.push(format!("{k} x{v}"));
                        empty.last().cloned().unwrap_or_default()
                    })
                    .collect();
                report
                    .notes
                    .push(format!("captured to: {}", listing.join(", ")));
            }
            let overflow = seen_overflow.load(Ordering::Relaxed);
            if overflow > 0 {
                report.notes.push(format!(
                    "captured-to map capped at {} keys; {overflow} further keys counted, not recorded",
                    super::SEEN_CAP
                ));
            }
        }
        drop(k1);
        drop(exempt);
        // Teardown, unconditional and bounded, in one fixed order. Routes
        // first: the routing is the part that puts the machine back, and it must
        // not sit behind any other exit command — an adapter reference we cannot
        // take (a reader thread parked in the kernel) or a wedged `netsh` must
        // never cost it. A surviving `::/1` is a machine-wide v6 blackhole,
        // worse than a v4 one because so much application traffic prefers v6.
        // Entries whose delete failed stay tracked, so the report says what
        // survived and `smartvpn repair` can sweep them.
        let (routes_removed, routes_stuck) = cleanup.teardown_routes(&mut report.notes);
        if routes_removed > 0 {
            report
                .notes
                .push(format!("takeover: removed {routes_removed} route(s)"));
        }
        if !routes_stuck.is_empty() {
            report.notes.push(format!(
                "takeover: {} route(s) could not be deleted and stay tracked for repair: {}",
                routes_stuck.len(),
                routes_stuck.join(", ")
            ));
        }
        // Only now the commands that can block: routes are already gone, so a
        // wedged one of these costs nothing but time.
        let (extra, extra_left) = crate::remove_extra_exempts_bounded(Some(
            std::time::Instant::now() + Duration::from_secs(5),
        ));
        if extra > 0 {
            report
                .notes
                .push(format!("takeover: removed {extra} refreshed node routes"));
        }
        if extra_left > 0 {
            report.notes.push(format!(
                "takeover: {extra_left} refreshed node route(s) not removed within 5s; they stay tracked for `smartvpn repair`"
            ));
        }
        // The address goes before the device: leaving it behind is what a
        // crash-restart would find as a "tentative" v6 address on an adapter
        // nobody is driving.
        if v6_addr_present {
            let gone = remove_v6_address();
            report
                .notes
                .push(format!("ipv6: adapter address removed={gone}"));
        }
        // The device last, best effort: one bounded wait for the last reference
        // to drop, one retry, every step logged.
        let adapter = cleanup.teardown_adapter(&mut report.notes);
        // `Adapter::delete()` only drops our handle; whether the device is
        // actually gone is the driver's answer, so ask it rather than trusting
        // the call's return value.
        let present = adapter_present(&wintun);
        report
            .notes
            .push(format!("teardown: adapter still present after delete = {present}"));
        crate::mark_takeover(false);
        // Never claim "not captured" while a failed delete left a v6
        // half-default installed: say so in the same note.
        let v6_left = cleanup
            .routes
            .iter()
            .any(|(family, ..)| *family == super::RouteFamily::V6);
        crate::set_v6_status(
            false,
            if v6_left {
                "未接管（部分 IPv6 路由删除失败，仍驻留）"
            } else {
                "未接管"
            },
        );
        report.rx_dropped = super::RX_DROPPED.load(Ordering::Relaxed);
        report.syn_dropped = super::SYN_DROPPED.load(Ordering::Relaxed);
        if report.syn_dropped > 0 {
            report.notes.push(format!(
                "SYN refused at the {}-flow entry gate before netstack: {}",
                super::FLOW_GATE_CAP,
                report.syn_dropped
            ));
        }
        let refused = flow_refused.load(Ordering::Relaxed);
        if refused > 0 {
            report.notes.push(format!(
                "flows refused at the {} concurrent-flow cap: {refused}",
                super::MAX_CONCURRENT_FLOWS
            ));
        }
        if data_plane_failed.load(Ordering::Relaxed) {
            // The device stopped answering. The run is not "ok" even though the
            // routing came off cleanly: the machine was captured and dark.
            report
                .notes
                .push("数据面已死（Wintun 接收失败），已拆除接管".into());
        }
        // Cleanup only counts as done when the routing is gone *and* the device
        // went with it; a held adapter is reported, not hidden behind `ok`.
        report.cleanup_ok = adapter.deleted && routes_stuck.is_empty() && !present;
        // An all-direct policy is a legitimate configuration: judge it on the
        // direct path alone instead of demanding tunnel traffic.
        report.ok = report.cleanup_ok
            && !data_plane_failed.load(Ordering::Relaxed)
            && (report.proxied_ok > 0 || report.direct_ok > 0 || report.rejected > 0);
        report
    }

    fn flush(path: Option<&str>, report: &RelayReport) {
        if let Some(p) = path {
            if let Ok(json) = serde_json::to_string_pretty(report) {
                let _ = std::fs::write(p, json);
            }
        }
    }

}

#[cfg(all(test, windows))]
mod single_instance_tests {
    use super::imp::already_running;

    /// The two parent tests spawn real child processes that contend for the
    /// same named mutex, so they must not run concurrently.
    static GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Every spawned child inherits this identity, so the suite never collides
    /// with a running engine that holds the real name.
    fn isolated_name() -> String {
        format!("Local\\SmartVPN-Relay-test-{}", std::process::id())
    }

    /// Child half: when spawned with `SV_LOCK_PROBE=1`, report whether the lock
    /// is already held by another process (exit 3) or was free (exit 0).
    #[test]
    fn lock_probe() {
        if std::env::var_os("SV_LOCK_PROBE").is_some() {
            std::process::exit(if already_running() { 3 } else { 0 });
        }
    }

    /// Child half: acquire, prove a nested process is refused, then exit so the
    /// kernel drops the handle. Exit 0 means the whole chain behaved.
    #[test]
    fn lock_chain() {
        if std::env::var_os("SV_LOCK_PROBE").is_some()
            || std::env::var_os("SV_LOCK_CHAIN").is_some()
        {
            return;
        }
        let _gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SMARTVPN_LOCK_NAME", isolated_name());
        let exe = std::env::current_exe().expect("test binary");
        let out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "relay::single_instance_tests::lock_child",
                "--nocapture",
            ])
            .env("SMARTVPN_LOCK_NAME", isolated_name())
            .env("SV_LOCK_CHAIN", "1")
            .output()
            .expect("spawn child");
        assert_eq!(
            out.status.code(),
            Some(0),
            "child failed: 4=lock already held, 6=in-process re-acquire allowed, 5=nested process was not refused"
        );
    }

    #[test]
    fn lock_child() {
        if std::env::var_os("SV_LOCK_CHAIN").is_some() {
            if already_running() {
                std::process::exit(4);
            }
            if !already_running() {
                std::process::exit(6); // an in-process re-acquire must be refused
            }
            let exe = std::env::current_exe().expect("test binary");
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "relay::single_instance_tests::lock_probe",
                    "--nocapture",
                ])
                .env("SV_LOCK_PROBE", "1")
                .output()
                .expect("spawn grandchild");
            std::process::exit(if out.status.code() == Some(3) { 0 } else { 5 });
        }
    }

    #[test]
    fn lock_is_released_after_the_process_exits() {
        if std::env::var_os("SV_LOCK_PROBE").is_some()
            || std::env::var_os("SV_LOCK_CHAIN").is_some()
        {
            return;
        }
        let _gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SMARTVPN_LOCK_NAME", isolated_name());
        let exe = std::env::current_exe().expect("test binary");
        for round in 1..=2 {
            let out = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "relay::single_instance_tests::lock_child",
                    "--nocapture",
                ])
                .env("SMARTVPN_LOCK_NAME", isolated_name())
                .env("SV_LOCK_CHAIN", "1")
                .output()
                .expect("spawn child");
            assert_eq!(
                out.status.code(),
                Some(0),
                "round {round}: a freed mutex must be acquirable again"
            );
        }
    }
}

/// Deleting by destination alone also removes the same prefix installed by
/// another VPN; the interface index pins the delete to our adapter.
fn route_delete_args<'a>(dest: &'a str, mask: &'a str, idx: &'a str) -> [&'a str; 6] {
    ["delete", dest, "mask", mask, "if", idx]
}

/// Which address family a tracked route belongs to. Both families live in one
/// list so the teardown loop undoes exactly what the takeover installed; only
/// the command that deletes a route differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteFamily {
    V4,
    V6,
}

/// (family, destination, mask or prefix length, interface index). The index is
/// part of the identity: a destination-only delete also removes another VPN's
/// identical prefix.
pub(crate) type TrackedRoute = (RouteFamily, String, String, String);

/// `netsh` command that installs one IPv6 half-default on-link through the TUN.
/// `route.exe` has no IPv6, and the on-link form (no nexthop) is the v6 spelling
/// of gateway `::`. `store=active` keeps a killed run from leaving a *persistent*
/// v6 blackhole that a later adapter with the same index would resurrect.
pub(crate) fn add_v6_route_cmd(dest: &str, prefix: &str, idx: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv6".into(),
        "add".into(),
        "route".into(),
        format!("prefix={dest}/{prefix}"),
        format!("interface={idx}"),
        "metric=1".into(),
        "store=active".into(),
    ]
}

/// The command that deletes one tracked route. Both forms name the interface,
/// so neither can remove a rival TUN's half-defaults.
pub(crate) fn delete_route_cmd(
    family: RouteFamily,
    dest: &str,
    mask: &str,
    idx: &str,
) -> (&'static str, Vec<String>) {
    match family {
        RouteFamily::V4 => (
            "route",
            route_delete_args(dest, mask, idx)
                .iter()
                .map(|a| a.to_string())
                .collect(),
        ),
        RouteFamily::V6 => (
            "netsh",
            vec![
                "interface".into(),
                "ipv6".into(),
                "delete".into(),
                "route".into(),
                format!("prefix={dest}/{mask}"),
                format!("interface={idx}"),
            ],
        ),
    }
}

/// Budget for one routing command. `route.exe` and `netsh` answer in tens of
/// milliseconds when the stack is healthy; when they do not, the stack is
/// wedged — and waiting forever inside the teardown path is exactly how a
/// cleanup turns into the hang that leaves the machine with no LAN.
pub(crate) const ROUTE_CMD_BUDGET: Duration = Duration::from_secs(3);

/// Runs a command with a hard deadline and kills it when the deadline passes.
/// Every teardown and repair command goes through here: an unbounded
/// `Command::output()` is not a cleanup, it is a possible deadlock. The wait is
/// polled rather than `ChildExt::wait_timeout` because that trait carries
/// unstable members and cannot be imported on a stable toolchain.
pub fn run_bounded(
    program: &str,
    args: &[String],
    budget: Duration,
) -> Result<std::process::Output, String> {
    let mut command = std::process::Command::new(program);
    crate::no_window(&mut command);
    let mut child = command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: spawn failed: {e}"))?;
    let finish = |child: &mut std::process::Child, status: std::process::ExitStatus| {
        use std::io::Read;
        let mut stdout = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_end(&mut stdout);
        }
        let mut stderr = Vec::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_end(&mut stderr);
        }
        std::process::Output {
            status,
            stdout,
            stderr,
        }
    };
    let deadline = std::time::Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(finish(&mut child, status)),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program}: killed after {}ms", budget.as_millis()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program}: wait failed: {e}"));
            }
        }
    }
}

/// Runs the delete and reports whether the command succeeded.
pub(crate) fn delete_route(family: RouteFamily, dest: &str, mask: &str, idx: &str) -> bool {
    let (program, args) = delete_route_cmd(family, dest, mask, idx);
    match run_bounded(program, &args, ROUTE_CMD_BUDGET) {
        Ok(out) => out.status.success(),
        // A delete that timed out counts as failed: the entry stays tracked so
        // the retry or `repair` tries again, and the report says what survived.
        Err(e) => {
            tracing::warn!("route delete: {e}");
            false
        }
    }
}

/// Deletes tracked routes through `del_route` and keeps the entries whose delete
/// failed, so a later pass — the teardown retry or `smartvpn repair` — can sweep
/// them. The returned descriptions are for the report, not for parsing.
pub(crate) fn drop_tracked(
    tracked: &mut Vec<TrackedRoute>,
    only_v6: bool,
    del_route: &dyn Fn(RouteFamily, &str, &str, &str) -> bool,
) -> (usize, Vec<String>) {
    let mut removed = 0;
    let mut stayed = Vec::new();
    tracked.retain(|(family, dest, mask, idx)| {
        if only_v6 && *family != RouteFamily::V6 {
            return true;
        }
        if del_route(*family, dest, mask, idx) {
            removed += 1;
            false
        } else {
            stayed.push(format!("{dest}/{mask} if {idx}"));
            true
        }
    });
    (removed, stayed)
}

/// How the adapter delete went once the handle was handed over. `Busy` hands the
/// handle back: someone (a reader thread parked in the kernel) still holds a
/// reference, and that is the case the old code silently skipped.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdapterDelete<A> {
    Deleted,
    Busy(A),
    Failed,
}

/// What the adapter half of teardown did.
#[derive(Debug, Default)]
pub(crate) struct AdapterOutcome {
    pub deleted: bool,
    pub attempts: usize,
}

/// What one teardown pass did, so the run can report exactly what survived.
#[derive(Debug, Default)]
pub(crate) struct Teardown {
    pub routes_removed: usize,
    pub routes_stuck: Vec<String>,
    pub adapter_deleted: bool,
    pub adapter_attempts: usize,
}

/// How long to wait for the last adapter reference to drop before retrying the
/// delete. Bounded on purpose: the wait is inside the exit path, and an
/// unbounded wait is the failure this whole path exists to avoid.
pub(crate) const ADAPTER_FREE_WAIT: Duration = Duration::from_millis(1500);

/// The routing half of teardown: every tracked route, unconditionally. This is
/// the part that puts the machine back, and it must run before any other exit
/// command — the address removal and the refreshed-node sweep are extra
/// processes, and a wedged one of them must not sit in front of the routing.
pub(crate) fn teardown_routes(
    tracked: &mut Vec<TrackedRoute>,
    del_route: &dyn Fn(RouteFamily, &str, &str, &str) -> bool,
) -> (usize, Vec<String>) {
    // Each delete is a bounded process, but the list can be long: the watchdog
    // must see movement rather than decide this is a hang.
    note_progress();
    let out = drop_tracked(tracked, false, del_route);
    note_progress();
    out
}

/// The device half: best effort, after one bounded wait for the last reference
/// to drop, with one retry. Every failure is logged; a device that stays behind
/// is reported, never hidden.
pub(crate) fn teardown_adapter<A>(
    adapter: &mut Option<A>,
    delete: &dyn Fn(A) -> AdapterDelete<A>,
    wait_free: &dyn Fn(&A, Duration) -> bool,
    log: &dyn Fn(&str),
) -> AdapterOutcome {
    let mut out = AdapterOutcome::default();
    let Some(handle) = adapter.take() else {
        return out;
    };
    note_progress();
    match delete(handle) {
        AdapterDelete::Deleted => {
            out.attempts = 1;
            out.deleted = true;
            log("teardown: adapter delete accepted by the driver");
            return out;
        }
        AdapterDelete::Failed => {
            out.attempts = 1;
            log("teardown: adapter delete refused by the driver");
            return out;
        }
        AdapterDelete::Busy(handle) => {
            log(&format!(
                "teardown: adapter still referenced (a thread has not returned its session); waiting {}ms",
                ADAPTER_FREE_WAIT.as_millis()
            ));
            if wait_free(&handle, ADAPTER_FREE_WAIT) {
                log("teardown: last adapter reference released, retrying the delete");
            }
            out.attempts = 2;
            match delete(handle) {
                AdapterDelete::Deleted => {
                    out.deleted = true;
                    log("teardown: adapter delete accepted on the retry");
                }
                AdapterDelete::Busy(_) => log(
                    "teardown: adapter still referenced after the bounded wait; the device stays for `smartvpn repair`",
                ),
                AdapterDelete::Failed => {
                    log("teardown: adapter delete refused by the driver on the retry")
                }
            }
            out
        }
    }
}

/// Teardown, in the only order that can put the machine back: every tracked
/// route first and unconditionally — an adapter reference we cannot take must
/// never cost the routing cleanup — then the device, best effort, after one
/// bounded wait and one retry. Everything is injected so the ordering is
/// testable without a real Wintun adapter.
pub(crate) fn teardown<A>(
    tracked: &mut Vec<TrackedRoute>,
    adapter: &mut Option<A>,
    del_route: &dyn Fn(RouteFamily, &str, &str, &str) -> bool,
    delete: &dyn Fn(A) -> AdapterDelete<A>,
    wait_free: &dyn Fn(&A, Duration) -> bool,
    log: &dyn Fn(&str),
) -> Teardown {
    let (routes_removed, routes_stuck) = teardown_routes(tracked, del_route);
    let adapter = teardown_adapter(adapter, delete, wait_free, log);
    Teardown {
        routes_removed,
        routes_stuck,
        adapter_deleted: adapter.deleted,
        adapter_attempts: adapter.attempts,
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::{
        note_seen, offer_captured, teardown, AdapterDelete, Captured, FlowGate, Offer, Teardown,
        TrackedRoute, ADAPTER_FREE_WAIT, FLOW_GATE_CAP, FLOW_GATE_TTL, RX_QUEUE_CAPACITY, SEEN_CAP,
        TCP_ACK, TCP_FIN, TCP_SYN,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    fn route(dest: &str, family: super::RouteFamily) -> TrackedRoute {
        (family, dest.into(), "128.0.0.0".into(), "25".into())
    }

    fn syn(dst: &str, sport: u16) -> Captured {
        Captured {
            src: "192.168.1.20".parse().unwrap(),
            dst: dst.parse().unwrap(),
            proto: 6,
            sport,
            dport: 443,
            ext: false,
            flags: TCP_SYN,
        }
    }

    /// The gate is the only place a SYN can be refused before netstack has paid
    /// for its socket buffers, which is what the memory ceiling (U1) is about.
    #[test]
    fn the_flow_gate_refuses_a_new_syn_at_the_cap_and_counts_it() {
        let mut gate = FlowGate::default();
        let dropped = AtomicU64::new(0);
        let t0 = Instant::now();
        for i in 0..FLOW_GATE_CAP as u16 {
            assert!(
                gate.admit(&syn("93.184.216.34", 1024 + i), &dropped, t0, &|_| {}),
                "flow {i} must be admitted below the cap"
            );
        }
        assert_eq!(gate.held(), FLOW_GATE_CAP);
        let lines = AtomicU64::new(0);
        let log: &dyn Fn(&str) = &|_| {
            lines.fetch_add(1, Ordering::Relaxed);
        };
        assert!(
            !gate.admit(&syn("93.184.216.34", 60000), &dropped, t0, log),
            "a new flow at the cap must be refused"
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 1, "the refusal is counted");
        assert!(
            !gate.admit(&syn("93.184.216.34", 60001), &dropped, t0, log),
            "the next new flow is refused too"
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        assert_eq!(lines.load(Ordering::Relaxed), 1, "at most one line per second");
        // A second later the same pressure gets a second line, still one line.
        assert!(
            !gate.admit(
                &syn("93.184.216.34", 60002),
                &dropped,
                t0 + Duration::from_millis(1001),
                log
            )
        );
        assert_eq!(lines.load(Ordering::Relaxed), 2);
    }

    /// The cap starves new connections; it must never cut one that is already
    /// carrying traffic.
    #[test]
    fn a_flow_inside_the_gate_still_passes_at_the_cap() {
        let mut gate = FlowGate::default();
        let dropped = AtomicU64::new(0);
        let t0 = Instant::now();
        for i in 0..FLOW_GATE_CAP as u16 {
            gate.admit(&syn("203.0.113.9", 2000 + i), &dropped, t0, &|_| {});
        }
        // The SYN was admitted at 2000; its retransmission and its data pass.
        assert!(
            gate.admit(&syn("203.0.113.9", 2000), &dropped, t0, &|_| {}),
            "an admitted flow is never refused"
        );
        let data = Captured { flags: TCP_ACK, ..syn("203.0.113.9", 2000) };
        assert!(
            gate.admit(&data, &dropped, t0, &|_| {}),
            "a data segment is not a new connection"
        );
        assert!(
            !gate.admit(&syn("203.0.113.9", 60001), &dropped, t0, &|_| {}),
            "a genuinely new flow is still refused"
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    /// FIN/RST hands the slot back at once; a flow that died quietly is reclaimed
    /// after the TTL, so dead clients cannot pin the cap forever.
    #[test]
    fn fin_frees_a_slot_and_the_ttl_reclaims_quiet_ones() {
        let mut gate = FlowGate::default();
        let dropped = AtomicU64::new(0);
        let t0 = Instant::now();
        for i in 0..FLOW_GATE_CAP as u16 {
            gate.admit(&syn("198.51.100.7", 3000 + i), &dropped, t0, &|_| {});
        }
        let fin = Captured {
            flags: TCP_FIN | TCP_ACK,
            ..syn("198.51.100.7", 3000)
        };
        assert!(gate.admit(&fin, &dropped, t0, &|_| {}), "FIN always passes");
        assert_eq!(gate.held(), FLOW_GATE_CAP - 1, "FIN gave the slot back");
        assert!(
            gate.admit(&syn("198.51.100.7", 60002), &dropped, t0, &|_| {}),
            "the freed slot admits a new flow"
        );
        gate.prune(t0 + FLOW_GATE_TTL + Duration::from_secs(1));
        assert_eq!(gate.held(), 0, "the TTL reclaims flows nobody refreshed");
    }

    /// The queue is bounded, so a full hand-off costs a packet and a counter —
    /// never another allocation. This is the defect that turned a dead uplink
    /// into an unbounded backlog.
    #[test]
    fn a_full_queue_drops_and_counts_instead_of_growing() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        let dropped = AtomicU64::new(0);
        let last_log = Mutex::new(None::<Instant>);
        let now = Instant::now();
        let logs = Mutex::new(0usize);
        let log = |_: &str| *logs.lock().unwrap() += 1;

        assert_eq!(
            offer_captured(&tx, &dropped, &last_log, now, &[1], &log),
            Offer::Sent
        );
        assert_eq!(
            offer_captured(&tx, &dropped, &last_log, now, &[2], &log),
            Offer::Sent
        );
        // Capacity is 2 and nothing drains it: the third frame is dropped.
        assert_eq!(
            offer_captured(&tx, &dropped, &last_log, now, &[3], &log),
            Offer::Dropped,
            "a full queue must refuse, not buffer"
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        assert_eq!(
            tx.capacity(),
            0,
            "the backlog never exceeds the declared capacity"
        );
        assert_eq!(RX_QUEUE_CAPACITY, 2048);
    }

    /// Every cleanup step is a `route`/`netsh`/`taskkill` under this helper, so
    /// the helper itself has to be the one that proves a slow command becomes an
    /// error instead of a hang.
    #[test]
    fn a_bounded_command_is_killed_rather_than_waited_for() {
        let started = Instant::now();
        let out = super::run_bounded(
            "cmd",
            &["/C".into(), "ping".into(), "-n".into(), "5".into(), "127.0.0.1".into()],
            Duration::from_millis(300),
        );
        let took = started.elapsed();
        let err = out.expect_err("a 4s ping under a 300ms budget must not succeed");
        assert!(
            err.contains("killed after"),
            "the timeout has to be reported as a kill: {err}"
        );
        assert!(
            took < Duration::from_secs(3),
            "the caller is released promptly, not when the child finishes: {took:?}"
        );
    }

    /// A closed hand-off is not backpressure: netstack stopped reading, which is
    /// the data plane dying while the routes stay installed. It reports a
    /// distinct outcome and is *not* counted as a drop.
    #[test]
    fn a_closed_hand_off_reports_the_data_plane_as_dead() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        drop(rx);
        let dropped = AtomicU64::new(0);
        let last_log = Mutex::new(None::<Instant>);
        assert_eq!(
            offer_captured(
                &tx,
                &dropped,
                &last_log,
                Instant::now(),
                &[1],
                &|_: &str| {}
            ),
            Offer::Closed,
            "the reader must end the run, not keep feeding a dead stack"
        );
        assert_eq!(
            dropped.load(Ordering::Relaxed),
            0,
            "a closed queue is not backpressure and must not inflate rx_dropped"
        );
    }

    /// The drop path itself must not become the flood: one line per second,
    /// carrying the running total.
    #[test]
    fn the_drop_log_is_limited_to_once_a_second() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let dropped = AtomicU64::new(0);
        let last_log = Mutex::new(None::<Instant>);
        let stamps = Mutex::new(Vec::<String>::new());
        let base = Instant::now();
        // Fill the one slot first, so every later offer really is a drop.
        assert_eq!(
            offer_captured(&tx, &dropped, &last_log, base, &[8], &|_: &str| {}),
            Offer::Sent
        );
        // 10 drops spread over 3s of fake clock.
        for i in 0..10u32 {
            let now = base + Duration::from_millis(300 * i as u64);
            assert_eq!(
                offer_captured(&tx, &dropped, &last_log, now, &[9], &|m| {
                    stamps.lock().unwrap().push(m.to_string())
                }),
                Offer::Dropped
            );
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 10);
        let stamps = stamps.lock().unwrap();
        assert_eq!(
            stamps.len(),
            3,
            "one line per second for 3s of drops: {stamps:?}"
        );
        // Each line carries the running total at the moment it fired: the third
        // one lands on the 9th drop (2.4s in), not on the last one.
        assert!(stamps.last().unwrap().contains("dropped 9 so far"));
    }

    /// The diagnostic map is capped: a flood cannot grow it without bound, and
    /// what fell off is still counted.
    #[test]
    fn the_seen_map_is_capped_and_overflow_is_counted() {
        let mut seen = BTreeMap::new();
        let overflow = AtomicU64::new(0);
        for i in 0..(SEEN_CAP as u64 + 7) {
            note_seen(&mut seen, &overflow, format!("[10.0.0.{i}]:443|5000"));
        }
        assert_eq!(seen.len(), SEEN_CAP, "the map stops growing at the cap");
        assert_eq!(overflow.load(Ordering::Relaxed), 7);
        // An already-known key still counts even when the map is full.
        assert!(note_seen(&mut seen, &overflow, "[10.0.0.0]:443|5000".into()));
        assert_eq!(seen["[10.0.0.0]:443|5000"], 2);
        assert_eq!(overflow.load(Ordering::Relaxed), 7, "no new overflow");
    }

    #[derive(Debug)]
    struct FakeAdapter;

    fn delete_busy(a: Arc<FakeAdapter>) -> AdapterDelete<Arc<FakeAdapter>> {
        if Arc::strong_count(&a) > 1 {
            AdapterDelete::Busy(a)
        } else {
            AdapterDelete::Deleted
        }
    }

    /// The guarantee the incident needs: routes go first, and a reference we
    /// cannot take (a reader thread parked in the kernel) must never cost the
    /// routing cleanup.
    #[test]
    fn routes_go_first_even_when_the_adapter_is_still_held() {
        let mut tracked = vec![
            route("0.0.0.0", super::RouteFamily::V4),
            route("128.0.0.0", super::RouteFamily::V4),
            route("::", super::RouteFamily::V6),
        ];
        let adapter = Arc::new(FakeAdapter);
        let parked_thread = adapter.clone(); // the thread that never returned
        let mut adapter = Some(adapter);
        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let td = teardown(
            &mut tracked,
            &mut adapter,
            &|_, dest, _, _| {
                events.lock().unwrap().push(format!("route {dest}"));
                true
            },
            &delete_busy,
            &|_, budget| {
                events.lock().unwrap().push(format!("wait {}ms", budget.as_millis()));
                false // the thread never comes back
            },
            &|m: &str| events.lock().unwrap().push(format!("log {m}")),
        );
        let events = events.lock().unwrap();
        assert_eq!(
            &events[..3],
            ["route 0.0.0.0", "route 128.0.0.0", "route ::"],
            "every route delete happens before the adapter is touched"
        );
        assert_eq!(td.routes_removed, 3);
        assert!(tracked.is_empty());
        assert!(!td.adapter_deleted, "a held adapter cannot be deleted");
        assert_eq!(td.adapter_attempts, 2, "one try plus one retry");
        assert!(events.iter().any(|e| e.contains("still referenced")));
        assert!(events
            .iter()
            .any(|e| e.contains(&format!("wait {}ms", ADAPTER_FREE_WAIT.as_millis()))));
        assert!(
            matches!(adapter, None),
            "the handle is consumed, so Drop cannot retry it forever"
        );
        drop(parked_thread);
    }

    /// The retry is what makes a slow-but-alive teardown succeed: the last
    /// reference drops inside the bounded wait.
    #[test]
    fn the_retry_deletes_the_adapter_once_the_last_reference_drops() {
        let mut tracked = vec![route("0.0.0.0", super::RouteFamily::V4)];
        let adapter = Arc::new(FakeAdapter);
        let parked = std::cell::Cell::new(Some(adapter.clone()));
        let mut adapter = Some(adapter);
        let td = teardown(
            &mut tracked,
            &mut adapter,
            &|_, _, _, _| true,
            &delete_busy,
            &|_, _| parked.take().is_some(),
            &|_| {},
        );
        assert!(td.adapter_deleted);
        assert_eq!(td.adapter_attempts, 2);
        assert_eq!(td.routes_removed, 1);
    }

    /// A route whose delete failed stays tracked: the report says what survived
    /// and `smartvpn repair` can sweep it later.
    #[test]
    fn a_failed_route_delete_stays_tracked_for_repair() {
        let mut tracked = vec![
            route("0.0.0.0", super::RouteFamily::V4),
            route("128.0.0.0", super::RouteFamily::V4),
        ];
        let mut adapter: Option<Arc<FakeAdapter>> = None;
        let td: Teardown = teardown(
            &mut tracked,
            &mut adapter,
            &|_, dest, _, _| dest == "0.0.0.0",
            &|_: Arc<FakeAdapter>| AdapterDelete::Deleted,
            &|_, _| false,
            &|_| {},
        );
        assert_eq!(td.routes_removed, 1);
        assert_eq!(td.routes_stuck, ["128.0.0.0/128.0.0.0 if 25"]);
        assert_eq!(tracked.len(), 1, "the survivor stays tracked");
        assert_eq!(td.adapter_attempts, 0, "no adapter, no attempt");
    }
}

/// One identity for a captured flow: destination, its port and the client's
/// source port. Brackets keep a v6 address unambiguous (`[fd00::5]:443|51000`),
/// so the raw-packet map and the accepted stream agree on the same key.
pub(crate) fn flow_key(dst: std::net::IpAddr, dport: u16, sport: u16) -> String {
    format!("[{dst}]:{dport}|{sport}")
}

/// What the flow table needs from one captured frame. Wintun hands over bare IP
/// packets (no Ethernet header), so only the L3 header is walked — and IPv6 has
/// to walk its extension chain before the transport ports are visible.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Captured {
    pub src: std::net::IpAddr,
    pub dst: std::net::IpAddr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// True when the v6 packet carried at least one extension header on the
    /// way to the transport header. netstack only reads the base Next Header,
    /// so such a packet is dropped there: parse it for the trace line, but do
    /// not attribute a captured flow to it.
    pub ext: bool,
    /// TCP flags for a TCP frame (`proto == 6`), zero for anything else, and
    /// zero when the frame is too short to carry them. The entry gate in front of
    /// netstack needs SYN/ACK/FIN/RST to tell a *new* flow from traffic that
    /// belongs to one already admitted.
    pub flags: u8,
}

pub(crate) fn parse_captured(bytes: &[u8]) -> Option<Captured> {
    use std::net::IpAddr;
    match bytes.first()? >> 4 {
        4 => {
            // The IHL covers any IPv4 options, so the ports are not at a fixed
            // offset (reading 20..24 blindly misparses such packets).
            let ihl = (bytes[0] & 0x0f) as usize * 4;
            if ihl < 20 || bytes.len() < ihl + 4 {
                return None;
            }
            Some(Captured {
                src: IpAddr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?),
                dst: IpAddr::from(<[u8; 4]>::try_from(&bytes[16..20]).ok()?),
                proto: bytes[9],
                sport: u16::from_be_bytes([bytes[ihl], bytes[ihl + 1]]),
                dport: u16::from_be_bytes([bytes[ihl + 2], bytes[ihl + 3]]),
                ext: false,
                // The flags byte is 13 octets into the TCP header; a truncated
                // frame simply has none to report.
                flags: if bytes[9] == 6 {
                    bytes.get(ihl + 13).copied().unwrap_or(0)
                } else {
                    0
                },
            })
        }
        6 => {
            if bytes.len() < 40 {
                return None;
            }
            let mut next = bytes[6];
            let mut off = 40usize;
            let mut ext = false;
            // Hop-by-hop, routing and destination options are (len+1)*8 octets;
            // fragment is a fixed 8 and AH counts in 4-octet units.
            for _ in 0..4 {
                let step = match next {
                    0 | 43 | 60 => {
                        ext = true;
                        let following = *bytes.get(off)?;
                        next = following;
                        (*bytes.get(off + 1)? as usize + 1) * 8
                    }
                    44 => {
                        ext = true;
                        // Only the first fragment carries the transport header;
                        // a later one has no ports to read.
                        let fragment_offset =
                            u16::from_be_bytes([*bytes.get(off + 2)?, *bytes.get(off + 3)?]) >> 3;
                        if fragment_offset != 0 {
                            return None;
                        }
                        next = *bytes.get(off)?;
                        8
                    }
                    51 => {
                        ext = true;
                        let following = *bytes.get(off)?;
                        next = following;
                        (*bytes.get(off + 1)? as usize + 2) * 4
                    }
                    _ => break,
                };
                off = off.checked_add(step)?;
            }
            if next != 6 && next != 17 {
                return None;
            }
            if bytes.len() < off + 4 {
                return None;
            }
            Some(Captured {
                src: IpAddr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?),
                dst: IpAddr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?),
                proto: next,
                sport: u16::from_be_bytes([bytes[off], bytes[off + 1]]),
                dport: u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]),
                ext,
                flags: if next == 6 {
                    bytes.get(off + 13).copied().unwrap_or(0)
                } else {
                    0
                },
            })
        }
        _ => None,
    }
}

/// Endpoints of a v6 packet whose base Next Header is an extension header.
/// `parse_captured` cannot reach a transport header for a non-first fragment
/// or an over-long chain; the reader still needs src/dst to report that
/// netstack will drop the packet instead of silently blackholing it.
pub(crate) fn v6_ext_endpoints(bytes: &[u8]) -> Option<(std::net::IpAddr, std::net::IpAddr)> {
    use std::net::IpAddr;
    if bytes.len() < 40 || bytes.first()? >> 4 != 6 {
        return None;
    }
    if !matches!(bytes[6], 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) {
        return None;
    }
    Some((
        IpAddr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?),
        IpAddr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?),
    ))
}

#[cfg(test)]
mod route_tests {
    use super::{delete_route_cmd, RouteFamily};

    #[test]
    fn deletion_is_pinned_to_our_interface() {
        let args = super::route_delete_args("0.0.0.0", "128.0.0.0", "25");
        assert_eq!(args, ["delete", "0.0.0.0", "mask", "128.0.0.0", "if", "25"]);
        // A destination-only delete would take a rival TUN down with it.
        assert!(args.contains(&"if"), "the delete must name its interface");
    }

    #[test]
    fn ipv6_deletion_goes_through_netsh_pinned_to_our_interface() {
        // route.exe cannot express IPv6, so the tracked v6 pair must not be fed
        // to it: a silent "command failed" would leave the blackhole in place.
        let (program, args) = delete_route_cmd(RouteFamily::V6, "::", "1", "25");
        assert_eq!(program, "netsh");
        let flat: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(
            flat,
            [
                "interface",
                "ipv6",
                "delete",
                "route",
                "prefix=::/1",
                "interface=25"
            ]
        );
        let (program, args) = delete_route_cmd(RouteFamily::V6, "8000::", "1", "25");
        assert_eq!(program, "netsh");
        assert!(args.contains(&"prefix=8000::/1".to_string()));
    }

    #[test]
    fn ipv6_add_is_on_link_and_active_store_only() {
        let args = super::add_v6_route_cmd("8000::", "1", "25");
        let flat: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(
            flat,
            [
                "interface",
                "ipv6",
                "add",
                "route",
                "prefix=8000::/1",
                "interface=25",
                "metric=1",
                "store=active",
            ]
        );
        // A nexthop would make this a gateway route instead of the on-link
        // equivalent of `via ::`; `::1/128` is never in this list.
        assert!(!flat.iter().any(|a| a.starts_with("nexthop")));
    }
}

#[cfg(test)]
mod captured_tests {
    use super::{parse_captured, Captured};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_ipv4_port_pair() {
        let mut pkt = vec![0u8; 20 + 20];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 2, 3, 4]);
        pkt[20..22].copy_from_slice(&51000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[20 + 13] = 0x02; // SYN, no ACK: the entry gate reads exactly this byte
        assert_eq!(
            parse_captured(&pkt),
            Some(Captured {
                src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                dst: IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                proto: 6,
                sport: 51000,
                dport: 443,
                ext: false,
                flags: 0x02,
            })
        );
    }

    #[test]
    fn parses_ipv6_port_pair() {
        let mut pkt = vec![0u8; 40 + 20];
        pkt[0] = 0x60;
        pkt[6] = 6;
        pkt[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0x53, 0, 0, 0, 0, 0, 7).octets());
        pkt[24..40]
            .copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
        pkt[40..42].copy_from_slice(&51001u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&80u16.to_be_bytes());
        pkt[40 + 13] = 0x12; // SYN+ACK: the entry gate reads the same byte on v6
        let c = parse_captured(&pkt).expect("v6 tcp frame parses");
        assert_eq!(c.dst.to_string(), "2606:4700:4700::1111");
        assert_eq!((c.proto, c.sport, c.dport), (6, 51001, 80));
        assert_eq!(c.flags, 0x12, "the gate must see v6 flags too");
        assert!(!c.ext, "a plain v6 frame has no extension header");
    }

    #[test]
    fn walks_ipv6_hop_by_hop_header() {
        // A hop-by-hop header must not push the ports out of reach: v6 senders
        // that set it would otherwise lose their client-source mapping.
        let mut pkt = vec![0u8; 48 + 20];
        pkt[0] = 0x60;
        pkt[6] = 0; // hop-by-hop
        pkt[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        pkt[40] = 17; // next: UDP
        pkt[41] = 0; // 8 octets
        pkt[48..50].copy_from_slice(&5353u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&53u16.to_be_bytes());
        let c = parse_captured(&pkt).expect("hop-by-hop is parsed for the trace");
        assert_eq!((c.proto, c.sport, c.dport), (17, 5353, 53));
        // netstack only reads the base Next Header, so this packet is dropped
        // there: the reader must not attribute a captured flow to it.
        assert!(c.ext);
    }

    #[test]
    fn locates_endpoints_when_an_ext_chain_cannot_be_parsed() {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[6] = 44; // fragment header
        pkt[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        pkt[43] = 8; // non-zero fragment offset: no transport header to read
        assert_eq!(parse_captured(&pkt), None);
        let (src, dst) = super::v6_ext_endpoints(&pkt).expect("endpoints are still readable");
        assert_eq!(src.to_string(), "::1");
        assert_eq!(dst.to_string(), "2001:db8::1");
        // A plain TCP frame has no extension header to report.
        let mut plain = vec![0u8; 60];
        plain[0] = 0x60;
        plain[6] = 6;
        assert_eq!(super::v6_ext_endpoints(&plain), None);
    }

    #[test]
    fn flow_key_is_unambiguous_for_both_families() {
        // The raw-packet map and the accepted stream must build the same key;
        // without brackets a v6 address is indistinguishable from addr:port.
        assert_eq!(
            super::flow_key(
                IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
                443,
                51000
            ),
            "[2606:4700:4700::1111]:443|51000"
        );
        assert_eq!(
            super::flow_key(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 80, 1),
            "[1.2.3.4]:80|1"
        );
    }

    #[test]
    fn ignores_truncated_and_other_families() {
        assert_eq!(parse_captured(&[]), None);
        assert_eq!(parse_captured(&[0x60, 0, 0]), None);
        assert_eq!(parse_captured(&[0x45, 0, 0, 20]), None);
        // IPv6 with an ESP payload: there are no ports to read.
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[6] = 50;
        assert_eq!(parse_captured(&pkt), None);
    }
}

/// Reads the first chunk of a client stream (bounded, short) and records the
/// SNI if it turns out to be a TLS ClientHello. Returns the bytes so the caller
/// can replay them into the tunnel; an empty vector for server-first protocols.
async fn peek_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    target: std::net::SocketAddr,
) -> Vec<u8> {
    let mut head = vec![0u8; 4096];
    let n = tokio::time::timeout(
        std::time::Duration::from_millis(60),
        tokio::io::AsyncReadExt::read(stream, &mut head),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or(0);
    head.truncate(n);
    if let Some(sni) = sni_of(&head) {
        crate::note_name(&target.ip().to_string(), &sni);
    }
    head
}

/// A stream with a few already-read bytes in front of it. The SNI peek consumes
/// the beginning of the client's first packet, and the tunnel must still send
/// those bytes on.
struct Prefixed<S> {
    pre: Vec<u8>,
    off: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(pre: Vec<u8>, inner: S) -> Self {
        Self { pre, off: 0, inner }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.off < self.pre.len() {
            let left = self.pre.len() - self.off;
            let n = left.min(buf.remaining());
            let start = self.off;
            buf.put_slice(&self.pre[start..start + n]);
            self.off += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Host header of a plain-HTTP request. Without this, domain rules could only
/// ever match TLS flows: port 80 has no SNI to read.
fn http_host_of(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(&buf[..buf.len().min(2048)]).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    if ![
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ",
    ]
    .iter()
    .any(|m| first.starts_with(m))
    {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host = v.trim();
                let host = host.split(':').next().unwrap_or(host);
                return Some(host.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Classifies one completed smart-managed flow for the passive failure counter.
///
/// `from_client`/`to_client` are the relay's own counters: `from_client` is
/// client→upstream (the request side) and `to_client` is upstream→client (the
/// response side). A zero-response flow is therefore `to_client == 0` with a
/// request byte present. A policy `Reject` never reaches this helper; the only
/// `Rejected` observation is the tunnel dial failure branch.
fn passive_outcome(rejected: bool, from_client: u64, to_client: u64) -> crate::smart::Outcome {
    if rejected {
        crate::smart::Outcome::Rejected
    } else if to_client == 0 && from_client > 0 {
        crate::smart::Outcome::ZeroByte
    } else {
        crate::smart::Outcome::Closed
    }
}

/// Delivers one finished flow at a flow end. `domain` is the configured entry
/// (not the learned ClientHello name); `None` means the flow was not smart
/// managed and nothing is recorded.
///
/// The route the flow took is not part of the observation: the counter asks only
/// whether the flow failed, and a rejected or zero-response tunnel dial is a real
/// failure of the route the client used. Latency never enters here — the
/// watchdog judges that against an absolute line.
///
/// Timers: `dial_ms` is the relay's existing per-dial `Instant`; `total_ms` is
/// the task's `t_flow` clock (accept → end). No existing timer records the
/// latter, and `flows::FlowStat::ttfb_ms` is unset on every path.
fn note_passive(
    domain: Option<&str>,
    now_ms: u64,
    dial_ms: u32,
    total_ms: u32,
    from_client: u64,
    to_client: u64,
    rejected: bool,
) {
    let Some(domain) = domain else {
        return;
    };
    crate::smart::observe(
        domain,
        now_ms,
        crate::smart::Observation {
            dial_ms,
            total_ms,
            bytes_in: to_client,
            bytes_out: from_client,
            outcome: passive_outcome(rejected, from_client, to_client),
        },
    );
}

fn elapsed_ms(start: std::time::Instant) -> u32 {
    start.elapsed().as_millis().min(u32::MAX as u128) as u32
}

/// A smart hit is authoritative: the two gates never run, so no gate stage is
/// counted and `visited` is empty by construction. A direct-state hit is
/// answered outright; a tunnel-state hit evaluates `eval_decide` — stage 3 and
/// nothing else. The trace carries `smart` so `Runtime::record` can put the flow
/// in its own bucket, out of `unmatched` and out of every stage/entry counter. A
/// miss evaluates the full pipeline exactly once, as before.
fn route_flow(
    hit: Option<crate::smart::Hit>,
    eval: impl FnOnce() -> sv_rules::pipeline::Trace,
    eval_decide: impl FnOnce() -> sv_rules::pipeline::Trace,
) -> sv_rules::pipeline::Trace {
    let hit = match hit {
        Some(hit) => hit,
        None => return eval(),
    };
    if hit.target == crate::smart::Target::Direct {
        let decision = sv_rules::pipeline::Decision::Direct;
        return sv_rules::pipeline::Trace {
            steps: vec![hit.step],
            decision: decision.clone(),
            visited: Vec::new(),
            smart: Some(sv_rules::pipeline::SmartRoute {
                entry: hit.entry,
                decision,
            }),
        };
    }
    let mut trace = eval_decide();
    let decision = trace.decision.clone();
    trace.steps.insert(0, hit.step);
    trace.smart = Some(sv_rules::pipeline::SmartRoute {
        entry: hit.entry,
        decision,
    });
    trace
}

/// The node list a flow is decided and dialled against: the live subscription
/// when one is installed, otherwise the list captured at relay start (an entry
/// that parsed its own subscription may not have installed one). The decision
/// and the dial have to read the same list, or a refresh can leave the flow
/// choosing a group the list it was judged on cannot serve.
fn dial_nodes<'a>(captured: &'a [sv_model::Node]) -> std::borrow::Cow<'a, [sv_model::Node]> {
    let fresh = crate::live_nodes();
    if fresh.is_empty() {
        std::borrow::Cow::Borrowed(captured)
    } else {
        std::borrow::Cow::Owned(fresh)
    }
}

/// The route asked for a tunnel and nothing could be dialled, so the flow goes
/// out directly. The trace has to say the same thing: the note explains the
/// surprise to whoever reads the panel, and the rewritten decision is what
/// `Runtime::record` counts, so a flow that never opened a tunnel is not
/// booked as one.
fn degrade_to_direct(trace: &mut sv_rules::pipeline::Trace) {
    trace
        .steps
        .push("选定的组没有可拨节点 → 直连".to_string());
    trace.decision = sv_rules::pipeline::Decision::Direct;
    if let Some(smart) = trace.smart.as_mut() {
        smart.decision = sv_rules::pipeline::Decision::Direct;
    }
}

/// Whether a smart row selected the destination's address family. A v4-only
/// row must not silently send an IPv6 direct flow past that choice.
fn smart_family_selected(entry: &sv_smart::Domain, target: std::net::SocketAddr) -> bool {
    let exits = entry.exit_set();
    if target.is_ipv4() {
        exits.family_enabled(sv_smart::Family::V4)
    } else {
        exits.family_enabled(sv_smart::Family::V6)
    }
}

/// Turns a decision into what the relay does with the flow. A proxy stays a
/// proxy only while the group has a non-empty dial order in the list it is
/// given: the list has to be non-empty, the group has to exist, and at least
/// one of its nodes has to be unparked. That is a precondition, not a promise
/// — a dialled node can still fail, and the flow then walks the rest of the
/// order. An empty order sends the flow out directly: an empty tunnel is a
/// dead flow, not a safer route. Both the smart path and the normal pipeline
/// go through here, so a stage-3 proxy degrades the same way whichever asked
/// for it.
pub(crate) fn resolve_action(
    decision: &sv_rules::pipeline::Decision,
    nodes: &[sv_model::Node],
    groups: &[crate::groups::Cfg],
) -> sv_rules::Action {
    match decision {
        sv_rules::pipeline::Decision::Direct => sv_rules::Action::Direct,
        sv_rules::pipeline::Decision::Block => sv_rules::Action::Reject,
        sv_rules::pipeline::Decision::Tunnel(group) => {
            let index = *group as usize;
            let usable = !nodes.is_empty()
                && groups.get(index).is_some_and(|_| {
                    !crate::select::flow_order_from(index, nodes).is_empty()
                });
            if usable {
                sv_rules::Action::Proxy(*group)
            } else {
                sv_rules::Action::Direct
            }
        }
    }
}

/// Extracts the SNI host name from a TLS ClientHello, or nothing for plain
/// HTTP / non-TLS traffic. Bounded and allocation-light: only offsets are
/// walked, and the name is copied once.
fn sni_of(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 + 4 + 2 + 32 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let mut i = 5; // record header
    if buf.get(i)? != &0x01 {
        return None; // not a ClientHello
    }
    i += 4; // handshake header
    i += 2 + 32; // version + random
    let sid = *buf.get(i)? as usize;
    i += 1 + sid;
    let cs = u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]) as usize;
    i += 2 + cs;
    let comp = *buf.get(i)? as usize;
    i += 1 + comp;
    let ext_len = u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]) as usize;
    i += 2;
    let end = (i + ext_len).min(buf.len());
    while i + 4 <= end {
        let kind = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        let body = i + 4;
        if body + len > buf.len() {
            return None;
        }
        if kind == 0x0000 {
            let mut j = body + 2; // list length
            let name_type = *buf.get(j)?;
            j += 1;
            let name_len = u16::from_be_bytes([*buf.get(j)?, *buf.get(j + 1)?]) as usize;
            j += 2;
            if name_type == 0 && j + name_len <= buf.len() {
                return std::str::from_utf8(&buf[j..j + name_len])
                    .ok()
                    .map(|s| s.to_string());
            }
            return None;
        }
        i = body + len;
    }
    None
}

#[cfg(test)]
mod sni_tests {
    use super::sni_of;

    fn hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        // server_name_list: type(1) + len(2) + name, preceded by list length(2)
        let mut list = Vec::new();
        list.push(0x00);
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name);
        let mut ext_body = Vec::new();
        ext_body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext_body.extend_from_slice(&list);

        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x00]); // server_name
        ext.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&ext_body);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01, 0, 0, 0];
        let l = body.len();
        hs[1] = (l >> 16) as u8;
        hs[2] = (l >> 8) as u8;
        hs[3] = l as u8;
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01, 0, 0];
        let rl = hs.len();
        rec[3] = (rl >> 8) as u8;
        rec[4] = rl as u8;
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn reads_the_host_name() {
        assert_eq!(sni_of(&hello("www.qq.com")).as_deref(), Some("www.qq.com"));
    }

    #[test]
    fn ignores_plain_http() {
        assert_eq!(sni_of(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), None);
        assert_eq!(sni_of(&[0x16, 0x03, 0x01]), None);
    }
}

/// Direct dial budget: 4 s by default. `SMARTVPN_DIRECT_DIAL_MS` overrides it,
/// with a 500 ms floor so a mistyped value cannot make every direct flow fail.
fn direct_dial_budget() -> std::time::Duration {
    let ms = std::env::var("SMARTVPN_DIRECT_DIAL_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(4000);
    std::time::Duration::from_millis(ms.max(500))
}

/// The RTT budget the direct flow's watchdog judges against: the row's own
/// latency line, floored at the absolute line an IP-only flow gets. There is no
/// learned budget — the watchdog's number and the probe's `Slow` threshold are
/// the same configured number, so a flow is never suspect by day and acceptable
/// by night. The threshold only decides when a flow is *suspect*: the recovery
/// decision is the coordinator's, not the relay's.
fn direct_threshold(domain: Option<&str>) -> u32 {
    match domain {
        Some(name) => crate::smart::slow_ms_for(name)
            .max(u64::from(crate::watchdog::IP_ONLY_RTT_MS)) as u32,
        None => crate::watchdog::IP_ONLY_RTT_MS,
    }
}

/// The flow identity of a node tunnel. It names the endpoint the flow actually
/// dialled — the node's name, its config fingerprint and the peer address of the
/// TCP leg — because that is the smallest thing a reset may disturb: a second
/// connection to another node, or to another IP of the same node, is untouched.
/// The group the policy picked is not an identity; it is a list that changes on
/// every refresh. `profile` comes from the routing snapshot the decision was made
/// on and `route` from the model's row for the flow's own name, so a smart-scope
/// reset still cannot reach across a profile switch or a pin refresh. `id` stays
/// 0: `register_flow` assigns it.
fn node_meta(
    name: &str,
    endpoint_fp: u64,
    peer: std::net::SocketAddr,
    target: std::net::SocketAddr,
    row: Option<&sv_smart::Domain>,
    group: Option<u32>,
    profile: &str,
) -> crate::watchdog::FlowMeta {
    // §13: everything that identifies *which request* this flow answers comes
    // from the row this decision matched — the name, method, request, port, tls
    // and the row's current `selection_rev` — and everything that identifies the
    // dial comes from the decision: group, node, fingerprint. The scope fields
    // below are then derived **from** that identity, so a flow can never carry a
    // scope that describes one request and an identity that describes another.
    let identity = match row {
        Some(row) => crate::watchdog::ProbeIdentity::for_row(row, profile, Some(name.to_string()), group, endpoint_fp),
        None => crate::watchdog::ProbeIdentity::unmanaged(
            profile,
            target,
            Some(name.to_string()),
            endpoint_fp,
        ),
    };
    crate::watchdog::FlowMeta {
        id: 0,
        key: target.to_string(),
        domain: (!identity.domain.is_empty()).then(|| identity.domain.clone()),
        state: row.map(|row| row.state),
        profile: profile.to_string(),
        route: identity.route,
        node: Some(name.to_string()),
        endpoint_fp,
        peer: Some(peer),
        target,
        via: "node",
        identity,
    }
}

/// Whether a node flow's ending is evidence about the **endpoint**. Only a copy
/// that finished cleanly and moved nothing is: the node answered the tunnel and
/// then went silent. A copy error is not evidence — a client that resets before
/// sending a byte surfaces as the same broken pipe — and a watchdog stop is not
/// either, because turning a stall into a node verdict is the coordinator's job
/// and it confirms with a probe first. The byte counts are the live counters,
/// not the copy's tuple: a stop has no tuple of its own.
fn node_blames_endpoint(
    outcome: &crate::watchdog::CopyOutcome,
    from_client: u64,
    to_client: u64,
) -> bool {
    from_client == 0
        && to_client == 0
        && matches!(outcome, crate::watchdog::CopyOutcome::Done(Ok(_)))
}

/// What a finished guarded copy writes into the flow record: `state`, `outcome`
/// and `reset_reason`, decided once for both legs so the node record and the
/// direct record cannot drift apart.
///
/// `state` says what the flow is doing now — `stopped` when the reset path
/// closed it, `closed` when the transfer ended on its own — and `outcome` says
/// how it ended: `ok` only when bytes actually moved, `closed` for a zero-byte
/// end or a broken copy, `stopped` for a reset. `reset_reason` is the trigger
/// the watchdog blamed *this* flow for, or `None` when nothing ever did. The
/// panel renders these three as they arrive; it infers nothing from the OS
/// table. The byte counts are the live counters, not the copy's tuple: a stop
/// has no tuple of its own, and a partial write can make the two disagree.
fn flow_verdict(
    outcome: &crate::watchdog::CopyOutcome,
    from_client: u64,
    to_client: u64,
) -> (&'static str, &'static str, Option<&'static str>) {
    match outcome {
        crate::watchdog::CopyOutcome::Stopped(t) => ("stopped", "stopped", Some(t.label())),
        crate::watchdog::CopyOutcome::Done(Ok(_)) if from_client > 0 || to_client > 0 => {
            ("closed", "ok", None)
        }
        crate::watchdog::CopyOutcome::Done(_) => ("closed", "closed", None),
    }
}

#[cfg(test)]
mod direct_threshold_tests {
    use std::sync::Arc;
    use sv_smart::{Domain, Smart, Thresholds};

    /// The watchdog's line and the probe's `Slow` line are one configured number:
    /// the row's `slow_ms`, floored at the absolute line an IP-only flow gets.
    /// A row that allows 900 ms must not have its direct flows declared suspect at
    /// 300 ms, and a row with a tiny line still gets the floor. Nothing is learned.
    #[test]
    fn a_smart_row_sets_the_budget_and_the_floor_holds() {
        // The routing snapshot is process-wide and the probe's prompt set is
        // consulted through it: serialize with both families, `PROMPT_TEST_LOCK`
        // first, the same order `policy_watch_tests` takes them in.
        let _probe = crate::probe::PROMPT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _guard = crate::smart::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let install = |name: &str, slow_ms: u32| {
            let mut model = Smart::default();
            let mut entry = Domain::new(name);
            entry.thresholds = Thresholds { slow_ms };
            model.domains.push(entry);
            crate::install_routing(crate::RoutingUpdate::Smart {
                profile: "A",
                smart: Arc::new(model),
            });
        };

        assert_eq!(
            super::direct_threshold(None),
            300,
            "an IP-only flow gets the flat line"
        );

        install("wide.example.com", 900);
        assert_eq!(
            super::direct_threshold(Some("wide.example.com")),
            900,
            "the row's own line is the budget"
        );

        install("tight.example.com", 100);
        assert_eq!(
            super::direct_threshold(Some("tight.example.com")),
            300,
            "a line below the IP-only floor still gets the floor"
        );

        assert_eq!(
            super::direct_threshold(Some("absent.example.com")),
            Thresholds::default().slow_ms as u32,
            "a name the snapshot does not list falls back to the model default"
        );

        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::new(Smart::default()),
        });
    }
}

#[cfg(test)]
mod node_blames_endpoint_tests {
    use super::node_blames_endpoint;
    use crate::watchdog::{CopyOutcome, Trigger};

    /// The rule that regressed: any zero-byte ending blamed the node, so a
    /// client that reset before sending a byte — the same broken pipe the copy
    /// reports — parked a healthy node. Only a copy that finished cleanly and
    /// moved nothing is the endpoint's failure.
    #[test]
    fn only_a_clean_zero_byte_copy_blames_the_node() {
        assert!(node_blames_endpoint(&CopyOutcome::Done(Ok((0, 0))), 0, 0));
    }

    #[test]
    fn a_copy_error_is_not_the_endpoints_fault() {
        let reset = CopyOutcome::Done(Err(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )));
        assert!(!node_blames_endpoint(&reset, 0, 0));
    }

    #[test]
    fn a_watchdog_stop_is_not_the_endpoints_fault_either() {
        // The coordinator confirms with a probe before anything is parked.
        assert!(!node_blames_endpoint(
            &CopyOutcome::Stopped(Trigger::ResetRequested),
            0,
            0
        ));
    }

    #[test]
    fn a_flow_that_carried_bytes_is_never_blamed() {
        // The bytes are the live counters, not the copy's tuple: a stop has no
        // tuple, and the two can disagree by a partial write.
        assert!(!node_blames_endpoint(&CopyOutcome::Done(Ok((0, 0))), 9, 0));
        assert!(!node_blames_endpoint(&CopyOutcome::Done(Ok((0, 0))), 0, 9));
    }
}

#[cfg(test)]
mod flow_verdict_tests {
    use super::flow_verdict;
    use crate::watchdog::{CopyOutcome, Trigger};

    /// `state` and `outcome` used to be spelled out twice, once per leg, and a
    /// finished flow wrote `state: "ok"` whatever the bytes said. The panel read
    /// `state` first, so a flow that carried nothing and a flow that carried a
    /// megabyte rendered identically. One decision, one place, both legs.
    #[test]
    fn a_flow_that_carried_bytes_ends_ok() {
        assert_eq!(flow_verdict(&CopyOutcome::Done(Ok((9, 0))), 9, 0), ("closed", "ok", None));
        assert_eq!(flow_verdict(&CopyOutcome::Done(Ok((0, 0))), 0, 4096), ("closed", "ok", None));
    }

    #[test]
    fn a_zero_byte_flow_closes_rather_than_succeeding() {
        assert_eq!(
            flow_verdict(&CopyOutcome::Done(Ok((0, 0))), 0, 0),
            ("closed", "closed", None),
            "the socket opened and nothing moved: that is an ending, not a success",
        );
    }

    #[test]
    fn a_copy_error_closes_the_flow_without_a_watchdog_reason() {
        let broken = CopyOutcome::Done(Err(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )));
        assert_eq!(
            flow_verdict(&broken, 1200, 400),
            ("closed", "closed", None),
            "a broken pipe is an ending the watchdog never judged",
        );
    }

    #[test]
    fn a_stopped_flow_carries_the_trigger_that_blamed_it() {
        assert_eq!(
            flow_verdict(&CopyOutcome::Stopped(Trigger::InFlightStall), 0, 0),
            ("stopped", "stopped", Some("in-flight-stall")),
            "the panel's 已重置 chip reads the reason from the engine, not from a guess",
        );
    }
}

#[cfg(test)]
mod node_meta_tests {
    /// A node flow is keyed by the endpoint it actually dialled, never by the
    /// group it was routed through: a reset scope that names the group would
    /// disturb every node in it, and the panel would show a name nobody dialed.
    #[test]
    fn a_node_flow_records_the_actual_endpoint_not_the_group() {
        let mut row = sv_smart::Domain::new("example.com");
        row.state = sv_smart::State::Tunnel;
        row.selection_rev = 5;
        let route = crate::smart::route_id_for(&row);
        let meta = super::node_meta(
            "hk-1",
            42,
            "2.2.2.2:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            Some(&row),
            Some(7),
            "A",
        );
        assert_eq!(meta.node.as_deref(), Some("hk-1"));
        assert_eq!(meta.endpoint_fp, 42);
        assert_eq!(meta.peer, Some("2.2.2.2:443".parse().unwrap()));
        assert_eq!(meta.profile, "A");
        assert_eq!(meta.route, Some(route), "the route the flow was dialling");
        // The rest of the identity the reset scope matches on: the flow's own
        // target (not the node), the name it was routed by, the smart state it
        // sat in, and the `node` route it took.
        assert_eq!(meta.target, "1.1.1.1:443".parse().unwrap());
        assert_eq!(meta.domain.as_deref(), Some("example.com"));
        assert_eq!(meta.state, Some(sv_smart::State::Tunnel));
        assert_eq!(meta.via, "node");
        assert_eq!(meta.key, "1.1.1.1:443");
        // `register_flow` owns the id; a caller must never invent one.
        assert_eq!(meta.id, 0);
        // §13: the same snapshot also stamps the identity every intent carries.
        // The five user-owned fields come from the row, the three dial fields from
        // this decision, and the scope fields above are derived from the identity,
        // so the two halves cannot describe different requests.
        let identity = &meta.identity;
        assert_eq!(identity.profile, "A");
        assert_eq!(identity.domain, "example.com");
        assert_eq!(identity.selection_rev, 5, "the rev this flow was dialled under");
        assert_eq!(identity.node.as_deref(), Some("hk-1"));
        assert_eq!(identity.group, Some(7), "the group this decision routed through");
        assert_eq!(identity.endpoint_fp, 42);
        assert_eq!(identity.route, Some(route));
        assert_eq!(
            identity.target, "example.com",
            "the name the row's probe resolves and sends SNI for, not the dial target"
        );
    }

    /// The no-row branch: a flow dialled through a node the snapshot has no
    /// smart row for still records the dial facts — the node name and the
    /// endpoint fingerprint — but carries no domain, no route and no state for
    /// a reset scope to match against.
    #[test]
    fn a_flow_with_no_row_records_the_dial_facts_and_no_scope() {
        let meta = super::node_meta(
            "hk-1",
            42,
            "2.2.2.2:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            None,
            Some(7),
            "A",
        );
        assert_eq!(meta.node.as_deref(), Some("hk-1"));
        assert_eq!(meta.endpoint_fp, 42);
        assert_eq!(meta.peer, Some("2.2.2.2:443".parse().unwrap()));
        assert_eq!(meta.domain, None, "no row means no domain scope");
        assert_eq!(meta.route, None, "no row means no route scope");
        assert_eq!(meta.state, None, "no row means no smart state");
        // The unmanaged identity: profile and dial facts only — no request name,
        // no rev, and `unmanaged` itself drops the group.
        let identity = &meta.identity;
        assert_eq!(identity.profile, "A");
        assert_eq!(identity.domain, "", "an unmanaged identity carries no request name");
        assert_eq!(identity.node.as_deref(), Some("hk-1"));
        assert_eq!(identity.route, None);
        assert_eq!(identity.group, None);
        assert_eq!(identity.endpoint_fp, 42);
        assert_eq!(identity.selection_rev, 0);
        assert_eq!(
            identity.target, "1.1.1.1",
            "with no row the identity carries the client's own target"
        );
        assert_eq!(identity.port, 443);
    }
}

/// One bounded direct dial. Pinned to `if_index` when non-zero (the ordinary
/// case while the takeover is up), plain otherwise. Both branches are bounded
/// so a dead edge cannot hold the client for the OS SYN timeout.
async fn dial_direct(
    if_index: u32,
    addr: std::net::SocketAddr,
    budget: std::time::Duration,
) -> std::io::Result<tokio::net::TcpStream> {
    if if_index > 0 {
        // The helper bounds the socket itself; the outer timeout also bounds a
        // delayed blocking-pool slot so the client is never held past budget.
        match tokio::time::timeout(
            budget + std::time::Duration::from_millis(500),
            tokio::task::spawn_blocking(move || connect_via_if(if_index, addr, budget)),
        )
        .await
        {
            Ok(Ok(Ok(stream))) => {
                let _ = stream.set_nonblocking(true);
                tokio::net::TcpStream::from_std(stream)
            }
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(e)) => Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("dial task failed: {e}"),
            )),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "connect to {addr} timed out after {} ms",
                    budget.as_millis()
                ),
            )),
        }
    } else {
        match tokio::time::timeout(budget, tokio::net::TcpStream::connect(addr)).await {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "connect to {addr} timed out after {} ms",
                    budget.as_millis()
                ),
            )),
        }
    }
}

/// Connects a TCP socket pinned to one interface. Without this, a direct dial
/// made while the half-default routes are installed loops back into our own
/// adapter: the OS sees 0.0.0.0/1 — or `::/1` plus `8000::/1` once IPv6 is
/// captured — pointing at the TUN and obeys. A v6 dial that is not pinned is
/// the worse case: it lands in our own netstack, which evaluates the same
/// policy and dials again.
///
/// `connect()` is made non-blocking and bounded by `timeout`: a dead edge must
/// not hold the client for the OS SYN timeout (~21 s on Windows).
pub(crate) fn connect_via_if(
    if_index: u32,
    addr: std::net::SocketAddr,
    timeout: std::time::Duration,
) -> std::io::Result<std::net::TcpStream> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, connect, getsockopt, ioctlsocket, select, setsockopt, WSAGetLastError,
        WSASocketW, AF_INET, AF_INET6, FD_SET, FIONBIO, IN6_ADDR, IPPROTO_IPV6, IPPROTO_TCP,
        SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ERROR, SOCK_STREAM, SOL_SOCKET, SO_ERROR,
        TIMEVAL, WSAEWOULDBLOCK, WSA_FLAG_OVERLAPPED,
    };
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;
    unsafe {
        let s = WSASocketW(
            if addr.is_ipv4() {
                AF_INET as i32
            } else {
                AF_INET6 as i32
            },
            SOCK_STREAM as i32,
            IPPROTO_TCP as i32,
            std::ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED,
        );
        if s == usize::MAX {
            return Err(std::io::Error::from_raw_os_error(WSAGetLastError()));
        }
        // Windows documents the two options with different byte orders: v4
        // wants the index in network order, v6 in host order.
        let pinned = match addr {
            std::net::SocketAddr::V4(_) => {
                let idx = if_index.to_be();
                setsockopt(
                    s,
                    0, // IPPROTO_IP
                    IP_UNICAST_IF,
                    &idx as *const u32 as *const u8,
                    4,
                )
            }
            std::net::SocketAddr::V6(_) => setsockopt(
                s,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                &if_index as *const u32 as *const u8,
                4,
            ),
        };
        if pinned != 0 {
            let err = std::io::Error::from_raw_os_error(WSAGetLastError());
            closesocket(s);
            return Err(err);
        }
        let mut nonblocking: u32 = 1;
        if ioctlsocket(s, FIONBIO, &mut nonblocking) == SOCKET_ERROR {
            let err = std::io::Error::from_raw_os_error(WSAGetLastError());
            closesocket(s);
            return Err(err);
        }
        let connected = match addr {
            std::net::SocketAddr::V4(v4) => {
                let mut sa: SOCKADDR_IN = std::mem::zeroed();
                sa.sin_family = AF_INET as u16;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
                connect(
                    s,
                    &sa as *const SOCKADDR_IN as *const SOCKADDR,
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                )
            }
            std::net::SocketAddr::V6(v6) => {
                let mut sa: SOCKADDR_IN6 = std::mem::zeroed();
                sa.sin6_family = AF_INET6;
                sa.sin6_port = v6.port().to_be();
                let mut in6: IN6_ADDR = std::mem::zeroed();
                in6.u.Byte = v6.ip().octets();
                sa.sin6_addr = in6;
                sa.sin6_flowinfo = v6.flowinfo();
                sa.Anonymous.sin6_scope_id = v6.scope_id();
                connect(
                    s,
                    &sa as *const SOCKADDR_IN6 as *const SOCKADDR,
                    std::mem::size_of::<SOCKADDR_IN6>() as i32,
                )
            }
        };
        if connected == 0 {
            // `dial_out` callers expect the blocking stream a plain
            // `connect_timeout` returns; the direct branch flips it back to
            // non-blocking before handing it to tokio.
            let mut blocking: u32 = 0;
            if ioctlsocket(s, FIONBIO, &mut blocking) == SOCKET_ERROR {
                let err = std::io::Error::from_raw_os_error(WSAGetLastError());
                closesocket(s);
                return Err(err);
            }
            return Ok(std::net::TcpStream::from_raw_socket(s as u64));
        }
        let err = std::io::Error::from_raw_os_error(WSAGetLastError());
        if err.raw_os_error() != Some(WSAEWOULDBLOCK) {
            closesocket(s);
            return Err(err);
        }
        let start = std::time::Instant::now();
        loop {
            let left = match timeout.checked_sub(start.elapsed()) {
                Some(left) if !left.is_zero() => left,
                _ => {
                    closesocket(s);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "connect to {addr} timed out after {} ms",
                            timeout.as_millis()
                        ),
                    ));
                }
            };
            // A non-blocking connect completes in the writable set; a failure
            // (refused, unreachable) shows up in the exception set. Either way
            // SO_ERROR carries the verdict.
            let mut write: FD_SET = std::mem::zeroed();
            write.fd_count = 1;
            write.fd_array[0] = s;
            let mut except: FD_SET = std::mem::zeroed();
            except.fd_count = 1;
            except.fd_array[0] = s;
            let tv = TIMEVAL {
                tv_sec: left.as_secs().min(i32::MAX as u64) as i32,
                tv_usec: left.subsec_micros() as i32,
            };
            let ready = select(
                0,
                std::ptr::null_mut::<FD_SET>(),
                &mut write,
                &mut except,
                &tv,
            );
            if ready == 0 {
                closesocket(s);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "connect to {addr} timed out after {} ms",
                        timeout.as_millis()
                    ),
                ));
            }
            if ready == SOCKET_ERROR {
                let err = std::io::Error::from_raw_os_error(WSAGetLastError());
                closesocket(s);
                return Err(err);
            }
            let mut so_error: i32 = 0;
            let mut len = std::mem::size_of::<i32>() as i32;
            if getsockopt(
                s,
                SOL_SOCKET,
                SO_ERROR,
                &mut so_error as *mut i32 as *mut u8,
                &mut len,
            ) == SOCKET_ERROR
            {
                let err = std::io::Error::from_raw_os_error(WSAGetLastError());
                closesocket(s);
                return Err(err);
            }
            if so_error == 0 {
                let mut blocking: u32 = 0;
                if ioctlsocket(s, FIONBIO, &mut blocking) == SOCKET_ERROR {
                    let err = std::io::Error::from_raw_os_error(WSAGetLastError());
                    closesocket(s);
                    return Err(err);
                }
                return Ok(std::net::TcpStream::from_raw_socket(s as u64));
            }
            closesocket(s);
            return Err(std::io::Error::from_raw_os_error(so_error));
        }
    }
}

/// The direct leg on its own: AliDNS over 53 must answer while the
/// half-defaults are installed. A zero-node run has no node to dial, and this is
/// the leg that decides whether capture black-holes the machine, so it gates the
/// routes exactly like the node leg does.
fn direct_canary() -> Result<u32, String> {
    use std::net::TcpStream;
    use std::time::Duration;
    // AliDNS: a domestic address that must keep working while the tunnel is up.
    let direct: std::net::SocketAddr = ([223, 5, 5, 5], 53).into();
    let started = std::time::Instant::now();
    TcpStream::connect_timeout(&direct, Duration::from_secs(3))
        .map_err(|e| format!("direct leg unreachable: {e}"))?;
    Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

/// Two quick reachability probes with the routes already installed: the node
/// (through the exempt host route) and a domestic address (the direct path).
/// Either failing means capture would black-hole traffic, so the caller rolls
/// the routes back instead of leaving the machine offline.
fn canary(node: &sv_model::Node) -> Result<u32, String> {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;
    let node_addr = (node.server.as_str(), node.port)
        .to_socket_addrs()
        .map_err(|e| format!("node address: {e}"))?
        .next()
        .ok_or_else(|| "node address empty".to_string())?;
    let started = std::time::Instant::now();
    TcpStream::connect_timeout(&node_addr, Duration::from_secs(3))
        .map_err(|e| format!("node {node_addr} unreachable: {e}"))?;
    let node_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    direct_canary()?;
    Ok(node_ms)
}

/// IPv4 resolvers configured on this machine, straight from IP Helper (no
/// PowerShell: under SYSTEM in session 0 it can block forever).
#[cfg(windows)]
fn system_dns_v4() -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC};
    let mut size: u32 = 16 * 1024;
    for _ in 0..3 {
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        // ERROR_BUFFER_OVERFLOW: the call wrote the size it needs.
        if rc == 111 {
            continue;
        }
        if rc != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut adapter = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            unsafe {
                let mut dns = (*adapter).FirstDnsServerAddress;
                while !dns.is_null() {
                    let sa = &(*dns).Address;
                    if !sa.lpSockaddr.is_null() && (*sa.lpSockaddr).sa_family == AF_INET as u16 {
                        let v4 = &*(sa.lpSockaddr
                            as *const windows_sys::Win32::Networking::WinSock::SOCKADDR_IN);
                        let oct =
                            u32::from_ne_bytes(v4.sin_addr.S_un.S_addr.to_ne_bytes()).to_ne_bytes();
                        let ip = std::net::Ipv4Addr::from(oct);
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            out.push(ip.to_string());
                        }
                    }
                    dns = (*dns).Next;
                }
                adapter = (*adapter).Next;
            }
        }
        out.sort();
        out.dedup();
        return out;
    }
    Vec::new()
}

#[cfg(not(windows))]
fn system_dns_v4() -> Vec<String> {
    Vec::new()
}

/// True for a v6 address the half-defaults would capture: anything global.
/// Used for local resolvers and for node servers whose own dial would loop
/// back into the TUN. Link-local (`fe80::/10`) is on-link on its own /64,
/// loopback and unspecified are never captured, so those do not block v6
/// capture.
fn is_global_v6_resolver(ip: &std::net::Ipv6Addr) -> bool {
    let top = ip.segments()[0];
    // fe80::/10 link-local and fec0::/10 site-local are scoped to the physical
    // link or are Windows' "no resolver configured" placeholders
    // (fec0:0:0:ffff::1..3) — neither is reachable through the TUN, so neither
    // should block capture.
    let link_local = top & 0xffc0 == 0xfe80;
    let site_local = top & 0xffc0 == 0xfec0;
    !link_local && !site_local && !ip.is_loopback() && !ip.is_unspecified()
}

/// Global IPv6 resolvers configured on this machine, same IP Helper walk as
/// `system_dns_v4`. A global resolver is the one case where capturing v6 would
/// break DNS: its address sits inside ::/1 or 8000::/1, so the queries would
/// enter a TUN that does not forward UDP.
#[cfg(windows)]
fn system_dns_v6() -> Result<Vec<String>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, AF_UNSPEC};
    let mut size: u32 = 16 * 1024;
    for _ in 0..3 {
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        // ERROR_BUFFER_OVERFLOW: the call wrote the size it needs.
        if rc == 111 {
            continue;
        }
        if rc != 0 {
            return Err(format!("GetAdaptersAddresses rc={rc}"));
        }
        let mut out = Vec::new();
        let mut adapter = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            unsafe {
                let mut dns = (*adapter).FirstDnsServerAddress;
                while !dns.is_null() {
                    let sa = &(*dns).Address;
                    if !sa.lpSockaddr.is_null() && (*sa.lpSockaddr).sa_family == AF_INET6 as u16 {
                        let v6 = &*(sa.lpSockaddr
                            as *const windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6);
                        let ip = std::net::Ipv6Addr::from(v6.sin6_addr.u.Byte);
                        if is_global_v6_resolver(&ip) {
                            out.push(ip.to_string());
                        }
                    }
                    dns = (*dns).Next;
                }
                adapter = (*adapter).Next;
            }
        }
        out.sort();
        out.dedup();
        return Ok(out);
    }
    Err("GetAdaptersAddresses buffer overflow".into())
}

#[cfg(not(windows))]
fn system_dns_v6() -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

/// Node servers whose own dial would be captured by the v6 half-defaults.
/// `sv_out::open_tunnel` dials with a plain `TcpStream::connect`, not pinned to
/// the physical NIC, so a node with a global v6 address would send its SYN back
/// into our own TUN — and the canary would then roll back the whole takeover.
/// Until those dials are pinned, v6 capture has to stay off for such nodes.
fn captured_node_dials(nodes: &[sv_model::Node]) -> Vec<String> {
    let mut out = Vec::new();
    for n in nodes.iter().take(128) {
        let captured = if let Ok(ip) = n.server.parse::<std::net::Ipv6Addr>() {
            is_global_v6_resolver(&ip)
        } else if n.server.parse::<std::net::Ipv4Addr>().is_ok() {
            false
        } else {
            // A hostname can resolve to a global AAAA on this machine. The
            // answer may change later, which is why pinning the dial is still
            // the real fix; this catches the common case at takeover time.
            std::net::ToSocketAddrs::to_socket_addrs(&(n.server.as_str(), n.port))
                .map(|addrs| {
                    addrs
                        .take(16)
                        .any(|a| matches!(a.ip(), std::net::IpAddr::V6(ip) if is_global_v6_resolver(&ip)))
                })
                .unwrap_or(false)
        };
        if captured {
            out.push(format!("{}（{}）", n.name, n.server));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The v6 takeover gate. `Some(note)` means "do not capture v6, and show this
/// to the user". Failing to enumerate resolvers is treated as unsafe (fail
/// closed) rather than as "no global resolver".
fn v6_capture_guard(nodes: &[sv_model::Node]) -> Option<String> {
    let dns = match system_dns_v6() {
        Ok(dns) => dns,
        Err(e) => {
            return Some(format!(
                "IPv6 解析器枚举失败（{e}），未接管 IPv6（无法确认 DNS 是否会被捕获）"
            ))
        }
    };
    if !dns.is_empty() {
        return Some(format!(
            "检测到全局 IPv6 DNS {}，未接管 IPv6（UDP 不转发，接管会导致解析中断）",
            dns.join(" ")
        ));
    }
    let dials = captured_node_dials(nodes);
    if !dials.is_empty() {
        return Some(format!(
            "节点 {} 使用全局 IPv6 地址，未接管 IPv6（引擎自身拨号会被 TUN 捕获）",
            dials.join("、")
        ));
    }
    None
}

/// Interface index of the wintun adapter, via its LUID.
fn tun_index(adapter: &wintun::Adapter) -> Option<u32> {
    // wintun already resolved the LUID while opening the adapter.
    adapter.get_adapter_index().ok()
}

/// Best IPv4 route for a destination: (next hop, interface index). Replaces the
/// `Find-NetRoute` PowerShell call.
fn best_route(dst: [u8; 4]) -> Option<(std::net::Ipv4Addr, u32)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};
    unsafe {
        let mut destination: SOCKADDR_INET = std::mem::zeroed();
        destination.Ipv4.sin_family = AF_INET as u16;
        destination.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(dst);
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut src: SOCKADDR_INET = std::mem::zeroed();
        let rc = GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &destination,
            0,
            &mut row,
            &mut src,
        );
        if rc != 0 {
            return None;
        }
        let gw = std::net::Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
        Some((gw, row.InterfaceIndex))
    }
}

#[cfg(test)]
mod route_helper_tests {
    use std::net::Ipv6Addr;

    #[test]
    fn only_global_v6_resolvers_block_capture() {
        // Link-local is on-link on its own /64 and never enters the TUN.
        assert!(!super::is_global_v6_resolver(
            &"fe80::1".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(!super::is_global_v6_resolver(
            &"febf::1".parse::<Ipv6Addr>().unwrap()
        ));
        // Windows hands every adapter without DNS the fec0:0:0:ffff::1..3
        // placeholders; treating one as a real resolver disabled v6 capture
        // everywhere once already.
        assert!(!super::is_global_v6_resolver(
            &"fec0:0:0:ffff::1".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(!super::is_global_v6_resolver(
            &"fec0:0:0:ffff::3".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(!super::is_global_v6_resolver(
            &"feff::1".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(!super::is_global_v6_resolver(&Ipv6Addr::LOCALHOST));
        assert!(!super::is_global_v6_resolver(&Ipv6Addr::UNSPECIFIED));
        // A DHCPv6 resolver and the ULA case both land in ::/1 or 8000::/1.
        assert!(super::is_global_v6_resolver(
            &"2400:3200::1".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(super::is_global_v6_resolver(
            &"fd00:53::53".parse::<Ipv6Addr>().unwrap()
        ));
        assert!(super::is_global_v6_resolver(
            &"2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()
        ));
    }

    #[test]
    fn node_dials_with_global_v6_block_capture() {
        let node = |name: &str, server: &str| {
            sv_model::Node::new(
                1,
                name.into(),
                server.into(),
                443,
                "p".into(),
                "s".into(),
                false,
            )
        };
        // A literal global address would loop the engine's own dial into the
        // TUN, so v6 capture must stay off and name the node.
        let hit = super::captured_node_dials(&[node("v6 node", "2400:3200::2")]);
        assert_eq!(hit.len(), 1);
        assert!(hit[0].contains("v6 node"));
        // Link-local and v4 nodes are not captured.
        assert!(super::captured_node_dials(&[node("ll", "fe80::2")]).is_empty());
        assert!(super::captured_node_dials(&[node("v4", "1.2.3.4")]).is_empty());
        // A ULA is not globally routable but still sits inside 8000::/1, so it
        // is captured just the same.
        assert_eq!(
            super::captured_node_dials(&[node("ula", "fd00::2")]).len(),
            1
        );
    }

    #[test]
    fn direct_dial_budget_defaults_to_four_seconds_with_a_floor() {
        use std::time::Duration;
        let saved = std::env::var_os("SMARTVPN_DIRECT_DIAL_MS");
        std::env::remove_var("SMARTVPN_DIRECT_DIAL_MS");
        assert_eq!(super::direct_dial_budget(), Duration::from_secs(4));
        std::env::set_var("SMARTVPN_DIRECT_DIAL_MS", "1500");
        assert_eq!(super::direct_dial_budget(), Duration::from_millis(1500));
        // A too-small or malformed value must not make every direct flow fail.
        std::env::set_var("SMARTVPN_DIRECT_DIAL_MS", "100");
        assert_eq!(super::direct_dial_budget(), Duration::from_millis(500));
        std::env::set_var("SMARTVPN_DIRECT_DIAL_MS", "nonsense");
        assert_eq!(super::direct_dial_budget(), Duration::from_secs(4));
        match saved {
            Some(v) => std::env::set_var("SMARTVPN_DIRECT_DIAL_MS", v),
            None => std::env::remove_var("SMARTVPN_DIRECT_DIAL_MS"),
        }
    }

    #[test]
    fn best_route_finds_a_default_gateway() {
        // A machine without any route cannot run the relay anyway; this only
        // proves the API path works without spawning PowerShell.
        if let Some((gw, idx)) = super::best_route([1, 1, 1, 1]) {
            assert!(idx > 0, "interface index must be real");
            assert!(!gw.is_unspecified() || idx > 0);
        }
    }
}

#[cfg(test)]
mod canary_tests {
    #[test]
    fn a_dead_node_fails_fast() {
        // Port 1 on loopback never answers; the probe must return, not hang.
        let node = sv_model::Node::new(
            1,
            "dead".into(),
            "127.0.0.1".into(),
            1,
            "x".into(),
            "dead".into(),
            true,
        );
        let started = std::time::Instant::now();
        assert!(super::canary(&node).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}

#[cfg(test)]
mod no_sub_tests {
    use super::{no_subscription, resolve_action, takeover_may_start, DIRECT_ONLY_SUB};
    use crate::groups::Cfg;

    fn node(name: &str) -> sv_model::Node {
        sv_model::Node::new(
            1,
            name.into(),
            "127.0.0.1".into(),
            8443,
            "x".into(),
            name.into(),
            true,
        )
    }

    // Direct-only is something the caller has to ask for by name. An empty or
    // blank sub path is a caller that forgot its argument: `tun-relay` and the
    // smoke tests must keep failing outright, not capture the machine under a
    // run that was told to relay a specific subscription.
    #[test]
    fn only_the_sentinel_is_direct_only() {
        assert!(
            no_subscription(DIRECT_ONLY_SUB),
            "the engine's no-subscription signal"
        );
        assert!(!no_subscription(""), "an empty path is a missing argument");
        assert!(!no_subscription("   "), "so is a blank one");
        assert!(
            !no_subscription("C:\\ProgramData\\SmartVPN\\sub-cache.yaml"),
            "a named profile stays the hard-error path"
        );
        assert!(!no_subscription("https://example.test/sub.yaml"));
    }

    #[test]
    fn a_subscription_less_run_starts_and_a_placeholder_only_one_does_not() {
        assert!(takeover_may_start(true, &[]), "zero nodes is a supported run");
        assert!(
            !takeover_may_start(false, &[]),
            "a profile of only placeholders is still an error"
        );
        assert!(takeover_may_start(false, &[node("real")]));
    }

    /// Guards the routing rule a direct-only run leans on, not the new path
    /// itself: `run_relay`'s wiring needs a real adapter, so what is testable
    /// here is that stage 3 asking for a tunnel with zero dialable nodes sends
    /// the flow out directly instead of opening an empty tunnel.
    #[test]
    fn a_tunnel_decision_with_zero_nodes_goes_direct() {
        let groups = vec![Cfg {
            id: "A".into(),
            members: vec!["node-1".into()],
            ..Default::default()
        }];
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Tunnel(0), &[], &groups),
            sv_rules::Action::Direct,
            "no node can serve the tunnel the route asked for"
        );
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Direct, &[], &groups),
            sv_rules::Action::Direct
        );
    }
}

#[cfg(test)]
mod http_host_tests {
    use super::http_host_of;

    #[test]
    fn reads_the_host_header() {
        let req = b"GET /x HTTP/1.1\r\nHost: example.com:8080\r\nAccept: */*\r\n\r\n";
        assert_eq!(http_host_of(req).as_deref(), Some("example.com"));
    }

    #[test]
    fn ignores_non_http() {
        assert_eq!(http_host_of(&[0x16, 0x03, 0x01, 0x00]), None);
        assert_eq!(http_host_of(b"\x00\x01garbage"), None);
    }
}

#[cfg(test)]
mod passive_tests {
    use super::passive_outcome;
    use crate::smart::Outcome;

    #[test]
    fn a_flow_is_zero_byte_only_when_a_request_got_no_response_byte() {
        assert_eq!(passive_outcome(false, 10, 0), Outcome::ZeroByte);
        assert_eq!(passive_outcome(false, 0, 10), Outcome::Closed);
        assert_eq!(passive_outcome(false, 0, 0), Outcome::Closed);
        assert_eq!(passive_outcome(false, 10, 10), Outcome::Closed);
    }

    #[test]
    fn a_failed_tunnel_dial_is_the_only_rejected_end() {
        assert_eq!(passive_outcome(true, 0, 0), Outcome::Rejected);
        assert_eq!(passive_outcome(true, 10, 10), Outcome::Rejected);
    }

    /// The one question the passive counter asks, decided in one place: latency
    /// never makes a flow a failure, only a broken end does.
    #[test]
    fn a_slow_answer_is_never_a_failure() {
        let flow = |outcome, bytes_in, bytes_out| crate::smart::Observation {
            dial_ms: 900,
            total_ms: 1_000,
            bytes_in,
            bytes_out,
            outcome,
        };
        assert!(flow(Outcome::ZeroByte, 0, 10).failed());
        assert!(flow(Outcome::Rejected, 0, 0).failed());
        assert!(
            flow(Outcome::Closed, 0, 10).failed(),
            "closed with no response byte"
        );
        assert!(!flow(Outcome::Closed, 1, 10).failed());
        assert!(!flow(Outcome::Ok, 0, 0).failed());
    }
}

#[cfg(test)]
mod smart_flow_tests {
    use super::{degrade_to_direct, dial_nodes, resolve_action, route_flow, smart_family_selected};
    use crate::groups::Cfg;
    use sv_smart::{Domain, Smart, State};

    fn model(domain: &str, state: State) -> Smart {
        let mut model = Smart::default();
        let mut entry = Domain::new(domain);
        entry.state = state;
        // `Domain::new` selects both families without the tunnel; these tests
        // need the tunnel selected so a tunnel state really reaches stage 3.
        entry.exits = Some(sv_smart::Exits::new(
            vec![sv_smart::Family::V4, sv_smart::Family::V6],
            true,
        ));
        model.domains.push(entry);
        model
    }

    #[test]
    fn a_v4_only_smart_row_rejects_an_ipv6_target() {
        let mut entry = Domain::new("v4-only.example.com");
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        assert!(!smart_family_selected(
            &entry,
            "[2001:db8::9]:443".parse().unwrap()
        ));
        assert!(smart_family_selected(&entry, "203.0.113.9:443".parse().unwrap()));
    }

    fn groups() -> Vec<Cfg> {
        vec![Cfg {
            id: "A".into(),
            members: vec!["node-1".into()],
            ..Default::default()
        }]
    }

    fn pipeline_trace() -> sv_rules::pipeline::Trace {
        sv_rules::pipeline::Trace {
            steps: vec!["评估".into()],
            decision: sv_rules::pipeline::Decision::Tunnel(0),
            visited: vec![(0, None), (1, None), (2, Some(0))],
            smart: None,
        }
    }

    /// What `Pipeline::eval_decide` answers for a stage-3 hit: the decide list
    /// ran, and nothing is attributed to a stage or an entry.
    fn decide_trace() -> sv_rules::pipeline::Trace {
        sv_rules::pipeline::Trace {
            steps: vec!["阶段三: 命中 默认".into()],
            decision: sv_rules::pipeline::Decision::Tunnel(0),
            visited: Vec::new(),
            smart: None,
        }
    }

    /// A tunnel-state hit runs stage 3 only: the full pipeline (gates first)
    /// must not run, and the trace keeps both the smart line and the
    /// attribution that puts the flow in the smart bucket.
    #[test]
    fn a_stage3_smart_hit_runs_only_the_decide_list() {
        let hit = crate::smart::hit(&model("example.com", State::Tunnel), "example.com")
            .expect("a managed domain matches");
        let trace = route_flow(
            Some(hit),
            || panic!("a stage-3 hit must not run the gates"),
            decide_trace,
        );
        assert_eq!(
            trace.smart,
            Some(sv_rules::pipeline::SmartRoute {
                entry: 0,
                decision: sv_rules::pipeline::Decision::Tunnel(0),
            })
        );
        assert!(trace.visited.is_empty(), "no stage is attributed");
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Tunnel(0));
        assert_eq!(
            trace.steps[0],
            "智能路由: 命中 example.com → 交给阶段三"
        );
        assert_eq!(trace.steps[1], "阶段三: 命中 默认", "the decide list ran");

        // The same trace the relay hands to Runtime::record: it must land in
        // the ring and the smart bucket, with no stage or unmatched hits.
        let rt = sv_rules::runtime::Runtime::default();
        rt.record(&trace, "chrome.exe", "x:443", 1, 0, 0);
        assert_eq!(
            rt.smart(),
            sv_rules::runtime::SmartCounters {
                total: 1,
                direct: 0,
                tunnel: 1
            }
        );
        assert_eq!(rt.stage_counts(), [(0, 0); 3]);
        assert!(rt.entry(0, 0).is_none() && rt.entry(2, 0).is_none());
        assert_eq!(rt.totals().0.hits, 1);
        assert_eq!(rt.totals().1.hits, 0, "not unmatched");
        let rows = rt.traces(10);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].steps[0],
            "智能路由: 命中 example.com → 交给阶段三"
        );
        assert_eq!(rows[0].decision, sv_rules::pipeline::Decision::Tunnel(0));
        assert!(rows[0].refs.is_empty());
        assert!(rows[0].smart.is_some());
    }

    #[test]
    fn a_direct_smart_hit_carries_direct() {
        let hit = crate::smart::hit(&model("example.com", State::ForceV4), "example.com")
            .expect("a managed domain matches");
        let trace = route_flow(
            Some(hit),
            || panic!("a direct hit must not evaluate the pipeline"),
            || panic!("a direct hit must not evaluate stage 3 either"),
        );
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Direct);
        assert_eq!(
            trace.smart,
            Some(sv_rules::pipeline::SmartRoute {
                entry: 0,
                decision: sv_rules::pipeline::Decision::Direct,
            })
        );
        assert_eq!(trace.steps[0], "智能路由: 命中 example.com → 直连 v4");
    }

    /// A stage-3 tunnel with nothing to dial goes out directly, so the trace
    /// `Runtime::record` reads has to follow the action: the flow lands in the
    /// direct bucket, not in the tunnel one, and the panel row says direct too.
    #[test]
    fn a_degraded_tunnel_is_recorded_as_direct() {
        let hit = crate::smart::hit(&model("example.com", State::Tunnel), "example.com")
            .expect("a managed domain matches");
        let mut trace = route_flow(
            Some(hit),
            || panic!("a stage-3 hit must not run the gates"),
            decide_trace,
        );
        assert_eq!(
            resolve_action(&trace.decision, &[], &groups()),
            sv_rules::Action::Direct,
            "no node can serve the tunnel the route asked for"
        );
        degrade_to_direct(&mut trace);
        assert_eq!(trace.decision, sv_rules::pipeline::Decision::Direct);
        assert_eq!(
            trace.smart,
            Some(sv_rules::pipeline::SmartRoute {
                entry: 0,
                decision: sv_rules::pipeline::Decision::Direct,
            })
        );
        assert_eq!(
            trace.steps.last().map(String::as_str),
            Some("选定的组没有可拨节点 → 直连"),
            "the explanation stays"
        );

        let rt = sv_rules::runtime::Runtime::default();
        rt.record(&trace, "chrome.exe", "x:443", 1, 0, 0);
        assert_eq!(
            rt.smart(),
            sv_rules::runtime::SmartCounters {
                total: 1,
                direct: 1,
                tunnel: 0
            }
        );
        assert_eq!(rt.kinds(), [0, 1, 0], "not booked as a tunnel");
        assert_eq!(
            rt.traces(10)[0].decision,
            sv_rules::pipeline::Decision::Direct
        );
    }

    #[test]
    fn a_proxy_with_no_live_nodes_is_direct() {
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Tunnel(0), &[], &groups()),
            sv_rules::Action::Direct
        );
    }

    #[test]
    fn a_proxy_for_a_group_that_does_not_exist_is_direct() {
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(3),
                &[node("resolve-action-no-such-group")],
                &groups(),
            ),
            sv_rules::Action::Direct
        );
    }

    /// The group the caller names has to be the group the selector holds, and
    /// its members have to name a node in the list. An installed
    /// "every node" group would make the assertion pass for a group the caller
    /// never asked for.
    #[test]
    fn a_proxy_with_a_dialable_group_stays_a_proxy() {
        // The dial order is the selector's, so this test owns the process-wide
        // group configuration the same way the selector tests do.
        let _selector = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nodes = vec![node("resolve-action-dialable")];
        let groups = vec![group_holding("resolve-action-dialable")];
        crate::select::install_groups(groups.clone());
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &nodes,
                &groups,
            ),
            sv_rules::Action::Proxy(0)
        );
    }

    /// A non-empty subscription and an existing group are not enough: the
    /// selector's dial order decides. A member list naming nodes this
    /// subscription does not carry leaves nothing to dial, so the flow goes out
    /// directly instead of opening an empty tunnel.
    #[test]
    fn a_proxy_whose_group_has_an_empty_dial_order_is_direct() {
        let _selector = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nodes = vec![node("resolve-action-present")];
        let groups = vec![group_holding("resolve-action-absent")];
        crate::select::install_groups(groups.clone());
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &nodes,
                &groups,
            ),
            sv_rules::Action::Direct
        );
    }

    /// The relay decides on the list the dial path dials, not on the capture it
    /// started with: after a refresh renamed the nodes, the group the startup
    /// list could not serve has to become a real tunnel.
    #[test]
    fn a_refreshed_subscription_serves_a_group_the_captured_list_cannot() {
        let _selector = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let groups = vec![group_holding("resolve-action-refreshed")];
        crate::select::install_groups(groups.clone());
        crate::set_live_nodes(vec![node("resolve-action-refreshed")]);
        let captured = vec![node("resolve-action-stale")];
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &captured,
                &groups,
            ),
            sv_rules::Action::Direct,
            "the startup list cannot serve the group"
        );
        let dialed = dial_nodes(&captured);
        assert_eq!(
            resolve_action(
                &sv_rules::pipeline::Decision::Tunnel(0),
                &dialed,
                &groups,
            ),
            sv_rules::Action::Proxy(0),
            "the live list the dial path uses can"
        );
    }

    /// A group whose only member is `member`, so the index, the id and the
    /// member list all describe the same thing the caller names.
    fn group_holding(member: &str) -> Cfg {
        Cfg {
            id: "A".into(),
            members: vec![member.into()],
            ..Default::default()
        }
    }

    #[test]
    fn direct_and_block_need_no_node_at_all() {
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Direct, &[], &[]),
            sv_rules::Action::Direct
        );
        assert_eq!(
            resolve_action(&sv_rules::pipeline::Decision::Block, &[], &[]),
            sv_rules::Action::Reject
        );
    }

    fn node(name: &str) -> sv_model::Node {
        // A unique endpoint per test: the selector's health table is
        // process-wide, and a shared endpoint could park a node another test
        // needs dialable.
        sv_model::Node::new(
            0,
            name.into(),
            format!("{name}.test.invalid"),
            443,
            "p".into(),
            "s".into(),
            true,
        )
    }

    #[test]
    fn a_snapshot_with_zero_domains_leaves_the_pipeline_path_untouched() {
        let model = Smart::default();
        assert!(crate::smart::hit(&model, "example.com").is_none());
        let mut evaluated = 0;
        let trace = route_flow(
            None,
            || {
                evaluated += 1;
                pipeline_trace()
            },
            || panic!("a miss runs the full pipeline, not stage 3 alone"),
        );
        assert_eq!(
            evaluated, 1,
            "the pipeline still decides when smart is empty"
        );
        assert!(trace.smart.is_none());
        assert_eq!(
            trace.visited,
            vec![(0, None), (1, None), (2, Some(0))],
            "the pipeline's visitation is preserved"
        );
    }
}

/// The relay's startup group install: `tunnel N` decisions resolve a group index
/// through the installed groups, so a missing, empty or broken `nodegroups.json`
/// has to leave the built-in three in place rather than none at all.
#[cfg(test)]
mod startup_group_tests {
    use super::install_startup_groups;
    use crate::groups::Cfg;

    /// The installed group set is process-wide, so this test takes the same
    /// guard the selector's own tests use, and puts the previous set back on the
    /// way out — including when an assertion panics, so a failure here cannot
    /// leave another test routing by the wrong groups.
    struct Restore(Vec<Cfg>);

    impl Drop for Restore {
        fn drop(&mut self) {
            crate::select::install_groups(self.0.clone());
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sv-relay-groups-{tag}-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn installed_ids() -> Vec<String> {
        crate::select::installed_groups()
            .iter()
            .map(|g| g.id.clone())
            .collect()
    }

    #[test]
    fn an_empty_nodegroups_file_still_leaves_the_default_groups() {
        let _serial = crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _restore = Restore(crate::select::installed_groups());
        let dir = temp_dir("defaults");
        let path = dir.join("nodegroups.json");

        // Nothing on disk at all.
        assert_eq!(install_startup_groups(&path), 3, "a missing file seeds three");
        assert_eq!(installed_ids(), vec!["A", "B", "C"], "and they are installed");

        // A real file that loads empty: the shape a cleared panel writes, and the
        // shape a truncated write leaves.
        std::fs::write(&path, r#"{"groups": []}"#).unwrap();
        assert_eq!(install_startup_groups(&path), 3, "an empty group list is not a plan");
        assert_eq!(installed_ids(), vec!["A", "B", "C"]);

        // A file that is not a group file at all.
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(install_startup_groups(&path), 3, "a broken file is not a plan either");
        assert_eq!(installed_ids(), vec!["A", "B", "C"]);

        // The user's own groups still win, and the defaults never overwrite them.
        std::fs::write(&path, r#"{"groups":[{"id":"日常","max_ms":300}]}"#).unwrap();
        assert_eq!(install_startup_groups(&path), 1);
        assert_eq!(installed_ids(), vec!["日常"]);

        std::fs::remove_dir_all(&dir).ok();
    }
}

/// The policy file watcher's authority: it keeps an out-of-band stage edit
/// working, and it refuses an out-of-band `active:` move.
#[cfg(test)]
mod policy_watch_tests {
    use super::{apply_watched_policy, watch_policy_tick};
    use std::sync::Arc;
    use sv_smart::Smart;

    /// Two groups whose decide stages are named after their group, so the live
    /// pipeline says out loud which group's rules were installed.
    fn policy_text(active: &str) -> String {
        format!(
            "active: {active}\nmiss: direct\n\n\
             group: A\n[gate] a\nmode: whitelist\n[gate] a2\nmode: blacklist\n[decide] A分流\nANY:  -> tunnel 0\n\n\
             group: B\n[gate] b\nmode: whitelist\n[gate] b2\nmode: blacklist\n[decide] B分流\nANY:  -> tunnel 1\n"
        )
    }

    /// The bypass: a hand-edit moves `active:` to B while the engine routes A.
    /// The watcher installs nothing — B's rules under A's profile would be a
    /// pair no activation ever decided, with A's probe rows, pins and hosts
    /// records still underneath it. The same tick with the file naming the live
    /// group still installs, so the refusal is the guard and not a watcher that
    /// stopped working.
    #[test]
    fn a_hand_moved_active_line_does_not_move_the_live_pipeline() {
        // The routing snapshot, the failure counters and the prompt set are
        // process-wide: serialize with the tests that publish one.
        let _probe = crate::probe::PROMPT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _smart = crate::smart::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "sv-relay-watch-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.cfg");
        std::fs::write(&path, policy_text("A")).unwrap();

        // Startup: the engine routes A under a pipeline it installed itself.
        let mut startup = sv_rules::policy::Policy::seeded()
            .active_pipeline()
            .cloned()
            .expect("the seeded policy has a group");
        startup.decide.name = "启动".into();
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::new(Smart::default()),
        });
        let epoch = crate::install_routing(crate::RoutingUpdate::Pipeline(Arc::new(startup)));
        assert_eq!(crate::routing::routing_snapshot().profile, "A");

        std::fs::write(&path, policy_text("B")).unwrap();
        assert!(
            apply_watched_policy(&path).is_none(),
            "an active: move to another group installs nothing"
        );
        let live = crate::routing::routing_snapshot();
        assert_eq!(live.epoch, epoch, "no install means no epoch bump");
        assert_eq!(live.profile, "A", "the live profile is not the file's say-so");
        assert_eq!(
            live.pipeline.decide.name, "启动",
            "the live pipeline is the one startup installed"
        );

        // The file naming the live group again: the edit lands, stage names and
        // all, and the profile stays where it was.
        std::fs::write(&path, policy_text("A")).unwrap();
        let installed = apply_watched_policy(&path).expect("A is the live group");
        let live = crate::routing::routing_snapshot();
        assert_eq!(live.epoch, installed, "one install, reported to the caller");
        assert_eq!(live.pipeline.decide.name, "A分流", "the stage edit landed");
        assert_eq!(live.profile, "A", "a pipeline install never moves the profile");

        // Once B really is live — an activation, not an edit — B's file is the
        // right source for its pipeline.
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "B",
            smart: Arc::new(Smart::default()),
        });
        std::fs::write(&path, policy_text("B")).unwrap();
        assert!(apply_watched_policy(&path).is_some(), "B is live now");
        assert_eq!(
            crate::routing::routing_snapshot().pipeline.decide.name,
            "B分流"
        );

        // Leave the process-wide routing without a profile for the other tests.
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(Smart::default()),
        });
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The watcher thread runs its tick inside the config lock, so an activation
    /// cannot interleave between its read of the policy and its install. The
    /// region is re-entrant on the calling thread, so a tick that arrives while
    /// the same thread already holds the lock runs inline instead of parking
    /// itself: the call is made from a worker with a deadline, so a deadlock
    /// fails the test instead of hanging the suite.
    #[test]
    fn the_policy_tick_is_one_config_lock_region() {
        let _probe = crate::probe::PROMPT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _smart = crate::smart::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "sv-relay-tick-lock-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.cfg");
        std::fs::write(&path, policy_text("A")).unwrap();

        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::new(Smart::default()),
        });
        let epoch = crate::routing::routing_snapshot().epoch;

        let worker = {
            let path = path.clone();
            std::thread::spawn(move || {
                sv_model::config_lock::with_config_lock(|| watch_policy_tick(&path))
            })
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(worker.join().ok().flatten());
        });
        let installed = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .ok()
            .flatten();
        let installed = installed.expect("a tick inside a lock region must not deadlock");
        assert!(installed > epoch, "the guarded tick still installs the edit");
        assert_eq!(
            crate::routing::routing_snapshot().pipeline.decide.name,
            "A分流",
            "and it is the file's pipeline that landed"
        );

        crate::install_routing(crate::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(Smart::default()),
        });
        std::fs::remove_dir_all(&dir).ok();
    }
}

