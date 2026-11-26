// Per-flow watchdog: B (no upstream application data after a client request), C
// (in-flight bytes frozen), and sustained RTT above the mode threshold.

use crate::live::LiveBytes;
use crate::tcpinfo::{established, TcpSample};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::windows::io::RawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};

pub const NO_PROGRESS: Duration = Duration::from_secs(60);
pub const RTT_SUSTAIN: Duration = Duration::from_secs(30);
pub const IP_ONLY_RTT_MS: u32 = 300;
/// Cumulative retransmitted bytes that must accumulate while no upstream
/// application data arrives before the flow is considered half-dead.
pub const RETRANS_STALL_BYTES: u64 = 1024;

/// One reset pass never closes more than this many flows: a stall that is
/// really the peer's fault must not take the whole tunnel down at once.
pub const RESET_CAP: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode { Node, SmartDirect, IpDirect }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger { None, NoResponse, InFlightStall, RttSustained, RetransStall, ResetRequested }

impl Trigger {
    /// Stable name for the flow record: `FlowStat::reset_reason` is a
    /// `&'static str`, and the panel needs to say *why* a flow was stopped.
    pub fn label(self) -> &'static str {
        match self {
            Trigger::None => "none",
            Trigger::NoResponse => "no-response",
            Trigger::InFlightStall => "in-flight-stall",
            Trigger::RttSustained => "rtt-sustained",
            Trigger::RetransStall => "retrans-stall",
            Trigger::ResetRequested => "reset-requested",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Watchdog {
    // Read by the reset path (Task 3) to pick the recovery action per mode.
    #[allow(dead_code)]
    mode: Mode,
    threshold_ms: u32,
    /// The instant the client's newest application payload left, and the instant
    /// the upstream's newest application payload arrived. Both `None` until that
    /// direction has carried payload at all. These are arrival instants, not tick
    /// times: a request that went unanswered a minute ago is still unanswered.
    last_client_at: Option<Instant>,
    last_upstream_at: Option<Instant>,
    last_in_flight: u32,
    last_bytes_in: u64,
    last_bytes_out: u64,
    progress_at: Instant,
    rtt_since: Option<Instant>,
    /// The last TCP_INFO the watchdog was shown. The copy owns the watchdog for
    /// the whole transfer, so this is how the caller still gets RTT, retransmits
    /// and in-flight bytes back when the flow closes.
    last_sample: Option<TcpSample>,
}

impl Watchdog {
    pub fn new(mode: Mode, threshold_ms: u32, now: Instant) -> Self {
        Self {
            mode, threshold_ms,
            last_client_at: None, last_upstream_at: None,
            last_in_flight: 0, last_bytes_in: 0, last_bytes_out: 0,
            progress_at: now, rtt_since: None, last_sample: None,
        }
    }

    /// The most recent sample, whatever the trigger said about it. `None` until
    /// a sample has actually been read: a leg that cannot answer TCP_INFO
    /// reports nothing rather than zeroes.
    pub fn last_sample(&self) -> Option<TcpSample> {
        self.last_sample
    }

    /// B's feed: each direction's **application payload** total and the instant
    /// it last carried any, as [`crate::live::LiveBytes`] counted them.
    ///
    /// Application payload only, and that is the whole point. A TLS handshake
    /// record, an alert, a NewSessionTicket, a change-cipher-spec byte or the
    /// header of a half-read record are bytes the peer sent; none of them is an
    /// answer to what the client asked, and none of them may restart the clock
    /// on a request that is still unanswered. A `None` clock means that direction
    /// has never carried payload, which is not evidence that it stopped carrying
    /// it, so it never clears a clock the other direction already set.
    pub fn note_app_bytes(
        &mut self,
        from_app: u64,
        to_app: u64,
        client_at: Option<Instant>,
        upstream_at: Option<Instant>,
    ) {
        // A total of zero says no payload ever passed, so the matching clock has
        // nothing behind it and is not believed.
        if from_app > 0 {
            if let Some(c) = client_at {
                self.last_client_at = Some(c);
            }
        }
        if to_app > 0 {
            if let Some(u) = upstream_at {
                self.last_upstream_at = Some(u);
            }
        }
    }

    /// B: application payload was sent, the client has sent no newer payload, and
    /// no upstream payload came back after it. This is byte-only evidence — it
    /// needs no TCP_INFO at all, so it stays valid when the sample fails or
    /// reports `RttUs == 0`.
    pub fn check_no_response(&self, now: Instant) -> Trigger {
        if let Some(c) = self.last_client_at {
            let outstanding = match self.last_upstream_at {
                Some(u) => c > u,
                None => true,
            };
            if outstanding && now.duration_since(c) >= NO_PROGRESS {
                return Trigger::NoResponse;
            }
        }
        Trigger::None
    }

    pub fn observe(&mut self, sample: &TcpSample, now: Instant) -> Trigger {
        // Recorded first: the caller reads these numbers back when the flow
        // closes, and a breach is exactly when they matter.
        self.last_sample = Some(*sample);
        // B first: an unanswered request outranks a sample the OS may not have.
        let b = self.check_no_response(now);
        if b != Trigger::None {
            return b;
        }
        if !established(sample) {
            return Trigger::None;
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
        // Retransmission is evidence only when the upstream has stopped
        // producing application data for a full window. Cumulative retransmits
        // may be flat at the moment we sample (the live amr-link case), so do
        // not require them to grow again; the absence of upstream payload is
        // what turns the retransmit count into a stall verdict.
        let retrans_stalled = sample.bytes_retrans >= RETRANS_STALL_BYTES
            && self
                .last_upstream_at
                .is_some_and(|u| now.duration_since(u) >= NO_PROGRESS);
        if retrans_stalled {
            return Trigger::RetransStall;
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
    /// The policy group the flow was opened under. A domain name alone does not
    /// identify a route: the same name can exist in two profiles.
    pub profile: String,
    /// The route the flow was actually dialling — the model's state plus the
    /// address the hosts block published for the name. `None` when the flow is
    /// not smart-managed, or when the model had no route for it at that moment.
    /// The routing epoch is deliberately absent: it moves on every install,
    /// including the ones that change nothing about the route.
    pub route: Option<crate::smart::RouteId>,
    pub node: Option<String>,
    pub endpoint_fp: u64,
    pub peer: Option<SocketAddr>,
    pub target: SocketAddr,
    pub via: &'static str,
}

/// The set of flows a reset may disturb. A node reset names the exact endpoint
/// (node + fingerprint + peer), so a second connection to a different node or a
/// different IP on the same node is untouched; when the flow is smart-managed it
/// also carries that flow's domain/state, so a neighbour multiplexed onto the
/// same endpoint is not taken down by it. A smart reset names the route: the
/// domain, the profile that owns the row, and the route identity the flow was
/// opened under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetScope {
    Node { node: String, endpoint_fp: u64, peer: SocketAddr,
           domain: Option<String>, state: Option<sv_smart::State> },
    Smart { domain: String, profile: String, route: crate::smart::RouteId },
    Target(SocketAddr),
}

impl FlowMeta {
    pub fn matches(&self, scope: &ResetScope) -> bool {
        match scope {
            ResetScope::Node { node, endpoint_fp, peer, domain, state } =>
                self.node.as_deref() == Some(node.as_str())
                    && self.endpoint_fp == *endpoint_fp
                    && self.peer == Some(*peer)
                    && domain.as_ref().map_or(true, |d| self.domain.as_deref() == Some(d.as_str()))
                    && state.map_or(true, |s| self.state == Some(s)),
            ResetScope::Smart { domain, profile, route } =>
                self.domain.as_deref() == Some(domain.as_str())
                    && self.profile == *profile
                    && self.route == Some(*route),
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
    /// Cleared the first time the watchdog breaches on this flow. A stalled
    /// flow is not evidence that the route is fine, so it must stop counting
    /// towards the probe gate. One-way on purpose: a quiet second proves
    /// nothing, so this never goes back to `true`.
    healthy: AtomicBool,
    /// What this flow is blamed for *right now*: the newest breach, cleared by
    /// the first tick that finds nothing. The flow record's `state` is read
    /// from this, which is what lets a recovered flow stop reading as stalled.
    current_trigger: Mutex<Option<Trigger>>,
    /// The most recent breach, current or not. A reset is a reaction to a
    /// breach, and the copy can be stopped a whole tick after the tick that
    /// recorded it, so this is what the flow reports as its reset reason.
    last_trigger: Mutex<Option<Trigger>>,
}

impl FlowControl {
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub fn mark_unhealthy(&self) {
        self.healthy.store(false, Ordering::Relaxed);
    }

    /// The trigger this flow is under right now, or `None` when the newest tick
    /// blamed nothing.
    pub fn current(&self) -> Option<Trigger> {
        *self.current_trigger.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The last breach this flow recorded, whether or not it is still current.
    pub fn last_trigger(&self) -> Option<Trigger> {
        *self.last_trigger.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The watchdog found this flow not making progress: the probe-gate latch
    /// goes down, and the trigger becomes both the current and the last breach.
    pub fn mark_breach(&self, trigger: Trigger) {
        self.mark_unhealthy();
        *self.current_trigger.lock().unwrap_or_else(|e| e.into_inner()) = Some(trigger);
        *self.last_trigger.lock().unwrap_or_else(|e| e.into_inner()) = Some(trigger);
    }

    /// A tick that blames nothing. The flow stops reading as stalled; the
    /// probe-gate latch stays down, because one quiet tick is not evidence that
    /// the route recovered.
    pub fn clear_current(&self) {
        *self.current_trigger.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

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
#[derive(Debug, Clone, PartialEq)]
pub enum ResetIntent {
    Node(ResetScope),
    Smart(ResetScope),
    /// B: the flow sent a request and no upstream byte came back for a whole
    /// [`NO_PROGRESS`] window. That is the flow's own whole evidence — no other
    /// node and no route change can confirm or refute it — so the coordinator
    /// closes the scope straight away instead of looking for a witness. The
    /// scope is the same route-or-target scope a smart flow would name; B is
    /// never evidence about a node leg, so this is never a node scope.
    NoResponse(ResetScope),
    /// A half-dead stream (retransmits + no upstream application progress).
    /// Like B it closes immediately, but carries the actual peer so a v4 pin
    /// cannot hide a bad IPv6 connection (or vice versa).
    NoResponsePeer(ResetScope, Option<SocketAddr>),
    Target(ResetScope),
}

#[derive(Default)]
pub struct ResetGate {
    inner: Mutex<HashMap<String, (Instant, u32)>>,
}

impl ResetGate {
    /// The wait after `streak` resets have already happened: 60 s, 120 s,
    /// 240 s, then capped at 300 s.
    fn backoff(streak: u32) -> Duration {
        Duration::from_secs((60u64 << streak.saturating_sub(1).min(3)).min(300))
    }

    /// Would a reset for `key` be allowed at `now`? Read-only on purpose: the
    /// coordinator confirms with a probe first, and a confirmation that failed
    /// must not spend the cooldown of a reset that never happened.
    pub fn ready(&self, key: &str, now: Instant) -> bool {
        let m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (last, streak) = m.get(key).copied().unwrap_or((now, 0));
        streak == 0 || now.duration_since(last) >= Self::backoff(streak)
    }

    /// Records that a reset really ran, and moves the backoff ladder on.
    pub fn commit(&self, key: &str, now: Instant) {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (_, streak) = m.get(key).copied().unwrap_or((now, 0));
        m.insert(key.to_string(), (now, streak.saturating_add(1)));
    }

    /// Allows a reset for `key`, then backs off 60s, 120s, 240s and 300s.
    /// The check-and-record pair the coordinator splits into [`Self::ready`]
    /// plus [`Self::commit`], because a reset it decided against must leave the
    /// gate exactly where it was.
    pub fn allow(&self, key: &str, now: Instant) -> bool {
        if !self.ready(key, now) {
            return false;
        }
        self.commit(key, now);
        true
    }
}

static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(1);
static INTENTS: OnceLock<mpsc::Sender<ResetIntent>> = OnceLock::new();

/// Installs the channel the CLI coordinator reads. Call once at startup.
pub fn set_intent_sender(tx: mpsc::Sender<ResetIntent>) {
    let _ = INTENTS.set(tx);
}

/// The coordinator's channel, or `None` while no coordinator exists. A flow
/// with no channel still runs its watchdog and still reports itself unhealthy;
/// it just has nobody to ask for a reset.
pub fn intents() -> Option<mpsc::Sender<ResetIntent>> {
    INTENTS.get().cloned()
}

fn registry() -> &'static Mutex<HashMap<u64, Arc<FlowControl>>> {
    static R: OnceLock<Mutex<HashMap<u64, Arc<FlowControl>>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The flow's turn in the registry. Dropping it takes the flow out, so the
/// registration cannot outlive the scope that opened it — not on an early
/// return, not on a panic, not on a `?` three levels up. The relay holds one for
/// the whole flow, up to and including the finalize that writes the flow record.
///
/// A plain id, so it is `Send`: the relay task moves between threads across its
/// await points.
pub struct FlowGuard(u64);

impl Drop for FlowGuard {
    fn drop(&mut self) {
        unregister_flow(self.0);
    }
}

/// Registers one open flow and returns its registry guard plus its cancellation
/// handle. The guard is the registration's lifetime: keep it in the flow's scope
/// until the flow is finalized, and never unregister by hand.
pub fn register_flow(mut meta: FlowMeta) -> (FlowGuard, Arc<FlowControl>) {
    let id = NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed);
    meta.id = id;
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let c = Arc::new(FlowControl {
        meta, cancel_tx, _cancel_rx: cancel_rx, healthy: AtomicBool::new(true),
        current_trigger: Mutex::new(None), last_trigger: Mutex::new(None),
    });
    registry().lock().unwrap_or_else(|e| e.into_inner()).insert(id, c.clone());
    (FlowGuard(id), c)
}

fn unregister_flow(id: u64) {
    registry().lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
}

/// How many open flows of `domain` are still healthy. The timed probe loop uses
/// this as its gate: a healthy flow is stronger evidence than a synthetic probe,
/// a breached one is not.
pub fn active_domain_count(domain: &str) -> usize {
    registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| c.is_healthy() && c.meta.domain.as_deref() == Some(domain))
        .count()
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

/// Cancels at most `cap` **unhealthy** flows in `scope` and reports how many
/// were told. A reset is a reaction to a breach, so a flow the watchdog never
/// blamed is not in the blast radius even when it matches the scope: it is
/// carrying traffic fine, and closing it would be the outage this whole path
/// exists to avoid. The cap still applies, so one stalled route cannot take the
/// tunnel down at once.
pub fn cancel_unhealthy_scope(scope: &ResetScope, cap: usize) -> usize {
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| !c.is_healthy() && c.meta.matches(scope))
        .cloned().collect();
    let n = hits.len().min(cap);
    for c in hits.into_iter().take(n) { c.cancel(); }
    n
}

/// Which reset a trigger asks for. The route alone is not enough: B
/// (`NoResponse`) means the node leg looked healthy and nothing came back, so
/// it must never blame the node — a smart-managed flow recovers through a change
/// of the route it was dialling, everything else through its own target. Only C
/// and sustained RTT, which are evidence about the connection itself, may name
/// the node. A flow that carries no route identity has no route to reset,
/// however managed its name is.
///
/// B asks for it as `ResetIntent::NoResponse`: the scope is the same route or
/// target, but the coordinator must not go looking for a witness. Another node
/// working, or the route not having moved yet, says nothing about a request that
/// went unanswered — and waiting for either keeps a flow that is already dead
/// open for the whole confirmation budget.
fn reset_intent(meta: &FlowMeta, trigger: Trigger) -> ResetIntent {
    // Only C and sustained RTT describe the connection itself, so only they may
    // name the node leg.
    if matches!(trigger, Trigger::InFlightStall | Trigger::RttSustained | Trigger::RetransStall)
        && meta.via == "node"
    {
        return ResetIntent::Node(ResetScope::Node {
            node: meta.node.clone().unwrap_or_default(),
            endpoint_fp: meta.endpoint_fp,
            peer: meta.peer.unwrap_or(meta.target),
            // Node evidence says nothing about the other domains that share
            // this endpoint, so the scope stays inside this flow's route.
            domain: meta.domain.clone(),
            state: meta.state,
        });
    }
    let scope = match (meta.domain.clone(), meta.route) {
        (Some(domain), Some(route)) => ResetScope::Smart {
            domain,
            profile: meta.profile.clone(),
            route,
        },
        _ => ResetScope::Target(meta.target),
    };
    match trigger {
        // The flow itself carried the evidence. Do not wait for a probe or a
        // route confirmation: close it and let the coordinator quarantine the
        // pin and ask for an alternative.
        Trigger::NoResponse => ResetIntent::NoResponse(scope),
        Trigger::RetransStall => ResetIntent::NoResponsePeer(scope, meta.peer),
        _ if matches!(scope, ResetScope::Smart { .. }) => ResetIntent::Smart(scope),
        _ => ResetIntent::Target(scope),
    }
}

#[derive(Debug)]
pub enum CopyOutcome {
    /// The copy finished on its own (EOF or error).
    Done(std::io::Result<(u64, u64)>),
    /// The watchdog's flow was cancelled; the caller closes the flow. The
    /// trigger is the breach that blamed it — [`Trigger::ResetRequested`] only
    /// when this flow was never blamed and is being closed as a neighbour.
    Stopped(Trigger),
}

/// Copies both directions while sampling TCP_INFO once a second. A stall that
/// the watchdog confirms becomes a [`ResetIntent`], at most one per
/// [`NO_PROGRESS`] window, and the copy keeps running until the reset path
/// cancels it or the transfer ends. `intents` is `None` until the CLI
/// coordinator installs a channel: the copy then runs with no intent at all,
/// which is a degraded flow, not a dead one. A full intent channel defers the
/// intent to a later tick; it never blocks the copy. The watchdog is borrowed so
/// the caller keeps it — [`Watchdog::last_sample`] carries the RTT/in-flight
/// numbers into the flow record. B is judged from the application-payload
/// counters alone, so it fires even when TCP_INFO cannot be read and stays armed
/// while the peer answers with nothing but protocol bytes, and any trigger clears
/// the flow's healthy flag so it stops counting towards [`active_domain_count`],
/// recording that trigger as the flow's current breach; a tick that finds nothing
/// clears the current breach without restoring the flag. Every tick also refreshes the
/// flow record ([`crate::flows::refresh`]) with the newest sample and the
/// current verdict — `stalled` while a breach is current, `open` once the ticks
/// stop blaming it: the latch is evidence for the probe gate, not a statement
/// about this second. The relay only writes that record at dial and at the end,
/// so the tick is what keeps a flow alive past the record's window. A stop
/// reports the trigger that blamed the flow ([`FlowControl::last_trigger`]), or
/// [`Trigger::ResetRequested`] when nothing ever did.
pub async fn copy_with_watchdog<C, U>(
    client: &mut C,
    upstream: &mut U,
    socket: RawSocket,
    source: &dyn crate::tcpinfo::TcpInfoSource,
    live: Arc<LiveBytes>,
    watchdog: &mut Watchdog,
    control: Arc<FlowControl>,
    intents: Option<&mpsc::Sender<ResetIntent>>,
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
            // The reset path closes a flow because the watchdog blamed it, so
            // the stop carries that trigger, not a generic "reset requested":
            // the flow record's `reset_reason` is the user's only view of why
            // the flow died. A flow nobody blamed has nothing to cite.
            _ = control.cancelled() => {
                let why = control.last_trigger().unwrap_or(Trigger::ResetRequested);
                return CopyOutcome::Stopped(why);
            }
            _ = tick.tick() => {
                let now = Instant::now();
                // B reads the application-payload counters, never the raw ones:
                // the flow's raw side can be busy with handshake and control
                // records while its request still sits unanswered. Each counter
                // comes with the instant its payload passed, so the request clock
                // is the request's own age rather than this tick's.
                let (from_app, to_app) = live.app_totals();
                let (client_at, upstream_at) = live.app_times();
                watchdog.note_app_bytes(from_app, to_app, client_at, upstream_at);
                // B is payload-only, not sample-based: it is checked every tick,
                // whatever the sample says. A socket whose TCP_INFO cannot be read
                // (or whose RttUs is 0) still owes the client an answer.
                let b = watchdog.check_no_response(now);
                let mut trigger = b;
                if let Ok(sample) = source.sample(socket) {
                    let t = watchdog.observe(&sample, now);
                    if b == Trigger::None {
                        trigger = t;
                    }
                }
                if matches!(trigger, Trigger::NoResponse | Trigger::InFlightStall | Trigger::RttSustained | Trigger::RetransStall) {
                    // A breached flow stops counting towards the probe gate
                    // straight away, even inside the intent window, and the
                    // trigger becomes the breach the flow is living under.
                    control.mark_breach(trigger);
                    if intent_sent_at.map_or(true, |at| now.duration_since(at) >= NO_PROGRESS) {
                        // try_send, never send: a coordinator that stopped
                        // reading must not park this loop, which is also what
                        // notices copy completion and cancel(). With no channel
                        // installed there is nobody to ask, and that is not a
                        // reason to stop watching the flow. The window is only
                        // stamped once the intent is actually queued, so a full
                        // channel is retried on a later tick.
                        let queued = intents
                            .is_some_and(|tx| tx.try_send(reset_intent(&control.meta, trigger)).is_ok());
                        if queued {
                            intent_sent_at = Some(now);
                        }
                    }
                } else {
                    // A tick that blames nothing ends the current breach. The
                    // probe-gate latch stays down, but the flow record goes back
                    // to `open`: a flow whose bytes are moving again is not
                    // stalled, whatever it looked like a minute ago.
                    control.clear_current();
                }
                // The only producer a long-lived flow has. The relay notes the
                // record at dial and again when the copy ends, so between those
                // two writes nothing moved `last_activity`: a flow older than
                // the window dropped off the panel, latency chips and all, while
                // its socket was still open. It runs whatever the sample said —
                // a leg that cannot answer TCP_INFO still has a live flow, and
                // reports no numbers rather than zeroes — and it runs after the
                // trigger handling, so the row carries this tick's verdict.
                let sample = watchdog.last_sample();
                crate::flows::refresh(
                    &control.meta.key,
                    sample.map(|s| s.rtt_us / 1000),
                    sample.map(|s| s.bytes_retrans),
                    sample.map(|s| s.bytes_in_flight),
                    if control.current().is_some() { "stalled" } else { "open" },
                    control.meta.via,
                    now,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveBytes;
    use crate::smart::RouteId;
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
        w.note_app_bytes(10, 0, Some(t0), None);
        assert_eq!(w.observe(&sample(1000, 0, 0, 10), t0 + Duration::from_secs(59)), Trigger::None);
        assert_eq!(w.observe(&sample(1000, 0, 0, 10), t0 + Duration::from_secs(60)), Trigger::NoResponse);
    }

    #[test]
    fn b_clears_when_the_upstream_answers() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::IpDirect, 300, t0);
        w.note_app_bytes(10, 0, Some(t0), None);
        w.note_app_bytes(10, 1, Some(t0), Some(t0 + Duration::from_secs(5)));
        assert_eq!(w.observe(&sample(1000, 0, 1, 10), t0 + Duration::from_secs(70)), Trigger::None);
    }

    #[test]
    fn a_protocol_byte_clock_without_app_payload_does_not_arm_b() {
        // The counters are what make a clock mean anything: no application
        // payload has left this flow, so nothing is waiting for an answer and the
        // flow is idle rather than stalled.
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        w.note_app_bytes(0, 0, Some(t0), Some(t0));
        assert_eq!(w.check_no_response(t0 + Duration::from_secs(3600)), Trigger::None);
    }

    #[test]
    fn b_fires_without_tcp_info() {
        // B is payload-only: a flow whose TCP_INFO cannot be read (or whose
        // RttUs is 0) must still be recognised as unanswered.
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        w.note_app_bytes(10, 0, Some(t0), None);
        assert_eq!(w.check_no_response(t0 + Duration::from_secs(60)), Trigger::NoResponse);
    }

    #[test]
    fn idle_flow_does_not_trigger_b() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.note_app_bytes(0, 10, None, Some(t0));
        assert_eq!(w.observe(&sample(1000, 0, 10, 0), t0 + Duration::from_secs(3600)), Trigger::None);
    }

    #[test]
    fn retransmission_without_upstream_progress_is_a_stall() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.note_app_bytes(10, 10, Some(t0), Some(t0));
        let first = TcpSample {
            state: 4,
            rtt_us: 1_000,
            bytes_in_flight: 0,
            bytes_retrans: 2_000,
            timeout_episodes: 0,
            bytes_in: 100,
            bytes_out: 100,
        };
        assert_eq!(w.observe(&first, t0), Trigger::None);
        // The live case can be flat: cumulative retransmits do not grow any
        // more, but upstream application data is still absent.
        assert_eq!(
            w.observe(&first, t0 + Duration::from_secs(61)),
            Trigger::RetransStall
        );
        // New upstream application payload clears the stall verdict.
        w.note_app_bytes(10, 11, Some(t0), Some(t0 + Duration::from_secs(61)));
        assert_eq!(
            w.observe(&first, t0 + Duration::from_secs(62)),
            Trigger::None
        );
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
            profile: "A".into(), route: None,
            node: Some(node.into()), endpoint_fp: fp, peer: Some(target),
            target, via: "node",
        }
    }

    fn node_scope(fp: u64, node: &str) -> ResetScope {
        ResetScope::Node {
            node: node.into(), endpoint_fp: fp,
            peer: "203.0.113.7:443".parse().unwrap(),
            domain: None, state: None,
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

    /// A source that cannot read TCP_INFO at all (a TLS leg, a socket the OS
    /// will not describe). B must still fire for it.
    struct BrokenSource {
        calls: AtomicU64,
    }

    impl BrokenSource {
        fn calls(&self) -> u64 {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl TcpInfoSource for BrokenSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no TCP_INFO"))
        }
    }

    #[test]
    fn reset_scope_matches_only_the_actual_node() {
        let t = "1.1.1.1:443".parse().unwrap();
        let a = FlowMeta { id: 1, key: "a".into(), domain: None, state: None,
            profile: "A".into(), route: None,
            node: Some("hk".into()), endpoint_fp: 7, peer: Some(t), target: t, via: "node" };
        let b = FlowMeta { id: 2, ..a.clone() };
        let scope = ResetScope::Node { node: "hk".into(), endpoint_fp: 7, peer: t,
            domain: None, state: None };
        assert!(a.matches(&scope));
        assert!(b.matches(&scope));
        let other = ResetScope::Node { node: "jp".into(), endpoint_fp: 7, peer: t,
            domain: None, state: None };
        assert!(!a.matches(&other));
    }

    #[test]
    fn node_scope_intersects_domain_and_state() {
        // Node evidence is about one endpoint, but a smart-managed flow must not
        // close another domain's flow that happens to share that endpoint.
        let t: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let smart = FlowMeta { id: 1, key: "a".into(), domain: Some("example.com".into()),
            state: Some(sv_smart::State::Free), profile: "A".into(),
            route: Some(RouteId { state: sv_smart::State::Free, pin_fp: 4 }),
            node: Some("hk".into()), endpoint_fp: 7, peer: Some(t), target: t, via: "node" };
        let neighbour = FlowMeta { domain: Some("other.com".into()), ..smart.clone() };
        let scoped = ResetScope::Node { node: "hk".into(), endpoint_fp: 7, peer: t,
            domain: Some("example.com".into()), state: Some(sv_smart::State::Free) };
        assert!(smart.matches(&scoped));
        assert!(!neighbour.matches(&scoped), "a different domain on the same endpoint survives");
        let wrong_state = ResetScope::Node { node: "hk".into(), endpoint_fp: 7, peer: t,
            domain: Some("example.com".into()), state: Some(sv_smart::State::Tunnel) };
        assert!(!smart.matches(&wrong_state));
        // Without domain/state the scope still names the endpoint only.
        let plain = ResetScope::Node { node: "hk".into(), endpoint_fp: 7, peer: t,
            domain: None, state: None };
        assert!(smart.matches(&plain) && neighbour.matches(&plain));
    }

    #[test]
    fn smart_scope_includes_profile_and_route() {
        // The scope names the route the flow was opened under: the state plus the
        // address the hosts block published for it. The routing epoch moves on
        // every install, so it says nothing about whether this route is still
        // the route.
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 7 };
        let m = FlowMeta { id: 1, key: "d".into(), domain: Some("example.com".into()),
            state: Some(sv_smart::State::Free), profile: "A".into(), route: Some(route),
            node: None, endpoint_fp: 0, peer: None,
            target: "1.1.1.1:443".parse().unwrap(), via: "direct" };
        let same = ResetScope::Smart { domain: "example.com".into(), profile: "A".into(), route };
        let other_profile = ResetScope::Smart { domain: "example.com".into(), profile: "B".into(), route };
        assert!(m.matches(&same));
        assert!(!m.matches(&other_profile), "another group's flow survives");
        let moved = ResetScope::Smart { domain: "example.com".into(), profile: "A".into(),
            route: RouteId { state: sv_smart::State::Free, pin_fp: 8 } };
        assert!(!m.matches(&moved), "an already-superseded route must not be reset");
        let untracked = FlowMeta { route: None, ..m.clone() };
        assert!(!untracked.matches(&same), "a flow with no route identity is not smart-managed");
    }

    #[test]
    fn smart_scope_requires_the_same_old_state() {
        // The state is one half of the route identity, so a scope naming the
        // other state reaches nothing.
        let m = FlowMeta { id: 1, key: "d".into(), domain: Some("example.com".into()),
            state: Some(sv_smart::State::Free), profile: "A".into(),
            route: Some(RouteId { state: sv_smart::State::Free, pin_fp: 0 }),
            node: None, endpoint_fp: 0, peer: None,
            target: "1.1.1.1:443".parse().unwrap(), via: "direct" };
        assert!(m.matches(&ResetScope::Smart { domain: "example.com".into(), profile: "A".into(),
            route: RouteId { state: sv_smart::State::Free, pin_fp: 0 } }));
        assert!(!m.matches(&ResetScope::Smart { domain: "example.com".into(), profile: "A".into(),
            route: RouteId { state: sv_smart::State::Tunnel, pin_fp: 0 } }));
    }

    /// The blast radius is the old route, not the name: a flow that opened after
    /// the pin refresh sits on a different route and survives.
    #[tokio::test]
    async fn a_smart_reset_reaches_only_the_flows_on_the_old_route() {
        let domain = "route-scope.example";
        let target: SocketAddr = "203.0.113.9:443".parse().unwrap();
        let meta = |route: RouteId| FlowMeta {
            id: 0, key: domain.into(), domain: Some(domain.into()),
            state: Some(sv_smart::State::Free), profile: "A".into(), route: Some(route),
            node: None, endpoint_fp: 0, peer: None, target, via: "direct",
        };
        let old = RouteId { state: sv_smart::State::Free, pin_fp: 1 };
        let (_old_a, a) = register_flow(meta(old));
        let (_old_b, b) = register_flow(meta(old));
        let fresh_route = RouteId { state: sv_smart::State::Free, pin_fp: 2 };
        let (_fresh, fresh_flow) = register_flow(meta(fresh_route));
        for control in [&a, &b, &fresh_flow] {
            control.mark_unhealthy();
        }
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route: old };
        assert_eq!(cancel_unhealthy_scope(&scope, RESET_CAP), 2);
        for control in [&a, &b] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), control.cancelled()).await.is_ok(),
                "the flow on the stalled route is closed"
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), fresh_flow.cancelled()).await.is_err(),
            "a flow on the new route is outside the confirmed scope"
        );
    }

    #[test]
    fn target_scope_matches_the_flow_target_only() {
        let m = FlowMeta { id: 1, key: "d".into(), domain: None, state: None,
            profile: "A".into(), route: None, node: None,
            endpoint_fp: 0, peer: None, target: "1.1.1.1:443".parse().unwrap(), via: "direct" };
        assert!(m.matches(&ResetScope::Target("1.1.1.1:443".parse().unwrap())));
        assert!(!m.matches(&ResetScope::Target("1.1.1.2:443".parse().unwrap())));
    }

    /// The same node flow, but smart-managed, so it has a domain, an old state
    /// and a route identity.
    fn smart_node_meta(fp: u64, node: &str) -> FlowMeta {
        FlowMeta {
            domain: Some("example.com".into()),
            state: Some(sv_smart::State::Free),
            route: Some(RouteId { state: sv_smart::State::Free, pin_fp: 6 }),
            ..node_meta(fp, node)
        }
    }

    fn direct_meta(domain: Option<&str>) -> FlowMeta {
        FlowMeta {
            id: 0, key: "d".into(),
            domain: domain.map(str::to_string),
            state: domain.map(|_| sv_smart::State::Tunnel),
            profile: "A".into(),
            route: domain.map(|_| RouteId { state: sv_smart::State::Tunnel, pin_fp: 3 }),
            node: None, endpoint_fp: 0, peer: None,
            target: "1.1.1.1:443".parse().unwrap(), via: "direct",
        }
    }

    #[test]
    fn no_response_never_names_the_node() {
        // B means the node leg looked healthy and nothing came back: the only
        // recovery is closing this flow's own route or target, and it needs no
        // witness, so it arrives as its own intent.
        assert_eq!(
            reset_intent(&smart_node_meta(9010, "hk"), Trigger::NoResponse),
            ResetIntent::NoResponse(ResetScope::Smart {
                domain: "example.com".into(),
                profile: "A".into(),
                route: RouteId { state: sv_smart::State::Free, pin_fp: 6 },
            }),
        );
        assert_eq!(
            reset_intent(&node_meta(9011, "hk"), Trigger::NoResponse),
            ResetIntent::NoResponse(ResetScope::Target("203.0.113.7:443".parse().unwrap())),
        );
    }

    #[test]
    fn a_flow_without_a_route_identity_falls_back_to_its_target() {
        // The name is managed, but the model published no route for it when the
        // flow registered. Nothing names a route, so nothing may be reset as
        // one: the stall is reported against the flow's own target.
        let meta = FlowMeta { route: None, ..direct_meta(Some("example.com")) };
        for trigger in [Trigger::InFlightStall, Trigger::RttSustained] {
            assert!(matches!(
                reset_intent(&meta, trigger),
                ResetIntent::Target(ResetScope::Target(_)),
            ), "no route identity + {trigger:?}");
        }
        assert!(matches!(
            reset_intent(&meta, Trigger::NoResponse),
            ResetIntent::NoResponse(ResetScope::Target(_)),
        ), "no route identity + NoResponse");
        // A node flow with C or sustained RTT still names its own endpoint,
        // route identity or no route identity.
        let node = FlowMeta { route: None, ..smart_node_meta(9014, "hk") };
        assert!(matches!(
            reset_intent(&node, Trigger::InFlightStall),
            ResetIntent::Node(ResetScope::Node { .. }),
        ));
    }

    #[test]
    fn stall_and_sustained_rtt_on_a_node_flow_name_the_node() {
        for trigger in [Trigger::InFlightStall, Trigger::RttSustained] {
            match reset_intent(&node_meta(9012, "hk"), trigger) {
                ResetIntent::Node(ResetScope::Node { node, endpoint_fp, peer, domain, state }) => {
                    assert_eq!((node.as_str(), endpoint_fp), ("hk", 9012));
                    assert_eq!(peer, "203.0.113.7:443".parse::<SocketAddr>().unwrap());
                    assert_eq!((domain, state), (None, None), "an unmanaged flow narrows nothing");
                }
                other => panic!("a node flow plus {trigger:?} must emit a node intent, got {other:?}"),
            }
        }
        // Evidence about the connection outranks the smart bookkeeping, but a
        // smart-managed flow still intersects the endpoint with its own
        // domain/state so a neighbour on the same node survives.
        match reset_intent(&smart_node_meta(9013, "hk"), Trigger::InFlightStall) {
            ResetIntent::Node(ResetScope::Node { domain, state, .. }) => {
                assert_eq!(domain.as_deref(), Some("example.com"));
                assert_eq!(state, Some(sv_smart::State::Free));
            }
            other => panic!("a node flow must emit a node intent, got {other:?}"),
        }
    }

    #[test]
    fn direct_flows_take_the_smart_scope_or_the_target() {
        for trigger in [Trigger::InFlightStall, Trigger::RttSustained] {
            assert!(matches!(
                reset_intent(&direct_meta(Some("example.com")), trigger),
                ResetIntent::Smart(ResetScope::Smart { .. }),
            ), "direct flow + {trigger:?}");
            assert!(matches!(
                reset_intent(&direct_meta(None), trigger),
                ResetIntent::Target(ResetScope::Target(_)),
            ), "direct flow + {trigger:?} without domain/state");
        }
        // B keeps the same scope, but arrives as its own intent: the coordinator
        // must not go looking for a route change to confirm it.
        assert!(matches!(
            reset_intent(&direct_meta(Some("example.com")), Trigger::NoResponse),
            ResetIntent::NoResponse(ResetScope::Smart { .. }),
        ));
        // RetransStall closes immediately and carries the actual peer so the
        // quarantine cannot name a pin the failed flow never used.
        let mut stalled = direct_meta(Some("example.com"));
        stalled.peer = Some("104.21.45.58:443".parse().unwrap());
        match reset_intent(&stalled, Trigger::RetransStall) {
            ResetIntent::NoResponsePeer(ResetScope::Smart { .. }, peer) => {
                assert!(peer.is_some(), "the live flow peer must travel with the intent");
            }
            other => panic!("retrans-stall must be a peer-carrying no-response, got {other:?}"),
        }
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
    fn a_failed_confirmation_does_not_consume_the_cooldown() {
        // The coordinator probes first and only then closes flows. A round that
        // found no working alternative must leave the gate exactly where it was:
        // `allow` would burn the slot and push the next real chance out by 60 s.
        let now = Instant::now();
        let g = ResetGate::default();
        assert!(g.ready("n:hk", now));
        assert!(g.ready("n:hk", now + Duration::from_secs(1)),
            "ready() must not record anything");
        // A reset that really happened advances the streak, same ladder as
        // `allow`: 60 s, then 120 s.
        g.commit("n:hk", now);
        assert!(!g.ready("n:hk", now + Duration::from_secs(59)));
        assert!(g.ready("n:hk", now + Duration::from_secs(60)));
        g.commit("n:hk", now + Duration::from_secs(60));
        assert!(!g.ready("n:hk", now + Duration::from_secs(179)));
        assert!(g.ready("n:hk", now + Duration::from_secs(180)));
    }

    #[test]
    fn register_flow_assigns_its_own_id() {
        let (g1, c1) = register_flow(node_meta(9001, "hk"));
        let (g2, c2) = register_flow(node_meta(9001, "hk"));
        assert_ne!(g1.0, g2.0);
        assert_eq!(c1.meta.id, g1.0);
        assert_eq!(c2.meta.id, g2.0);
        drop((g1, g2));
        assert_eq!(cancel_scope(&node_scope(9001, "hk"), RESET_CAP), 0);
    }

    /// The registry must not outlive the flow it describes. Every explicit
    /// `unregister_flow` sat at the end of a long relay arm, so an early return
    /// or a panic left a dead flow in the table forever: its domain kept
    /// counting as healthy and the timed probe loop stood down for a socket
    /// that no longer existed.
    #[test]
    fn dropping_the_flow_guard_unregisters_the_flow() {
        let (guard, _control) = register_flow(direct_meta(Some("guard-drop.example")));
        assert_eq!(active_domain_count("guard-drop.example"), 1);
        drop(guard);
        assert_eq!(
            active_domain_count("guard-drop.example"),
            0,
            "the registry must let go the moment the flow's scope ends",
        );
    }

    /// A flow whose scope ends by returning early still unregisters: nothing at
    /// the end of the block runs, and nothing has to.
    #[test]
    fn a_flow_is_unregistered_when_its_scope_returns_early() {
        fn dial_failed(domain: &str) -> bool {
            let (_guard, control) = register_flow(direct_meta(Some(domain)));
            // The copy never started; the arm bails out here.
            control.is_healthy()
        }
        assert!(dial_failed("guard-early.example"));
        assert_eq!(
            active_domain_count("guard-early.example"),
            0,
            "an early return must not leave the flow registered",
        );
    }

    /// The same guarantee under an unwinding panic — the case no explicit
    /// `unregister_flow` call could ever cover.
    #[test]
    fn a_flow_is_unregistered_when_its_scope_panics() {
        let domain = "guard-panic.example";
        let quiet = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let unwound = std::panic::catch_unwind(|| {
            let (_guard, _control) = register_flow(direct_meta(Some(domain)));
            assert_eq!(active_domain_count(domain), 1, "registered while the scope runs");
            panic!("the flow task died mid-transfer");
        });
        std::panic::set_hook(quiet);
        assert!(unwound.is_err(), "the fixture must actually panic");
        assert_eq!(
            active_domain_count(domain),
            0,
            "a panicked flow scope must still leave the registry",
        );
    }

    /// The guard is held across the relay task's await points, so it has to be
    /// `Send`; a `!Send` guard would make the whole relay future unsendable.
    #[test]
    fn the_flow_guard_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<FlowGuard>();
    }

    #[test]
    fn active_domain_count_ignores_unhealthy_flows() {
        // A stalled flow is evidence for a probe, not evidence against one: the
        // probe gate must not be held shut by a flow that just breached.
        let (_guard, c) = register_flow(FlowMeta { id: 0, key: "d".into(),
            domain: Some("example.com".into()), state: None, profile: "A".into(), route: None,
            node: None, endpoint_fp: 0, peer: None,
            target: "1.1.1.1:443".parse().unwrap(), via: "direct" });
        assert_eq!(active_domain_count("example.com"), 1);
        c.mark_unhealthy();
        assert_eq!(active_domain_count("example.com"), 0);
    }

    /// The breach a flow is living under right now, and the breach it most
    /// recently lived under, are two different facts. The panel's 停滞 label
    /// follows the current one; the reset reason follows the last one, because
    /// the reset that closes a flow is a reaction to a breach that may already
    /// have stopped being current on the next tick.
    #[test]
    fn a_breach_records_both_the_current_and_the_last_trigger() {
        let (_guard, c) = register_flow(direct_meta(Some("breach.example")));
        assert_eq!(
            (c.current(), c.last_trigger()),
            (None, None),
            "a flow nobody has blamed yet carries no trigger",
        );
        c.mark_breach(Trigger::InFlightStall);
        assert_eq!(
            (c.current(), c.last_trigger()),
            (Some(Trigger::InFlightStall), Some(Trigger::InFlightStall)),
        );
        c.mark_breach(Trigger::RttSustained);
        assert_eq!(c.current(), Some(Trigger::RttSustained), "the newest blame is the current one");
        assert_eq!(c.last_trigger(), Some(Trigger::RttSustained));
        assert!(!c.is_healthy(), "a breach still latches the probe gate shut");
    }

    /// A tick that finds nothing wrong is not a clean bill of health: the
    /// probe-gate latch stays down, but the flow stops reading as stalled.
    /// Without this the first breach ever a flow took would label it 停滞 until
    /// the socket closed, whatever the traffic did afterwards.
    #[test]
    fn a_tick_with_no_trigger_clears_only_the_current_breach() {
        let (_guard, c) = register_flow(direct_meta(Some("recover.example")));
        c.mark_breach(Trigger::NoResponse);
        c.clear_current();
        assert_eq!(c.current(), None, "this tick blames nothing");
        assert_eq!(
            c.last_trigger(),
            Some(Trigger::NoResponse),
            "what the flow was once blamed for is not forgotten",
        );
        assert!(
            !c.is_healthy(),
            "the probe-gate latch is one-way: a quiet tick proves nothing",
        );
    }

    #[tokio::test]
    async fn cancel_is_sticky_without_a_live_waiter() {
        // No receiver exists yet, so a bare `send` would be refused by the
        // channel and the flag would never stick; the retained receiver is
        // what makes cancel() observable to a later cancelled().
        let (_guard, c) = register_flow(node_meta(9002, "hk"));
        c.cancel();
        assert!(tokio::time::timeout(Duration::from_millis(50), c.cancelled()).await.is_ok());
    }

    #[tokio::test]
    async fn cancel_wakes_a_waiter_that_is_already_waiting() {
        let (_guard, c) = register_flow(node_meta(9003, "hk"));
        let (tx, mut rx) = mpsc::channel::<()>(1);
        let waiter = {
            let c = c.clone();
            tokio::spawn(async move { c.cancelled().await; let _ = tx.send(()).await; })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        c.cancel();
        assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.is_ok());
        waiter.abort();
    }

    #[tokio::test]
    async fn cancel_scope_stops_matching_flows_up_to_the_cap() {
        let mut kept = Vec::new();
        let mut guards = Vec::new();
        for _ in 0..(RESET_CAP + 8) {
            let (guard, c) = register_flow(node_meta(9004, "hk"));
            guards.push(guard);
            kept.push(c);
        }
        let (_stray_guard, stray) = register_flow(node_meta(9004, "jp"));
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
    async fn cancel_unhealthy_scope_spares_healthy_flows_and_honours_the_cap() {
        // A reset is a reaction to a breach. Flows in the same scope that the
        // watchdog never blamed are still carrying traffic fine, so they must
        // survive; the cap still bounds how many the pass may close.
        let mut healthy = Vec::new();
        let mut guards = Vec::new();
        for _ in 0..4 {
            let (guard, c) = register_flow(node_meta(9020, "hk"));
            guards.push(guard);
            healthy.push(c);
        }
        let mut breached = Vec::new();
        for _ in 0..(RESET_CAP + 5) {
            let (guard, c) = register_flow(node_meta(9020, "hk"));
            guards.push(guard);
            c.mark_unhealthy();
            breached.push(c);
        }
        let (_stray_guard, stray) = register_flow(node_meta(9020, "jp"));

        assert_eq!(cancel_unhealthy_scope(&node_scope(9020, "hk"), RESET_CAP), RESET_CAP);

        for c in &healthy {
            assert!(
                tokio::time::timeout(Duration::from_millis(10), c.cancelled()).await.is_err(),
                "a healthy flow inside the scope must not be closed"
            );
        }
        let mut survivors = 0;
        for c in &breached {
            if tokio::time::timeout(Duration::from_millis(10), c.cancelled()).await.is_err() {
                survivors += 1;
            }
        }
        assert_eq!(survivors, 5, "the cap must leave the rest of the stalled flows running");
        assert!(tokio::time::timeout(Duration::from_millis(10), stray.cancelled()).await.is_err());
    }

    /// A source whose answer can be changed by the test: the way a stalled flow
    /// gets a tick that blames nothing is the traffic starting to move again.
    struct SwitchSource {
        first: TcpSample,
        second: TcpSample,
        switched: AtomicBool,
    }

    impl TcpInfoSource for SwitchSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            if self.switched.load(Ordering::Relaxed) {
                Ok(self.second)
            } else {
                Ok(self.first)
            }
        }
    }

    #[tokio::test]
    async fn a_cancelled_flow_reports_the_trigger_that_blamed_it() {
        // The coordinator closes a flow because the watchdog blamed it, and the
        // panel's 已重置 chip is the user's only view of why the flow died. A
        // generic "reset-requested" would throw that fact away one tick later.
        let t0 = Instant::now();
        let stuck = sample(10_000, 8192, 100, 200);
        let mut w = Watchdog::new(Mode::Node, 500, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(60));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9030, "hk"));
        let source = FixedSource::new(stuck);

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
        }
        assert_eq!(control.current(), Some(Trigger::InFlightStall), "the tick blamed the flow");

        control.cancel();
        match tokio::time::timeout(Duration::from_millis(500), &mut copy).await {
            Ok(CopyOutcome::Stopped(Trigger::InFlightStall)) => {}
            Ok(other) => {
                panic!("the stop must carry the trigger that blamed the flow, got {other:?}")
            }
            Err(_) => panic!("cancel must stop the copy"),
        }
        assert_eq!(control.last_trigger(), Some(Trigger::InFlightStall));
    }

    #[tokio::test]
    async fn a_flow_cancelled_without_a_breach_reports_the_reset_request() {
        // A reset pass can also close a flow the watchdog never blamed (the
        // cap, or a neighbour in the confirmed scope). Nothing was measured
        // here, so the record must not invent a watchdog reason for the stop.
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9032, "hk"));
        let healthy = FixedSource::new(sample(10_000, 0, 0, 0));
        let mut w = Watchdog::new(Mode::Node, 500, Instant::now());

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &healthy,
            Arc::new(LiveBytes::default()), &mut w,
            control.clone(), None,
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
        }
        assert_eq!((control.current(), control.last_trigger()), (None, None));

        control.cancel();
        match tokio::time::timeout(Duration::from_millis(500), &mut copy).await {
            Ok(CopyOutcome::Stopped(Trigger::ResetRequested)) => {}
            Ok(other) => panic!("an unblamed flow has no trigger to report, got {other:?}"),
            Err(_) => panic!("cancel must stop the copy"),
        }
    }

    /// The stalled label used to be a one-way door: `healthy` latches down at
    /// the first breach, and the flow record read its state from that latch, so
    /// a flow whose traffic started moving again stayed 停滞 on the panel until
    /// its socket closed — next to RTT and retransmit chips that said the
    /// opposite. The record follows the current trigger instead.
    #[tokio::test]
    async fn a_recovered_flow_reads_open_again_on_its_flow_record() {
        let key = "203.0.113.60:443";
        let meta = FlowMeta { key: key.to_string(), ..node_meta(9031, "hk") };
        let (_guard, control) = register_flow(meta);

        let t0 = Instant::now();
        let stuck = sample(10_000, 8192, 100, 200);
        let moving = sample(10_000, 8192, 101, 200);
        let mut w = Watchdog::new(Mode::Node, 500, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(60));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let source = SwitchSource {
            first: stuck, second: moving, switched: AtomicBool::new(false),
        };

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
        }
        let stalled = crate::flows::get(key).expect("the tick writes the flow record");
        assert_eq!(stalled.state, "stalled", "a blamed flow reads as stalled");

        // The traffic moves again: the next tick blames nothing.
        source.switched.store(true, Ordering::Relaxed);
        tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
        }
        let open = crate::flows::get(key).expect("the tick keeps writing the flow record");
        assert_eq!(open.state, "open", "a flow that started moving again is not stalled");
        assert_eq!(control.current(), None, "this tick blames nothing");
        assert_eq!(
            control.last_trigger(),
            Some(Trigger::InFlightStall),
            "the breach it recovered from is still what a reset would cite",
        );
        assert!(
            !control.is_healthy(),
            "the probe gate stays shut: a quiet tick is not a clean bill of health",
        );

        control.cancel();
        match tokio::time::timeout(Duration::from_millis(500), &mut copy).await {
            Ok(CopyOutcome::Stopped(Trigger::InFlightStall)) => {}
            Ok(other) => panic!("cancel must report the breach, got {other:?}"),
            Err(_) => panic!("cancel must stop the copy"),
        }
    }

    #[tokio::test]
    async fn guarded_copy_returns_when_the_transfer_ends() {
        let (mut client, mut client_peer) = tokio::io::duplex(64);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9005, "hk"));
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

        let mut w = Watchdog::new(Mode::Node, 500, Instant::now());
        let outcome = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &healthy,
            Arc::new(LiveBytes::default()),
            &mut w,
            control.clone(), Some(&tx),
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
        assert!(control.is_healthy(), "a finished copy must not mark the flow unhealthy");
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
        let (_guard, control) = register_flow(node_meta(9006, "hk"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let source = FixedSource::new(stuck);

        // The pinned future borrows the watchdog, so it lives in its own block:
        // the caller must still hold `w` afterwards to fill in the flow record.
        let outcome = {
            let copy = copy_with_watchdog(
                &mut client, &mut upstream, 0 as RawSocket, &source,
                Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
            );
            tokio::pin!(copy);
            tokio::select! {
                r = &mut copy => panic!("copy must stay open: {r:?}"),
                _ = tokio::time::sleep(Duration::from_millis(2200)) => {}
            }

            assert!(source.calls() >= 3, "expected a sample about every second, got {}", source.calls());
            match rx.try_recv().expect("the stall must emit an intent") {
                ResetIntent::Node(ResetScope::Node { node, endpoint_fp, peer, .. }) => {
                    assert_eq!(node, "hk");
                    assert_eq!(endpoint_fp, 9006);
                    assert_eq!(peer, "203.0.113.7:443".parse::<SocketAddr>().unwrap());
                }
                other => panic!("a node flow must emit a node intent, got {other:?}"),
            }
            assert!(rx.try_recv().is_err(), "one intent per 60s window at most");

            control.cancel();
            copy.await
        };
        match outcome {
            CopyOutcome::Stopped(Trigger::InFlightStall) => {}
            other => panic!("the stop must carry the breach, got {other:?}"),
        }
        // The copy owns the watchdog for the whole transfer, so the caller can
        // only get the RTT/in-flight numbers back through `last_sample`.
        let s = w.last_sample().expect("the copy keeps the last TCP_INFO sample");
        assert_eq!((s.rtt_us, s.bytes_in_flight), (10_000, 8192));
    }

    #[tokio::test]
    async fn a_full_intent_channel_does_not_stall_the_copy() {
        // The intent goes out with try_send: a coordinator that stopped reading
        // must not park the loop that also carries copy completion and cancel.
        let t0 = Instant::now();
        let stuck = sample(10_000, 8192, 100, 200);
        let mut w = Watchdog::new(Mode::Node, 500, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(60));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9007, "hk"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(1);
        let foreign = ResetIntent::Target(ResetScope::Target("198.51.100.9:443".parse().unwrap()));
        tx.try_send(foreign.clone()).expect("the channel starts empty");
        let source = FixedSource::new(stuck);

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("a full channel must not end the copy: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
        }
        assert!(source.calls() >= 2, "a full channel must not stop the tick loop, got {}", source.calls());

        // Make room: the copy is still being driven, so a later tick retries the
        // intent that could not go out.
        assert_eq!(rx.try_recv(), Ok(foreign));
        tokio::select! {
            r = &mut copy => panic!("a full channel must not end the copy: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
        }
        match rx.try_recv() {
            Ok(ResetIntent::Node(ResetScope::Node { node, endpoint_fp, .. })) => {
                assert_eq!((node.as_str(), endpoint_fp), ("hk", 9007));
            }
            other => panic!("a full channel must be retried on a later tick, got {other:?}"),
        }

        control.cancel();
        match tokio::time::timeout(Duration::from_millis(500), &mut copy).await {
            Ok(CopyOutcome::Stopped(Trigger::InFlightStall)) => {}
            Err(_) => panic!("cancel must reach a copy with a full intent channel"),
            Ok(other) => panic!("the stop must carry the breach, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn guarded_copy_fires_b_when_tcp_info_is_unavailable() {
        // The tick runs the byte-only B check whether or not the sample works:
        // a flow that sent and got nothing back is unhealthy even when the OS
        // refuses to describe the socket.
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, asked);
        w.note_app_bytes(10, 0, Some(asked), None);

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(direct_meta(Some("b.example")));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let live = Arc::new(LiveBytes::default());
        live.note_app_from_client(10, asked);
        let source = BrokenSource { calls: AtomicU64::new(0) };

        let outcome = {
            let copy = copy_with_watchdog(
                &mut client, &mut upstream, 0 as RawSocket, &source,
                live, &mut w, control.clone(), Some(&tx),
            );
            tokio::pin!(copy);
            tokio::select! {
                r = &mut copy => panic!("a failing sample must not end the copy: {r:?}"),
                _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
            }
            assert!(source.calls() >= 1, "the tick must still try TCP_INFO, got {}", source.calls());
            match rx.try_recv().expect("B must fire without TCP_INFO") {
                ResetIntent::NoResponse(ResetScope::Smart { domain, profile, route }) => {
                    assert_eq!(
                        (domain.as_str(), profile.as_str(), route),
                        (
                            "b.example",
                            "A",
                            RouteId { state: sv_smart::State::Tunnel, pin_fp: 3 },
                        ),
                    );
                }
                other => panic!("B on a smart-managed flow must emit a no-response smart intent, got {other:?}"),
            }
            assert!(!control.is_healthy(), "a triggered flow must stop suppressing probes");

            control.cancel();
            copy.await
        };
        match outcome {
            CopyOutcome::Stopped(Trigger::NoResponse) => {}
            other => panic!("the stop must carry the breach, got {other:?}"),
        }
        assert!(w.last_sample().is_none(), "a source that cannot sample records nothing");
    }

    /// A TLS record: content type, version 0x0303, length, body.
    fn tls_record(kind: u8, body: &[u8]) -> Vec<u8> {
        let n = body.len() as u16;
        let mut v = vec![kind, 0x03, 0x03, (n >> 8) as u8, (n & 0xff) as u8];
        v.extend_from_slice(body);
        v
    }

    #[tokio::test]
    async fn guarded_copy_does_not_read_a_tls_handshake_as_an_answer() {
        // R7: the client sent its request a minute ago and the peer has been
        // answering with TLS protocol records ever since. The raw counters say
        // the upstream is talking; the application counters say nothing has come
        // back, and B has to believe the application counters.
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);

        let (client, _client_peer) = tokio::io::duplex(4096);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(4096);
        let live = Arc::new(LiveBytes::default());
        // The request itself, counted when it left: 28 bytes on the wire, 23 of
        // them the body of one application_data record.
        live.from_client.store(28, Ordering::Relaxed);
        live.note_app_from_client(23, asked);

        let answer = [
            tls_record(22, b"ServerHello"),
            tls_record(20, &[0x01]),
            tls_record(21, &[0x01, 0x00]),
        ]
        .concat();
        let (_guard, control) = register_flow(direct_meta(Some("r7-handshake.example")));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let mut counted = crate::live::Counted::new(client, live.clone());
        let source = FixedSource::new(sample(10_000, 0, 0, 0));
        // Already queued on the upstream leg: a server that only ever sends
        // handshake, change-cipher-spec and alert records.
        upstream_peer.write_all(&answer).await.unwrap();

        let outcome = {
            let copy = copy_with_watchdog(
                &mut counted, &mut upstream, 0 as RawSocket, &source,
                live.clone(), &mut w, control.clone(), Some(&tx),
            );
            tokio::pin!(copy);
            tokio::select! {
                r = &mut copy => panic!("the copy must keep running: {r:?}"),
                _ = tokio::time::sleep(Duration::from_millis(1500)) => {}
            }
            match rx.try_recv() {
                Ok(ResetIntent::NoResponse(ResetScope::Smart { domain, .. })) => {
                    assert_eq!(domain.as_str(), "r7-handshake.example");
                }
                other => panic!("an unanswered request must still fire B, got {other:?}"),
            }
            assert_eq!(live.app_totals().1, 0, "a handshake record is not an answer");
            assert_eq!(live.totals().1, answer.len() as u64, "the raw upstream bytes did move");
            assert_eq!(
                control.current(),
                Some(Trigger::NoResponse),
                "protocol records cannot answer the request, so the breach stays current",
            );

            control.cancel();
            copy.await
        };
        match outcome {
            CopyOutcome::Stopped(Trigger::NoResponse) => {}
            other => panic!("the stop must carry the breach, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn guarded_copy_clears_b_once_the_upstream_sends_application_data() {
        // The mirror image: the same armed request, but this time the peer does
        // answer with an application_data record, so the tick after it passes
        // through the counter blames nothing.
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);

        let (client, _client_peer) = tokio::io::duplex(4096);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(4096);
        let live = Arc::new(LiveBytes::default());
        live.from_client.store(28, Ordering::Relaxed);
        live.note_app_from_client(23, asked);

        let (_guard, control) = register_flow(direct_meta(Some("r7-answered.example")));
        let (tx, _rx) = mpsc::channel::<ResetIntent>(8);
        let mut counted = crate::live::Counted::new(client, live.clone());
        let source = FixedSource::new(sample(10_000, 0, 0, 0));
        let answer = tls_record(23, b"HTTP/1.1 200 OK");

        let feed = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            upstream_peer.write_all(&answer).await.unwrap();
        });

        let outcome = {
            let copy = copy_with_watchdog(
                &mut counted, &mut upstream, 0 as RawSocket, &source,
                live.clone(), &mut w, control.clone(), Some(&tx),
            );
            tokio::pin!(copy);
            tokio::select! {
                r = &mut copy => panic!("the copy must keep running: {r:?}"),
                _ = tokio::time::sleep(Duration::from_millis(1500)) => {}
            }
            assert_eq!(live.app_totals().1, 15, "the answer is application payload");
            assert!(control.current().is_none(), "the newest tick must blame nothing");
            assert_eq!(control.last_trigger(), Some(Trigger::NoResponse), "the breach it did blame stays recorded");
            assert!(!control.is_healthy(), "one quiet tick does not restore the probe gate");

            control.cancel();
            copy.await
        };
        feed.await.unwrap();
        match outcome {
            CopyOutcome::Stopped(Trigger::NoResponse) => {}
            other => panic!("the stop must carry the breach, got {other:?}"),
        }
    }

    // ---- Task 4 fix: the intent channel is optional, the sample survives ----

    #[test]
    fn intents_is_optional_so_a_flow_can_run_before_the_coordinator_exists() {
        // The channel belongs to the CLI coordinator (Task 6). A relay that
        // starts first must get `None`, not a panic: pinning the return type is
        // what keeps the `expect` out of `intents()`.
        let got: Option<mpsc::Sender<ResetIntent>> = intents();
        let _ = got;
    }

    #[tokio::test]
    async fn guarded_copy_without_an_intent_channel_still_copies() {
        // No coordinator, no channel: the direct flow still relays bytes and the
        // copy still ends normally. This is the shape relay.rs uses whenever
        // `set_intent_sender` has not run.
        let (mut client, mut client_peer) = tokio::io::duplex(64);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9008, "hk"));
        let healthy = FixedSource::new(sample(10_000, 0, 0, 0));

        let feed = tokio::spawn(async move {
            upstream_peer.write_all(b"hello").await.unwrap();
            upstream_peer.shutdown().await.unwrap();
            let mut got = [0u8; 5];
            client_peer.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
            client_peer.shutdown().await.unwrap();
        });

        let mut w = Watchdog::new(Mode::Node, 500, Instant::now());
        let outcome = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &healthy,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        )
        .await;

        feed.await.unwrap();
        match outcome {
            CopyOutcome::Done(Ok((to_upstream, to_client))) => {
                assert_eq!((to_upstream, to_client), (0, 5));
            }
            other => panic!("a missing channel must not end the copy early: {other:?}"),
        }
        assert!(control.is_healthy(), "a finished copy must not mark the flow unhealthy");
    }

    #[tokio::test]
    async fn a_breached_flow_without_an_intent_channel_stays_alive_but_unhealthy() {
        // With no coordinator to ask for a reset, the copy must keep running
        // (nothing else would ever end it) and must not panic. The flow still
        // loses its healthy flag, so the probe gate sees the breach either way.
        let t0 = Instant::now();
        let stuck = sample(10_000, 8192, 100, 200);
        let mut w = Watchdog::new(Mode::Node, 500, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(60));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9009, "hk"));
        let source = FixedSource::new(stuck);

        let outcome = {
            let copy = copy_with_watchdog(
                &mut client, &mut upstream, 0 as RawSocket, &source,
                Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
            );
            tokio::pin!(copy);
            tokio::select! {
                r = &mut copy => panic!("a missing channel must not end the copy: {r:?}"),
                _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
            }
            assert!(source.calls() >= 2, "the tick loop must keep running, got {}", source.calls());
            assert!(!control.is_healthy(), "a breached flow must stop suppressing probes");

            control.cancel();
            copy.await
        };
        match outcome {
            CopyOutcome::Stopped(Trigger::InFlightStall) => {}
            other => panic!("the stop must carry the breach, got {other:?}"),
        }
        assert!(w.last_sample().is_some(), "the sample the breach was judged on is kept");
    }

    #[test]
    fn the_last_sample_survives_a_byte_only_breach() {
        // The panel wants RTT/in-flight/retransmits when the flow closes, so
        // `observe` must keep the sample even on a path that returns early.
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        assert!(w.last_sample().is_none(), "no sample has been read yet");
        w.note_app_bytes(10, 0, Some(t0), None);
        let stuck = TcpSample { state: 4, rtt_us: 12_345, bytes_in_flight: 8192,
            bytes_retrans: 77, timeout_episodes: 1, bytes_in: 100, bytes_out: 200 };
        assert_eq!(w.observe(&stuck, t0 + Duration::from_secs(60)), Trigger::NoResponse);
        let s = w.last_sample().expect("the sample is kept for the caller");
        assert_eq!((s.rtt_us, s.bytes_in_flight, s.bytes_retrans), (12_345, 8192, 77));
    }
}
