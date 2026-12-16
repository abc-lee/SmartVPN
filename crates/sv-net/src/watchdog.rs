#[cfg(any(windows, target_os = "macos"))]
mod shared {
// Per-flow watchdog: B (no upstream application data after a client request), C
// (in-flight bytes frozen), and sustained RTT above the mode threshold.

use crate::live::LiveBytes;
use crate::tcpinfo::{established, TcpSample};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
#[cfg(windows)]
use std::os::windows::io::RawSocket;
#[cfg(target_os = "macos")]
use std::os::fd::RawFd as RawSocket;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
pub use crate::flow_identity::*;

pub const NO_PROGRESS: Duration = Duration::from_secs(60);
pub const RTT_SUSTAIN: Duration = Duration::from_secs(30);
pub const IP_ONLY_RTT_MS: u32 = 300;
/// Cumulative retransmitted bytes that must accumulate while no upstream
/// application data arrives before the flow is considered half-dead.
pub const RETRANS_STALL_BYTES: u64 = 1024;
/// How long a flow is watched after a verified route change (§3.2 steps 4-5):
/// the cumulative retransmit counter is re-read for this long against the value
/// it carried when the probe round started, and growth closes the flow at once.
pub const RETRANS_WINDOW: Duration = Duration::from_secs(20);

/// One reset pass never closes more than this many flows: a stall that is
/// really the peer's fault must not take the whole tunnel down at once. The same
/// bound is the only thing that can hold a due pool entry back (§10.3 step 4).
pub const RESET_CAP: usize = 32;

/// How long a superseded direct flow may stay silent before the reaper closes
/// it (§25, §26 item 1). Below [`NO_PROGRESS`] on purpose: the route move is
/// already validated evidence, so what is being waited for is only the
/// application going quiet on a socket the routing table no longer uses.
pub const SUPERSEDED_GRACE_MS: u64 = 20_000;

/// How often the reaper loop scans the pool. One loop, one timer, and the scan
/// being frequent is what makes `RESET_CAP` a safe bound rather than a delay
/// (§10.3, owner rule 4).
pub const REAPER_SCAN_MS: u64 = 1_000;

/// How long a latched-but-open flow may sit before §19.3's residency sweep may
/// close it. Distinct from the grace above: this is capacity housekeeping for
/// flows the pool does not own, not a route-change verdict. It is the bound for
/// every terminal latch and for a **marked** `ProbePending` flow; the unmarked
/// `ProbePending` row ages on [`PROBE_PENDING_MAX_MS`] (90 s) instead.
pub const LATCHED_FLOW_MAX_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode { Node, SmartDirect, IpDirect }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    None, NoResponse, InFlightStall, RttSustained, RetransStall, ResetRequested,
    /// §3.2 step 1: a monitored domain's direct flow carries more retransmitted
    /// bytes than the previous readable sample reported.
    RetransDetected,
    /// §3.2 step 5: it carried more again inside the window a verified switch
    /// opened, measured against the value from before the probe round.
    RetransAfterSwitch,
}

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
            Trigger::RetransDetected | Trigger::RetransAfterSwitch => "retrans-loss",
            Trigger::ResetRequested => "reset-requested",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Watchdog {
    /// Which criteria set this watchdog applies: §3.2 gives `SmartDirect` its
    /// own, and the copy loop reads the mode back for the recovery action.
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
    /// §3.2 step 1: the cumulative retransmit count of the previous readable
    /// sample. `bytes_retrans` never resets, so the rule compares against this
    /// rather than reading an absolute threshold. `None` until the first sample.
    prev_retrans: Option<u64>,
    /// §3.2 steps 4-5: the post-switch window a verified commit opened for this
    /// flow, `None` while none is open.
    after_switch: Option<AfterSwitch>,
    /// Did the newest tick actually read TCP_INFO? The retrans rule needs the
    /// counter, so B's 60 s fallback is what a smart direct flow is judged on
    /// while it cannot be read.
    last_sample_ok: bool,
}

/// One post-switch observation window: when the verified commit happened, and the
/// cumulative retransmit count the flow carried when the growth was **detected**
/// — snapshotted on the detection tick, not at handoff pickup, because `observe`
/// keeps overwriting the newest sample all through the probe round and the
/// round's own retransmits must not raise the baseline the new route is judged
/// against (`None` until the first readable sample after the arm supplied one).
#[derive(Debug, Clone, Copy)]
struct AfterSwitch {
    anchor: Instant,
    baseline: Option<u64>,
}

impl Watchdog {
    pub fn new(mode: Mode, threshold_ms: u32, now: Instant) -> Self {
        Self {
            mode, threshold_ms,
            last_client_at: None, last_upstream_at: None,
            last_in_flight: 0, last_bytes_in: 0, last_bytes_out: 0,
            progress_at: now, rtt_since: None, last_sample: None,
            prev_retrans: None, after_switch: None, last_sample_ok: true,
        }
    }

    /// The most recent sample, whatever the trigger said about it. `None` until
    /// a sample has actually been read: a leg that cannot answer TCP_INFO
    /// reports nothing rather than zeroes.
    pub fn last_sample(&self) -> Option<TcpSample> {
        self.last_sample
    }

    /// Which criteria set this watchdog applies. §3.2's pre-probe address check is
    /// the monitored domain's rule, so the copy loop reads the mode back before it
    /// applies it: a node leg or an IP-only flow is never closed for sitting off a
    /// pin its row publishes.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// §3.2 step 4: a verified commit moved this flow's route, so the counter is
    /// watched for [`RETRANS_WINDOW`] from `at` against `baseline`. `baseline` is
    /// the counter as the detection tick recorded it — the round before the probe
    /// started — travelling with the handoff, not this tick's newest sample.
    /// `now` is the tick that picked the handoff up: a window that has already
    /// elapsed is not restarted from this tick.
    pub fn arm_after_switch_at(&mut self, at: Instant, now: Instant, baseline: Option<u64>) {
        if now.saturating_duration_since(at) >= RETRANS_WINDOW {
            self.after_switch = None;
            return;
        }
        self.after_switch = Some(AfterSwitch { anchor: at, baseline });
    }

    /// Is the post-switch window still being watched? The copy loop clears the
    /// flow's armed state as soon as this goes false.
    pub fn after_switch_open(&self) -> bool {
        self.after_switch.is_some()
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

    /// B as this mode applies it: every mode keeps it, except a monitored
    /// domain's direct flow, which keeps it only while its retransmit counter
    /// cannot be read (§3.2 step 7). The copy loop asks this, not
    /// [`Self::check_no_response`], because the retrans rule is that flow's
    /// slow-path criterion instead of B.
    pub fn no_response_for(&self, now: Instant) -> Trigger {
        if self.mode == Mode::SmartDirect && self.last_sample_ok {
            return Trigger::None;
        }
        self.check_no_response(now)
    }

    pub fn observe(&mut self, sample: &TcpSample, now: Instant) -> Trigger {
        // Recorded first: the caller reads these numbers back when the flow
        // closes, and a breach is exactly when they matter.
        self.last_sample = Some(*sample);
        self.last_sample_ok = true;
        // §3.2: for a monitored domain's direct flow the retransmit delta **is**
        // the slow-path verdict. B, C, `RetransStall` and `RttSustained` no
        // longer decide a route change for it, and B survives only as the
        // fallback for a leg whose TCP_INFO cannot be read, which belongs to
        // [`Self::observe_unreadable`] rather than to a sample that was read.
        if self.mode == Mode::SmartDirect {
            if let Some(mut window) = self.after_switch {
                if window.baseline.is_some_and(|b| sample.bytes_retrans > b) {
                    self.after_switch = None;
                    return Trigger::RetransAfterSwitch;
                }
                // The commit left no counter behind: the first readable sample
                // of the window is what later samples are compared against.
                if window.baseline.is_none() {
                    window.baseline = Some(sample.bytes_retrans);
                }
                // Inside the window a flat — or lower — sample says nothing, and
                // must not fall back to the delta rule: the counter is still
                // carrying the pre-switch value.
                self.prev_retrans = Some(sample.bytes_retrans);
                self.after_switch = if now.saturating_duration_since(window.anchor) >= RETRANS_WINDOW {
                    None
                } else {
                    Some(window)
                };
                return Trigger::None;
            }
            let grew = match self.prev_retrans {
                None => sample.bytes_retrans > 0,
                Some(prev) => sample.bytes_retrans > prev,
            };
            self.prev_retrans = Some(sample.bytes_retrans);
            if grew {
                return Trigger::RetransDetected;
            }
            return Trigger::None;
        }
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

    /// The tick could not read TCP_INFO at all, so no counter was available.
    /// A smart direct flow loses the retrans rule for that tick and is judged on
    /// B's byte-only evidence instead (§3.2 step 7); every other mode blames
    /// nothing, exactly as before.
    pub fn observe_unreadable(&mut self, now: Instant) -> Trigger {
        self.last_sample_ok = false;
        if self.mode != Mode::SmartDirect {
            return Trigger::None;
        }
        // A window whose samples cannot be read still ends on its own clock:
        // nothing was seen to grow, so the flow is left alone.
        if let Some(window) = self.after_switch {
            if now.saturating_duration_since(window.anchor) >= RETRANS_WINDOW {
                self.after_switch = None;
            }
        }
        self.check_no_response(now)
    }
}

// ---- Flow registry, reset scope, reset gate, guarded copy ----

/// Cancellation handle for one open flow.
pub struct FlowControl {
    pub meta: FlowMeta,
    cancel_tx: watch::Sender<bool>,
    /// Keep one receiver alive so `send(true)` always updates the value: a
    /// `watch` channel with no receivers refuses the send and the flag would
    /// never stick for a flow nobody is watching yet.
    _cancel_rx: watch::Receiver<bool>,
    /// Cleared the first time the watchdog breaches on this flow. A stalled
    /// flow is not evidence that the route is fine, so [`Self::is_healthy`]
    /// reports it as unhealthy from then on, and it is the flow
    /// [`cancel_unhealthy_scope`] is allowed to close. One-way on purpose: a quiet
    /// second proves nothing, so this never goes back to `true`.
    healthy: AtomicBool,
    /// What this flow is blamed for *right now*: the newest breach, cleared by
    /// the first tick that finds nothing. The flow record's `state` is read
    /// from this, which is what lets a recovered flow stop reading as stalled.
    current_trigger: Mutex<Option<Trigger>>,
    /// The most recent breach, current or not. A reset is a reaction to a
    /// breach, and the copy can be stopped a whole tick after the tick that
    /// recorded it, so this is what the flow reports as its reset reason.
    last_trigger: Mutex<Option<Trigger>>,
    /// §14.1: the latch and the supersession mark, in one locked struct. The
    /// commit site writes all three mark fields in a single acquisition; every
    /// reader takes one clone of the whole snapshot.
    grace: Mutex<GraceState>,
    /// §10.3 (S1): the newest application-payload instant in **either**
    /// direction, mirrored off [`crate::live::LiveBytes`] by this flow's own
    /// 1 s tick. The payload clocks themselves are private to [`Watchdog`], which
    /// the copy task owns and the registry never sees, so the reaper can only
    /// read them through here.
    payload_at: Mutex<Option<Instant>>,
    /// §3.2 step 4: the instant the verified commit opened this flow's
    /// post-switch window, with the detection round's retransmit baseline
    /// travelling beside it, waiting for the flow's own copy loop to pick them
    /// up. One writer (the commit point), one reader (the copy loop).
    post_switch_handoff: Mutex<Option<(Instant, Option<u64>)>>,
    /// §3.2 step 4: the retransmit count the copy loop's detection tick
    /// snapshotted ([`Self::note_pre_probe_retrans`]), kept until a verified
    /// commit takes it into the handoff — or until the round ends without one
    /// ([`Self::clear_pre_probe_retrans`]). The copy loop is the only writer, the
    /// commit point the only reader.
    pre_probe_retrans: Mutex<Option<u64>>,
    /// The end of that window. Its presence is what keeps the flow out of the
    /// superseded pool, the reaper and the residency sweep: for as long as it is
    /// set, the 20 s retrans verdict is the only thing allowed to close the flow.
    post_switch_until: Mutex<Option<Instant>>,
    /// §8: the quarantined peer this flow's post-switch window was armed for,
    /// with the quarantine stamp that was active at arm time. A no-growth
    /// window verdict clears only that entry (and only if the stamp is still
    /// the newest one); a growth close leaves it quarantined.
    post_switch_quarantine: Mutex<Option<(std::net::IpAddr, u64)>>,
    /// The raw TCP state the last readable TCP_INFO sample reported (§10.3, B1).
    /// It starts at 4 (`ESTABLISHED`): the copy loop only exists once a socket
    /// is connected, so a leg that cannot answer TCP_INFO still counts as live.
    tcp_state: AtomicU32,
    /// One Node intent per breach episode for a `via == "node"` flow, keyed by
    /// trigger class (0 none, 1 Retrans, 2 Other, 3 NoResponse) and reset by the
    /// first tick that blames nothing.
    node_intent_class: AtomicU8,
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
    /// the route recovered. This does **not** re-arm the recovery latch either
    /// (§14.6): a quiet tick never lets a `ProbePending` or terminal flow ask
    /// again.
    pub fn clear_current(&self) {
        *self.current_trigger.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// May this `via == "node"` flow emit `trigger` in the current breach
    /// episode? Retrans/Other are allowed once per episode (only while nothing
    /// has been emitted); NoResponse is allowed whenever NoResponse has not
    /// already been emitted, so it can upgrade an earlier Retrans/Other without
    /// a quiet tick in between. The slot is committed only after the intent is
    /// actually queued ([`Self::commit_node_intent_slot`]).
    pub fn node_slot_allows(&self, trigger: Trigger) -> bool {
        let class = node_intent_class(trigger);
        let stored = self.node_intent_class.load(Ordering::Relaxed);
        if class == NODE_INTENT_CLASS_NO_RESPONSE {
            stored != NODE_INTENT_CLASS_NO_RESPONSE
        } else {
            stored == NODE_INTENT_CLASS_NONE
        }
    }

    /// Spends the episode's slot for the trigger that was just enqueued.
    pub fn commit_node_intent_slot(&self, trigger: Trigger) {
        self.node_intent_class.store(node_intent_class(trigger), Ordering::Relaxed);
    }

    pub fn reset_node_intent_slot(&self) {
        self.node_intent_class.store(NODE_INTENT_CLASS_NONE, Ordering::Relaxed);
    }

    /// One clone of the whole grace state, taken under the lock (§14.1): the
    /// tick, the reaper, the admission test and the panel all evaluate *this*
    /// snapshot and never read two fields in separate acquisitions.
    pub fn grace(&self) -> GraceState {
        self.grace.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// §14.1: the commit site's mark. `supersede_reason`, `superseded_at` and
    /// `latch = Superseded` are written in **one** acquisition, which is what
    /// makes the invariant `supersede_reason.is_some() == superseded_at.is_some()`
    /// true at every point a reader can observe. The returned snapshot is what
    /// the pool entry copies its `superseded_at` from, so entry and field cannot
    /// disagree (Task 12).
    ///
    /// A later commit at a new rev re-writes all three; whether a re-mark at the
    /// *same* rev leaves `superseded_at` alone is the pool's rule to apply,
    /// because only the pool entry carries that rev (§10.3).
    ///
    /// This labels; it never closes. The only superseded close is Task 12's
    /// independent reaper, so a mark on its own leaves the socket running.
    pub fn mark_superseded(&self, reason: SupersedeReason, now: Instant) -> GraceState {
        let mut g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        g.supersede_reason = Some(reason);
        g.superseded_at = Some(now);
        g.latch = FlowLatch::Superseded;
        if g.latched_at.is_none() {
            g.latched_at = Some(now);
        }
        g.clone()
    }

    /// The mirrored application-payload clock, either direction; `None` while
    /// this flow has never carried payload, in which case the grace times from
    /// the mark alone.
    pub fn payload_at(&self) -> Option<Instant> {
        *self.payload_at.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The owning tick's write of that mirror (§10.3's write rule). Exactly one
    /// writer per flow — the reaper and the sweep only ever read it.
    pub fn note_payload_at(&self, at: Option<Instant>) {
        *self.payload_at.lock().unwrap_or_else(|e| e.into_inner()) = at;
    }

    /// §3.2 step 4: the commit point opens this flow's post-switch window. `now`
    /// is the commit instant; the window runs for [`RETRANS_WINDOW`] from it, and
    /// the copy loop picks the handoff up on its next tick. `baseline` is the
    /// retransmit count the detection tick snapshotted (§3.2 step 4), and it
    /// travels with the handoff so the probe round's own retransmits cannot raise
    /// it. Arming a flow whose window is already open neither restarts nor
    /// extends it.
    pub fn arm_post_switch(&self, now: Instant, baseline: Option<u64>) {
        let mut until = self.post_switch_until.lock().unwrap_or_else(|e| e.into_inner());
        if until.is_none() {
            *until = Some(now + RETRANS_WINDOW);
        }
        drop(until);
        let mut handoff = self.post_switch_handoff.lock().unwrap_or_else(|e| e.into_inner());
        if handoff.is_none() {
            *handoff = Some((now, baseline));
        }
    }

    /// The copy loop's read of the handoff: the instant the window was armed and
    /// the detection round's retransmit baseline, so the watchdog anchors its own
    /// window on the commit rather than on this tick and compares against the
    /// counter as it stood before the probe round started. It consumes the
    /// handoff and leaves the window armed.
    pub fn take_post_switch(&self) -> Option<(Instant, Option<u64>)> {
        self.post_switch_handoff.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// §3.2 step 4: the copy loop's snapshot of the counter on the tick that
    /// detected the growth — the count the flow carried when the probe round
    /// started. Only the first detection of a round records it: every later tick
    /// of that round still retransmits under the probe's own verdict, and its
    /// counts must not raise the baseline a later window is judged against.
    /// [`Self::take_pre_probe_retrans`] ends the round on a commit;
    /// [`Self::clear_pre_probe_retrans`] ends it when no commit comes.
    pub fn note_pre_probe_retrans(&self, bytes_retrans: u64) {
        let mut baseline = self.pre_probe_retrans.lock().unwrap_or_else(|e| e.into_inner());
        if baseline.is_none() {
            *baseline = Some(bytes_retrans);
        }
    }

    /// The commit point's read of that snapshot: it goes into the handoff, and
    /// the next detection starts a fresh baseline for the next round.
    pub fn take_pre_probe_retrans(&self) -> Option<u64> {
        self.pre_probe_retrans.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Ends a detection round that produced **no** commit: the gate refused, the
    /// round found nothing usable, the pass's budget expired, the request was
    /// abandoned, or the publication wake sent the flow back to its pre-emit
    /// latch. Nothing will ever carry this snapshot into a handoff, and the
    /// counter has kept moving since it was taken — left standing, it is a stale
    /// baseline for the life of the flow, and the next verified commit would arm
    /// its window against a count from a round that reset nothing. The first
    /// post-switch sample would then read as growth and close a flow the new
    /// route is serving fine. Every path that ends a round without a commit goes
    /// through here, so the next detection tick begins the next round's baseline.
    pub fn clear_pre_probe_retrans(&self) {
        *self.pre_probe_retrans.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Is a post-switch window open on this flow? The pool, the reaper and the
    /// residency sweep all step aside while it is.
    pub fn is_post_switch_armed(&self) -> bool {
        self.post_switch_until.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Records the quarantined peer whose post-switch window is being armed
    /// (§8). Called by the commit point after it verifies the address is inside
    /// an active quarantine episode; the first episode wins.
    pub fn note_post_switch_quarantine(&self, ip: std::net::IpAddr, at_ms: u64) {
        let mut entry = self
            .post_switch_quarantine
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if entry.is_none() {
            *entry = Some((ip, at_ms));
        }
    }

    /// The copy loop's report that the window ended with no growth: the flow
    /// goes back under the ordinary closers, and the episode's quarantined
    /// address is removed per-IP (only if no newer quarantine landed meanwhile).
    pub fn clear_post_switch_window(&self) {
        *self.post_switch_until.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let removed = self
            .post_switch_quarantine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((ip, at_ms)) = removed {
            if let Some(domain) = self.meta.domain.as_deref() {
                if !self.meta.profile.is_empty() && !domain.is_empty() {
                    crate::probe::clear_bad_address(
                        &self.meta.profile,
                        domain,
                        ip,
                        Some(at_ms),
                    );
                }
            }
        }
    }

    /// The window ended with growth (the flow is being closed): clear the
    /// window state but keep the episode's quarantine entry in place (§8).
    /// The stamp is refreshed so another flow armed for the same peer with the
    /// older stamp cannot clear it from its own no-growth expiry.
    pub fn clear_post_switch_window_keep_quarantine(&self) {
        *self.post_switch_until.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let removed = self
            .post_switch_quarantine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((ip, _at_ms)) = removed {
            if let Some(domain) = self.meta.domain.as_deref() {
                if !self.meta.profile.is_empty() && !domain.is_empty() {
                    crate::probe::refresh_quarantine(&self.meta.profile, domain, ip);
                }
            }
        }
    }

    /// The arming's other half: the supersession mark and label the previous
    /// commit stamped are the pool's claim on this flow, and the 20 s verdict
    /// replaces it, so the whole grace snapshot goes back to `Normal` with no
    /// marks. Like every other label here, this writes; it never closes.
    pub fn clear_supersede_for_armed(&self) {
        *self.grace.lock().unwrap_or_else(|e| e.into_inner()) = GraceState {
            latch: FlowLatch::Normal,
            latched_at: None,
            superseded_at: None,
            supersede_reason: None,
            pending_dropped: false,
        };
    }

    /// Is this still a live established connection, as the last readable
    /// TCP_INFO sample reported? State only (§10.3, B1): state == 4
    /// (`ESTABLISHED`) on both platforms.
    pub fn established(&self) -> bool {
        self.tcp_state.load(Ordering::Relaxed) == 4
    }

    /// The owning tick's write, from `TcpSample::state`. A sample that could
    /// not be read leaves the previous state alone.
    pub fn note_tcp_state(&self, state: u32) {
        self.tcp_state.store(state, Ordering::Relaxed);
    }

    /// The raw state the last readable sample reported — for tests of the
    /// mirror, not a decision input.
    pub fn tcp_state(&self) -> u32 {
        self.tcp_state.load(Ordering::Relaxed)
    }

    /// May the superseded-flow reaper close this socket? ESTABLISHED or
    /// CLOSE_WAIT — [`crate::tcpinfo::tcp_reapable`]. The grace pool closes on
    /// this so a peer-closed socket (CLOSE_WAIT) is not skipped forever.
    pub fn reapable(&self) -> bool {
        crate::tcpinfo::tcp_reapable(self.tcp_state.load(Ordering::Relaxed))
    }

    /// Kept for the existing tests; `on` writes ESTABLISHED, `!on` writes the
    /// platform's FIN_WAIT_1 — a state the reaper leaves to the copy loop.
    pub fn note_established(&self, on: bool) {
        let state = if on { 4 } else { crate::tcpinfo::TCPSTATE_FIN_WAIT_1 };
        self.tcp_state.store(state, Ordering::Relaxed);
    }

    /// Has a cancel already been issued for this flow? §10.3's step 1 reads the
    /// handle's own watch value: a flow that is on its way out is removed from
    /// the pool, not closed again.
    pub fn cancel_issued(&self) -> bool {
        *self.cancel_tx.borrow()
    }

    /// §14.5's first two columns: may this flow emit an intent, and if so the
    /// latch moves to `ProbePending` before the send. A `Superseded` flow may
    /// emit, and the emit does **not** clear, move or re-stamp its mark — the
    /// flow stays a reaper candidate throughout.
    pub fn arm_probe(&self, now: Instant) -> bool {
        let mut g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        if !matches!(g.latch, FlowLatch::Normal | FlowLatch::Superseded) {
            return false;
        }
        g.latch = FlowLatch::ProbePending;
        g.latched_at = Some(now);
        g.pending_dropped = false;
        true
    }

    /// The channel refused this flow's intent (§14.6). The flow keeps
    /// `ProbePending`; only the next round-outcome publication re-arms it, and
    /// past its residency bound — [`PROBE_PENDING_MAX_MS`] (90 s), or the pool's
    /// silence clock on [`LATCHED_FLOW_MAX_MS`] once the flow is marked — it
    /// becomes sweep-eligible instead of retrying on its own tick.
    pub fn note_dropped_intent(&self) {
        let mut g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        if g.latch == FlowLatch::ProbePending {
            g.pending_dropped = true;
        }
    }

    /// §15.2's terminal verdict for a flow whose request no longer matches the
    /// live row: the user edited the request, port or method between the dial and
    /// the reset, so this flow's evidence is about a different connection. The
    /// pass is abandoned with **no gate step**.
    ///
    /// §14.6: an **already terminal** latch is untouched, the way
    /// [`Self::note_outcome`] treats it. `Abandoned` over `Committed` would deny a
    /// close that did happen, and a re-stamped `latched_at` would restart the
    /// 300 s residency clock §19.3 measures on a flow that has been resting since
    /// its first verdict — the guard is under the same lock, so the verdict and
    /// its clock cannot be split by a concurrent label.
    pub fn abandon(&self, now: Instant) -> GraceState {
        // §3.2 step 4: no commit will come out of an abandoned pass, so the
        // detection round that led here is over without a handoff.
        self.clear_pre_probe_retrans();
        let mut g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        if !g.latch.terminal() {
            g.latch = FlowLatch::Abandoned;
            g.latched_at = Some(now);
        }
        g.clone()
    }

    /// §15.4/§17: the verdict one failure pass or node pass reached **for this
    /// flow**. The pass owns the label of every flow that joined the round it
    /// waited on, which is what keeps `ProbePending` from becoming a resting
    /// state once an answer exists: the publication wake deliberately leaves a
    /// covered flow where it is, because the arm is the pass's to run.
    ///
    /// `NoAlternative` and `Normal` are never applied to a marked flow (§14.5's
    /// second invariant): it goes back to its mark, because the pool entry — not
    /// the latch — is what will close it. `Committed` is the exception: a flow the
    /// pass pooled *and* closed has been closed by that pass, and the residual a
    /// `RESET_CAP`-bounded pass leaves open is labelled with the pass's verdict
    /// (§19.3), which is exactly the flow a sweep is allowed to attribute.
    ///
    /// §14.6: an **already terminal** latch is untouched — not relabelled, not
    /// re-stamped. A verdict already recorded for this flow is the answer it was
    /// given, and a later pass that happens to name the same id may not rewrite
    /// history: `Committed` over `Abandoned` would claim a close that never
    /// happened, and a re-stamped `latched_at` would restart the 90 s residency
    /// clock §19.3 measures. Only a verified commit (`mark_superseded`) or a
    /// re-mark puts a terminal flow back on the grace path.
    ///
    /// Like every other label here, this writes; it never closes and never touches
    /// the gate.
    pub fn note_outcome(&self, latch: FlowLatch, now: Instant) -> GraceState {
        self.note_outcome_for_round(latch, now, true)
    }

    /// The same label with the round's lifetime stated explicitly. `end_round`
    /// says whether this verdict closes the detection round whose retransmit
    /// baseline this flow carries.
    ///
    /// Everything that ends a round without a commit clears the snapshot (see
    /// [`Self::clear_pre_probe_retrans`]); the one verdict that must not is the
    /// verified commit's own pass latching its joiners `Normal` (§3.2 step 5):
    /// the commit point is still on its way to [`Self::take_pre_probe_retrans`],
    /// and a pass that waited for that commit may not take the baseline out from
    /// under the arming it is waiting behind.
    fn note_outcome_for_round(
        &self,
        latch: FlowLatch,
        now: Instant,
        end_round: bool,
    ) -> GraceState {
        if end_round && latch != FlowLatch::Committed {
            // §3.2 step 4: this verdict ends the round the flow joined without a
            // verified commit, so the retransmit baseline that round's detection
            // tick snapshotted has nothing left to travel in. `Committed` is the
            // one label that came out of a commit, and the commit point reads the
            // snapshot itself.
            self.clear_pre_probe_retrans();
        }
        let mut g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        if g.latch.terminal() {
            return g.clone();
        }
        let next = if g.marked() && matches!(latch, FlowLatch::NoAlternative | FlowLatch::Normal) {
            FlowLatch::Superseded
        } else {
            latch
        };
        if g.latch != next {
            g.latch = next;
            g.latched_at = Some(now);
        }
        g.clone()
    }

    /// §19.3's eligibility test for the residency sweep, for the **unmarked**
    /// case: a `ProbePending` flow that has been resting for the whole 90 s, and
    /// never a marked one. A marked flow rests on the pool's silence clock
    /// instead ([`LATCHED_FLOW_MAX_MS`], 300 s), which is what [`sweep_latched`]
    /// asks of it — and a marked flow can still reach `ProbePending`, because
    /// [`arm_probe`] keeps the mark (§14.5).
    pub fn probe_pending_overdue(&self, now: Instant) -> bool {
        let g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        !g.marked()
            && g.latch == FlowLatch::ProbePending
            && g.latched_at
                .is_some_and(|at| now.saturating_duration_since(at) >= Duration::from_millis(PROBE_PENDING_MAX_MS))
    }

    /// Applies §14.5's disposition column under the grace lock and returns what
    /// it decided. The mark fields are never written here: only a verified
    /// commit writes them (§14.5's first invariant). A published outcome spends
    /// the flow's one dropped-intent re-arm.
    pub fn settle_after_round(
        &self,
        slot: Option<&crate::probe::RoundOutcome>,
        now: Instant,
    ) -> LatchDisposition {
        let mut g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        let verdict = disposition(&g, &self.meta.identity, slot, now);
        if slot.is_some_and(|s| s.outcome.is_some()) {
            // The publication is the re-arm, and it is spent whether the flow
            // lands back at `Normal` or waits for its arm (§14.6).
            g.pending_dropped = false;
        }
        let next = match verdict {
            LatchDisposition::Covered
            | LatchDisposition::Waiting
            | LatchDisposition::SweepEligible
            | LatchDisposition::Terminal => None,
            LatchDisposition::Normal => Some(FlowLatch::Normal),
            LatchDisposition::Superseded => Some(FlowLatch::Superseded),
            LatchDisposition::NoAlternative => Some(FlowLatch::NoAlternative),
        };
        if let Some(latch) = next {
            if g.latch != latch {
                g.latch = latch;
                g.latched_at = Some(now);
            }
        }
        drop(g);
        // §3.2 step 4: everything except `Covered` and `Waiting` ends the round
        // this flow was waiting on without a commit reaching it — including
        // `SweepEligible`, a round that never published and has been dead for the
        // whole 90 s. The detection snapshot belongs to that round, so it ends
        // with it; a stale one would arm a later window against a count from a
        // round that reset nothing. A covered flow's round is the commit's own,
        // and the commit point reads the snapshot from there.
        if !matches!(verdict, LatchDisposition::Covered | LatchDisposition::Waiting) {
            self.clear_pre_probe_retrans();
        }
        verdict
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

/// The pool and the panel print a flow, and a raw dump of two mutexes plus a
/// watch channel would be noise: this is the routing-identity view §19's
/// `smart-flows` output needs, which is also what a pool log line names.
impl std::fmt::Debug for FlowControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.grace.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("FlowControl")
            .field("id", &self.meta.id)
            .field("key", &self.meta.key)
            .field("via", &self.meta.via)
            .field("route", &self.meta.route)
            .field("rev", &self.meta.identity.selection_rev)
            .field("healthy", &self.healthy.load(Ordering::Relaxed))
            .field("tcp_state", &self.tcp_state.load(Ordering::Relaxed))
            .field("carried_payload", &self.payload_at().is_some())
            .field("latch", &g.latch.label())
            .field("supersede", &g.supersede_reason.map(|r| r.label()))
            .finish()
    }
}

/// A flow's request that something upstream be reset. The CLI coordinator
/// (Task 6) confirms with a probe before acting, and the [`ResetGate`] bounds
/// how often the same scope may be reset.
///
/// Every variant carries the emitting flow's [`ProbeIdentity`] (§13): the
/// coordinator compares the five user-owned fields against the live row and
/// abandons the pass — latching that flow `Abandoned`, no gate step — when the
/// user edited the request under it. `intent_at` is stamped at emit and is what
/// lets §15.2 require the satisfying publication to be newer than the intent.
#[derive(Debug, Clone, PartialEq)]
pub enum ResetIntent {
    Node(ResetScope, NodeTrigger, ProbeIdentity),
    Smart(ResetScope, ProbeIdentity),
    /// B: the flow sent a request and no upstream byte came back for a whole
    /// [`NO_PROGRESS`] window. §15/§21 made this probe-first like every other
    /// breach: the coordinator quarantines what the flow blames, asks the
    /// scheduler for an alternative and **waits for the round's published
    /// verdict**, and closes only on a commit it can verify. An all-fail round
    /// closes nothing. A direct flow names its route or target here; a flow
    /// sitting on a node names the node instead (§17).
    NoResponse(ResetScope, ProbeIdentity),
    /// A half-dead stream (retransmits + no upstream application progress).
    /// Probe-first like B, but carries the actual peer so a v4 pin cannot hide a
    /// bad IPv6 connection (or vice versa).
    NoResponsePeer(ResetScope, Option<SocketAddr>, ProbeIdentity),
    /// §3.2: the retrans verdict of a monitored domain's direct flow — growth
    /// before any switch (`RetransDetected`), or growth inside a switch's window
    /// (`RetransAfterSwitch`). It names the same smart scope as [`Self::Smart`]
    /// and carries the peer the flow actually dialled, which is what lets the
    /// pass tell "this flow is off the selected address" from "the selected
    /// address is what retransmitted".
    SmartRetrans(ResetScope, Option<SocketAddr>, ProbeIdentity),
    Target(ResetScope, ProbeIdentity),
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
    // One id, one stamp: the identity that travels with every intent is the
    // registry's own key, so the coordinator can latch *this* flow (§13).
    meta.identity.id = id;
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let c = Arc::new(FlowControl {
        meta, cancel_tx, _cancel_rx: cancel_rx, healthy: AtomicBool::new(true),
        current_trigger: Mutex::new(None), last_trigger: Mutex::new(None),
        grace: Mutex::new(GraceState {
            latch: FlowLatch::Normal,
            latched_at: None,
            superseded_at: None,
            supersede_reason: None,
            pending_dropped: false,
        }),
        payload_at: Mutex::new(None),
        post_switch_handoff: Mutex::new(None),
        pre_probe_retrans: Mutex::new(None),
        post_switch_until: Mutex::new(None),
        post_switch_quarantine: Mutex::new(None),
        tcp_state: AtomicU32::new(4),
        node_intent_class: AtomicU8::new(NODE_INTENT_CLASS_NONE),
    });
    registry().lock().unwrap_or_else(|e| e.into_inner()).insert(id, c.clone());
    (FlowGuard(id), c)
}

fn unregister_flow(id: u64) {
    // The registry guard is released before the join-set prune: the publication
    // wake walks the registry while the outcome map is already unlocked, and the
    // two locks must never nest in the opposite order (§10.3's discipline).
    let removed = registry().lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    crate::probe::leave_rounds(id);
    // §8: a flow that ended (EOF/error/unregister) before its post-switch
    // window produced a growth verdict never failed the quarantine episode.
    // Clearing an already-consumed episode is a no-op; a growth keep already
    // refreshed its stamp and took the tracking snapshot.
    if let Some(control) = removed {
        control.clear_post_switch_window();
    }
}

/// Where a flow's recovery intent currently stands (§14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowLatch {
    /// No intent outstanding, no mark.
    Normal,
    /// An intent is in flight (or was dropped and not yet re-armed): a round for
    /// this flow is running, so this flow may not emit again.
    ProbePending,
    /// The route moved under a verified commit (§10.2). A *mark*, not a wait: it
    /// survives every other latch move.
    Superseded,
    NoAlternative,
    Committed,
    GateRefused,
    HostsFailed,
    StaleGeneration,
    Abandoned,
}

impl FlowLatch {
    /// §14.6: a terminal latch never re-arms — no intents, no probes, no gate
    /// steps from that flow.
    pub fn terminal(self) -> bool {
        matches!(
            self,
            FlowLatch::NoAlternative
                | FlowLatch::Committed
                | FlowLatch::GateRefused
                | FlowLatch::HostsFailed
                | FlowLatch::StaleGeneration
                | FlowLatch::Abandoned
        )
    }

    /// Stable name for the panel and the log (§23).
    pub fn label(self) -> &'static str {
        match self {
            FlowLatch::Normal => "normal",
            FlowLatch::ProbePending => "probe-pending",
            FlowLatch::Superseded => "superseded",
            FlowLatch::NoAlternative => "no-alternative",
            FlowLatch::Committed => "committed",
            FlowLatch::GateRefused => "gate-refused",
            FlowLatch::HostsFailed => "hosts-failed",
            FlowLatch::StaleGeneration => "stale-generation",
            FlowLatch::Abandoned => "abandoned",
        }
    }
}

/// The four grace fields of one flow, in **one** locked struct (§14.1, P2): the
/// commit writes the mark and the latch together, and the tick, the reaper and
/// the admission test all read them, so a reader must never see
/// `supersede_reason` set while `latch` still names the pre-commit state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraceState {
    pub latch: FlowLatch,
    /// `None` until the latch first moves.
    pub latched_at: Option<Instant>,
    /// `None` until the flow is marked (P3).
    pub superseded_at: Option<Instant>,
    pub supersede_reason: Option<SupersedeReason>,
    /// The intent this flow emitted could not be queued (§14.6). It is spent by
    /// the next publication, which re-arms the flow **once**; the flow's own
    /// tick never re-arms it.
    pub pending_dropped: bool,
}

impl GraceState {
    pub fn marked(&self) -> bool {
        self.supersede_reason.is_some()
    }

    /// §14.1 P3: the mark is one fact. There is no state with one of the two
    /// fields set and the other not, so the silence window never has to guess.
    pub fn mark_is_whole(&self) -> bool {
        self.supersede_reason.is_some() == self.superseded_at.is_some()
    }
}

/// What §14.5 says to do with a flow when a round outcome is published (or when
/// the wake finds the flow outside that outcome's reach).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatchDisposition {
    /// Covered, and the outcome names a route: the flow takes that arm (§15.4).
    /// The pass owns the next label, so the latch stays put here.
    Covered,
    /// §14.4: the round this flow is waiting on is still running, so
    /// `ProbePending` is a legitimate rest — never `NoAlternative`.
    Waiting,
    /// Back to the pre-emit latch: `Normal`.
    Normal,
    /// Back to `Superseded`, with the original `superseded_at` (§14.5's last
    /// column, and the only resting place for a marked `ProbePending` flow).
    Superseded,
    /// The covered flow's outcome says the round finished with nothing usable.
    NoAlternative,
    /// An unmarked `ProbePending` flow past [`PROBE_PENDING_MAX_MS`] (90 s):
    /// sweep-eligible (§19.3). A **marked** waiter never reports this — §14.5
    /// sends it back to `Superseded`, and §19.3 judges it by the pool's silence
    /// clock ([`LATCHED_FLOW_MAX_MS`], 300 s), not by this 90 s bound.
    SweepEligible,
    /// A terminal latch is unchanged by a round outcome (§14.6).
    Terminal,
}

/// §14.5, the one transition table's disposition column, as a pure function of
/// the flow's grace snapshot, its identity and the round slot for its
/// (profile, domain). Every cell of that table is asserted in the tests; nothing
/// else in the design states an emitter filter or a join disposition.
pub fn disposition(
    state: &GraceState,
    identity: &ProbeIdentity,
    slot: Option<&crate::probe::RoundOutcome>,
    now: Instant,
) -> LatchDisposition {
    if state.latch.terminal() {
        return LatchDisposition::Terminal;
    }
    let published = slot.is_some_and(|s| s.outcome.is_some());
    let overdue = state.latch == FlowLatch::ProbePending
        && state
            .latched_at
            .is_some_and(|at| now.duration_since(at) >= Duration::from_millis(PROBE_PENDING_MAX_MS));
    // §14.6 first: the channel refused this flow's intent, so the probe was never
    // told about it. Whatever sits in the join set, that flow owes its own next
    // intent, and the publication is its one re-arm back to the pre-emit latch —
    // letting a covering outcome swallow the re-arm would strand the flow in
    // `ProbePending` until the sweep. A marked flow lands back on its mark.
    if published && state.latch == FlowLatch::ProbePending && state.pending_dropped {
        return if state.marked() {
            LatchDisposition::Superseded
        } else {
            LatchDisposition::Normal
        };
    }
    // A marked flow is never covered: its identity rev predates the commit that
    // marked it while every round starts at the live rev, and no rule re-stamps
    // it. Checking `marked` first is what keeps that invariant true even for a
    // fixture whose join set and rev would otherwise line up (§14.5's second
    // invariant — the authority for the `ProbePending` and `Superseded` cells).
    // Coverage is also never owed to a flow that is not waiting: only a
    // `ProbePending` flow takes a covered outcome, the way [`note_scope_outcome`]
    // filters. A flow already back at its pre-emit latch — re-armed by this same
    // wake or by a pass whose budget expired — stopped waiting on the round, and
    // a join set that still remembers it must not hand it that round's verdict
    // as a terminal label.
    if published
        && state.latch == FlowLatch::ProbePending
        && !state.marked()
        && slot.is_some_and(|s| identity.covered_by(s))
    {
        return match slot.and_then(|s| s.outcome.as_ref()) {
            Some(crate::probe::Outcome::NoAlternative)
            | Some(crate::probe::Outcome::Inconclusive) => LatchDisposition::NoAlternative,
            _ => LatchDisposition::Covered,
        };
    }
    if state.marked() {
        return LatchDisposition::Superseded;
    }
    match state.latch {
        FlowLatch::ProbePending => {
            if published {
                LatchDisposition::Normal
            } else if overdue {
                LatchDisposition::SweepEligible
            } else {
                LatchDisposition::Waiting
            }
        }
        FlowLatch::Superseded => LatchDisposition::Superseded,
        _ => LatchDisposition::Normal,
    }
}

/// How long an **unmarked** `ProbePending` flow may rest before §19.3's residency
/// sweep may take it: the same 90 s as a round outcome's TTL, so an uncovered
/// joiner and a dropped intent both end up closable rather than immortal. Two
/// other latches age on a different, longer clock — see [`LATCHED_FLOW_MAX_MS`]
/// (300 s): a `ProbePending` flow that is **marked** is judged by the pool's
/// silence predicate rather than by this bound, and so is every terminal latch.
pub const PROBE_PENDING_MAX_MS: u64 = 90_000;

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
/// tunnel down at once. A flow with a post-switch window open is spared too, as
/// it is by the pool, the reaper and the residency sweep: the commit that armed
/// it may have been another flow's, and while that window runs the 20 s re-read
/// is the only thing allowed to close the flow.
pub fn cancel_unhealthy_scope(scope: &ResetScope, cap: usize) -> usize {
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| !c.is_healthy() && c.meta.matches(scope) && !c.is_post_switch_armed())
        .cloned().collect();
    let n = hits.len().min(cap);
    for c in hits.into_iter().take(n) { c.cancel(); }
    n
}

// ---- Task 12: the superseded pool and the 1 s grace reaper (§10.3) ----

/// One superseded flow waiting out its silence deadline.
///
/// Membership here — and nothing else — is what makes a flow a reaper candidate.
/// The `healthy` flag, the latch label, the reason and the gate are never
/// consulted by the decision: the incident's five sockets were healthy, so any
/// decision that read a health flag would have reached none of them (§10.3).
#[derive(Debug, Clone)]
pub struct SupersededEntry {
    /// The registry key this entry was taken under.
    pub id: u64,
    pub control: Arc<FlowControl>,
    /// When the commit retired the address this flow was dialling.
    pub superseded_at: Instant,
    /// The `rev_new` of that commit, and the only rev the stamp rule compares
    /// against (§10.2, P2): this design never reads the live row's rev.
    pub rev: u64,
    pub reason: SupersedeReason,
    /// The newest application-payload mirror the reaper has seen. The silence
    /// clock runs from the later of this and `superseded_at`.
    pub payload_at: Option<Instant>,
}

fn pool() -> &'static Mutex<HashMap<u64, SupersededEntry>> {
    static POOL: OnceLock<Mutex<HashMap<u64, SupersededEntry>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Default)]
struct ReaperCounters {
    scans: AtomicU64,
    closed: AtomicU64,
    deferred_by_cap: AtomicU64,
    dropped_ended: AtomicU64,
    panics: AtomicU64,
}

fn counters() -> &'static ReaperCounters {
    static C: OnceLock<ReaperCounters> = OnceLock::new();
    C.get_or_init(ReaperCounters::default)
}

/// The engine's reaper counters (§23's `reaper { scans, closed, deferred_by_cap,
/// panics }`). They are counters, not a log line: a scan that died and a scan
/// that found nothing must be distinguishable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaperStats {
    pub scans: u64,
    pub closed: u64,
    pub deferred_by_cap: u64,
    pub dropped_ended: u64,
    pub panics: u64,
}

pub fn reaper_stats() -> ReaperStats {
    let c = counters();
    ReaperStats {
        scans: c.scans.load(Ordering::Relaxed),
        closed: c.closed.load(Ordering::Relaxed),
        deferred_by_cap: c.deferred_by_cap.load(Ordering::Relaxed),
        dropped_ended: c.dropped_ended.load(Ordering::Relaxed),
        panics: c.panics.load(Ordering::Relaxed),
    }
}

/// `superseded_pool { entries, oldest_silence_ms }` (§23): the pool's size
/// against the flow cap, and how long the closest entry has been silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub entries: usize,
    pub oldest_silence_ms: u64,
}

pub fn superseded_pool_stats(now: Instant) -> PoolStats {
    let p = pool().lock().unwrap_or_else(|e| e.into_inner());
    PoolStats {
        entries: p.len(),
        oldest_silence_ms: p.values().map(|e| silence_ms(e, now)).max().unwrap_or(0),
    }
}

/// How long this entry has carried no application payload, measured from the
/// later of the mark and the last payload (§10.3's owner wording).
fn silence_ms(entry: &SupersededEntry, now: Instant) -> u64 {
    let anchor = entry.payload_at.unwrap_or(entry.superseded_at).max(entry.superseded_at);
    now.saturating_duration_since(anchor).as_millis() as u64
}

/// Mark this domain's superseded direct-origin flows and put them in the pool.
/// It performs **no** `ResetGate` operation — neither `ready()` nor `commit()` —
/// at any entry count (§10.3 step 0, D32): the `smart:{profile}:{domain}` key
/// belongs to the §15 emergency pass alone, and a close driven by a validated
/// route move must never wait behind that pass's cooldown.
///
/// `rev_new` is the rev the calling commit published, per §10.2, and
/// `published` is the route that commit wrote (`smart::route_id_for` of the row
/// it committed). Both are the commit's own facts rather than a read of the live
/// row: the netstack's install may not have landed yet, and a mismatch measured
/// against the old route would call a retired flow current.
///
/// Returns the number of entries this commit now holds, which is also the
/// marking count. Like marking itself, this closes nothing.
pub fn pool_superseded(
    profile: &str,
    domain: &str,
    rev_new: u64,
    published: crate::smart::RouteId,
    reason: SupersedeReason,
    now: Instant,
) -> usize {
    // The pool is keyed by flow id and can only hold flows the registry holds,
    // and the registry is bounded by the flow gate, so `MAX_CONCURRENT_FLOWS` is
    // the pool's bound by construction. The bound is still checked on insert so
    // the refusal path is a code path and not an assumption.
    pool_superseded_bounded(profile, domain, rev_new, published, reason, now, crate::decision::MAX_CONCURRENT_FLOWS)
}

fn pool_superseded_bounded(
    profile: &str,
    domain: &str,
    rev_new: u64,
    published: crate::smart::RouteId,
    reason: SupersedeReason,
    now: Instant,
    cap: usize,
) -> usize {
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| {
            c.meta.profile == profile
                && c.meta.domain.as_deref() == Some(domain)
                // §10.2: the origin filter is absolute. Only a direct-origin
                // flow is marked here — never a tunnel flow, never a reject.
                && c.meta.via == "direct"
                // Superseded means the route or the rev this flow was dialled
                // under is not the one the commit published (§10.2's filter, on
                // `ProbeIdentity`, which is where the dial-time route and rev are
                // recorded).
                && (c.meta.identity.route != Some(published)
                    || c.meta.identity.selection_rev != rev_new)
                // A flow under a post-switch window is judged by that window's
                // retrans verdict, never by the pool's silence clock (§3.2).
                && !c.is_post_switch_armed()
        })
        .cloned()
        .collect();

    let mut pooled = 0;
    for c in hits {
        let id = c.meta.id;
        let seen = pool().lock().unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .map(|e| (e.rev, e.superseded_at));
        // §10.2's stamp rule, on the entry's rev and never the live row's: a
        // receipt at the same rev re-labels without pushing the grace clock out,
        // only a newer commit restarts it.
        let stamp = match seen {
            Some((entry_rev, entry_at)) if rev_new <= entry_rev => {
                if rev_new < entry_rev {
                    // A late receipt from an older round changes nothing.
                    continue;
                }
                entry_at
            }
            _ => now,
        };
        // One lock writes mark + stamp + label (Task 11), and the stamp written
        // is read back out of that same snapshot, so the field and the entry
        // cannot disagree.
        let marked = c.mark_superseded(reason, stamp);
        let entry = SupersededEntry {
            id,
            control: c.clone(),
            superseded_at: marked.superseded_at.unwrap_or(stamp),
            rev: rev_new,
            reason,
            payload_at: c.payload_at(),
        };
        let mut p = pool().lock().unwrap_or_else(|e| e.into_inner());
        if !p.contains_key(&id) && p.len() >= cap {
            // P4: the refusal path is closed, not fatal. No entry is added, and
            // the mark stays: a marked-but-unpooled flow is exactly what §19.3's
            // silence pass judges on the pool's clock, so a refused socket is
            // owned by the residency sweep and never left stranded.
            drop(p);
            tracing::warn!("watchdog: pool insert refused at bound ({cap}): {domain} flow {id}");
            continue;
        }
        p.insert(id, entry);
        pooled += 1;
    }
    pooled
}

/// §3.2 step 4: the commit point's alternative to [`pool_superseded`] for a
/// round that moved a monitored domain's direct route. Every direct flow the move
/// left behind gets a post-switch window instead of a silence deadline: its own
/// copy loop re-reads the cumulative retransmit counter for [`RETRANS_WINDOW`]
/// against the value it carried when the round started, and closes the flow only
/// if that value grew.
///
/// `rev_new` and `published` are the commit's own facts, exactly as in §10.2's
/// marking filter: the flows to arm are the ones dialled under a route or rev this
/// commit retired, direct-origin only. A flow already on its way out is left
/// alone, and one whose window is already open is not handed a second one.
///
/// Arming replaces the pool's claim on the flow, so an entry from the earlier
/// mark is removed and the mark itself is cleared. Like marking, this closes
/// nothing. Returns how many flows were armed.
pub fn arm_after_switch(
    profile: &str,
    domain: &str,
    rev_new: u64,
    published: crate::smart::RouteId,
    now: Instant,
) -> usize {
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| {
            c.meta.profile == profile
                && c.meta.domain.as_deref() == Some(domain)
                && c.meta.via == "direct"
                && (c.meta.identity.route != Some(published)
                    || c.meta.identity.selection_rev != rev_new)
                && !c.cancel_issued()
                && !c.is_post_switch_armed()
        })
        .cloned()
        .collect();

    let mut armed = 0;
    for c in hits {
        // §8: the flow's peer is the address this retrans episode quarantined;
        // record it with its stamp if it is still the active quarantine entry,
        // so a no-growth window verdict can clear exactly that address.
        let peer_ip = c.meta.peer.unwrap_or(c.meta.target).ip();
        if let Some(at_ms) = crate::probe::bad_pin_entry_at(&c.meta.profile, domain, peer_ip) {
            c.note_post_switch_quarantine(peer_ip, at_ms);
        }
        // Arm **first**: from this instant the pool, the reaper and the residency
        // sweep all step aside for this flow. Clearing the mark and dropping the
        // pool entry first left a window in which a scan could still see the old
        // mark on a flow nobody had armed yet, and close it on the pool's silence
        // clock instead of leaving the 20 s verdict to decide.
        c.arm_post_switch(now, c.take_pre_probe_retrans());
        c.clear_supersede_for_armed();
        pool().lock().unwrap_or_else(|e| e.into_inner()).remove(&c.meta.id);
        armed += 1;
    }
    if armed > 0 {
        tracing::info!("watchdog: post-switch retrans window armed for {armed} direct flow(s) of {domain}");
    }
    armed
}

/// One reaper pass: closes at most `cap` superseded flows and reports how many.
///
/// The decision order is §10.3's, and it reads exactly three facts about the
/// flow: whether the registry still holds it, whether its payload mirror moved,
/// and whether its TCP state is still ESTABLISHED. `healthy`, the latch label,
/// the reason and the gate are deliberately not consulted.
pub fn reap_superseded(now: Instant, cap: usize) -> usize {
    let entries: Vec<SupersededEntry> = pool()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values().cloned().collect();
    let alive: HashSet<u64> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .keys().copied().collect();

    let mut gone: Vec<u64> = Vec::new();
    let mut kept: Vec<(u64, Option<Instant>)> = Vec::new();
    let mut due: Vec<SupersededEntry> = Vec::new();
    for entry in entries {
        // Step 1: the registry is the flow's lifetime. A flow the registry has
        // lost, or whose cancel is already out, leaves the pool with nothing
        // decided — the pool keeps no handle for a dead flow.
        if !alive.contains(&entry.id) || entry.control.cancel_issued() {
            gone.push(entry.id);
            continue;
        }
        // §3.2: a flow under a post-switch window is left in the pool, clocks
        // intact: the 20 s verdict decides its close, and a window that ends
        // without growth puts it back on this clock on the next scan.
        if entry.control.is_post_switch_armed() {
            continue;
        }
        // Step 2: application payload in either direction restarts the silence
        // clock, and the entry adopts the newest mirror the tick published.
        let mirror = entry.control.payload_at();
        if mirror.is_some_and(|p| entry.payload_at.map_or(true, |old| p > old)) {
            kept.push((entry.id, mirror));
            continue;
        }
        // Step 3: silence since the later of the mark and the last payload, on a
        // socket still ESTABLISHED — or CLOSE_WAIT: the peer closed but this
        // side has not, which is exactly the socket the client is still holding
        // open on a dead route. Skipping it left the entry pooled forever.
        if silence_ms(&entry, now) >= SUPERSEDED_GRACE_MS && entry.control.reapable() {
            due.push(entry);
        }
    }

    // Step 4: the cap is the only thing that holds a due entry back, oldest
    // supersession first; what it holds back stays pooled, clocks intact.
    due.sort_by_key(|e| e.superseded_at);
    let closed = due.len().min(cap);
    let deferred = due.len() - closed;
    let dropped = gone.len();

    // Step 5: `cancel()` is the only close in this design and the only thing the
    // pool ever does to a flow besides holding a handle. `ResetGate` appears
    // nowhere on this path.
    let mut close: Vec<u64> = Vec::new();
    for e in due.into_iter().take(closed) {
        e.control.cancel();
        close.push(e.id);
    }
    {
        let mut p = pool().lock().unwrap_or_else(|e| e.into_inner());
        for id in gone.into_iter().chain(close) { p.remove(&id); }
        for (id, at) in kept {
            if let Some(e) = p.get_mut(&id) { e.payload_at = at; }
        }
    }

    let c = counters();
    c.closed.fetch_add(closed as u64, Ordering::Relaxed);
    c.deferred_by_cap.fetch_add(deferred as u64, Ordering::Relaxed);
    c.dropped_ended.fetch_add(dropped as u64, Ordering::Relaxed);
    if closed > 0 {
        tracing::info!("watchdog: superseded grace expired: closed {closed} stale flow(s)");
    }
    closed
}

/// Has `at` been behind us for at least `limit_ms`?
fn overdue(at: Option<Instant>, now: Instant, limit_ms: u64) -> bool {
    at.is_some_and(|at| now.saturating_duration_since(at) >= Duration::from_millis(limit_ms))
}

/// The pool's silence predicate read from the live mirror (§19.3, P5). A flow
/// the pool refused, and a `ProbePending` row that was marked, share one clock
/// with the pool — [`LATCHED_FLOW_MAX_MS`] (300 s), measured from the mark and
/// restarted by payload — not the 90 s `ProbePending` bound. A flow that resumed
/// carrying payload is not swept despite its latch.
fn silence_expired(control: &FlowControl, superseded_at: Option<Instant>, now: Instant, limit_ms: u64) -> bool {
    let Some(at) = superseded_at else { return false };
    let anchor = control.payload_at().map_or(at, |p| at.max(p));
    now.saturating_duration_since(anchor) >= Duration::from_millis(limit_ms)
}

/// §19.3's residency pass, run by the reaper's loop: one registry walk per scan
/// that closes latched-but-open flows which have outstayed their bound.
///
/// The pool is exempt — a pooled flow's close is the pool pass's business, and
/// this pass never reaps one or relabels it — as is `Normal`. A marked flow
/// outside the pool is judged by the pool's own silence predicate, not by its
/// latch's residence time.
pub fn sweep_latched(now: Instant, cap: usize) -> usize {
    let flows: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values().cloned().collect();
    let pooled: HashSet<u64> = pool().lock().unwrap_or_else(|e| e.into_inner())
        .keys().copied().collect();

    let mut victims: Vec<Arc<FlowControl>> = Vec::new();
    for c in flows {
        if pooled.contains(&c.meta.id) {
            continue;
        }
        // §3.2: the post-switch window owns this flow's close, so the residency
        // bound never takes it — including a flow that is resting because a
        // probe found no new path.
        if c.is_post_switch_armed() {
            continue;
        }
        let g = c.grace();
        // §3.2 steps 2 and 6, §3.3's last constraint: a monitored domain's direct
        // flow resting on `NoAlternative` (its round measured nothing usable) or
        // `GateRefused` (the throttled failure channel refused to measure again) was
        // never answered with a new route, so there is no stale route to reap it for:
        // it keeps running on the one it has until the application or TCP ends it,
        // and it is not re-probed this round. Every other terminal latch says a pass
        // did close, abandon or refuse-to-verify something, and its residency bound
        // still owns the flow — as it owns these two labels on a flow this rule does
        // not speak for (a node leg, or a target with no row).
        if c.meta.via == "direct"
            && c.meta.domain.is_some()
            && matches!(g.latch, FlowLatch::NoAlternative | FlowLatch::GateRefused)
        {
            continue;
        }
        let due = match g.latch {
            FlowLatch::Normal => false,
            FlowLatch::ProbePending => {
                if g.marked() {
                    silence_expired(&c, g.superseded_at, now, LATCHED_FLOW_MAX_MS)
                } else {
                    // One rule for the unmarked ProbePending bound: the flow's own
                    // §19.3 eligibility test, not a second copy of it here.
                    c.probe_pending_overdue(now)
                }
            }
            FlowLatch::Superseded => silence_expired(&c, g.superseded_at, now, LATCHED_FLOW_MAX_MS),
            FlowLatch::NoAlternative
            | FlowLatch::Committed
            | FlowLatch::GateRefused
            | FlowLatch::HostsFailed
            | FlowLatch::StaleGeneration
            | FlowLatch::Abandoned => overdue(g.latched_at, now, LATCHED_FLOW_MAX_MS),
        };
        if due { victims.push(c); }
    }
    let n = victims.len().min(cap);
    for c in victims.into_iter().take(n) { c.cancel(); }
    if n > 0 {
        tracing::info!("watchdog: residency sweep closed {n} latched flow(s)");
    }
    n
}

/// One scan's synchronous body: the pool pass, then the residency pass. The
/// reaper loop calls this; both passes are separately callable because a caller
/// that wants to prove one of them must not have to arrange the other.
pub fn reap_and_sweep(now: Instant) {
    reap_superseded(now, RESET_CAP);
    sweep_latched(now, RESET_CAP);
}

/// The reaper loop: one scan every [`REAPER_SCAN_MS`], the whole body inside
/// `catch_unwind`, and no exit path but shutdown.
///
/// This loop is the only thing that closes a superseded socket, so a scan that
/// unwinds is counted and followed by the next one — the loop is never itself the
/// thing that dies (P6). A scan's panic may leave an entry in the pool; it does
/// not corrupt it, and the next scan sees the same clocks.
pub async fn reaper_loop<F>(body: F)
where
    F: Fn(Instant) + Send + 'static,
{
    let mut tick = tokio::time::interval(Duration::from_millis(REAPER_SCAN_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        counters().scans.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(now))).is_err() {
            counters().panics.fetch_add(1, Ordering::Relaxed);
            tracing::error!("watchdog: superseded scan panicked, continuing");
        }
    }
}

/// The engine's one reaper task, spawned at the same point as the other
/// background tasks. One loop per process, no per-domain or per-round loop
/// anywhere.
pub fn spawn_reaper() -> tokio::task::JoinHandle<()> {
    tokio::spawn(reaper_loop(reap_and_sweep))
}

/// Test seam: the pool is one process-wide map with no scope, so every test that
/// reads it owns one lock and starts from an empty pool. `probe`'s receipt tests
/// take the same lock, being in the same binary.
#[cfg(test)]
pub(crate) fn pool_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static L: OnceLock<Mutex<()>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) fn drain_superseded_pool() {
    pool().lock().unwrap_or_else(|e| e.into_inner()).clear();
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeTrigger {
    Retrans,
    NoResponse,
    Other,
}

fn node_trigger(trigger: Trigger) -> NodeTrigger {
    match trigger {
        Trigger::RetransStall | Trigger::RetransDetected | Trigger::RetransAfterSwitch => {
            NodeTrigger::Retrans
        }
        Trigger::NoResponse => NodeTrigger::NoResponse,
        _ => NodeTrigger::Other,
    }
}

const NODE_INTENT_CLASS_NONE: u8 = 0;
const NODE_INTENT_CLASS_RETRANS: u8 = 1;
const NODE_INTENT_CLASS_OTHER: u8 = 2;
const NODE_INTENT_CLASS_NO_RESPONSE: u8 = 3;

fn node_intent_class(trigger: Trigger) -> u8 {
    match node_trigger(trigger) {
        NodeTrigger::Retrans => NODE_INTENT_CLASS_RETRANS,
        NodeTrigger::Other => NODE_INTENT_CLASS_OTHER,
        NodeTrigger::NoResponse => NODE_INTENT_CLASS_NO_RESPONSE,
    }
}

fn reset_intent(meta: &FlowMeta, trigger: Trigger, intent_at: u64) -> ResetIntent {
    // §13: the identity the flow was dialled under, stamped with the clock its
    // await orders on. The scope fields and the identity come from the same
    // registration, so they cannot describe two different flows.
    let mut identity = meta.identity.clone();
    identity.intent_at = intent_at;
    // §17: every breach of a flow sitting on a node names that node's leg,
    // including B. The old rule sent a `NoResponse` on a node flow into the Smart
    // scope, where a row that had never published a pin carried `pin_fp` 0 and the
    // coordinator closed it with nothing to confirm against; the node intent is the
    // honest scope for it, and §17's node pass is what may close it.
    if matches!(
        trigger,
        Trigger::NoResponse | Trigger::InFlightStall | Trigger::RttSustained | Trigger::RetransStall
            | Trigger::RetransDetected | Trigger::RetransAfterSwitch
    ) && meta.via == "node"
    {
        return ResetIntent::Node(
            ResetScope::Node {
                node: meta.node.clone().unwrap_or_default(),
                endpoint_fp: meta.endpoint_fp,
                peer: meta.peer.unwrap_or(meta.target),
                // Node evidence says nothing about the other domains that share
                // this endpoint, so the scope stays inside this flow's route.
                domain: meta.domain.clone(),
                state: meta.state,
            },
            node_trigger(trigger),
            identity,
        );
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
        // pin and ask for an alternative. This stays the pass a monitored
        // domain's direct flow uses when B fires on a leg whose retransmit
        // counter cannot be read (§3.2 step 7): the retrans pass below never
        // closes, so a flow whose counter stayed unreadable would have no close
        // path left once its window expired, while this one closes after a
        // verified commit (`close_after_gate`) and asks on the same throttled
        // failure channel.
        Trigger::NoResponse => ResetIntent::NoResponse(scope, identity),
        Trigger::RetransStall => ResetIntent::NoResponsePeer(scope, meta.peer, identity),
        // §3.2: the retrans rule asks for its own pass — the pre-switch address
        // check and the 20 s verdict — rather than this trio's quarantine-and-
        // close. Only a direct-origin flow reaches here: a flow sitting on a
        // node was answered for above.
        Trigger::RetransDetected | Trigger::RetransAfterSwitch => {
            ResetIntent::SmartRetrans(scope, meta.peer, identity)
        }
        _ if matches!(scope, ResetScope::Smart { .. }) => ResetIntent::Smart(scope, identity),
        _ => ResetIntent::Target(scope, identity),
    }
}

/// §3.2 step 3: the address question a retrans verdict has to answer **before**
/// it asks for a probe. The rule only speaks for a flow the current selection
/// still owns: a flow dialled at an address the live row no longer publishes is
/// already sitting on a retired route, and a fresh measurement says nothing it
/// could act on — the correct move is to end that flow now and let the app redial
/// under the live route. Everything that says "this flow is not on the selected
/// address" answers the same way here: no row under this profile in the live
/// snapshot, a row that moved into the tunnel (its direct re-measurement is the
/// 60 s timed round's job, §3.1's stop rule), a row that publishes no pin at all,
/// and a pin whose addresses do not include the one this flow dialled.
///
/// Multi-address pins match on any one of them: the row publishes a whole address
/// set for one selection, and the flow is on the selection if it is on any of them.
fn selected_route_covers(meta: &FlowMeta) -> bool {
    let Some(domain) = meta.domain.as_deref() else {
        return false;
    };
    let routing = crate::routing::routing_snapshot();
    if routing.profile != meta.profile {
        return false;
    }
    let Some(row) = routing
        .smart
        .domains
        .iter()
        .find(|entry| entry.domain.as_str() == domain)
    else {
        return false;
    };
    if row.state == sv_smart::State::Tunnel {
        return false;
    }
    // The address this flow actually dialled: `peer` when the relay recorded one,
    // otherwise the destination the copy leg was opened at.
    let dialed = meta.peer.unwrap_or(meta.target).ip();
    match row.pin.as_ref() {
        Some(pin) => pin
            .ips
            .iter()
            .filter_map(|addr| addr.parse::<std::net::IpAddr>().ok())
            .any(|addr| addr == dialed),
        // §4.8: quarantine withdraws the pin of the address it just isolated.
        // The flow that triggered the round (or a neighbour on the same
        // address) is not stale-IP: its peer is inside the quarantine episode,
        // so it stays eligible for the probe that excludes quarantined
        // addresses. A pin that moved to another address is `Some` above and
        // rejects this peer; a row with no pin and no quarantine is stale.
        None => crate::probe::is_quarantined(&meta.profile, domain, dialed),
    }
}

/// §3.2 step 3 asked again where the pass runs. The copy loop checked the address
/// on the tick that emitted the intent, but an intent can wait behind a busy
/// coordinator, and the row can move in that time — a new pin, the tunnel, or no
/// row under this profile at all. Quarantining and re-measuring such a row answers
/// a question this flow's verdict never asked, and a refused request would leave
/// the flow latched `GateRefused` — a label §19.3's residency sweep is exempt from
/// — with nothing closed. So the pass re-asks the same question before it asks for
/// anything: a direct flow the live row no longer publishes is ended here, exactly
/// as the copy loop ends one it finds off the address on the detection tick. A flow
/// that is not a direct copy leg (a node leg, whose row's pin says nothing about
/// the node it sits on) is left alone, and so is a flow that already ended. A flow
/// with a post-switch window open is left alone too: for as long as that window
/// runs, the 20 s re-read is the only thing allowed to close it, and a flow whose
/// window another flow's commit just opened is sitting on the retired route by
/// definition — that is what the window was armed for.
///
/// Returns whether the flow was found and cancelled.
pub fn cancel_if_off_selected_route(id: u64) -> bool {
    let found = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .cloned();
    let Some(c) = found else { return false };
    if c.meta.via != "direct" || c.is_post_switch_armed() || selected_route_covers(&c.meta) {
        return false;
    }
    c.cancel();
    true
}

/// Is a post-switch window open on the flow this identity names? A pass that finds
/// one steps aside entirely: the window's own re-read is the verdict that decides
/// what the retired address was worth, so the pass neither quarantines, relabels
/// nor closes.
pub fn flow_is_post_switch_armed(id: u64) -> bool {
    registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .is_some_and(|c| c.is_post_switch_armed())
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
/// the watchdog confirms becomes a [`ResetIntent`] — one per flow, and only from
/// a latch that §14.5 lets emit — and the copy keeps running until the reset path
/// cancels it or the transfer ends. `intents` is `None` until the CLI
/// coordinator installs a channel: the copy then runs with no intent at all,
/// which is a degraded flow, not a dead one. A full intent channel drops the
/// intent and marks it `pending_dropped`: the flow does **not** retry it on a
/// later tick (§14.6), and the copy never blocks. The watchdog is borrowed so
/// the caller keeps it — [`Watchdog::last_sample`] carries the RTT/in-flight
/// numbers into the flow record. B is judged from the application-payload
/// counters alone, so it fires even when TCP_INFO cannot be read and stays armed
/// while the peer answers with nothing but protocol bytes, and any trigger clears
/// the flow's healthy flag, recording that trigger as the flow's current breach;
/// a tick that finds nothing clears the current breach without restoring the
/// flag. Every tick also refreshes the flow record ([`crate::flows::refresh`])
/// with the newest sample and the current verdict — `stalled` while a breach is
/// current, `open` once the ticks stop blaming it: the latch and the healthy flag
/// are evidence for a reset, not a statement about this second. The relay only
/// writes that record at dial and at the end, so the tick is what keeps a flow
/// alive past the record's window. A
/// stop reports the trigger that blamed the flow ([`FlowControl::last_trigger`]), or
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
    loop {
        tokio::select! {
            r = &mut copy => {
                // §8: the flow ended before its window finished with a growth
                // verdict, so any still-tracked episode quarantine is cleared.
                control.clear_post_switch_window();
                return CopyOutcome::Done(r);
            }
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
                // §10.3 (S1): the grace pool's payload clock is mirrored here,
                // beside `healthy`. This is its only writer: the `Watchdog` and
                // the socket belong to this task, so the reaper and the residency
                // sweep can reach a flow's payload instants through this mirror
                // and nothing else.
                control.note_payload_at(client_at.max(upstream_at));
                // §3.2 step 4: a verified commit may have handed this flow a
                // post-switch window since the last tick. The handoff carries the
                // commit instant and the baseline the detection tick snapshotted
                // — never this tick's newest sample, because `observe` overwrote
                // it all through the probe round. The clear below only fires for
                // a tick that actually carried the window, so record both facts
                // before the sample can change them.
                let had_window = watchdog.after_switch_open();
                let mut consumed_handoff = false;
                let mut handoff_installed = false;
                if let Some((at, baseline)) = control.take_post_switch() {
                    consumed_handoff = true;
                    watchdog.arm_after_switch_at(at, now, baseline);
                    handoff_installed = watchdog.after_switch_open();
                }
                // The counter the detection tick read travels beside the verdict
                // instead of being written here: only a tick that really asks for
                // a round owns a baseline (§3.2 step 4), and the branches below
                // decide that — one refuses the flow outright, one is the probe
                // gate's turn to say no.
                let mut detected_retrans: Option<u64> = None;
                let mut trigger = match source.sample(socket) {
                    Ok(sample) => {
                        // The liveness mirror asks the state question and nothing
                        // else (B1): an ESTABLISHED socket that never measured a
                        // round trip is still a socket, which is exactly the shape
                        // of the five stale ones. `observe` keeps its own stricter
                        // test below, because that one is blaming a route.
                        control.note_tcp_state(sample.state);
                        let t = watchdog.observe(&sample, now);
                        if t == Trigger::RetransDetected {
                            detected_retrans = Some(sample.bytes_retrans);
                        }
                        t
                    }
                    // A leg whose TCP_INFO cannot be read keeps the previous
                    // answer, and that answer starts `true`: this loop only exists
                    // once a socket is connected, so an unreadable leg still owes
                    // the client an answer and stays closable.
                    Err(_) => watchdog.observe_unreadable(now),
                };
                // B is payload-only, not sample-based: it is checked every tick,
                // whatever the sample says. A socket whose TCP_INFO cannot be read
                // (or whose RttUs is 0) still owes the client an answer. It is
                // asked only after `observe`, so the readability it consults is
                // **this** tick's: a stale `last_sample_ok` must never let the
                // fallback `NoResponse` swallow a current-tick retrans verdict.
                let b = watchdog.no_response_for(now);
                if b != Trigger::None {
                    trigger = b;
                }
                if trigger == Trigger::RetransAfterSwitch {
                    // §3.2 step 5: the counter grew inside the window a verified
                    // switch opened, so this flow is closed on the tick that saw
                    // it. There is no round to ask for: the route already moved,
                    // and this is the flow that did not survive the move. §8:
                    // the episode's quarantine stays (the window grew).
                    control.clear_post_switch_window_keep_quarantine();
                    control.mark_breach(Trigger::RetransAfterSwitch);
                    control.cancel();
                    return CopyOutcome::Stopped(Trigger::RetransAfterSwitch);
                }
                // The window's clock is the watchdog's: it ends on the sample
                // that passes 20 s, and the flow's armed state goes with it, so
                // the pool and the sweeps own the flow again. Only a tick that
                // actually carried a window — open at the tick's start, or a
                // handoff that installed one on this tick — may clear it, and a
                // tick that found RetransDetected never clears the episode's
                // quarantine: a stale handoff must not turn growth into a clear.
                let window_observed_expired =
                    (had_window || handoff_installed) && !watchdog.after_switch_open();
                let stale_handoff = consumed_handoff && !had_window && !handoff_installed;
                if window_observed_expired || stale_handoff {
                    // The window is over: always clear the armed flag so the
                    // flow is never permanently excluded from the pool/reaper/
                    // sweep/off-selected check. The quarantine withdrawal is
                    // the only part suppressed on a growth tick — growth keeps
                    // (and refreshes) the episode's quarantine.
                    if trigger == Trigger::RetransDetected {
                        control.clear_post_switch_window_keep_quarantine();
                    } else {
                        // §8: no growth above the baseline — the verified route
                        // is healthy, so withdraw the episode's per-IP quarantine.
                        control.clear_post_switch_window();
                    }
                }
                if watchdog.mode() == Mode::SmartDirect
                    && control.meta.via == "direct"
                    && !control.is_post_switch_armed()
                    && matches!(trigger, Trigger::RetransDetected | Trigger::NoResponse)
                    && !selected_route_covers(&control.meta)
                {
                    // §3.2 step 3, asked of **both** slow-path verdicts a monitored
                    // domain's direct flow can reach: the retrans delta, and B's byte
                    // clock on a leg whose TCP_INFO cannot be read (§3.2 step 7). Both
                    // ask for a fresh measurement of this row, and a measurement says
                    // nothing for a flow the row no longer publishes — among them a row
                    // that has since moved into the tunnel or vanished, whose failure
                    // request would only be refused and leave the flow latched
                    // `GateRefused`, which the residency sweep is exempt from. This flow
                    // is closed here, on the tick that found it, and nothing is asked of
                    // the scheduler, the probe channel or the round. No breach is
                    // recorded either: this is not a route being blamed, it is a flow
                    // that no longer belongs to the route it is running on. The armed
                    // test comes first because a flow inside a post-switch window is
                    // **always** off the selection — that is the state the window was
                    // armed on — and its 20 s re-read, not this check, decides it.
                    control.cancel();
                    return CopyOutcome::Stopped(trigger);
                }
                if matches!(trigger, Trigger::NoResponse | Trigger::InFlightStall | Trigger::RttSustained | Trigger::RetransStall | Trigger::RetransDetected) {
                    // A breached flow stops counting as healthy straight away,
                    // even inside the intent window, and the trigger becomes the
                    // breach the flow is living under.
                    control.mark_breach(trigger);
                    // §15.1 / §14.5: the latch, not a timer, is the one-intent
                    // bound. Only a `Normal` or `Superseded` flow may ask; a
                    // `ProbePending` or terminal flow stays silent and waits for
                    // the publication wake. The join happens before the send, so
                    // a refused channel still leaves this flow a joiner of the
                    // round that follows, and it keeps `ProbePending` with
                    // `pending_dropped` instead of retrying on a later tick
                    // (§14.6).
                    // The slot is only peeked here: a failed arm or a refused
                    // channel must not spend it, or a later publication re-arm
                    // could never re-emit the node intent (§14.6).
                    let node_allowed = control.meta.via != "node" || control.node_slot_allows(trigger);
                    if node_allowed && control.arm_probe(now) {
                        if trigger == Trigger::RetransDetected {
                            // §3.2 step 4: this tick is the round a probe was
                            // actually asked for, so the baseline a later
                            // post-switch window compares against is snapshotted
                            // now — on the detection tick, and only for a flow
                            // whose intent went out. A refused probe and a
                            // refused flow leave no baseline standing.
                            if let Some(count) = detected_retrans {
                                control.note_pre_probe_retrans(count);
                            }
                        }
                        // Only a configured name has a round at all (§14.2/§18):
                        // a target-only or plain-node flow carries no row, so it
                        // joins nothing and can only end via §19.3's sweep or the
                        // app's own timeout. It is still latched here, so it may
                        // not spam the channel meanwhile.
                        if !control.meta.identity.domain.is_empty() {
                            crate::probe::join_round(
                                &control.meta.identity.profile,
                                &control.meta.identity.domain,
                                control.meta.id,
                            );
                        }
                        // try_send, never send: a coordinator that stopped
                        // reading must not park this loop, which is also what
                        // notices copy completion and cancel(). With no channel
                        // installed there is nobody to ask, and that is not a
                        // reason to stop watching the flow.
                        let queued = intents.is_some_and(|tx| {
                            tx.try_send(reset_intent(
                                &control.meta,
                                trigger,
                                crate::probe::now_ms(),
                            ))
                            .is_ok()
                        });
                        if queued {
                            if control.meta.via == "node" {
                                control.commit_node_intent_slot(trigger);
                            }
                        } else {
                            control.note_dropped_intent();
                        }
                    }
                } else {
                    // A tick that blames nothing ends the current breach. The
                    // probe-gate latch stays down, but the flow record goes back
                    // to `open`: a flow whose bytes are moving again is not
                    // stalled, whatever it looked like a minute ago.
                    control.clear_current();
                    control.reset_node_intent_slot();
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

/// §3.1's publication wake: a round outcome just landed for
/// `(profile, domain)`, so every flow of that domain that is resting on a round
/// re-reads the table. The registry is walked once and the guard is released
/// before any latch is touched — the outcome map is already unlocked by then, so
/// the two locks never nest (§10.3's discipline).
///
/// What the wake does, per §14.5:
/// * an uncovered flow goes back to its pre-emit latch — `Normal`, or
///   `Superseded` with its original `superseded_at` for a marked flow;
/// * a covered flow stays `ProbePending`: the pass's arm (§15.4) owns its next
///   label, and Task 13 runs that arm — except for a pass whose wait expired,
///   which re-arms its own waiting flows at [`rearm_waiting_flows`];
/// * a flow whose intent was dropped is re-armed **once** by this wake. Nothing
///   else re-arms it: not its own tick, and not a second publication.
///
/// It closes nothing and spends no gate token. Returns how many flows were
/// re-evaluated.
pub fn publication_wake(profile: &str, domain: &str, slot: &crate::probe::RoundOutcome, now: Instant) -> usize {
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| {
            c.meta.identity.profile == profile
                && c.meta.identity.domain == domain
                && c.meta.identity.domain != ""
        })
        .cloned()
        .collect();
    for c in &hits {
        c.settle_after_round(Some(slot), now);
    }
    hits.len()
}

/// §14.4/§15.4: the failure pass ran out of budget with its round still running,
/// and the arm that owns a covered flow's next label went away with it. Left as
/// it is, that flow sits `ProbePending` with nobody left to label it — even when
/// the verdict it waited on lands a second later — until §19.3's residency sweep
/// closes it. The expiry therefore takes the step the wake takes for an
/// uncovered joiner: back to the **pre-emit latch**, `Normal`, or `Superseded`
/// with its mark and mark clock untouched for a marked flow.
///
/// A budget expiry is not a verdict, so nothing terminal is written, nothing is
/// closed and no gate token is spent: the flow simply becomes free to ask again,
/// and a `join_round` for the new intent lands it in the round that is already
/// running. Keyed by `(profile, domain)` like [`publication_wake`], not by the
/// pass's scope: a smart scope names one route, while every flow of the row that
/// joined the round waits on the same answer. A flow whose intent the channel
/// refused keeps `ProbePending` (§14.6's single publication re-arm), a flow that
/// was already given a verdict keeps it, and a flow that never asked is not this
/// pass's to touch. Each flow that goes home also leaves the round's join set
/// ([`crate::probe::leave_round`]): it stopped waiting on that round, and an id
/// left in the set stays §14.3-coverable, so the round's late publication would
/// hand a terminal label to a flow whose wait that pass already ended. Returns
/// how many flows went home.
pub fn rearm_waiting_flows(profile: &str, domain: &str, now: Instant) -> usize {
    // Same discipline as [`publication_wake`]: the registry guard is released
    // before any latch is read or written.
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| {
            c.meta.identity.profile == profile
                && c.meta.identity.domain == domain
                && !domain.is_empty()
        })
        .cloned()
        .collect();
    let flows: Vec<Arc<FlowControl>> = hits
        .into_iter()
        .filter(|c| {
            let g = c.grace();
            g.latch == FlowLatch::ProbePending && !g.pending_dropped
        })
        .collect();
    for c in &flows {
        // `note_outcome` is the one writer: it maps a marked flow's `Normal` back
        // onto its mark and never relabels a terminal latch.
        c.note_outcome(FlowLatch::Normal, now);
        // The latch is unlocked from the round, so the join set is too — out of
        // the set before any later wake can read it as coverage.
        crate::probe::leave_round(profile, domain, c.meta.id);
    }
    flows.len()
}

/// §3.2 step 2 / §15.4: the failure channel **refused** the request, so no round
/// was asked for and none will ever answer the flows already resting on this row's
/// round. [`rearm_waiting_flows`] is not enough here: it leaves a flow whose intent
/// the intent channel dropped (`pending_dropped`) where it is, because a later
/// publication is §14.6's one re-arm for such a flow — and a refused request means
/// that publication never comes. The flow would sit `ProbePending` until §19.3's
/// residency sweep closed it at 90 s, blamed for an intent no pass ever ran.
///
/// So this release takes every `ProbePending` flow of the row home — dropped
/// intent included — back to its pre-emit latch, and out of the round's join set:
/// a stale slot a dropped join opened stops being §14.3-coverable and can be
/// reclaimed instead of sitting there owing an answer to nobody. Like the
/// budget-expiry path, nothing terminal is written, nothing is closed and no gate
/// token is spent. The flow that emitted this intent is released too, and the
/// caller's `GateRefused` label lands on top of it. Returns how many flows went
/// home.
pub fn release_refused_joiners(profile: &str, domain: &str, now: Instant) -> usize {
    // Same discipline as [`publication_wake`]: the registry guard is released
    // before any latch is read or written.
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| {
            c.meta.identity.profile == profile
                && c.meta.identity.domain == domain
                && !domain.is_empty()
        })
        .cloned()
        .collect();
    let flows: Vec<Arc<FlowControl>> = hits
        .into_iter()
        .filter(|c| c.grace().latch == FlowLatch::ProbePending)
        .collect();
    for c in &flows {
        c.note_outcome(FlowLatch::Normal, now);
        // No round is running for this row any more, so nothing owes this id an
        // answer: out of the join set before any later wake can read it as
        // coverage.
        crate::probe::leave_round(profile, domain, c.meta.id);
    }
    flows.len()
}

/// §13: the coordinator's verdict that the live row no longer describes the
/// request this flow was dialled under. The pass is abandoned with no gate step
/// and no probe, and the flow is latched `Abandoned` so it stops asking. Returns
/// whether the flow was still registered. A flow that already has a verdict keeps
/// it ([`FlowControl::abandon`], §14.6): the return value says it was found, not
/// that it was relabelled.
pub fn abandon_flow(id: u64, now: Instant) -> bool {
    let found = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .cloned();
    match found {
        Some(c) => { c.abandon(now); true }
        None => false,
    }
}

/// §13/§15.4/§17: the pass's verdict for one flow it knows by registry id —
/// `Abandoned` for an intent whose request the user edited, `NoAlternative` for a
/// target-only stall (§18), `GateRefused`/`StaleGeneration` for the arms that
/// spend nothing. The registry is the only place that maps an id back to a live
/// flow, so a flow that ended between the emit and the verdict is simply not
/// found. Returns whether it was still registered.
pub fn note_flow_outcome(id: u64, latch: FlowLatch, now: Instant) -> bool {
    let found = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .cloned();
    match found {
        Some(c) => { c.note_outcome(latch, now); true }
        None => false,
    }
}

/// §15.4: the pass's verdict for the flows it acted on, which is §14.3's coverage
/// set: the join set of the round it waited on **and** `selection_rev == base_rev`,
/// i.e. [`ProbeIdentity::covered_by`]. `Committed` after a verified close
/// (including the flows a `RESET_CAP`-bounded pass left open, which §19.3 then
/// sweeps), `NoAlternative` when the round finished with nothing usable. A flow
/// that did not join this round is never labelled by its outcome, and neither is a
/// joiner whose route was published under a different rev: that round answers
/// another selection, and handing its verdict to a stale-rev flow invents a verdict
/// for an intent it never made. A joiner the publication wake has already re-armed
/// to `Normal` is likewise not covered: it stopped waiting on this round, so a join
/// set that still remembers its id must not terminalize a resting flow with a pass
/// it no longer joined — the label path obeys the same rule as [`disposition`]. A
/// marked flow (`Superseded`) is still covered, and an already terminal flow keeps
/// its verdict ([`FlowControl::note_outcome`]).
///
/// This is a label, not a close: the pass closes through
/// [`cancel_unhealthy_scope`], and the pool closes what it pooled. Returns how
/// many of the covered joiners were still registered.
pub fn note_round_outcome(slot: &crate::probe::RoundOutcome, latch: FlowLatch, now: Instant) -> usize {
    let covered: Vec<Arc<FlowControl>> = {
        let r = registry().lock().unwrap_or_else(|e| e.into_inner());
        slot.join_set
            .iter()
            .filter_map(|id| r.get(id).cloned())
            .filter(|c| c.meta.identity.covered_by(slot))
            .collect()
    };
    // Same discipline as [`note_scope_outcome`]: the registry guard is released
    // before the grace latch is read, so the registry lock never nests inside a
    // flow's grace lock. Drop the covered joiners the wake has already returned to
    // `Normal` — they are no longer waiting on this round, so its verdict is not
    // theirs. [`disposition`] already refuses to cover such a flow; this is that
    // rule on the label path. A marked flow (`Superseded`) is kept, so it can still
    // take the pass's `Committed` (§14.5).
    let flows: Vec<Arc<FlowControl>> = covered
        .into_iter()
        .filter(|c| c.grace().latch != FlowLatch::Normal)
        .collect();
    // §3.2 step 5: `Normal` over a route-named published outcome is the verified
    // commit's own verdict — the pass that waited for the commit, latching the
    // flows it waited on. That round is the commit's, so it is not over for them:
    // the commit point still has the detection baseline to pick up, and this label
    // must not end the round out from under it. Any other latch (or `Normal` after
    // a round that named no route) is a round that produced nothing, and its
    // snapshot goes with it.
    let end_round = !(latch == FlowLatch::Normal
        && matches!(
            slot.outcome,
            Some(crate::probe::Outcome::Alternative { .. })
                | Some(crate::probe::Outcome::Tunnel { .. })
        ));
    for c in &flows {
        c.note_outcome_for_round(latch, now, end_round);
    }
    flows.len()
}

/// §17: the node pass's verdict for the flows resting inside its own scope. The
/// node pass runs no round, so it has no join set to name its covered flows: it
/// takes the flows the scope matches that are waiting on a probe, which are the
/// flows whose intent started this pass. `Committed` is the residual of a pass
/// that closed what the cap allowed; `NoAlternative` is its stale-order refusal.
///
/// Only a `ProbePending` flow is relabelled. A `Normal` flow in the same scope
/// never asked for anything and is not this pass's to label, and a marked or
/// terminal flow is left alone. A `ProbePending` flow whose intent the channel
/// **refused** (`pending_dropped`) is skipped too: no pass ever received that
/// intent, so this verdict answers nothing the flow asked, and a terminal label
/// would take away the re-arm §14.6 reserves for a publication — the flow may
/// never emit again — leaving it no way back except the residency sweep. Same
/// filter [`disposition`] applies and [`rearm_waiting_flows`] uses. Returns how
/// many were labelled.
pub fn note_scope_outcome(scope: &ResetScope, latch: FlowLatch, now: Instant) -> usize {
    // Same discipline as [`publication_wake`]: the registry guard is released
    // before any latch is read or written, so the registry lock never nests
    // inside a flow's grace lock or the other way round.
    let scope_hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|c| c.meta.matches(scope))
        .cloned()
        .collect();
    let flows: Vec<Arc<FlowControl>> = scope_hits
        .into_iter()
        .filter(|c| {
            let g = c.grace();
            g.latch == FlowLatch::ProbePending && !g.pending_dropped
        })
        .collect();
    for c in &flows {
        c.note_outcome(latch, now);
    }
    flows.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveBytes;
    use crate::smart::RouteId;
    use crate::tcpinfo::TcpInfoSource;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    fn sample(rtt_us: u32, in_flight: u32, bytes_in: u64, bytes_out: u64) -> TcpSample {
        TcpSample { state: 4, rtt_us, bytes_in_flight: in_flight,
            bytes_retrans: 0, timeout_episodes: Some(0), bytes_in, bytes_out }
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
        // §3.2 step 7: this half-dead criterion is a non-smart criterion now —
        // a monitored domain's direct flow is judged on the retrans delta.
        let mut w = Watchdog::new(Mode::IpDirect, 500, t0);
        w.note_app_bytes(10, 10, Some(t0), Some(t0));
        let first = TcpSample {
            state: 4,
            rtt_us: 1_000,
            bytes_in_flight: 0,
            bytes_retrans: 2_000,
            timeout_episodes: Some(0),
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
            identity: ProbeIdentity::unmanaged("A", target, Some(node.to_string()), fp),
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
            node: Some("hk".into()), endpoint_fp: 7, peer: Some(t), target: t, via: "node",
            identity: ProbeIdentity::unmanaged("A", t, Some("hk".into()), 7) };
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
            node: Some("hk".into()), endpoint_fp: 7, peer: Some(t), target: t, via: "node",
            identity: ProbeIdentity::unmanaged("A", t, Some("hk".into()), 7) };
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
            target: "1.1.1.1:443".parse().unwrap(), via: "direct",
            identity: ProbeIdentity::unmanaged("A", "1.1.1.1:443".parse().unwrap(), None, 0) };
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
            target: "1.1.1.1:443".parse().unwrap(), via: "direct",
            identity: ProbeIdentity::unmanaged("A", "1.1.1.1:443".parse().unwrap(), None, 0) };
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
            identity: ProbeIdentity::unmanaged("A", target, None, 0),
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
            endpoint_fp: 0, peer: None, target: "1.1.1.1:443".parse().unwrap(), via: "direct",
            identity: ProbeIdentity::unmanaged("A", "1.1.1.1:443".parse().unwrap(), None, 0) };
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
        let target: SocketAddr = "1.1.1.1:443".parse().unwrap();
        FlowMeta {
            id: 0, key: "d".into(),
            domain: domain.map(str::to_string),
            state: domain.map(|_| sv_smart::State::Tunnel),
            profile: "A".into(),
            route: domain.map(|_| RouteId { state: sv_smart::State::Tunnel, pin_fp: 3 }),
            node: None, endpoint_fp: 0, peer: None,
            target, via: "direct",
            identity: ProbeIdentity::unmanaged("A", target, None, 0),
        }
    }

    /// How many flows for `domain` the registry is still holding, asked through
    /// the scope the guard tests register into. This is the registration itself:
    /// the guard owns the entry, so the entry is the thing the guard tests watch.
    fn registered_flows(domain: &str) -> usize {
        let scope = ResetScope::Smart {
            domain: domain.into(),
            profile: "A".into(),
            route: RouteId { state: sv_smart::State::Tunnel, pin_fp: 3 },
        };
        registry()
            .lock().unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|c| c.meta.matches(&scope))
            .count()
    }

    #[test]
    fn no_response_on_a_direct_flow_never_names_the_node() {
        // B on a direct flow is evidence about this flow's own route or target: the
        // node leg is not involved, so the scope stays the route. §15 made the
        // **disposition** probe-first; what it did not change is which scope a
        // direct stall names. §3.2 step 7 leaves this verdict standing for a monitored
        // domain's direct flow only while its counter cannot be read — and it keeps
        // the pass that can close the flow after a verified commit, because the
        // retrans pass closes nothing.
        assert_eq!(
            reset_intent(&direct_meta(Some("example.com")), Trigger::NoResponse, 1_000),
            ResetIntent::NoResponse(ResetScope::Smart {
                domain: "example.com".into(),
                profile: "A".into(),
                route: RouteId { state: sv_smart::State::Tunnel, pin_fp: 3 },
            }, ProbeIdentity { intent_at: 1_000, ..direct_meta(Some("example.com")).identity.clone() }),
        );
        assert_eq!(
            reset_intent(&direct_meta(None), Trigger::NoResponse, 1_000),
            ResetIntent::NoResponse(ResetScope::Target("1.1.1.1:443".parse().unwrap()),
                ProbeIdentity { intent_at: 1_000, ..direct_meta(None).identity.clone() }),
        );
    }

    /// §17 (test 53): a flow that is sitting on a node **has** node identity, so a
    /// B on it names that node. The shipped rule sent it into the Smart scope,
    /// where a row that had never published a pin carries `pin_fp == 0` and the
    /// coordinator's shortcut closed the flow with nothing to confirm against.
    #[test]
    fn a_no_response_on_a_node_flow_names_the_node() {
        match reset_intent(&smart_node_meta(9010, "hk"), Trigger::NoResponse, 1_000) {
            ResetIntent::Node(
                ResetScope::Node { node, endpoint_fp, peer, domain, state },
                trigger,
                identity,
            ) => {
                assert_eq!((node.as_str(), endpoint_fp, peer), ("hk", 9010, "203.0.113.7:443".parse().unwrap()));
                assert_eq!((domain.as_deref(), state), (Some("example.com"), Some(sv_smart::State::Free)));
                assert_eq!(trigger, NodeTrigger::NoResponse);
                assert_eq!(identity.intent_at, 1_000, "the stamp rides with the intent (§15.2)");
            }
            other => panic!("B on a via=node flow must name the node, got {other:?}"),
        }
        // Unmanaged too: the node leg is still the only thing it can accuse.
        assert!(matches!(
            reset_intent(&node_meta(9011, "hk"), Trigger::NoResponse, 0),
            ResetIntent::Node(ResetScope::Node { .. }, _, _),
        ));
    }

    #[test]
    fn node_intent_carries_the_trigger_that_produced_it() {
        let meta = node_meta(9101, "hk");
        assert!(matches!(
            reset_intent(&meta, Trigger::RetransStall, 0),
            ResetIntent::Node(_, NodeTrigger::Retrans, _)
        ));
        assert!(matches!(
            reset_intent(&meta, Trigger::NoResponse, 0),
            ResetIntent::Node(_, NodeTrigger::NoResponse, _)
        ));
        assert!(matches!(
            reset_intent(&meta, Trigger::RttSustained, 0),
            ResetIntent::Node(_, NodeTrigger::Other, _)
        ));
    }

    #[test]
    fn a_flow_without_a_route_identity_falls_back_to_its_target() {
        // The name is managed, but the model published no route for it when the
        // flow registered. Nothing names a route, so nothing may be reset as
        // one: the stall is reported against the flow's own target.
        let meta = FlowMeta { route: None, ..direct_meta(Some("example.com")) };
        for trigger in [Trigger::InFlightStall, Trigger::RttSustained] {
            assert!(matches!(
                reset_intent(&meta, trigger, 0),
                ResetIntent::Target(ResetScope::Target(_), _),
            ), "no route identity + {trigger:?}");
        }
        assert!(matches!(
            reset_intent(&meta, Trigger::NoResponse, 0),
            ResetIntent::NoResponse(ResetScope::Target(_), _),
        ), "no route identity + NoResponse");
        // A node flow with C or sustained RTT still names its own endpoint,
        // route identity or no route identity.
        let node = FlowMeta { route: None, ..smart_node_meta(9014, "hk") };
        assert!(matches!(
            reset_intent(&node, Trigger::InFlightStall, 0),
            ResetIntent::Node(ResetScope::Node { .. }, _, _),
        ));
    }

    #[test]
    fn stall_and_sustained_rtt_on_a_node_flow_name_the_node() {
        for trigger in [Trigger::InFlightStall, Trigger::RttSustained] {
            match reset_intent(&node_meta(9012, "hk"), trigger, 0) {
                ResetIntent::Node(ResetScope::Node { node, endpoint_fp, peer, domain, state }, _, _) => {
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
        match reset_intent(&smart_node_meta(9013, "hk"), Trigger::InFlightStall, 0) {
            ResetIntent::Node(ResetScope::Node { domain, state, .. }, _, _) => {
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
                reset_intent(&direct_meta(Some("example.com")), trigger, 0),
                ResetIntent::Smart(ResetScope::Smart { .. }, _),
            ), "direct flow + {trigger:?}");
            assert!(matches!(
                reset_intent(&direct_meta(None), trigger, 0),
                ResetIntent::Target(ResetScope::Target(_), _),
            ), "direct flow + {trigger:?} without domain/state");
        }
        // B keeps the same scope and the same pass on either flow: a monitored
        // domain's direct flow reaches it only while its counter is unreadable
        // (§3.2 step 7), and both shapes go to the pass that closes after a verified
        // commit — the retrans pass closes nothing, and a flow with no row of its own
        // has no round to wait on.
        assert!(matches!(
            reset_intent(&direct_meta(Some("example.com")), Trigger::NoResponse, 0),
            ResetIntent::NoResponse(ResetScope::Smart { .. }, _),
        ));
        // RetransStall closes immediately and carries the actual peer so the
        // quarantine cannot name a pin the failed flow never used.
        let mut stalled = direct_meta(Some("example.com"));
        stalled.peer = Some("104.21.45.58:443".parse().unwrap());
        match reset_intent(&stalled, Trigger::RetransStall, 0) {
            ResetIntent::NoResponsePeer(ResetScope::Smart { .. }, peer, _) => {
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
    /// or a panic left a dead flow in the table forever: it kept reading as an
    /// open flow to every scope cancel and residency sweep, for a socket that no
    /// longer existed.
    #[test]
    fn dropping_the_flow_guard_unregisters_the_flow() {
        let (guard, control) = register_flow(direct_meta(Some("guard-drop.example")));
        assert!(control.is_healthy(), "a flow nobody has blamed is still healthy");
        assert_eq!(registered_flows("guard-drop.example"), 1);
        drop(guard);
        assert_eq!(
            registered_flows("guard-drop.example"),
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
            assert_eq!(registered_flows(domain), 1, "registered while the scope runs");
            control.is_healthy()
        }
        assert!(dial_failed("guard-early.example"));
        assert_eq!(
            registered_flows("guard-early.example"),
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
            assert_eq!(registered_flows(domain), 1, "registered while the scope runs");
            panic!("the flow task died mid-transfer");
        });
        std::panic::set_hook(quiet);
        assert!(unwound.is_err(), "the fixture must actually panic");
        assert_eq!(
            registered_flows(domain),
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
        assert!(!c.is_healthy(), "a breach clears the healthy flag for good");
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

    /// A source that answers for the first tick and cannot be read afterwards:
    /// the mirror rule says a failed sample leaves the last answer alone.
    struct LosingSource {
        first: TcpSample,
        calls: AtomicU64,
    }

    impl LosingSource {
        fn new(first: TcpSample) -> Self {
            Self { first, calls: AtomicU64::new(0) }
        }
        fn calls(&self) -> u64 {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl TcpInfoSource for LosingSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            if n == 0 {
                Ok(self.first)
            } else {
                Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no TCP_INFO"))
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
            "the healthy flag stays cleared: a quiet tick is not a clean bill of health",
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

    /// What moved in Task 11: the one-intent bound is the **latch**, not a
    /// 60-second window. The first breach tick emits and latches the flow
    /// `ProbePending`; every later tick finds the latch closed and stays quiet
    /// until the publication wake. Sampling is unchanged.
    #[tokio::test]
    async fn guarded_copy_sends_one_intent_per_flow_and_latches_probe_pending() {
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
                ResetIntent::Node(ResetScope::Node { node, endpoint_fp, peer, .. }, _, identity) => {
                    assert_eq!(node, "hk");
                    assert_eq!(endpoint_fp, 9006);
                    assert_eq!(peer, "203.0.113.7:443".parse::<SocketAddr>().unwrap());
                    assert_eq!(identity.id, control.meta.id, "the intent names its own flow");
                    assert!(identity.intent_at > 0, "and carries the await's clock stamp");
                }
                other => panic!("a node flow must emit a node intent, got {other:?}"),
            }
            assert!(rx.try_recv().is_err(), "the latch, not a timer, is the one-intent bound");
            assert_eq!(control.grace().latch, FlowLatch::ProbePending);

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
        let foreign = ResetIntent::Target(
            ResetScope::Target("198.51.100.9:443".parse().unwrap()),
            ProbeIdentity::unmanaged("A", "198.51.100.9:443".parse().unwrap(), None, 0),
        );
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

        // Make room. The dropped intent does **not** go out on a later tick:
        // §14.6 forbids a flow from re-arming itself, so the loop keeps ticking
        // and the flow stays `ProbePending` with `pending_dropped` set until the
        // round-outcome publication re-arms it once (§14.5).
        assert_eq!(rx.try_recv(), Ok(foreign));
        tokio::select! {
            r = &mut copy => panic!("a full channel must not end the copy: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
        }
        assert!(source.calls() >= 3, "the tick loop must keep running, got {}", source.calls());
        match rx.try_recv() {
            Ok(other) => panic!("a dropped intent must not be retried by the flow's own tick, got {other:?}"),
            Err(_) => {}
        }

        control.cancel();
        match tokio::time::timeout(Duration::from_millis(500), &mut copy).await {
            Ok(CopyOutcome::Stopped(Trigger::InFlightStall)) => {}
            Err(_) => panic!("cancel must reach a copy with a full intent channel"),
            Ok(other) => panic!("the stop must carry the breach, got {other:?}"),
        }
    }

    /// Review P1: the node-intent slot is keyed to trigger class. A `Retrans`
    /// intent emitted inside an episode does not suppress a later `NoResponse`
    /// on the next tick, even with no quiet tick between them.
    #[tokio::test]
    async fn a_node_no_response_after_retrans_still_emits_its_intent() {
        let t0 = Instant::now();
        let upstream_old = t0 - Duration::from_secs(120);
        let client_old = t0 - Duration::from_secs(61);
        let stuck = TcpSample {
            state: 4,
            rtt_us: 1_000,
            bytes_in_flight: 0,
            bytes_retrans: 2_000,
            timeout_episodes: Some(0),
            bytes_in: 100,
            bytes_out: 200,
        };
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        // RetransStall needs an old upstream payload; B then needs the client
        // payload to be newer than it (so it is outstanding) and older than 60 s.
        w.note_app_bytes(0, 1, None, Some(upstream_old));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9020, "hk-upgrade"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let live = Arc::new(LiveBytes::default());
        let source = FixedSource::new(stuck);

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            live.clone(), &mut w, control.clone(), Some(&tx),
        );
        tokio::pin!(copy);
        let first = tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            m = tokio::time::timeout(Duration::from_millis(1500), rx.recv()) => {
                m.expect("the retrans stall must emit an intent").expect("channel open")
            }
        };
        match first {
            ResetIntent::Node(_, NodeTrigger::Retrans, _) => {}
            other => panic!("first breach must be Retrans, got {other:?}"),
        }
        // The reset pass releases the waiting flow after handling the retrans
        // intent; the breach episode itself is still open (no quiet tick).
        assert_eq!(
            note_scope_outcome(&node_scope(9020, "hk-upgrade"), FlowLatch::Normal, Instant::now()),
            1
        );
        live.note_app_from_client(10, client_old);

        let second = tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            m = tokio::time::timeout(Duration::from_millis(2500), rx.recv()) => {
                m.expect("a NoResponse in the same episode must emit an intent").expect("channel open")
            }
        };
        match second {
            ResetIntent::Node(_, NodeTrigger::NoResponse, _) => {}
            other => panic!("second breach must be NoResponse, got {other:?}"),
        }
        assert_eq!(control.grace().latch, FlowLatch::ProbePending);

        control.cancel();
        match tokio::time::timeout(Duration::from_millis(500), &mut copy).await {
            Ok(CopyOutcome::Stopped(Trigger::NoResponse)) => {}
            Ok(other) => panic!("the stop must carry the breach, got {other:?}"),
            Err(_) => panic!("cancel must stop the copy"),
        }
    }

    /// Review P2: a dropped node intent does not spend the episode's slot, so
    /// after the publication wake re-arms the flow the next breach tick emits
    /// the node intent again.
    #[tokio::test]
    async fn a_dropped_node_intent_is_reemitted_after_the_publication_rearm() {
        let t0 = Instant::now();
        let stuck = sample(10_000, 8192, 100, 200);
        let mut w = Watchdog::new(Mode::Node, 500, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(60));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let mut meta = node_meta(9021, "hk-drop");
        meta.domain = Some("node-drop.example".into());
        meta.identity.domain = "node-drop.example".into();
        let (_guard, control) = register_flow(meta);
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(1);
        let foreign = ResetIntent::Target(
            ResetScope::Target("198.51.100.9:443".parse().unwrap()),
            ProbeIdentity::unmanaged("A", "198.51.100.9:443".parse().unwrap(), None, 0),
        );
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
        let dropped = control.grace();
        assert_eq!(dropped.latch, FlowLatch::ProbePending);
        assert!(dropped.pending_dropped, "the full channel refused the node intent");
        assert!(
            control.node_slot_allows(Trigger::InFlightStall),
            "a refused channel must not spend the episode's slot"
        );

        assert_eq!(rx.try_recv(), Ok(foreign));
        let slot = round_slot(7, &[], Some(none()));
        assert_eq!(publication_wake("A", "node-drop.example", &slot, Instant::now()), 1);
        let armed = control.grace();
        assert_eq!(armed.latch, FlowLatch::Normal, "the publication re-arms the dropped flow");
        assert!(!armed.pending_dropped);

        let got = tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            m = tokio::time::timeout(Duration::from_millis(2500), rx.recv()) => {
                m.expect("the re-armed flow must re-emit its node intent").expect("channel open")
            }
        };
        match got {
            ResetIntent::Node(_, NodeTrigger::Other, _) => {}
            other => panic!("expected the node intent re-emitted, got {other:?}"),
        }

        control.cancel();
        match tokio::time::timeout(Duration::from_millis(500), &mut copy).await {
            Ok(CopyOutcome::Stopped(Trigger::InFlightStall)) => {}
            Ok(other) => panic!("the stop must carry the breach, got {other:?}"),
            Err(_) => panic!("cancel must stop the copy"),
        }
    }

    #[tokio::test]
    async fn guarded_copy_fires_b_when_tcp_info_is_unavailable() {
        // The tick runs the byte-only B check whether or not the sample works:
        // a flow that sent and got nothing back is unhealthy even when the OS
        // refuses to describe the socket.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The flow sits on the address its row publishes, so §3.2 step 3's address
        // check lets it through to B: this cell is about the byte clock, not about a
        // flow that fell off its selection.
        install_row("A", "b.example", sv_smart::State::Free, &["1.1.1.1"]);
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
                // §3.2 step 7: for a monitored domain's direct flow the byte clock
                // survives only while the retransmit counter cannot be read, and the
                // pass it asks for is the one that can still close it — quarantine,
                // measure on the throttled failure channel, verify, then close after
                // the gate. The retrans pass closes nothing, so a leg whose counter
                // never became readable would have no close path at all.
                ResetIntent::NoResponse(ResetScope::Smart { domain, profile, route }, _,) => {
                    assert_eq!(
                        (domain.as_str(), profile.as_str(), route),
                        (
                            "b.example",
                            "A",
                            RouteId { state: sv_smart::State::Tunnel, pin_fp: 3 },
                        ),
                    );
                }
                other => panic!("B on a smart-managed flow must ask the close-capable pass, got {other:?}"),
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

    #[tokio::test]
    async fn noresponse_when_unreadable_keeps_the_close_capable_pass() {
        // §3.2 step 7: the 60 s no-upstream-data fallback is the one old criterion a
        // monitored domain's direct flow keeps, and only while its retransmit counter
        // cannot be read. What it asks for is the pass that can still close the flow:
        // quarantine, ask on the throttled failure channel, verify the commit, then
        // close after the gate. The retrans pass closes nothing on purpose, so a leg
        // whose counter stayed unreadable would otherwise be left open with no close
        // path at all once its 20 s window expired.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "b-retrans.example", sv_smart::State::Free, &["104.21.45.58"]);
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, asked);
        w.note_app_bytes(10, 0, Some(asked), None);

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let mut meta = direct_meta(Some("b-retrans.example"));
        meta.peer = Some("104.21.45.58:443".parse().unwrap());
        let (_guard, control) = register_flow(meta);
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let live = Arc::new(LiveBytes::default());
        live.note_app_from_client(10, asked);
        let source = BrokenSource { calls: AtomicU64::new(0) };

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            live, &mut w, control.clone(), Some(&tx),
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("an unreadable sample must not end the copy: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1_200)) => {}
        }
        match rx.try_recv().expect("the fallback still asks for something") {
            ResetIntent::NoResponse(ResetScope::Smart { domain, .. }, identity) => {
                assert_eq!(domain.as_str(), "b-retrans.example");
                assert_eq!(identity.id, control.meta.id, "and the flow that reported it");
            }
            other => panic!(
                "an unreadable smart direct flow must ask the pass that can close it, got {other:?}",
            ),
        }
        assert_eq!(
            control.last_trigger(),
            Some(Trigger::NoResponse),
            "what it blames is still the request that went unanswered",
        );
        assert!(!control.is_healthy(), "and the flow stops counting as healthy");
        assert!(
            !control.cancel_issued(),
            "the flow's own tick never closes on the byte clock: the pass does, after a verified commit",
        );

        // A readable sample is the retrans rule's own evidence, so B is not asked at
        // all for a monitored domain's direct flow (§3.2 step 7's other half).
        let mut readable = Watchdog::new(Mode::SmartDirect, 500, t0);
        readable.note_app_bytes(10, 0, Some(asked), None);
        readable.observe(&rs(0), t0);
        assert_eq!(
            readable.no_response_for(t0 + Duration::from_secs(61)),
            Trigger::None,
            "the counter can be read, so the delta rule owns this flow, not B",
        );

        // A flow with no row of its own has no route to measure, so its byte clock
        // keeps the same intent shape: there is no round for it to be waiting on.
        assert!(matches!(
            reset_intent(&direct_meta(None), Trigger::NoResponse, 0),
            ResetIntent::NoResponse(ResetScope::Target(_), _),
        ));

        control.cancel();
        let outcome = copy.await;
        match outcome {
            CopyOutcome::Stopped(Trigger::NoResponse) => {}
            other => panic!("the stop must carry the breach, got {other:?}"),
        }
    }

    /// §3.2 step 4's invariant, asked of the copy loop's own address check: a flow
    /// inside a post-switch window is **always** off the selection — the window was
    /// armed because the route it dials is the retired one — so the check must not
    /// read that as evidence to close it. Its 20 s re-read is the only verdict
    /// allowed on this flow, and a byte-clock `NoResponse` on a leg whose TCP_INFO
    /// cannot be read does not override it.
    #[tokio::test]
    async fn an_armed_flow_is_not_closed_by_the_off_address_check() {
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "b-armed-off.example", sv_smart::State::Free, &["104.21.45.58"]);
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, asked);
        w.note_app_bytes(10, 0, Some(asked), None);

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let mut meta = direct_meta(Some("b-armed-off.example"));
        meta.peer = Some("172.67.210.105:443".parse().unwrap());
        let (_guard, control) = register_flow(meta);
        // The verified commit this flow did not ask for: the handoff it leaves for
        // the copy loop, and the armed state beside it.
        control.arm_post_switch(t0, None);
        let (tx, _rx) = mpsc::channel::<ResetIntent>(8);
        let live = Arc::new(LiveBytes::default());
        live.note_app_from_client(10, asked);
        let source = BrokenSource { calls: AtomicU64::new(0) };

        let outcome = tokio::time::timeout(
            Duration::from_millis(1_200),
            copy_with_watchdog(
                &mut client, &mut upstream, 0 as RawSocket, &source,
                live, &mut w, control.clone(), Some(&tx),
            ),
        )
        .await;
        assert!(
            outcome.is_err(),
            "the window owns this flow: nothing here may end the copy, got {outcome:?}",
        );
        assert!(!control.cancel_issued(), "and nothing here may close it");
        assert!(
            control.is_post_switch_armed(),
            "the window the commit armed is still open over the flow",
        );
        assert_eq!(
            control.last_trigger(),
            Some(Trigger::NoResponse),
            "the byte clock still blames the flow; only its close is deferred",
        );
    }

    #[tokio::test]
    async fn cancel_unhealthy_scope_spares_a_flow_under_a_post_switch_window() {
        // The invariant is one sentence and every closer honours it: the superseded
        // pool, the reaper and the residency sweep all step aside while a post-switch
        // window is open, and so does the smart pass's ladder close — whose commit is
        // exactly what armed the window, often on flows another flow's verdict never
        // mentioned. Closing such a flow here would be the 20 s re-read's verdict
        // taken away from it.
        let (_g_healthy, healthy) = register_flow(node_meta(9021, "hk"));
        let (_g_breached, breached) = register_flow(node_meta(9021, "hk"));
        let (_g_armed, armed) = register_flow(node_meta(9021, "hk"));
        for c in [&breached, &armed] {
            c.mark_breach(Trigger::InFlightStall);
        }
        armed.arm_post_switch(Instant::now(), None);
        assert_eq!(
            cancel_unhealthy_scope(&node_scope(9021, "hk"), RESET_CAP),
            1,
            "only the breached flow with no window open is in the blast radius",
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), breached.cancelled()).await.is_ok(),
            "the ordinary unhealthy flow still closes",
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), armed.cancelled()).await.is_err(),
            "the armed flow's close belongs to its re-read, not to the ladder",
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), healthy.cancelled()).await.is_err(),
            "and an unblamed flow was never a candidate",
        );
    }

    #[tokio::test]
    async fn noresponse_off_selected_ip_cancels_without_probe() {
        // §3.2 step 3 asked of the byte-clock fallback too: a monitored domain's
        // direct flow whose counter cannot be read is closed on the spot when its row
        // no longer publishes the address it dialled. Asking for a measurement of a
        // row this flow is not running on answers nothing, and a row in the tunnel
        // refuses even that — the flow would sit latched `GateRefused`, which §19.3's
        // residency sweep is exempt from, with its socket left running.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "b-unselected.example", sv_smart::State::Free, &["104.21.45.58"]);
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, asked);
        w.note_app_bytes(10, 0, Some(asked), None);

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let mut meta = direct_meta(Some("b-unselected.example"));
        meta.peer = Some("172.67.210.105:443".parse().unwrap());
        let (_guard, control) = register_flow(meta);
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let live = Arc::new(LiveBytes::default());
        live.note_app_from_client(10, asked);
        let source = BrokenSource { calls: AtomicU64::new(0) };

        let outcome = tokio::time::timeout(
            Duration::from_millis(4_000),
            copy_with_watchdog(
                &mut client, &mut upstream, 0 as RawSocket, &source,
                live, &mut w, control.clone(), Some(&tx),
            ),
        )
        .await
        .expect("a byte-clock verdict off the selected address ends the copy");
        match outcome {
            CopyOutcome::Stopped(Trigger::NoResponse) => {}
            other => panic!("the stop must carry the byte clock's verdict, got {other:?}"),
        }
        assert!(control.cancel_issued(), "the copy loop closes it itself");
        assert!(
            rx.try_recv().is_err(),
            "no intent goes out: there is nothing a fresh round could tell this flow",
        );
        assert_eq!(
            control.grace().latch,
            FlowLatch::Normal,
            "the probe gate never went down, so no round owes this flow an answer",
        );
        assert_eq!(
            crate::probe::failure_count("A", "b-unselected.example"),
            0,
            "and the failure channel was asked nothing",
        );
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
        // B with a readable sample is the criterion of a flow the retrans rule
        // does not cover (§3.2 step 7), so this leg is watched as IP-only.
        let mut w = Watchdog::new(Mode::IpDirect, 500, t0);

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
        // A flow with no row of its own: the IP-only arm this cell watches, so B
        // against a readable sample is its criterion and its pass stays the
        // no-response one (§3.2 step 7 covers only a monitored domain's flow).
        let (_guard, control) = register_flow(direct_meta(None));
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
                Ok(ResetIntent::NoResponse(ResetScope::Target(target), _)) => {
                    assert_eq!(
                        target,
                        "1.1.1.1:443".parse().unwrap(),
                        "a flow with no row names its own endpoint",
                    );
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
        // Same reason as the handshake cell: B against a readable sample is the
        // IP-only criterion (§3.2 step 7).
        let mut w = Watchdog::new(Mode::IpDirect, 500, t0);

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

    // ---- Task 11: the per-flow latch, the round outcome and §14.5 ----

    /// Seeds a flow's grace state through the same lock the product writes it
    /// under, so the table tests exercise the real snapshot without a
    /// production setter.
    fn seed_grace(control: &FlowControl, grace: GraceState) {
        *control.grace.lock().unwrap_or_else(|e| e.into_inner()) = grace;
    }

    fn fresh_grace(latch: FlowLatch) -> GraceState {
        GraceState {
            latch,
            latched_at: (latch != FlowLatch::Normal).then(Instant::now),
            superseded_at: None,
            supersede_reason: None,
            pending_dropped: false,
        }
    }

    /// A smart-managed flow whose identity says: profile `A`, `latch.example`,
    /// the row rev 7, TLS on 443, `/` over `tls`.
    fn smart_meta(domain: &str) -> FlowMeta {
        FlowMeta {
            identity: ProbeIdentity {
                id: 0,
                profile: "A".into(),
                domain: domain.into(),
                method: sv_smart::Method::Tls,
                request: String::new(),
                target: domain.into(),
                port: 443,
                tls: true,
                selection_rev: 7,
                route: Some(RouteId { state: sv_smart::State::Free, pin_fp: 4 }),
                group: None,
                node: None,
                endpoint_fp: 0,
                intent_at: 0,
            },
            ..direct_meta(Some(domain))
        }
    }

    /// A round-outcome slot, built directly: the map's own rules are tested in
    /// `probe`, these cells only ask what a published round does to a latch.
    fn round_slot(base_rev: u64, joined: &[u64], outcome: Option<crate::probe::Outcome>) -> crate::probe::RoundOutcome {
        crate::probe::RoundOutcome {
            base_rev,
            round_gen: 1,
            origin: crate::probe::RoundOrigin::Normal,
            validated_rev: 0,
            join_set: joined.iter().copied().collect(),
            outcome,
            at_ms: 1_000,
        }
    }

    fn alt() -> crate::probe::Outcome {
        crate::probe::Outcome::Alternative { route: RouteId { state: sv_smart::State::ForceV4, pin_fp: 9 } }
    }
    fn tun() -> crate::probe::Outcome {
        crate::probe::Outcome::Tunnel {
            group: 3,
            node: "hk".into(),
            route: RouteId { state: sv_smart::State::Tunnel, pin_fp: 0 },
        }
    }
    fn none() -> crate::probe::Outcome {
        crate::probe::Outcome::NoAlternative
    }
    fn inconclusive() -> crate::probe::Outcome {
        crate::probe::Outcome::Inconclusive
    }

    #[test]
    fn only_a_normal_or_superseded_flow_may_emit_an_intent() {
        // §14.5's first two columns, one row per latch.
        let cells = [
            (FlowLatch::Normal, true),
            (FlowLatch::ProbePending, false),
            (FlowLatch::Superseded, true),
            (FlowLatch::NoAlternative, false),
            (FlowLatch::Committed, false),
            (FlowLatch::GateRefused, false),
            (FlowLatch::HostsFailed, false),
            (FlowLatch::StaleGeneration, false),
            (FlowLatch::Abandoned, false),
        ];
        for (latch, may_emit) in cells {
            let (_guard, control) = register_flow(smart_meta("emit.example"));
            seed_grace(&control, fresh_grace(latch));
            let before = control.grace();
            assert_eq!(control.arm_probe(Instant::now()), may_emit, "latch {latch:?} may emit?");
            if may_emit {
                let after = control.grace();
                assert_eq!(after.latch, FlowLatch::ProbePending, "on emit the latch moves");
                assert!(after.latched_at.is_some(), "and latched_at is stamped");
            } else {
                assert_eq!(control.grace(), before, "a flow that may not emit keeps its latch");
            }
        }
    }

    #[test]
    fn an_emit_from_superseded_keeps_the_mark_untouched() {
        // §14.5's third row: the emit moves the latch and nothing else.
        let (_guard, control) = register_flow(smart_meta("mark-emit.example"));
        let t0 = Instant::now();
        let marked = control.mark_superseded(SupersedeReason::Failure, t0);
        assert!(control.arm_probe(t0 + Duration::from_secs(30)));
        let after = control.grace();
        assert_eq!(after.latch, FlowLatch::ProbePending);
        assert_eq!(after.superseded_at, marked.superseded_at, "superseded_at is not re-stamped");
        assert_eq!(after.supersede_reason, marked.supersede_reason, "nor is the reason");
    }

    #[tokio::test]
    async fn a_superseded_mark_never_cancels_a_flow() {
        // Task 11 stores the mark and nothing else: the close is Task 12's
        // reaper's, so the label alone must leave the socket running.
        let (_guard, control) = register_flow(smart_meta("mark-no-close.example"));
        control.mark_superseded(SupersedeReason::Preference, Instant::now());
        assert_eq!(control.grace().latch, FlowLatch::Superseded);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), control.cancelled()).await.is_err(),
            "a marked flow is not cancelled by the mark"
        );
    }

    #[test]
    fn the_mark_is_written_as_one_snapshot() {
        // §14.1 P2/P3: all three mark fields in one acquisition, and the mark is
        // never half-set.
        let (_guard, control) = register_flow(smart_meta("mark-whole.example"));
        let unmarked = control.grace();
        assert_eq!(unmarked.latch, FlowLatch::Normal);
        assert_eq!(unmarked.superseded_at, None, "an unmarked flow has no superseded_at");
        assert!(unmarked.mark_is_whole());

        let marked = control.mark_superseded(SupersedeReason::Failure, Instant::now());
        assert_eq!(marked.latch, FlowLatch::Superseded);
        assert_eq!(marked.supersede_reason, Some(SupersedeReason::Failure));
        assert!(marked.superseded_at.is_some());
        assert!(marked.mark_is_whole());
        // A reader takes one clone, so it can only ever see the whole mark.
        let read = control.grace();
        assert_eq!(read, marked, "the snapshot a reader sees is the written one");
    }

    #[test]
    fn coverage_needs_membership_and_the_base_rev_together() {
        // §14.3: both halves or neither.
        let (_guard, control) = register_flow(smart_meta("cover.example"));
        let id = control.meta.id;
        let identity = control.meta.identity.clone();
        assert!(identity.covered_by(&round_slot(7, &[id], Some(none()))), "member at the base rev");
        assert!(!identity.covered_by(&round_slot(7, &[id + 1], Some(none()))), "not a member");
        assert!(
            !identity.covered_by(&round_slot(9, &[id], Some(none()))),
            "a joiner at another rev is not covered"
        );
    }

    #[test]
    fn the_disposition_table_is_total() {
        // §14.5's last two columns, one row per cell.
        struct Cell {
            latch: FlowLatch,
            marked: bool,
            joined: bool,
            base_rev: u64,
            outcome: Option<crate::probe::Outcome>,
            overdue: bool,
            want: LatchDisposition,
        }
        let id = 42u64;
        let identity = ProbeIdentity { id, selection_rev: 7, ..smart_meta("cell.example").identity.clone() };
        let cells = [
            // Covered: id in the join set at the base rev.
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: true, base_rev: 7, outcome: Some(alt()), overdue: false, want: LatchDisposition::Covered },
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: true, base_rev: 7, outcome: Some(tun()), overdue: false, want: LatchDisposition::Covered },
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: true, base_rev: 7, outcome: Some(none()), overdue: false, want: LatchDisposition::NoAlternative },
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: true, base_rev: 7, outcome: Some(inconclusive()), overdue: false, want: LatchDisposition::NoAlternative },
            // Still running: never a terminal label (§14.4).
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: true, base_rev: 7, outcome: None, overdue: false, want: LatchDisposition::Waiting },
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: false, base_rev: 9, outcome: None, overdue: false, want: LatchDisposition::Waiting },
            // Past PROBE_PENDING_MAX_MS the wait is over even mid-round (§19.3).
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: true, base_rev: 7, outcome: None, overdue: true, want: LatchDisposition::SweepEligible },
            // Not covered: back to the pre-emit latch.
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: false, base_rev: 9, outcome: Some(none()), overdue: false, want: LatchDisposition::Normal },
            Cell { latch: FlowLatch::ProbePending, marked: true, joined: true, base_rev: 9, outcome: Some(none()), overdue: false, want: LatchDisposition::Superseded },
            Cell { latch: FlowLatch::ProbePending, marked: true, joined: true, base_rev: 7, outcome: Some(none()), overdue: false, want: LatchDisposition::Superseded },
            Cell { latch: FlowLatch::Superseded, marked: true, joined: true, base_rev: 7, outcome: Some(none()), overdue: false, want: LatchDisposition::Superseded },
            Cell { latch: FlowLatch::Superseded, marked: true, joined: false, base_rev: 9, outcome: Some(alt()), overdue: false, want: LatchDisposition::Superseded },
            Cell { latch: FlowLatch::Normal, marked: false, joined: false, base_rev: 9, outcome: Some(none()), overdue: false, want: LatchDisposition::Normal },
            Cell { latch: FlowLatch::Normal, marked: true, joined: false, base_rev: 9, outcome: Some(none()), overdue: false, want: LatchDisposition::Superseded },
            // A resting flow is not covered by a round it no longer waits on,
            // even one whose join set still names it (the gate `note_scope_outcome`
            // applies the same way): the re-arm took it out of the wait.
            Cell { latch: FlowLatch::Normal, marked: false, joined: true, base_rev: 7, outcome: Some(none()), overdue: false, want: LatchDisposition::Normal },
            Cell { latch: FlowLatch::Normal, marked: false, joined: true, base_rev: 7, outcome: Some(alt()), overdue: false, want: LatchDisposition::Normal },
            // No slot at all (a target-only flow): it waits, then ages out.
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: false, base_rev: 0, outcome: None, overdue: false, want: LatchDisposition::Waiting },
            Cell { latch: FlowLatch::ProbePending, marked: false, joined: false, base_rev: 0, outcome: None, overdue: true, want: LatchDisposition::SweepEligible },
            // Terminal: nothing re-arms it (§14.6).
            Cell { latch: FlowLatch::NoAlternative, marked: false, joined: true, base_rev: 7, outcome: Some(alt()), overdue: false, want: LatchDisposition::Terminal },
            Cell { latch: FlowLatch::Committed, marked: false, joined: true, base_rev: 7, outcome: Some(none()), overdue: false, want: LatchDisposition::Terminal },
            Cell { latch: FlowLatch::GateRefused, marked: true, joined: true, base_rev: 7, outcome: Some(none()), overdue: false, want: LatchDisposition::Terminal },
            Cell { latch: FlowLatch::HostsFailed, marked: false, joined: false, base_rev: 9, outcome: None, overdue: true, want: LatchDisposition::Terminal },
            Cell { latch: FlowLatch::StaleGeneration, marked: false, joined: false, base_rev: 9, outcome: None, overdue: true, want: LatchDisposition::Terminal },
            Cell { latch: FlowLatch::Abandoned, marked: false, joined: false, base_rev: 9, outcome: None, overdue: true, want: LatchDisposition::Terminal },
        ];
        for cell in cells {
            let joined: Vec<u64> = if cell.joined { vec![id] } else { vec![] };
            let slot = (cell.base_rev != 0 || cell.outcome.is_some())
                .then(|| round_slot(cell.base_rev, &joined, cell.outcome.clone()));
            let marked_at = Instant::now();
            let state = GraceState {
                latch: cell.latch,
                latched_at: (cell.latch != FlowLatch::Normal).then_some(marked_at),
                superseded_at: cell.marked.then_some(marked_at),
                supersede_reason: cell.marked.then_some(SupersedeReason::Failure),
                pending_dropped: false,
            };
            let now = marked_at + Duration::from_millis(if cell.overdue { PROBE_PENDING_MAX_MS + 1 } else { 1_000 });
            assert_eq!(
                disposition(&state, &identity, slot.as_ref(), now),
                cell.want,
                "latch {:?} marked {} joined {} base_rev {} outcome {:?} overdue {}",
                cell.latch, cell.marked, cell.joined, cell.base_rev, cell.outcome, cell.overdue,
            );
        }
    }

    #[test]
    fn a_covering_publication_re_arms_a_dropped_intent_instead_of_covering_it() {
        // §14.6 with §14.5: the channel refused this flow's intent, so the probe
        // was never told about it. The next publication is that flow's one
        // re-arm, and it wins even when the slot's join set names the flow at
        // its own rev — which would otherwise read as `Covered` and leave the
        // flow resting in `ProbePending` until the 90 s sweep.
        let t0 = Instant::now();
        let id = 42u64;
        let identity =
            ProbeIdentity { id, ..smart_meta("rearm.example").identity.clone() };
        let slot = round_slot(7, &[id], Some(alt()));
        let dropped = GraceState {
            latch: FlowLatch::ProbePending,
            latched_at: Some(t0),
            superseded_at: None,
            supersede_reason: None,
            pending_dropped: true,
        };
        assert_eq!(
            disposition(&dropped, &identity, Some(&slot), t0 + Duration::from_secs(1)),
            LatchDisposition::Normal,
            "the publication re-arms a dropped intent rather than covering it"
        );
        let marked = GraceState {
            superseded_at: Some(t0),
            supersede_reason: Some(SupersedeReason::Failure),
            ..dropped.clone()
        };
        assert_eq!(
            disposition(&marked, &identity, Some(&slot), t0 + Duration::from_secs(1)),
            LatchDisposition::Superseded,
            "and a marked flow lands back on its mark, not on the outcome"
        );
        // Only the dropped flag changes the answer: the same slot with an intent
        // that reached the probe is coverage as usual.
        let armed = GraceState { pending_dropped: false, ..dropped.clone() };
        assert_eq!(
            disposition(&armed, &identity, Some(&slot), t0 + Duration::from_secs(1)),
            LatchDisposition::Covered,
            "an intent that arrived is covered by the round it joined"
        );

        // The re-arm is spent by that publication, and the flow is back at
        // `Normal` where its own tick may arm it again.
        let (_guard, control) = register_flow(smart_meta("rearm.example"));
        let slot = round_slot(7, &[control.meta.id], Some(alt()));
        seed_grace(
            &control,
            GraceState {
                latch: FlowLatch::ProbePending,
                latched_at: Some(t0),
                superseded_at: None,
                supersede_reason: None,
                pending_dropped: true,
            },
        );
        assert_eq!(
            control.settle_after_round(Some(&slot), t0 + Duration::from_secs(1)),
            LatchDisposition::Normal,
            "the settle path takes the same branch as the pure table"
        );
        let after = control.grace();
        assert_eq!(after.latch, FlowLatch::Normal, "re-armed, not left pending");
        assert!(!after.pending_dropped, "the publication spends the one re-arm");
    }

    #[test]
    fn settle_after_round_writes_the_disposition_and_keeps_the_mark() {
        // §14.5 last column for a marked flow: `Superseded` with the ORIGINAL
        // `superseded_at`, never `Normal`, never `NoAlternative` (test 69).
        let (_guard, control) = register_flow(smart_meta("rest.example"));
        let t0 = Instant::now();
        let marked = control.mark_superseded(SupersedeReason::Failure, t0);
        let id = control.meta.id;
        assert!(control.arm_probe(t0 + Duration::from_secs(5)));
        // A later all-fail round at a newer rev: this flow joined it, but its
        // identity rev predates the commit that marked it, so it is not covered.
        let slot = round_slot(9, &[id], Some(none()));
        assert_eq!(
            control.settle_after_round(Some(&slot), t0 + Duration::from_secs(10)),
            LatchDisposition::Superseded
        );
        let after = control.grace();
        assert_eq!(after.latch, FlowLatch::Superseded);
        assert_eq!(after.superseded_at, marked.superseded_at, "clocks are not re-stamped");
        assert!(after.mark_is_whole());
        assert!(!after.pending_dropped, "the publication spends the one re-arm");
    }

    #[test]
    fn a_running_round_never_latches_no_alternative() {
        // §14.4 / test 31: the flow stays `ProbePending` for the late wake.
        let (_guard, control) = register_flow(smart_meta("running.example"));
        let t0 = Instant::now();
        assert!(control.arm_probe(t0));
        let slot = round_slot(7, &[control.meta.id], None);
        assert_eq!(control.settle_after_round(Some(&slot), t0), LatchDisposition::Waiting);
        assert_eq!(control.grace().latch, FlowLatch::ProbePending);
        // The late publication then lands at a newer rev.
        let late = round_slot(7, &[control.meta.id], Some(tun()));
        assert_eq!(
            control.settle_after_round(Some(&late), t0 + Duration::from_secs(3)),
            LatchDisposition::Covered
        );
        assert_eq!(control.grace().latch, FlowLatch::ProbePending, "the arm owns the next label");
    }

    /// §15.4 (tests 21/30/41): the pass labels the flows **it acted on**, which is
    /// the round's join set — §14.3's coverage set. A flow that never joined is
    /// never labelled by an outcome it did not wait for, and a marked flow is never
    /// labelled `NoAlternative`: the pool entry is what closes it, and the label
    /// stays honest (§14.5's second invariant).
    #[test]
    fn the_pass_labels_the_flows_that_joined_its_round() {
        let (_guard, joined) = register_flow(smart_meta("pass-arm.example"));
        let (_guard, bystander) = register_flow(smart_meta("pass-arm.example"));
        let (_guard, marked) = register_flow(smart_meta("pass-arm.example"));
        let t0 = Instant::now();
        for c in [&joined, &bystander, &marked] {
            assert!(c.arm_probe(t0), "all three asked");
        }
        let marked_state = marked.mark_superseded(SupersedeReason::Failure, t0);

        let slot = round_slot(7, &[joined.meta.id, marked.meta.id], Some(none()));
        assert_eq!(
            note_round_outcome(&slot, FlowLatch::NoAlternative, t0),
            2,
            "the join set, not every flow of the domain"
        );
        assert_eq!(joined.grace().latch, FlowLatch::NoAlternative, "test 21: no re-probe for this flow");
        assert!(!joined.arm_probe(t0 + Duration::from_secs(5)), "and it cannot ask again");
        assert_eq!(bystander.grace().latch, FlowLatch::ProbePending, "a joiner of another round is not labelled here");
        let after = marked.grace();
        assert_eq!(after.latch, FlowLatch::Superseded, "a marked flow returns to its mark, never NoAlternative");
        assert_eq!(after.superseded_at, marked_state.superseded_at, "with its clock intact");

        // The same helper carries the commit's verdict: the flows this pass closed,
        // and the ones `RESET_CAP` left open, become `Committed` (§19.3 sweeps the
        // residual, never the pool). A flow the earlier arm already latched keeps
        // that verdict: one flow, one answer (§14.6).
        assert_eq!(note_round_outcome(&slot, FlowLatch::Committed, t0), 2);
        assert_eq!(joined.grace().latch, FlowLatch::NoAlternative, "the first verdict stands");
        assert_eq!(marked.grace().latch, FlowLatch::Committed, "a closed marked flow may take the pass's label");
    }

    /// §14.3: membership in the join set is only half of coverage. A flow whose
    /// route was published under another `selection_rev` joined a round that answers
    /// a different selection, so that round owns no verdict for it — it keeps the
    /// latch it came with (`ProbePending`, its mark, or `Normal`) until a round at
    /// its own rev, or the 90 s sweep, decides.
    #[test]
    fn a_round_outcome_never_reaches_a_stale_rev_joiner() {
        let t0 = Instant::now();
        let (_guard, covered) = register_flow(smart_meta("cover-rev.example"));
        assert!(covered.arm_probe(t0), "the covered control is waiting on this round");
        let stale = |latch: Option<FlowLatch>| {
            let mut meta = smart_meta("cover-rev.example");
            meta.identity.selection_rev = 5; // dialled under a superseded selection
            let pair = register_flow(meta);
            if latch == Some(FlowLatch::ProbePending) {
                assert!(pair.1.arm_probe(t0));
            }
            pair
        };
        let (_guard, stale_pending) = stale(Some(FlowLatch::ProbePending));
        let (_guard, stale_resting) = stale(None);
        let (_guard, stale_marked) = stale(Some(FlowLatch::ProbePending));
        let marked = stale_marked.mark_superseded(SupersedeReason::Failure, t0);

        // One round, four ids in the join set — three of them at the wrong rev.
        let slot = round_slot(
            7,
            &[covered.meta.id, stale_pending.meta.id, stale_resting.meta.id, stale_marked.meta.id],
            Some(none()),
        );
        assert_eq!(
            note_round_outcome(&slot, FlowLatch::NoAlternative, t0),
            1,
            "only the joiner at the round's base rev is covered"
        );
        assert_eq!(covered.grace().latch, FlowLatch::NoAlternative);
        assert_eq!(stale_pending.grace().latch, FlowLatch::ProbePending, "its own round has not answered");
        assert_eq!(stale_resting.grace().latch, FlowLatch::Normal, "and a flow that never asked is not labelled");
        let after = stale_marked.grace();
        assert_eq!(after.latch, FlowLatch::Superseded, "a marked flow is never handed another round's verdict");
        assert_eq!(after.superseded_at, marked.superseded_at, "with its mark clock intact");

        // `Committed` from the same round reaches the covered flow only.
        assert_eq!(note_round_outcome(&slot, FlowLatch::Committed, t0), 1);
        assert_eq!(stale_pending.grace().latch, FlowLatch::ProbePending, "no commit for an intent this rev did not make");
    }

    /// P2: a flow that went back to `Normal` — the wake's re-arm, or a pass whose
    /// budget expired — is no longer waiting on any round, so a join set that
    /// still remembers it must not make that round's outcome **its** outcome. The
    /// label path filters the way [`disposition`] already does: a `Normal` flow is
    /// never covered, while a still-waiting or marked flow keeps its label.
    #[test]
    fn a_resting_flow_is_never_covered_by_a_round_it_no_longer_waits_on() {
        let (_guard, control) = register_flow(smart_meta("resting-cover.example"));
        let t0 = Instant::now();
        let slot = round_slot(7, &[control.meta.id], Some(none()));
        let state = fresh_grace(FlowLatch::Normal);
        assert_eq!(
            disposition(&state, &control.meta.identity, Some(&slot), t0),
            LatchDisposition::Normal,
            "a flow that is not waiting is not covered"
        );
        assert_eq!(
            control.settle_after_round(Some(&slot), t0),
            LatchDisposition::Normal,
            "the settle path takes the same branch as the pure table"
        );
        let after = control.grace();
        assert_eq!(after.latch, FlowLatch::Normal, "no terminal latch handed to a resting flow");
        assert_eq!(after.latched_at, None, "and no stamp written either");

        // The label path (`note_round_outcome`) must obey the same rule as the pure
        // table and the settle path. `control` is a Normal joiner at the round's
        // base rev, so [`covered_by`] is true, yet it is no longer waiting — the
        // wake that returned it to Normal already spent the verdict. The pass must
        // not terminalize a flow it no longer has an intent from.
        assert_eq!(
            note_round_outcome(&slot, FlowLatch::Committed, t0),
            0,
            "a covered flow already back at Normal is not labelled"
        );
        assert_eq!(control.grace().latch, FlowLatch::Normal, "and it stays Normal");
        assert_eq!(control.grace().latched_at, None, "with no stamp written");

        // The filter is Normal-specific, not "only ProbePending": a covered flow
        // that is still waiting keeps its path to the pass's commit (§14.5).
        let (_guard, waiting) = register_flow(smart_meta("resting-cover.example"));
        assert!(waiting.arm_probe(t0));
        let waiting_slot = round_slot(7, &[waiting.meta.id], Some(none()));
        assert_eq!(
            note_round_outcome(&waiting_slot, FlowLatch::Committed, t0),
            1,
            "a ProbePending covered joiner still takes the commit"
        );
        assert_eq!(waiting.grace().latch, FlowLatch::Committed);
    }

    /// §14.6: a terminal latch is the answer a flow was given, and no later pass
    /// that names the same id may rewrite it. `Committed` over `Abandoned` would
    /// claim a close that never happened, and a re-stamped `latched_at` would
    /// restart the 90 s residency clock §19.3 measures.
    #[test]
    fn a_terminal_latch_survives_every_later_verdict() {
        // One binding, so the two sides of every comparison read the same clock.
        let late = Instant::now() + Duration::from_millis(PROBE_PENDING_MAX_MS + 1_000);
        let terminal = [
            FlowLatch::NoAlternative,
            FlowLatch::Committed,
            FlowLatch::GateRefused,
            FlowLatch::HostsFailed,
            FlowLatch::StaleGeneration,
            FlowLatch::Abandoned,
        ];
        let later = [
            FlowLatch::Committed,
            FlowLatch::NoAlternative,
            FlowLatch::GateRefused,
            FlowLatch::Normal,
            FlowLatch::Superseded,
        ];
        for existing in terminal {
            for incoming in later {
                let (_guard, control) = register_flow(smart_meta("terminal-hold.example"));
                seed_grace(&control, fresh_grace(existing));
                let before = control.grace();
                assert!(before.latch.terminal());
                let after = control.note_outcome(incoming, late);
                assert_eq!(after, before, "a {existing:?} flow is not relabelled {incoming:?}, clock included");
                assert!(!control.arm_probe(late), "and a terminal flow never re-arms");
            }
        }
        // The same helper still labels a flow that has no verdict yet, and stamps
        // its clock: the guard above is terminal-only, not a frozen latch.
        let (_guard, control) = register_flow(smart_meta("terminal-hold.example"));
        let t0 = Instant::now();
        assert!(control.arm_probe(t0));
        let after = control.note_outcome(FlowLatch::Committed, late);
        assert_eq!(after.latch, FlowLatch::Committed);
        assert_eq!(after.latched_at, Some(late), "a nonterminal flow's stamp moves");
    }

    /// §17 (test 52): the node pass runs no round, so it has no join set. Its
    /// verdict reaches the flows through its own scope, and only the ones resting
    /// on a probe: a `Normal` flow that never asked is not this pass's to label,
    /// and a terminal one is never re-armed.
    #[test]
    fn a_scope_outcome_relabels_only_flows_resting_on_a_probe() {
        let scope = ResetScope::Node {
            node: "hk".into(),
            endpoint_fp: 7_700,
            peer: "203.0.113.7:443".parse().unwrap(),
            domain: None,
            state: None,
        };
        let (_guard, waiting) = register_flow(node_meta(7_700, "hk"));
        let (_guard, resting) = register_flow(node_meta(7_700, "hk"));
        let (_guard, normal) = register_flow(node_meta(7_700, "hk"));
        let (_guard, elsewhere) = register_flow(node_meta(7_701, "sg"));
        let t0 = Instant::now();
        for c in [&waiting, &resting, &normal] {
            c.mark_breach(Trigger::NoResponse);
        }
        for c in [&waiting, &resting, &elsewhere] {
            assert!(c.arm_probe(t0));
        }

        assert_eq!(
            note_scope_outcome(&scope, FlowLatch::Committed, t0),
            2,
            "the two probe-pending flows on this endpoint, not the healthy one, not another node"
        );
        assert_eq!(waiting.grace().latch, FlowLatch::Committed);
        assert_eq!(resting.grace().latch, FlowLatch::Committed);
        assert_eq!(normal.grace().latch, FlowLatch::Normal, "a flow that never asked is untouched");
        assert_eq!(elsewhere.grace().latch, FlowLatch::ProbePending, "another endpoint is another scope");
    }

    /// Review 08 P2: the label set is `ProbePending` **and not dropped**, exactly
    /// as [`disposition`] filters and [`rearm_waiting_flows`] filters. A flow whose
    /// intent the channel refused never reached this node pass, so the pass's
    /// verdict is not an answer to anything it asked: labelling it `Committed`
    /// claims a close that never happened, and a terminal latch may never re-arm
    /// (§14.6), so the label would also take away the re-arm the flow keeps for the
    /// next publication.
    #[test]
    fn a_scope_outcome_skips_a_flow_whose_intent_the_channel_refused() {
        let scope = node_scope(7_702, "hk");
        let (_guard, queued) = register_flow(node_meta(7_702, "hk"));
        let (_guard, refused) = register_flow(node_meta(7_702, "hk"));
        let t0 = Instant::now();
        for c in [&queued, &refused] {
            c.mark_breach(Trigger::NoResponse);
            assert!(c.arm_probe(t0), "both flows asked for a reset");
        }
        // One of the two sends found no room in the channel (§14.6).
        refused.note_dropped_intent();
        assert!(refused.grace().pending_dropped);

        assert_eq!(
            note_scope_outcome(&scope, FlowLatch::Committed, t0),
            1,
            "only the flow whose intent arrived is this pass's to label"
        );
        assert_eq!(queued.grace().latch, FlowLatch::Committed, "the pass acted on that one");
        let after = refused.grace();
        assert_eq!(after.latch, FlowLatch::ProbePending, "a refused intent is not answered by a verdict");
        assert!(after.pending_dropped, "and keeps the marker §14.6's re-arm is keyed on");
    }

    /// Review 08 P3: the terminal guard (§14.6) belongs to the abandon path as much
    /// as to `note_outcome`. Rewriting an existing verdict to `Abandoned` denies a
    /// close that did happen, and re-stamping `latched_at` restarts the residency
    /// clock §19.3 ages a terminal latch on.
    #[test]
    fn abandon_flow_never_rewrites_a_verdict_or_its_clock() {
        let late = Instant::now() + Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000);
        let terminal = [
            FlowLatch::NoAlternative,
            FlowLatch::Committed,
            FlowLatch::GateRefused,
            FlowLatch::HostsFailed,
            FlowLatch::StaleGeneration,
            FlowLatch::Abandoned,
        ];
        for existing in terminal {
            let (_guard, control) = register_flow(smart_meta("abandon-hold.example"));
            let at = Instant::now() - Duration::from_secs(1);
            seed_grace(&control, GraceState {
                latch: existing,
                latched_at: Some(at),
                superseded_at: None,
                supersede_reason: None,
                pending_dropped: false,
            });
            let before = control.grace();
            assert!(abandon_flow(control.meta.id, late), "the flow is still registered");
            assert_eq!(
                control.grace(),
                before,
                "a {existing:?} flow is not relabelled Abandoned, clock included",
            );
        }
        // The same call still abandons a flow that has no verdict, and stamps its
        // clock: the guard above is terminal-only, not a frozen latch.
        let (_guard, waiting) = register_flow(smart_meta("abandon-hold.example"));
        let t0 = Instant::now();
        assert!(waiting.arm_probe(t0));
        assert!(abandon_flow(waiting.meta.id, late));
        let after = waiting.grace();
        assert_eq!(after.latch, FlowLatch::Abandoned);
        assert_eq!(after.latched_at, Some(late), "a nonterminal flow's stamp moves");
    }

    #[test]
    fn a_terminal_latch_never_re_arms() {
        // §14.6 / test 28, 29: no intents, no probes, no gate steps; a quiet
        // tick does not re-arm and `healthy` stays one-way.
        let (_guard, control) = register_flow(smart_meta("terminal.example"));
        control.mark_breach(Trigger::NoResponse);
        seed_grace(&control, GraceState { latch: FlowLatch::Abandoned, ..fresh_grace(FlowLatch::Abandoned) });
        for _ in 0..3 {
            control.clear_current();
            assert!(!control.arm_probe(Instant::now()), "a terminal latch never emits");
        }
        assert!(!control.is_healthy(), "healthy stays one-way");
        // Only a verified commit puts it back on the grace path (§10.2).
        control.mark_superseded(SupersedeReason::Preference, Instant::now());
        assert!(control.arm_probe(Instant::now()), "a re-mark re-arms the grace path, not the intent");
    }

    #[test]
    fn the_probe_pending_clock_expires_at_ninety_seconds() {
        let (_guard, control) = register_flow(smart_meta("pending-clock.example"));
        let t0 = Instant::now();
        assert!(!control.probe_pending_overdue(t0), "not pending yet");
        assert!(control.arm_probe(t0));
        assert!(!control.probe_pending_overdue(t0 + Duration::from_millis(PROBE_PENDING_MAX_MS - 1)));
        assert!(control.probe_pending_overdue(t0 + Duration::from_millis(PROBE_PENDING_MAX_MS)));
    }

    /// The 90 s bound is only the **unmarked** predicate. §14.5 lets a marked
    /// flow emit without clearing its mark, so a marked waiter really does sit at
    /// `ProbePending` — and §19.3 ages it on the pool's 300 s silence clock, never
    /// on this one.
    #[test]
    fn a_marked_probe_pending_flow_ignores_the_ninety_second_bound() {
        let (_guard, control) = register_flow(smart_meta("marked-clock.example"));
        let t0 = Instant::now();
        control.mark_superseded(SupersedeReason::Preference, t0);
        assert!(control.arm_probe(t0), "a marked flow may still emit an intent");
        let g = control.grace();
        assert_eq!(g.latch, FlowLatch::ProbePending, "and the emit moved the latch");
        assert!(g.marked(), "without touching the mark");
        assert!(
            !control.probe_pending_overdue(t0 + Duration::from_millis(PROBE_PENDING_MAX_MS)),
            "the marked waiter never turns overdue on the 90 s clock",
        );
    }

    #[test]
    fn the_publication_wake_rearms_a_dropped_intent_once() {
        // §14.6 / test 35: the publication is what re-arms it, once.
        let (_guard, control) = register_flow(smart_meta("wake.example"));
        let t0 = Instant::now();
        assert!(control.arm_probe(t0));
        control.note_dropped_intent();
        assert!(control.grace().pending_dropped);
        let slot = round_slot(9, &[], Some(none()));
        assert_eq!(publication_wake("A", "wake.example", &slot, t0 + Duration::from_secs(4)), 1);
        let after = control.grace();
        assert_eq!(after.latch, FlowLatch::Normal, "back to the pre-emit latch");
        assert!(!after.pending_dropped);
        assert!(control.arm_probe(t0 + Duration::from_secs(5)), "re-armed: it may ask once more");
    }

    #[test]
    fn the_wake_leaves_a_covered_flow_and_other_domains_alone() {
        let (_guard, control) = register_flow(smart_meta("wake-covered.example"));
        let (_guard, neighbour) = register_flow(smart_meta("wake-other.example"));
        let t0 = Instant::now();
        assert!(control.arm_probe(t0));
        assert!(neighbour.arm_probe(t0));
        let slot = round_slot(7, &[control.meta.id], Some(alt()));
        assert_eq!(publication_wake("A", "wake-covered.example", &slot, t0), 1);
        assert_eq!(control.grace().latch, FlowLatch::ProbePending, "the pass's arm labels it");
        assert_eq!(neighbour.grace().latch, FlowLatch::ProbePending, "another domain is untouched");
    }

    /// §14.4/§15.4: when the pass's wait expires, the arm that would label these
    /// flows is gone, so the expiry re-arms them itself — back to the pre-emit
    /// latch, never a verdict, never a close. Without this a covered flow whose
    /// round answers late stays unlabelled until §19.3 sweeps it closed.
    #[test]
    fn a_pass_that_gave_up_on_its_round_rearms_its_waiting_flows() {
        let domain = "pass-expired.example";
        let t0 = Instant::now();
        let mark = t0 - Duration::from_secs(30);
        let (_guard, waiting) = register_flow(smart_meta(domain));
        let (_guard, marked) = register_flow(smart_meta(domain));
        let (_guard, dropped) = register_flow(smart_meta(domain));
        let (_guard, resting) = register_flow(smart_meta(domain));
        let (_guard, verdicted) = register_flow(smart_meta(domain));
        let (_guard, neighbour) = register_flow(smart_meta("pass-expired-neighbour.example"));

        assert!(waiting.arm_probe(t0));
        assert!(marked.arm_probe(t0));
        seed_grace(&marked, GraceState {
            latch: FlowLatch::ProbePending,
            latched_at: Some(t0),
            superseded_at: Some(mark),
            supersede_reason: Some(SupersedeReason::Failure),
            pending_dropped: false,
        });
        assert!(dropped.arm_probe(t0));
        dropped.note_dropped_intent();
        seed_grace(&verdicted, fresh_grace(FlowLatch::NoAlternative));
        assert!(neighbour.arm_probe(t0));
        assert_eq!(resting.grace().latch, FlowLatch::Normal, "it never asked");

        let late = t0 + Duration::from_millis(20_000);
        assert_eq!(
            rearm_waiting_flows("A", domain, late),
            2,
            "the two flows resting on the row's round go back to their pre-emit latch"
        );
        assert_eq!(waiting.grace().latch, FlowLatch::Normal, "an expired wait is not a verdict");
        assert!(waiting.arm_probe(late), "and it is free to ask again");
        let after = marked.grace();
        assert_eq!(after.latch, FlowLatch::Superseded, "a marked flow lands back on its mark");
        assert_eq!(after.superseded_at, Some(mark), "with the mark clock untouched");
        assert_eq!(
            dropped.grace().latch,
            FlowLatch::ProbePending,
            "§14.6 keeps the dropped intent for its one publication re-arm"
        );
        assert_eq!(verdicted.grace().latch, FlowLatch::NoAlternative, "a verdict already given stands");
        assert_eq!(resting.grace().latch, FlowLatch::Normal, "a flow that never asked is untouched");
        assert_eq!(neighbour.grace().latch, FlowLatch::ProbePending, "another row is another round");
    }

    /// P2: the re-arm must be paired with leaving the join set. A re-armed flow
    /// that stayed in it is §14.3-coverable by the very round it stopped waiting
    /// on, and that round's late publication then labels it — the wake applies a
    /// terminal `NoAlternative` to a `Normal` flow, and the pass's own labelling
    /// walk finds it again. The re-armed id must be gone from the live slot.
    #[test]
    fn a_pass_that_gave_up_takes_its_flows_out_of_the_rounds_join_set() {
        let domain = "rearm-leave.example";
        let t0 = Instant::now();
        let (_guard, waiting) = register_flow(smart_meta(domain));
        let id = waiting.meta.id;
        assert!(waiting.arm_probe(t0));
        // A running round the flow joined, seeded the way `join_round` writes it.
        crate::probe::round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                ("A".to_string(), domain.to_string()),
                round_slot(7, &[id], None),
            );

        let late = t0 + Duration::from_millis(crate::probe::PROBE_PASS_BUDGET_MS + 1);
        assert_eq!(rearm_waiting_flows("A", domain, late), 1);
        assert_eq!(waiting.grace().latch, FlowLatch::Normal, "the wait is over, so is the coverage");
        let slot = crate::probe::round_outcome("A", domain).expect("the round keeps running");
        assert!(!slot.join_set.contains(&id), "the round no longer owes the re-armed flow anything");
        assert!(slot.running(), "and giving up does not finish the round either");

        // The late verdict lands for real: publication fires the wake, and the
        // re-armed flow stays resting.
        let published = crate::probe::publish_round_outcome("A", domain, none(), 0, slot.token())
            .expect("the running round gets to answer its remaining joiners");
        assert_eq!(
            note_round_outcome(&published, FlowLatch::NoAlternative, late),
            0,
            "the join-set walk no longer names the re-armed flow"
        );
        assert_eq!(waiting.grace().latch, FlowLatch::Normal, "the wake had no coverage to apply");
        crate::probe::round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&("A".to_string(), domain.to_string()));
    }

    /// §19.3: two residency clocks, not one. An **unmarked** `ProbePending` row is
    /// sweep-eligible past `PROBE_PENDING_MAX_MS` (90 s); once the same row is
    /// marked it ages on the pool's silence clock, `LATCHED_FLOW_MAX_MS` (300 s),
    /// and the 90 s number says nothing about it.
    #[test]
    fn a_marked_probe_pending_row_ages_on_the_300s_clock_not_the_90s_one() {
        let _serial = pool_serial();
        drain_superseded_pool();
        // One clock reading for all three rows: sweeping at a later instant would
        // reach across the registry into flows other cells are holding open.
        let t0 = Instant::now();
        let pending91 = t0 - Duration::from_millis(PROBE_PENDING_MAX_MS + 1_000);
        let mark301 = t0 - Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000);
        let seed = |control: &FlowControl, latched_at: Instant, marked_at: Option<Instant>| {
            seed_grace(control, GraceState {
                latch: FlowLatch::ProbePending,
                latched_at: Some(latched_at),
                superseded_at: marked_at,
                supersede_reason: marked_at.map(|_| SupersedeReason::Failure),
                pending_dropped: false,
            });
        };
        let (g_unmarked, unmarked) = register_flow(pool_meta("sweep-90s.example", "direct", 7));
        seed(&unmarked, pending91, None);
        let (g_recent, recent) = register_flow(pool_meta("sweep-marked-91s.example", "direct", 7));
        seed(&recent, pending91, Some(pending91));
        let (g_ancient, ancient) = register_flow(pool_meta("sweep-marked-301s.example", "direct", 7));
        seed(&ancient, pending91, Some(mark301));

        assert!(sweep_latched(t0, RESET_CAP) >= 2);
        assert!(unmarked.cancel_issued(), "91 s of unmarked waiting is sweep-eligible");
        assert!(!recent.cancel_issued(), "91 s of marked waiting is not: its bound is 300 s");
        assert!(
            ancient.cancel_issued(),
            "silent for 301 s since the mark, the pool's clock closes it"
        );
        drop((g_unmarked, g_recent, g_ancient));
        drain_superseded_pool();
    }

    #[test]
    fn identity_move_means_only_the_five_user_fields() {
        // §13 / test 33, 34: an engine transition moves `selection_rev` alone and
        // is never an identity move.
        let base = smart_meta("identity.example").identity.clone();
        let moves: [(&str, ProbeIdentity, bool); 7] = [
            ("the engine re-ranked the row", ProbeIdentity { selection_rev: 9, route: Some(RouteId { state: sv_smart::State::ForceV4, pin_fp: 8 }), ..base.clone() }, false),
            ("the method changed", ProbeIdentity { method: sv_smart::Method::Http, ..base.clone() }, true),
            ("the request was edited", ProbeIdentity { request: "/api/v2".into(), ..base.clone() }, true),
            ("the resolved target moved", ProbeIdentity { target: "other.example".into(), ..base.clone() }, true),
            ("the port changed", ProbeIdentity { port: 8443, ..base.clone() }, true),
            ("tls was turned off", ProbeIdentity { tls: false, ..base.clone() }, true),
            ("the node moved under it", ProbeIdentity { node: Some("hk".into()), endpoint_fp: 9, group: Some(3), ..base.clone() }, false),
        ];
        for (why, other, moved) in moves {
            assert_eq!(base.same_user_request(&other), !moved, "{why}");
        }
    }

    #[test]
    fn an_intent_carries_the_identity_it_was_dialled_under() {
        // §13: every ResetIntent carries the identity, stamped at emit.
        let (_guard, control) = register_flow(smart_meta("intent-identity.example"));
        let before = crate::probe::now_ms();
        let intent = reset_intent(&control.meta, Trigger::NoResponse, before + 5);
        match intent {
            // A monitored domain's direct flow keeps the no-response pass for B
            // (§3.2 step 7); what this cell pins is the identity that rides with the
            // intent either way.
            ResetIntent::NoResponse(scope, identity) => {
                assert!(matches!(scope, ResetScope::Smart { .. }), "{scope:?}");
                assert_eq!(identity.id, control.meta.id);
                assert_eq!(identity.profile, "A");
                assert_eq!(identity.domain, "intent-identity.example");
                assert_eq!(identity.selection_rev, 7);
                assert_eq!((identity.port, identity.tls), (443, true));
                assert_eq!(identity.method, sv_smart::Method::Tls);
                assert_eq!(identity.target, "intent-identity.example");
                assert_eq!(identity.route, Some(RouteId { state: sv_smart::State::Free, pin_fp: 4 }));
                assert_eq!(identity.intent_at, before + 5, "intent_at is the emit clock");
            }
            other => panic!("expected the smart intent of this flow's rule, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_breached_flow_emits_one_intent_and_waits_for_the_round() {
        // §15.1: the first breach arms the latch and emits; a second breach on
        // the same flow is silence (§14.5's second row).
        let t0 = Instant::now();
        let stuck = sample(10_000, 8192, 100, 200);
        // C is the old criterion this cell exercises, so the flow is watched as
        // an IP-only direct flow: a smart direct flow no longer stalls on C (§3.2).
        let mut w = Watchdog::new(Mode::IpDirect, 500, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(120));
        w.observe(&stuck, t0 - Duration::from_secs(60));

        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta("one-intent.example"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let source = FixedSource::new(stuck);
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("a stalled copy stays open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(2_200)) => {}
        }
        match rx.try_recv().expect("the stall must emit an intent") {
            ResetIntent::Smart(ResetScope::Smart { domain, .. }, identity) => {
                assert_eq!(domain, "one-intent.example");
                assert!(identity.intent_at > 0, "the intent stamps the clock it waits on");
            }
            other => panic!("an in-flight stall on a smart flow must emit a smart intent, got {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "the latch, not a timer, is the one-per-flow bound");
        assert_eq!(control.grace().latch, FlowLatch::ProbePending);
        control.cancel();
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
            bytes_retrans: 77, timeout_episodes: Some(1), bytes_in: 100, bytes_out: 200 };
        assert_eq!(w.observe(&stuck, t0 + Duration::from_secs(60)), Trigger::NoResponse);
        let s = w.last_sample().expect("the sample is kept for the caller");
        assert_eq!((s.rtt_us, s.bytes_in_flight, s.bytes_retrans), (12_345, 8192, 77));
    }

    // ---- §3.2: the 20 s retrans rule for a monitored domain's direct flows ----

    /// A readable sample carrying `bytes_retrans == r`.
    fn rs(r: u64) -> TcpSample {
        TcpSample { state: 4, rtt_us: 1_000, bytes_in_flight: 0, bytes_retrans: r,
            timeout_episodes: Some(0), bytes_in: 100, bytes_out: 100 }
    }

    #[test]
    fn retrans_detected_only_on_delta() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        assert_eq!(w.observe(&rs(100), t0), Trigger::RetransDetected); // first sample > 0 triggers once
        assert_eq!(w.observe(&rs(100), t0 + Duration::from_secs(1)), Trigger::None); // flat: no trigger
        assert_eq!(w.observe(&rs(200), t0 + Duration::from_secs(2)), Trigger::RetransDetected);
        assert_eq!(w.observe(&rs(200), t0 + Duration::from_secs(3)), Trigger::None);
    }

    #[test]
    fn retrans_detected_zero_first_sample_then_growth() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        assert_eq!(w.observe(&rs(0), t0), Trigger::None);
        assert_eq!(w.observe(&rs(1), t0 + Duration::from_secs(1)), Trigger::RetransDetected);
    }

    #[test]
    fn smart_direct_no_old_criteria() {
        // §3.2 step 7: none of B/C/`RetransStall`/`RttSustained` is a slow-path
        // verdict for a smart direct flow any more — the 20 s retrans rule is.
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.note_app_bytes(10, 0, Some(t0), None);
        let stuck = TcpSample { state: 4, rtt_us: 600_000, bytes_in_flight: 8192,
            bytes_retrans: 0, timeout_episodes: Some(0), bytes_in: 100, bytes_out: 200 };
        for s in [t0, t0 + Duration::from_secs(60), t0 + Duration::from_secs(120)] {
            assert_eq!(w.observe(&stuck, s), Trigger::None);
        }
    }

    #[test]
    fn after_switch_growth_closes_immediately_and_no_growth_clears() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.observe(&rs(100), t0);
        w.arm_after_switch_at(t0, t0, Some(100));
        assert_eq!(w.observe(&rs(101), t0 + Duration::from_secs(3)), Trigger::RetransAfterSwitch);
        let mut w2 = Watchdog::new(Mode::SmartDirect, 500, t0);
        w2.observe(&rs(100), t0);
        w2.arm_after_switch_at(t0, t0, Some(100));
        assert_eq!(w2.observe(&rs(100), t0 + Duration::from_secs(25)), Trigger::None);
        assert!(!w2.after_switch_open());
    }

    #[test]
    fn a_flat_sample_inside_the_window_never_falls_back_to_retrans_detected() {
        // The counter is cumulative, so the pre-switch value is still sitting in
        // it: a sample inside the window is judged **only** against the baseline.
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.observe(&rs(100), t0);
        w.arm_after_switch_at(t0, t0, Some(100));
        for s in [1, 5, 10, 15] {
            assert_eq!(w.observe(&rs(100), t0 + Duration::from_secs(s)), Trigger::None, "second {s}");
            assert!(w.after_switch_open(), "the window is still open at second {s}");
        }
        assert_eq!(w.observe(&rs(0), t0 + Duration::from_secs(19)), Trigger::None, "a reset counter is not growth");
        assert_eq!(w.observe(&rs(100), t0 + Duration::from_secs(20)), Trigger::None, "the window ends at 20 s");
        assert!(!w.after_switch_open());
        // Out of the window the delta rule is back on its own terms.
        assert_eq!(w.observe(&rs(140), t0 + Duration::from_secs(21)), Trigger::RetransDetected);
    }

    #[test]
    fn retrans_growth_asks_the_retrans_arm_and_a_node_flow_never_does() {
        let meta = smart_meta("retrans-intent.example");
        assert_eq!(
            reset_intent(&meta, Trigger::RetransDetected, 2_000),
            ResetIntent::SmartRetrans(
                ResetScope::Smart {
                    domain: "retrans-intent.example".into(),
                    profile: "A".into(),
                    route: RouteId { state: sv_smart::State::Tunnel, pin_fp: 3 },
                },
                None,
                ProbeIdentity { intent_at: 2_000, ..meta.identity.clone() },
            ),
        );
        let node = node_meta(9041, "hk");
        for trigger in [Trigger::RetransDetected, Trigger::RetransAfterSwitch] {
            assert!(
                matches!(reset_intent(&node, trigger, 1), ResetIntent::Node(..)),
                "a flow sitting on a node keeps the node arm for {trigger:?}",
            );
        }
    }

    /// A source whose cumulative retransmit counter steps up from call `after`.
    struct SteppingSource {
        base: TcpSample,
        after: u64,
        calls: AtomicU64,
    }

    impl TcpInfoSource for SteppingSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            let mut s = self.base;
            if n >= self.after {
                s.bytes_retrans = self.base.bytes_retrans + 50;
            }
            Ok(s)
        }
    }

    /// A source that walks `steps` one cumulative counter value per call,
    /// repeating its last value for every later tick.
    struct StepsSource {
        steps: &'static [u64],
        calls: AtomicU64,
    }

    impl StepsSource {
        fn calls(&self) -> u64 {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl TcpInfoSource for StepsSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed) as usize;
            let last = *self.steps.last().unwrap_or(&0);
            Ok(rs(*self.steps.get(n).unwrap_or(&last)))
        }
    }

    /// The routing snapshot is one process-wide slot, so every cell that installs
    /// or reads the row behind the §3.2 step 3 address check takes the crate-wide
    /// [`crate::TEST_STATE_LOCK`] first (the rule in `lib.rs`) and installs its own
    /// model: a second install landing mid-tick would answer the copy loop with
    /// another cell's row, and the smart/prompt state the install writes is shared
    /// with every other module's tests too.
    ///
    /// Call `install_row` only while holding that lock.
    fn install_row(profile: &str, domain: &str, state: sv_smart::State, ips: &[&str]) {
        let mut row = sv_smart::Domain::new(domain);
        row.state = state;
        row.selection_rev = 9;
        if !ips.is_empty() {
            row.pin = Some(sv_smart::Pin {
                family: sv_smart::Family::V4,
                ips: ips.iter().map(|ip| ip.to_string()).collect(),
                rev_stamp: 9,
                ..sv_smart::Pin::default()
            });
        }
        let mut model = sv_smart::Smart::default();
        model.domains = vec![row];
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile,
            smart: std::sync::Arc::new(model),
        });
    }

    /// A [`smart_meta`] flow dialled at `peer` — the address the address check
    /// compares against the row's published pin.
    fn smart_meta_at(domain: &str, peer: &str) -> FlowMeta {
        let mut meta = smart_meta(domain);
        meta.peer = Some(peer.parse().unwrap());
        meta
    }

    #[tokio::test]
    async fn retrans_not_selected_ip_cancels_without_probe() {
        // §3.2 step 3: growth on a flow the row no longer publishes is the flow's
        // own end, not a probe. The row selected `104.21.45.58`; this flow is
        // dialled at `172.67.210.105`.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "retrans-unselected.example", sv_smart::State::Free, &["104.21.45.58"]);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta_at(
            "retrans-unselected.example",
            "172.67.210.105:443",
        ));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        // Tick 0 reads a flat zero counter; tick 1 is the growth.
        let source = StepsSource { steps: &[0, 50], calls: AtomicU64::new(0) };
        let outcome = tokio::time::timeout(
            Duration::from_millis(4_000),
            copy_with_watchdog(
                &mut client, &mut upstream, 0 as RawSocket, &source,
                Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
            ),
        )
        .await
        .expect("a flow off its selected address ends on the growth tick");
        match outcome {
            CopyOutcome::Stopped(Trigger::RetransDetected) => {}
            other => panic!("the stop must carry the retrans verdict, got {other:?}"),
        }
        assert!(control.cancel_issued(), "the copy loop closes it itself");
        assert!(
            rx.try_recv().is_err(),
            "no intent goes out: there is nothing for a new measurement to tell this flow"
        );
        assert_eq!(
            control.last_trigger(),
            None,
            "and no route is blamed: this flow is simply not on the one its row selected"
        );
        assert_eq!(
            control.grace().latch,
            FlowLatch::Normal,
            "the probe gate never went down, so no round owes this flow an answer"
        );
        assert_eq!(control.take_pre_probe_retrans(), None, "no detection snapshot survives it");
        assert_eq!(
            crate::probe::failure_count("A", "retrans-unselected.example"),
            0,
            "and the failure channel — the one a flow's retrans verdict uses — was asked nothing",
        );
    }

    /// §4.8: quarantine withdraws the pin of the address it isolates. A flow
    /// whose peer is inside that quarantine episode is not stale-IP: it must
    /// still ask for the probe (which excludes quarantined addresses). Only a
    /// pin that moved to another non-quarantined address is stale.
    #[tokio::test]
    async fn retrans_quarantine_cleared_pin_is_not_stale_but_a_moved_pin_is() {
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "retrans-quarantine-pin.example";
        let peer_ip = "172.67.210.105".parse::<std::net::IpAddr>().unwrap();
        crate::probe::clear_bad_pin("A", name);

        // Pin was cleared by quarantine (no pin), peer is the quarantined
        // address: the flow asks for a probe instead of being cancelled.
        crate::probe::mark_address_bad("A", name, peer_ip);
        install_row("A", name, sv_smart::State::Free, &[]);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta_at(name, "172.67.210.105:443"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let source = StepsSource { steps: &[0, 50], calls: AtomicU64::new(0) };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
        );
        tokio::pin!(copy);
        let asked = tokio::select! {
            r = &mut copy => panic!("a quarantined-peer flow must not be cancelled here: {r:?}"),
            r = rx.recv() => r.expect("the flow asks for a retrans probe"),
        };
        assert!(
            matches!(asked, ResetIntent::SmartRetrans(_, _, _)),
            "the flow asks for the retrans pass, got {asked:?}"
        );
        assert!(!control.cancel_issued(), "the flow stays open");
        control.cancel();
        crate::probe::clear_bad_pin("A", name);

        // A truly stale flow: the pin moved to another, non-quarantined address
        // while the flow's peer is still the old one.
        crate::probe::mark_address_bad("A", name, peer_ip);
        install_row("A", name, sv_smart::State::Free, &["104.21.45.58"]);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta_at(name, "172.67.210.105:443"));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let source = StepsSource { steps: &[0, 50], calls: AtomicU64::new(0) };
        let outcome = tokio::time::timeout(
            Duration::from_millis(4_000),
            copy_with_watchdog(
                &mut client, &mut upstream, 0 as RawSocket, &source,
                Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
            ),
        )
        .await
        .expect("a flow off the moved pin ends on the growth tick");
        assert!(matches!(outcome, CopyOutcome::Stopped(Trigger::RetransDetected)));
        assert!(rx.try_recv().is_err(), "a stale flow asks for no probe");
        crate::probe::clear_bad_pin("A", name);
    }

    #[tokio::test]
    async fn retrans_selected_ip_requests_probe() {
        // §3.2 steps 1-2: growth on a flow the row **does** publish is a probe
        // request — one per round, with the detection tick's counter beside it.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row(
            "A",
            "retrans-selected.example",
            sv_smart::State::Free,
            &["104.21.45.58", "172.67.210.105"],
        );
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta_at(
            "retrans-selected.example",
            "172.67.210.105:443",
        ));
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        // Tick 0 flat; tick 1 grows to 50 and asks; tick 2 grows again and must not
        // ask twice; tick 3 is flat and blames nothing.
        let source = StepsSource { steps: &[0, 50, 100, 100], calls: AtomicU64::new(0) };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
        );
        tokio::pin!(copy);
        let asked = tokio::select! {
            r = &mut copy => panic!("nothing here ends the copy: {r:?}"),
            r = rx.recv() => r.expect("the selected flow asks once"),
        };
        match asked {
            ResetIntent::SmartRetrans(
                ResetScope::Smart { ref domain, ref profile, .. },
                peer,
                ref identity,
            ) => {
                assert_eq!((domain.as_str(), profile.as_str()), ("retrans-selected.example", "A"));
                assert_eq!(
                    peer.map(|p| p.ip().to_string()).as_deref(),
                    Some("172.67.210.105"),
                    "the intent names the address this flow dialled"
                );
                assert_eq!(identity.id, control.meta.id, "and the flow that asked");
            }
            other => panic!("a retrans verdict asks for its own pass, got {other:?}"),
        }
        assert_eq!(
            control.take_pre_probe_retrans(),
            Some(50),
            "the baseline is the counter of the tick that asked — first detection wins",
        );
        // Let the loop run through the flat tick, then prove the latch held.
        tokio::select! {
            r = &mut copy => panic!("the probe request closes nothing here: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(3_000)) => {}
        }
        assert!(rx.try_recv().is_err(), "one round, one intent: the latch is the bound");
        assert_eq!(
            crate::probe::failure_count("A", "retrans-selected.example"),
            0,
            "the flow asks the coordinator, never the scheduler directly",
        );
        assert!(!control.cancel_issued(), "the flow stays open while its round runs");
        control.cancel();
    }

    #[tokio::test]
    async fn node_via_unaffected() {
        // The rule speaks only for a monitored domain's **direct** flows. This one
        // sits on a node, and its row publishes an address it is not on at all —
        // an address check that ignored `via` would have closed it on the tick
        // that saw the counter grow.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "retrans-node.example", sv_smart::State::Free, &["10.0.0.1"]);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let mut meta = node_meta(9043, "hk");
        meta.domain = Some("retrans-node.example".into());
        let (_guard, control) = register_flow(meta);
        let (tx, mut rx) = mpsc::channel::<ResetIntent>(8);
        let source = StepsSource { steps: &[0, 50, 100], calls: AtomicU64::new(0) };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), Some(&tx),
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("a node flow's growing counter is no verdict: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(3_200)) => {}
        }
        assert!(source.calls() >= 3, "the node flow was ticked, got {}", source.calls());
        assert!(!control.cancel_issued(), "the address check never reaches it");
        assert_eq!(control.last_trigger(), None, "and no retrans trigger reaches a node flow");
        assert!(rx.try_recv().is_err(), "so no intent of any kind came out");
        assert!(
            control.grace().latch == FlowLatch::Normal && control.arm_probe(Instant::now()),
            "its latch is untouched: the node arm still owns this flow",
        );
        control.cancel();
    }

    #[tokio::test]
    async fn post_switch_growth_stops_the_copy_at_once() {
        // §3.2 step 5: the handoff the commit left behind becomes the watchdog's
        // window on the next tick, and growth over the baseline closes the flow
        // on the very tick that sees it — no probe, no gate, no pool.
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta("retrans-after-switch.example"));
        control.arm_post_switch(t0, None);
        let source = SteppingSource {
            base: sample(10_000, 0, 100, 100),
            after: 2,
            calls: AtomicU64::new(0),
        };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        let outcome = tokio::time::timeout(Duration::from_millis(4_000), copy)
            .await
            .expect("the post-switch growth must stop the copy at once");
        match outcome {
            CopyOutcome::Stopped(Trigger::RetransAfterSwitch) => {}
            other => panic!("the stop must carry the post-switch verdict, got {other:?}"),
        }
        assert!(control.cancel_issued(), "the verdict closes the flow itself");
        assert_eq!(control.last_trigger(), Some(Trigger::RetransAfterSwitch));
        assert!(!control.is_post_switch_armed(), "a closed flow leaves no window behind");
    }

    /// §8: a post-switch window that sees no growth above the baseline clears
    /// the episode's quarantine entry for its own peer address.
    #[test]
    fn a_no_growth_post_switch_window_clears_the_episode_quarantine() {
        let domain = "retrans-window-clear.example";
        let ip = "203.0.113.77".parse::<std::net::IpAddr>().unwrap();
        crate::probe::clear_bad_pin("A", domain);
        crate::probe::mark_address_bad("A", domain, ip);
        assert!(crate::probe::is_quarantined("A", domain, ip));
        let t0 = Instant::now();
        let (_guard, control) = register_flow(smart_meta_at(domain, "203.0.113.77:443"));
        let published = RouteId { state: sv_smart::State::Free, pin_fp: 9 };
        assert_eq!(arm_after_switch("A", domain, 8, published, t0), 1);
        assert!(control.is_post_switch_armed());
        assert!(crate::probe::is_quarantined("A", domain, ip));

        // The copy loop calls this when the watchdog window closes with no
        // growth above the baseline (20 s verdict: no problem).
        control.clear_post_switch_window();
        assert!(!control.is_post_switch_armed());
        assert!(
            !crate::probe::is_quarantined("A", domain, ip),
            "a no-growth post-switch window clears the episode quarantine",
        );
        assert!(!control.cancel_issued(), "and keeps the flow open");
        crate::probe::clear_bad_pin("A", domain);
    }

    /// §8: growth inside the post-switch window closes the flow and leaves the
    /// episode's quarantine in place.
    #[tokio::test]
    async fn a_post_switch_growth_keeps_the_episode_quarantine() {
        let domain = "retrans-window-grow.example";
        let ip = "203.0.113.78".parse::<std::net::IpAddr>().unwrap();
        crate::probe::clear_bad_pin("A", domain);
        crate::probe::mark_address_bad("A", domain, ip);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta_at(domain, "203.0.113.78:443"));
        let published = RouteId { state: sv_smart::State::Free, pin_fp: 10 };
        assert_eq!(arm_after_switch("A", domain, 8, published, t0), 1);
        assert!(crate::probe::is_quarantined("A", domain, ip));
        let source = SteppingSource {
            base: sample(10_000, 0, 100, 100),
            after: 2,
            calls: AtomicU64::new(0),
        };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        let outcome = tokio::time::timeout(Duration::from_millis(4_000), copy)
            .await
            .expect("the post-switch growth stops the copy");
        assert!(matches!(outcome, CopyOutcome::Stopped(Trigger::RetransAfterSwitch)));
        assert!(!control.is_post_switch_armed(), "the closed flow leaves no window");
        assert!(
            crate::probe::is_quarantined("A", domain, ip),
            "a growth close leaves the episode quarantine in place",
        );
        crate::probe::clear_bad_pin("A", domain);
    }

    /// §8 gap: two flows armed for the same episode share the quarantine IP;
    /// one flow's growth close refreshes the stamp so the other flow's normal
    /// no-growth expiry cannot clear it.
    #[test]
    fn a_growth_close_keeps_the_quarantine_against_another_flows_no_growth_clear() {
        let domain = "retrans-window-shared-growth.example";
        let ip = "203.0.113.79".parse::<std::net::IpAddr>().unwrap();
        crate::probe::clear_bad_pin("A", domain);
        crate::probe::mark_address_bad("A", domain, ip);
        let t0 = Instant::now();
        let (guard_a, flow_a) = register_flow(smart_meta_at(domain, "203.0.113.79:443"));
        let (guard_b, flow_b) = register_flow(smart_meta_at(domain, "203.0.113.79:443"));
        let published = RouteId { state: sv_smart::State::Free, pin_fp: 11 };
        assert_eq!(arm_after_switch("A", domain, 8, published, t0), 2);
        assert!(flow_a.is_post_switch_armed() && flow_b.is_post_switch_armed());

        // A observed growth: its window keeps the episode quarantine and bumps
        // the stamp. B's ordinary no-growth expiry carries the older stamp and
        // must not clear the fresh one.
        flow_a.clear_post_switch_window_keep_quarantine();
        assert!(crate::probe::is_quarantined("A", domain, ip));
        flow_b.clear_post_switch_window();
        assert!(
            crate::probe::is_quarantined("A", domain, ip),
            "the growth-refreshed quarantine survives B's old-stamp clear",
        );
        drop((guard_a, guard_b));
        assert!(
            crate::probe::is_quarantined("A", domain, ip),
            "neither flow's end clears the growth-failed episode",
        );
        crate::probe::clear_bad_pin("A", domain);
    }

    /// §8 gap: an armed flow that ends (unregisters) before its window expires
    /// without a growth verdict clears its episode quarantine per-IP.
    #[test]
    fn a_flow_ending_before_the_window_expires_clears_the_episode_quarantine() {
        let domain = "retrans-window-ended.example";
        let ip = "203.0.113.80".parse::<std::net::IpAddr>().unwrap();
        crate::probe::clear_bad_pin("A", domain);
        crate::probe::mark_address_bad("A", domain, ip);
        let t0 = Instant::now();
        let (guard, flow) = register_flow(smart_meta_at(domain, "203.0.113.80:443"));
        let published = RouteId { state: sv_smart::State::Free, pin_fp: 12 };
        assert_eq!(arm_after_switch("A", domain, 8, published, t0), 1);
        assert!(flow.is_post_switch_armed());
        assert!(crate::probe::is_quarantined("A", domain, ip));

        drop(guard);
        assert!(!flow.is_post_switch_armed());
        assert!(
            !crate::probe::is_quarantined("A", domain, ip),
            "a flow that ended before a growth verdict must not leave the address quarantined",
        );
        crate::probe::clear_bad_pin("A", domain);
    }

    /// §8 gap: a handoff taken after its 20 s already elapsed (`arm_after_switch_at`
    /// drops the watchdog window) must not clear the quarantine on the same tick
    /// that observes RetransDetected, but must still clear the armed flag so the
    /// flow is not permanently excluded from the normal closers.
    #[tokio::test]
    async fn a_stale_handoff_growth_tick_clears_the_armed_window_and_keeps_the_quarantine() {
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-stale-handoff.example";
        let ip = "203.0.113.82".parse::<std::net::IpAddr>().unwrap();
        install_row("A", domain, sv_smart::State::Free, &["203.0.113.81"]);
        crate::probe::clear_bad_pin("A", domain);
        crate::probe::mark_address_bad("A", domain, ip);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (guard, control) = register_flow(smart_meta_at(domain, "203.0.113.82:443"));
        let published = RouteId { state: sv_smart::State::Free, pin_fp: 13 };
        let stale_commit = Instant::now() - Duration::from_secs(30);
        assert_eq!(arm_after_switch("A", domain, 8, published, stale_commit), 1);
        assert!(control.is_post_switch_armed());
        let source = StepsSource { steps: &[50, 50], calls: AtomicU64::new(0) };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        let outcome = tokio::time::timeout(Duration::from_millis(1_800), copy)
            .await
            .expect("the off-selected check cancels the flow still on the old pin");
        assert!(matches!(outcome, CopyOutcome::Stopped(Trigger::RetransDetected)));
        assert!(
            !control.is_post_switch_armed(),
            "the stale handoff clears the armed flag instead of leaving it stuck forever",
        );
        assert!(control.cancel_issued(), "the normal off-selected check runs again");
        drop(guard);
        assert!(
            crate::probe::is_quarantined("A", domain, ip),
            "growth on a stale handoff keeps the quarantine",
        );
        crate::probe::clear_bad_pin("A", domain);
    }

    /// A source that fails TCP_INFO for its first `fail` calls, then reports
    /// `base` with `bytes_retrans` stepped up by `grow` from call `grow_from`.
    struct FlakyThenGrowthSource {
        base: TcpSample,
        fail: u64,
        grow_from: u64,
        grow: u64,
        calls: AtomicU64,
    }

    impl FlakyThenGrowthSource {
        fn calls(&self) -> u64 {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl TcpInfoSource for FlakyThenGrowthSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            if n < self.fail {
                return Err(std::io::Error::other("simulated TCP_INFO failure"));
            }
            let mut s = self.base;
            if n >= self.grow_from {
                s.bytes_retrans += self.grow;
            }
            Ok(s)
        }
    }

    #[tokio::test]
    async fn the_post_switch_baseline_is_snapshotted_at_detection() {
        // §3.2 step 4, finding 1: the window compares against the counter the
        // detection tick saw — not what the newest sample happened to report when
        // the handoff was picked up. The probe round's own retransmits grew the
        // counter from 100 to 150 before the commit; the new route is judged
        // against 100, so the first window sample of 150 closes the flow.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "retrans-baseline.example", sv_smart::State::Free, &["1.1.1.1"]);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta("retrans-baseline.example"));
        // Tick 0 reads `rs(100)` — the detection, and the snapshot. Every later
        // tick reads `rs(150)`: growth belonging to the probe round itself.
        let source = FlakyThenGrowthSource {
            base: rs(100),
            fail: 0,
            grow_from: 1,
            grow: 50,
            calls: AtomicU64::new(0),
        };
        // The verified commit lands after the detection tick and arms the window
        // with the flow's own detection snapshot, exactly as the commit point does.
        let armer = {
            let control = control.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(1_200)).await;
                control.arm_post_switch(Instant::now(), control.take_pre_probe_retrans());
            })
        };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        let outcome = tokio::time::timeout(Duration::from_millis(4_000), copy)
            .await
            .expect("growth over the detection baseline must close the flow inside the window");
        armer.await.unwrap();
        match outcome {
            CopyOutcome::Stopped(Trigger::RetransAfterSwitch) => {}
            other => panic!("the stop must carry the post-switch verdict, got {other:?}"),
        }
        assert_eq!(control.last_trigger(), Some(Trigger::RetransAfterSwitch));
    }

    #[tokio::test]
    async fn a_current_retrans_verdict_beats_a_stale_no_response() {
        // Finding 2: an unreadable tick legitimately falls back to `NoResponse`;
        // on the next tick the sample is readable again and the counter grew.
        // The fallback must not be computed from the *previous* tick's
        // readability and then swallow this tick's retrans verdict.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "retrans-stale-b.example", sv_smart::State::Free, &["1.1.1.1"]);
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.note_app_bytes(10, 0, Some(asked), None);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta("retrans-stale-b.example"));
        let source = FlakyThenGrowthSource {
            base: rs(0),
            fail: 1,
            grow_from: 1,
            grow: 50,
            calls: AtomicU64::new(0),
        };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        tokio::pin!(copy);
        // The copy's tick is a wall-clock 1 s interval, so the waits are closed
        // on the sample count rather than on a fixed sleep with a few hundred ms
        // of margin against it: under a loaded test box that margin is what makes
        // the assertion flaky, not the verdict.
        let deadline = tokio::time::sleep(Duration::from_secs(20));
        tokio::pin!(deadline);
        macro_rules! await_sample {
            ($want:expr) => {
                while source.calls() < $want {
                    tokio::select! {
                        r = &mut copy => panic!("neither tick may end the copy: {r:?}"),
                        _ = &mut deadline => panic!(
                            "sample #{} never arrived, got {}",
                            $want,
                            source.calls(),
                        ),
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }
            };
        }
        // Tick 0 cannot read TCP_INFO: B's byte-only fallback is the verdict there.
        await_sample!(1);
        assert_eq!(control.last_trigger(), Some(Trigger::NoResponse), "the unreadable tick did blame B");
        assert_eq!(control.current(), Some(Trigger::NoResponse), "and it is the breach of that tick");
        // Tick 1 read a growing counter, and its `RetransDetected` ends the stale
        // breach. The bug kept `NoResponse` — from a pre-sample check against the
        // previous tick's `last_sample_ok` — current instead. The sample that
        // raised it is what the wait returns on, and the breach is recorded in
        // the same tick body before the loop yields again.
        await_sample!(2);
        assert_eq!(
            control.current(),
            Some(Trigger::RetransDetected),
            "a readable retrans tick carries its own breach, not the stale NoResponse",
        );
        control.cancel();
        let outcome = copy.await;
        assert!(matches!(outcome, CopyOutcome::Stopped(_)), "cancel still reaches the loop: {outcome:?}");
    }

    /// A source that arms the post-switch window from **inside** the sample
    /// call — the exact tick race: after the copy loop's take, before its clear.
    struct ArmingSource {
        base: TcpSample,
        control: Arc<FlowControl>,
        armed: AtomicBool,
    }

    impl TcpInfoSource for ArmingSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            if !self.armed.swap(true, Ordering::Relaxed) {
                self.control.arm_post_switch(Instant::now(), None);
            }
            Ok(self.base)
        }
    }

    #[tokio::test]
    async fn a_window_armed_mid_tick_keeps_its_whole_20_s() {
        // Finding 3: the copy loop used to clear the flow's armed state whenever
        // its own watchdog held no window, even on a tick that never had one. A
        // commit landing between the tick's take and that clear lost the 20 s
        // immediately. Only a tick that actually carried the window may clear it.
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta("retrans-arm-race.example"));
        let source = ArmingSource {
            base: rs(0),
            control: control.clone(),
            armed: AtomicBool::new(false),
        };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        let outcome = tokio::time::timeout(Duration::from_millis(2_500), copy).await;
        assert!(outcome.is_err(), "nothing here blames the flow: the copy must stay open");
        assert!(source.armed.load(Ordering::Relaxed), "the arming did land mid-tick");
        assert!(
            control.is_post_switch_armed(),
            "a window armed between the take and the clear keeps its whole 20 s",
        );
    }

    /// A source that walks `steps` (repeating its last value for every later
    /// tick) and runs the two halves of a probe round on exact ticks: it ends the
    /// detection round **without** a commit on call `end_at`, and lets a later
    /// verified commit arm a window from the flow's own snapshot on call `arm_at`.
    /// The ticks, not wall-clock sleeps, order the scenario.
    struct RoundSource {
        steps: &'static [u64],
        control: Arc<FlowControl>,
        end_at: u64,
        arm_at: u64,
        calls: AtomicU64,
    }

    impl TcpInfoSource for RoundSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            if n == self.end_at {
                // §15.4's gate refusal: this round produced no reset, so nothing
                // will ever carry its detection snapshot into a handoff.
                note_flow_outcome(self.control.meta.id, FlowLatch::GateRefused, Instant::now());
            }
            if n == self.arm_at {
                // A later verified commit arms this flow's window from whatever
                // snapshot the current round left, exactly as the commit point does.
                self.control.arm_post_switch(Instant::now(), self.control.take_pre_probe_retrans());
            }
            let last = *self.steps.last().unwrap_or(&0);
            Ok(rs(*self.steps.get(n as usize).unwrap_or(&last)))
        }
    }

    #[tokio::test]
    async fn a_round_without_a_commit_ends_the_detection_snapshot() {
        // The snapshot is first-wins and only a commit used to consume it, so a
        // round that ended with a refusal left its baseline standing for the rest
        // of the flow's life. The next commit then armed its window against a
        // count from a round that reset nothing, and the first post-switch sample
        // read as growth and closed a flow the new route was serving fine.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_row("A", "retrans-round-dead.example", sv_smart::State::Free, &["1.1.1.1"]);
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta("retrans-round-dead.example"));
        // Tick 0 detects at 100 and snapshots it. Tick 1's verdict ends that round
        // with a refusal, and the same tick's growth to 150 begins the next
        // round's baseline. Tick 2's commit must arm against 150 — so the flat
        // 150 the window then sees says nothing.
        let source = RoundSource {
            steps: &[100, 150, 150],
            control: control.clone(),
            end_at: 1,
            arm_at: 2,
            calls: AtomicU64::new(0),
        };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        let outcome = tokio::time::timeout(Duration::from_millis(5_000), copy).await;
        assert!(
            outcome.is_err(),
            "a post-switch counter that did not grow must not close the flow: {outcome:?}",
        );
        assert_eq!(
            control.last_trigger(),
            Some(Trigger::RetransDetected),
            "the delta tick did blame the flow, but the window's verdict never fired",
        );
        assert!(!control.cancel_issued(), "so nothing closed it");
        assert!(control.is_post_switch_armed(), "the later commit's window is still open");
    }

    /// A source that cannot read TCP_INFO on exactly call `fail_at` and otherwise
    /// reports `base`, so one unreadable tick sits between readable ones.
    struct OnceUnreadableSource {
        base: TcpSample,
        fail_at: u64,
        calls: AtomicU64,
    }

    impl TcpInfoSource for OnceUnreadableSource {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            if n == self.fail_at {
                return Err(std::io::Error::other("simulated TCP_INFO failure"));
            }
            Ok(self.base)
        }
    }

    #[tokio::test]
    async fn a_readable_smart_direct_flow_is_never_judged_on_b() {
        // §3.2 step 7: B survives for a monitored domain's direct flow **only**
        // while its retransmit counter cannot be read. So an unanswered request
        // that is already past 60 s is no verdict at all while TCP_INFO answers,
        // becomes `NoResponse` on the tick that cannot read it, and stops being
        // one as soon as the counter is readable again.
        let _serial = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The flow sits on the address its row publishes: the unreadable tick's B
        // fallback is a verdict to be used, not §3.2 step 3's close.
        install_row("A", "retrans-b-gate.example", sv_smart::State::Free, &["1.1.1.1"]);
        let t0 = Instant::now();
        let asked = t0 - Duration::from_secs(61);
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.note_app_bytes(10, 0, Some(asked), None);
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(smart_meta("retrans-b-gate.example"));
        // A flat zero counter: the delta rule blames nothing either, so the only
        // verdict on offer is B's, and the question is only which ticks may use it.
        let source = OnceUnreadableSource { base: rs(0), fail_at: 1, calls: AtomicU64::new(0) };
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            Arc::new(LiveBytes::default()), &mut w, control.clone(), None,
        );
        tokio::pin!(copy);
        macro_rules! step {
            ($ms:expr) => {
                tokio::select! {
                    r = &mut copy => panic!("nothing here may end the copy: {r:?}"),
                    _ = tokio::time::sleep(Duration::from_millis($ms)) => {}
                }
            };
        }
        // Tick 0 read the counter: the 61 s-old request is overdue for B, and a
        // readable counter takes B away from a smart direct flow entirely.
        step!(500);
        assert_eq!(control.current(), None, "a readable counter suppresses B here");
        assert_eq!(control.last_trigger(), None, "and nothing has been blamed");
        assert_eq!(control.grace().latch, FlowLatch::Normal, "no intent was asked either");
        // Tick 1 cannot read TCP_INFO: B is the fallback for exactly this tick.
        step!(1_000);
        assert_eq!(control.last_trigger(), Some(Trigger::NoResponse), "the unreadable tick falls back to B");
        assert_eq!(control.current(), Some(Trigger::NoResponse), "and the breach is current");
        // Tick 2 reads the counter again: B is judged against **this** tick's
        // readability, so the stale fallback does not stay current.
        step!(1_000);
        assert_eq!(control.current(), None, "readability again puts B out of play");
        assert_eq!(control.last_trigger(), Some(Trigger::NoResponse), "the breach stays as the flow's history");
        control.cancel();
        let outcome = copy.await;
        assert!(matches!(outcome, CopyOutcome::Stopped(_)), "cancel still reaches the loop: {outcome:?}");
    }

    #[test]
    fn a_round_that_never_commits_drops_its_baseline() {
        // The detection snapshot belongs to one round. A round that ends with a
        // verdict, an abandonment, or a wake that sends the flow home is over, and
        // its snapshot has to die with it; a round still running, or one whose
        // outcome covers the flow, keeps it for the commit it may still produce.
        let t0 = Instant::now();
        for latch in [
            FlowLatch::GateRefused,
            FlowLatch::NoAlternative,
            FlowLatch::HostsFailed,
            FlowLatch::StaleGeneration,
            FlowLatch::Abandoned,
            FlowLatch::Normal,
        ] {
            let (_guard, control) = register_flow(smart_meta("round-end.example"));
            control.note_pre_probe_retrans(100);
            control.note_outcome(latch, t0);
            assert_eq!(control.take_pre_probe_retrans(), None, "{latch:?} ends the round");
        }

        // A commit is the round's payload, not its end: the commit point reads the
        // snapshot itself.
        let (_guard, committed) = register_flow(smart_meta("round-commit.example"));
        committed.note_pre_probe_retrans(100);
        committed.note_outcome(FlowLatch::Committed, t0);
        assert_eq!(committed.take_pre_probe_retrans(), Some(100), "a commit keeps it");

        // §13: the request no longer matches the live row, so the pass gave up.
        let (_guard, abandoned) = register_flow(smart_meta("round-abandon.example"));
        abandoned.note_pre_probe_retrans(100);
        abandoned.abandon(t0);
        assert_eq!(abandoned.take_pre_probe_retrans(), None, "abandonment ends the round");

        let slot = round_slot(7, &[], Some(none()));
        // The wake of an uncovered joiner: back to the pre-emit latch, and the
        // round's snapshot with it.
        let (_guard, uncovered) = register_flow(smart_meta("round-wake.example"));
        assert!(uncovered.arm_probe(t0));
        uncovered.note_pre_probe_retrans(100);
        assert_eq!(uncovered.settle_after_round(Some(&slot), t0), LatchDisposition::Normal);
        assert_eq!(uncovered.take_pre_probe_retrans(), None, "an uncovered joiner's round is over");
        // A marked joiner lands back on its mark — also a round that got nowhere.
        let (_guard, marked) = register_flow(smart_meta("round-wake-marked.example"));
        marked.mark_superseded(SupersedeReason::Failure, t0);
        assert!(marked.arm_probe(t0));
        marked.note_pre_probe_retrans(100);
        assert_eq!(marked.settle_after_round(Some(&slot), t0), LatchDisposition::Superseded);
        assert_eq!(marked.take_pre_probe_retrans(), None, "a marked waiter's round is over too");
        // A round that never published and has sat for the whole 90 s is dead.
        let (_guard, stale_round) = register_flow(smart_meta("round-wake-stale.example"));
        assert!(stale_round.arm_probe(t0 - Duration::from_millis(PROBE_PENDING_MAX_MS)));
        stale_round.note_pre_probe_retrans(100);
        assert_eq!(stale_round.settle_after_round(None, t0), LatchDisposition::SweepEligible);
        assert_eq!(stale_round.take_pre_probe_retrans(), None, "a 90 s dead round ends here too");
        // Still running: the snapshot waits for the arm the round may still get.
        let (_guard, waiting) = register_flow(smart_meta("round-waiting.example"));
        assert!(waiting.arm_probe(t0));
        waiting.note_pre_probe_retrans(100);
        assert_eq!(waiting.settle_after_round(None, t0), LatchDisposition::Waiting);
        assert_eq!(waiting.take_pre_probe_retrans(), Some(100), "the round is still running");
        // Covered: this round is the commit's own, so its baseline stays.
        let (_guard, covered) = register_flow(smart_meta("round-covered.example"));
        assert!(covered.arm_probe(t0));
        covered.note_pre_probe_retrans(100);
        let covering = round_slot(7, &[covered.meta.id], Some(alt()));
        assert_eq!(covered.settle_after_round(Some(&covering), t0), LatchDisposition::Covered);
        assert_eq!(covered.take_pre_probe_retrans(), Some(100), "a covered flow's round is the commit's");
    }

    #[test]
    fn the_verified_commit_latch_keeps_the_detection_snapshot() {
        // §3.2 step 5: the retrans pass labels the flows it waited on `Normal`
        // **after** the round committed, and the commit point is still on its way
        // to read their baseline. A latch that ends the round here would leave the
        // arming with no pre-probe count and judge the new route against whatever
        // counter the first window sample happens to carry.
        let t0 = Instant::now();
        let (_guard, flow) = register_flow(smart_meta("round-keep.example"));
        assert!(flow.arm_probe(t0), "its intent opened the round");
        flow.note_pre_probe_retrans(100);
        let commit = round_slot(7, &[flow.meta.id], Some(alt()));
        assert_eq!(note_round_outcome(&commit, FlowLatch::Normal, t0), 1);
        assert_eq!(
            flow.grace().latch,
            FlowLatch::Normal,
            "the flow is unlocked from the round, and stays open",
        );
        assert_eq!(
            flow.take_pre_probe_retrans(),
            Some(100),
            "while the commit that moved its route still owns its baseline",
        );

        // The same `Normal` after a round that named no route is a round that
        // produced nothing, and its snapshot ends with it.
        let (_guard, refused) = register_flow(smart_meta("round-normal-end.example"));
        assert!(refused.arm_probe(t0));
        refused.note_pre_probe_retrans(100);
        let nothing = round_slot(7, &[refused.meta.id], Some(crate::probe::Outcome::NoAlternative));
        assert_eq!(note_round_outcome(&nothing, FlowLatch::NoAlternative, t0), 1);
        assert_eq!(refused.take_pre_probe_retrans(), None, "a round that measured nothing is over");
    }

    #[test]
    fn armed_flow_skipped_by_pool_and_sweep() {
        // §2.7 + §3.2: the pool, the reaper and the residency sweep all step aside
        // while a post-switch window owns the flow's close.
        let _serial = pool_serial();
        drain_superseded_pool();
        // One clock reading for the whole cell: a sweeping instant later than this
        // would reach across the registry into flows other cells are holding open.
        let t0 = Instant::now();
        let domain = "retrans-armed.example";
        let (g_hold, hold) = register_flow(pool_meta(domain, "direct", 7));
        assert_eq!(
            pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0),
            1,
            "before a window exists, the stale direct flow is pooled",
        );

        hold.arm_post_switch(t0, None);
        assert!(hold.is_post_switch_armed());
        assert_eq!(hold.take_post_switch(), Some((t0, None)), "the handoff carries the commit instant");
        assert!(hold.is_post_switch_armed(), "taking the handoff does not end the window");
        assert_eq!(hold.take_post_switch(), None, "the handoff is consumed once");
        assert_eq!(
            pool_superseded("A", domain, 11, published_route(), SupersedeReason::Failure, t0),
            0,
            "an armed flow is never pooled again",
        );
        assert_eq!(
            reap_superseded(t0 + Duration::from_millis(SUPERSEDED_GRACE_MS + 1_000), RESET_CAP),
            0,
            "the silence reaper leaves the armed flow alone inside its window",
        );
        assert!(!hold.cancel_issued());

        // The same old mark on two armed flows and on an unarmed one: the
        // residency bound has run out for all three, and only the unarmed one is
        // taken. `hold` sits in the pool, so it is spared by the pool exemption;
        // the armed check itself is what has to spare an armed flow the pool never
        // held, which is what `unpooled` proves.
        let mark301 = t0 - Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000);
        hold.mark_superseded(SupersedeReason::Failure, mark301);
        let (g_unpooled, unpooled) = register_flow(pool_meta("retrans-armed-unpooled.example", "direct", 7));
        unpooled.mark_superseded(SupersedeReason::Failure, mark301);
        unpooled.arm_post_switch(t0, None);
        assert!(pool_entry(unpooled.meta.id).is_none(), "nothing pooled this flow");
        let (g_due, due) = register_flow(pool_meta("retrans-armed-due.example", "direct", 7));
        due.mark_superseded(SupersedeReason::Failure, mark301);
        assert!(sweep_latched(t0, RESET_CAP) >= 1, "a 301 s mark is due for the sweep");
        assert!(due.cancel_issued(), "the unarmed flow is swept");
        assert!(
            !unpooled.cancel_issued(),
            "an armed flow the pool never held is spared by the armed check, not by pool membership",
        );
        assert!(!hold.cancel_issued(), "and so is the armed flow sitting in the pool");

        hold.clear_post_switch_window();
        assert!(!hold.is_post_switch_armed(), "the copy loop clears the window when it ends");
        assert_eq!(
            reap_superseded(t0 + Duration::from_millis(SUPERSEDED_GRACE_MS + 1_000), RESET_CAP),
            1,
            "the same entry is a reaper candidate again once the window is over",
        );
        assert!(hold.cancel_issued());
        drop((g_hold, g_unpooled, g_due));

        // The commit point's own entry point: arm the flows the move left behind,
        // take them out of the pool, and clear the mark the pool stamped.
        let (g_stale, stale) = register_flow(pool_meta(domain, "direct", 7));
        let (g_current, current) = register_flow(pool_meta(domain, "direct", 9));
        let (g_node, _node) = register_flow(pool_meta(domain, "node", 7));
        let (g_other, other) = register_flow(pool_meta("retrans-armed-other.example", "direct", 7));
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0), 1);
        assert!(pool_entry(stale.meta.id).is_some());
        // The copy loop's detection snapshot travels with the arming: §3.2 step 4
        // compares the window against the count the detection tick saw, and the
        // commit point is what hands it over.
        stale.note_pre_probe_retrans(77);
        assert_eq!(
            arm_after_switch("A", domain, 9, published_route(), t0),
            1,
            "only this domain's stale direct flows of the published commit",
        );
        assert!(stale.is_post_switch_armed());
        for c in [&current, &other] {
            assert!(
                !c.is_post_switch_armed(),
                "via={} rev={} domain={:?} is outside the arming rule",
                c.meta.via, c.meta.identity.selection_rev, c.meta.domain,
            );
        }
        assert_eq!(stale.take_post_switch(), Some((t0, Some(77))), "the handoff carries the detection snapshot");
        assert_eq!(stale.take_pre_probe_retrans(), None, "the round's snapshot is consumed once");
        assert!(!stale.grace().marked(), "the 20 s verdict owns the flow, not the old mark");
        assert!(pool_entry(stale.meta.id).is_none(), "arming takes the flow out of the pool");
        assert_eq!(arm_after_switch("A", domain, 9, published_route(), t0), 0, "a second commit does not re-arm it twice");
        assert_eq!(stale.take_post_switch(), None, "one handoff per window");
        drain_superseded_pool();
        drop((g_stale, g_current, g_node, g_other));
    }

    // ---- Task 12: the superseded pool and the 1 s reaper (§10.3) ----

    /// A smart-managed direct flow of profile `A` under `domain`, dialled at row
    /// rev `rev`, with `via` as the origin filter's input.
    fn pool_meta(domain: &str, via: &'static str, rev: u64) -> FlowMeta {
        let mut m = smart_meta(domain);
        m.via = via;
        m.identity.selection_rev = rev;
        m
    }

    /// The route these cells tell `pool_superseded` a commit published: the
    /// fixture flow's own dialled identity route. So a flow dialled at the
    /// commit's rev is current, and the rev half of §10.2's mismatch is what does
    /// the work here; the route half is exercised by the probe-side cells, where
    /// the route comes from the row the round committed.
    fn published_route() -> RouteId {
        smart_meta("published-route.example").identity.route.expect("the fixture carries its route")
    }

    /// The pool has no scope — it is one process-wide map keyed by flow id — so
    /// every test that reads it owns one lock and starts from an empty pool.
    fn pool_serial() -> std::sync::MutexGuard<'static, ()> {
        pool_test_lock()
    }

    fn pool_entry(id: u64) -> Option<SupersededEntry> {
        pool().lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned()
    }

    #[test]
    fn a_verified_commit_pools_the_stale_direct_flows_and_closes_nothing() {
        // §10.2 + design 39/44: marking is not closing, the origin filter is
        // absolute, and nothing in the pool path touches the gate.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-mark.example";
        let t0 = Instant::now();
        let (g_stale, stale) = register_flow(pool_meta(domain, "direct", 7));
        let (g_fresh, fresh) = register_flow(pool_meta(domain, "direct", 9));
        let (g_tunnel, tunnel) = register_flow(pool_meta(domain, "node", 7));
        let (g_reject, reject) = register_flow(pool_meta(domain, "reject", 7));
        let (g_other, other) = register_flow(pool_meta("pool-mark-other.example", "direct", 7));

        let gate = ResetGate::default();
        let key = format!("smart:A:{domain}");
        assert!(gate.ready(&key, t0), "the ladder starts untouched");

        let n = pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0);
        assert_eq!(n, 1, "only the stale direct-origin flow of this domain");
        let grace = stale.grace();
        assert_eq!(grace.latch, FlowLatch::Superseded);
        assert_eq!(grace.supersede_reason, Some(SupersedeReason::Failure));
        assert_eq!(grace.superseded_at, Some(t0), "the mark and its stamp are one snapshot");
        for c in [&fresh, &tunnel, &reject, &other] {
            assert!(
                !c.grace().marked(),
                "via={} rev={} is outside the marking rule",
                c.meta.via,
                c.meta.identity.selection_rev,
            );
        }

        let entry = pool_entry(stale.meta.id).expect("the stale flow is pooled");
        assert_eq!(
            (entry.id, entry.rev, entry.reason),
            (stale.meta.id, 9, SupersedeReason::Failure),
        );
        assert_eq!(entry.superseded_at, t0);
        assert_eq!(entry.payload_at, stale.payload_at(), "the entry copies the mirror");

        for c in [&stale, &fresh, &tunnel, &reject, &other] {
            assert!(!c.cancel_issued(), "no commit site closes a flow");
        }
        // §10.3 step 0 (D32): neither `ready()` nor `commit()` is reachable from
        // the pool, so the domain's cooldown is exactly what it was before.
        assert!(gate.ready(&key, t0 + Duration::from_secs(1)), "pooling spent no ladder step");

        drop((g_stale, g_fresh, g_tunnel, g_reject, g_other));
        drain_superseded_pool();
    }

    #[test]
    fn five_stale_established_flows_close_on_one_scan_the_shipped_primitive_cannot() {
        // §10.1 + design 40/68(c): the five `.10.66` sockets are healthy, idle and
        // established. `cancel_unhealthy_scope` refuses them; the reaper never
        // asks, and it needs neither the flow's tick nor a gate token.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-five.example";
        let t0 = Instant::now();
        let mut guards = Vec::new();
        let mut flows = Vec::new();
        for _ in 0..5 {
            let (g, c) = register_flow(pool_meta(domain, "direct", 7));
            guards.push(g);
            flows.push(c);
        }
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0), 5);
        let scope = ResetScope::Smart {
            domain: domain.into(),
            profile: "A".into(),
            route: RouteId { state: sv_smart::State::Free, pin_fp: 4 },
        };
        assert_eq!(
            cancel_unhealthy_scope(&scope, RESET_CAP),
            0,
            "every one of them is still healthy, so the shipped primitive reaches none",
        );
        assert!(flows.iter().all(|c| c.is_healthy()));

        let before = reaper_stats();
        let closed = reap_superseded(t0 + Duration::from_millis(SUPERSEDED_GRACE_MS), RESET_CAP);
        assert_eq!(closed, 5, "one scan closes all five, and the cap is not reached");
        assert!(flows.iter().all(|c| c.cancel_issued()));
        assert!(pool().lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        let after = reaper_stats();
        assert_eq!(after.closed - before.closed, 5);
        assert_eq!(after.deferred_by_cap - before.deferred_by_cap, 0);
        drop(guards);
        drain_superseded_pool();
    }

    #[test]
    fn a_pooled_flow_in_close_wait_closes_on_the_grace_clock() {
        // The live defect: the upstream is CLOSE_WAIT, so `established()` is false
        // and the old condition skipped the flow forever.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-closewait.example";
        let t0 = Instant::now();
        let (g, c) = register_flow(pool_meta(domain, "direct", 7));
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0), 1);
        c.note_tcp_state(crate::tcpinfo::TCPSTATE_CLOSE_WAIT);
        assert!(!c.established() && c.reapable());
        assert_eq!(reap_superseded(t0 + Duration::from_millis(SUPERSEDED_GRACE_MS), RESET_CAP), 1);
        assert!(c.cancel_issued());
        assert!(pool_entry(c.meta.id).is_none());
        drop(g);
        drain_superseded_pool();
    }

    #[test]
    fn a_pooled_flow_whose_socket_is_closed_is_left_alone() {
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-closed.example";
        let t0 = Instant::now();
        let (g, c) = register_flow(pool_meta(domain, "direct", 7));
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0), 1);
        c.note_tcp_state(0);
        assert_eq!(reap_superseded(t0 + Duration::from_millis(SUPERSEDED_GRACE_MS), RESET_CAP), 0);
        assert!(!c.cancel_issued());
        assert!(pool_entry(c.meta.id).is_some(), "a CLOSED socket keeps its entry until the registry forgets the flow");
        drop(g);
        drain_superseded_pool();
    }

    #[test]
    fn payload_progress_defers_a_close_wait_flow() {
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-closewait-payload.example";
        let t0 = Instant::now();
        let (g, c) = register_flow(pool_meta(domain, "direct", 7));
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0), 1);
        c.note_tcp_state(crate::tcpinfo::TCPSTATE_CLOSE_WAIT);
        let spoke = t0 + Duration::from_millis(SUPERSEDED_GRACE_MS / 2);
        c.note_payload_at(Some(spoke));
        assert_eq!(
            reap_superseded(t0 + Duration::from_millis(SUPERSEDED_GRACE_MS), RESET_CAP),
            0,
            "silence is measured from the newest payload, not from the mark",
        );
        assert!(!c.cancel_issued());
        assert_eq!(
            reap_superseded(spoke + Duration::from_millis(SUPERSEDED_GRACE_MS), RESET_CAP),
            1,
        );
        assert!(c.cancel_issued());
        drop(g);
        drain_superseded_pool();
    }

    #[test]
    fn the_stamp_rule_reads_the_entry_rev_not_the_live_row() {
        // §10.2 (P2): a re-mark at the entry's own rev keeps the grace clock, a
        // newer rev refreshes it, and an older receipt never overwrites a newer
        // stamp. Nothing here reads `Domain::selection_rev`.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-rev.example";
        let (g, c) = register_flow(pool_meta(domain, "direct", 7));
        let t0 = Instant::now();
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Preference, t0), 1);
        let first = pool_entry(c.meta.id).expect("pooled").superseded_at;

        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(
            pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t1),
            1,
            "the same rev re-marks the same entry, it does not add a second",
        );
        let again = pool_entry(c.meta.id).expect("still one entry");
        assert_eq!(again.superseded_at, first, "a same-rev re-mark cannot push the grace clock out");
        assert_eq!(again.rev, 9);
        assert_eq!(again.reason, SupersedeReason::Failure, "the newer commit names the route change");
        assert_eq!(c.grace().superseded_at, Some(first), "and the field agrees with the entry");

        let t2 = t0 + Duration::from_secs(12);
        pool_superseded("A", domain, 11, published_route(), SupersedeReason::Failure, t2);
        let bumped = pool_entry(c.meta.id).expect("still one entry");
        assert_eq!((bumped.rev, bumped.superseded_at), (11, t2), "a newer commit restarts the grace");

        let t3 = t0 + Duration::from_secs(20);
        pool_superseded("A", domain, 10, published_route(), SupersedeReason::Failure, t3);
        let late = pool_entry(c.meta.id).expect("still one entry");
        assert_eq!((late.rev, late.superseded_at), (11, t2), "a receipt from an older round changes nothing");
        assert_eq!(c.grace().superseded_at, Some(t2), "nor does it move the field");
        drop(g);
        drain_superseded_pool();
    }

    #[test]
    fn payload_progress_keeps_a_pooled_flow_and_moves_its_clock() {
        // §10.3 decision 2 + design 42/76: application bytes in either direction
        // restart the silence clock, and the entry keeps the newest mirror.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-progress.example";
        let t0 = Instant::now();
        let (g, c) = register_flow(pool_meta(domain, "direct", 7));
        pool_superseded("A", domain, 9, published_route(), SupersedeReason::Preference, t0);
        let active_at = t0 + Duration::from_millis(19_000);
        c.note_payload_at(Some(active_at));

        let closed = reap_superseded(t0 + Duration::from_millis(21_000), RESET_CAP);
        assert_eq!(closed, 0, "a flow that carried payload after the commit is not due");
        assert!(!c.cancel_issued());
        let entry = pool_entry(c.meta.id).expect("still pooled");
        assert_eq!(entry.payload_at, Some(active_at), "the scan stored the newer mirror");

        let closed = reap_superseded(active_at + Duration::from_millis(SUPERSEDED_GRACE_MS + 1_000), RESET_CAP);
        assert_eq!(closed, 1, "silence for grace plus one scan closes it, ~t0+40 s");
        assert!(c.cancel_issued());
        drop(g);
        drain_superseded_pool();
    }

    #[test]
    fn the_cap_defers_a_due_flow_to_the_next_scan_and_no_ladder_stands_in_front() {
        // §10.3 steps 4-5 + design 43/75: the cap is the only thing that holds a
        // due entry back, the deferred entry stays pooled with its clocks, and a
        // `smart:` token the emergency pass already spent cannot delay a close.
        let _serial = pool_serial();
        drain_superseded_pool();
        let older = "pool-cap-a.example";
        let newer = "pool-cap-b.example";
        let t0 = Instant::now();
        let (g_a, a) = register_flow(pool_meta(older, "direct", 7));
        let (g_b, b) = register_flow(pool_meta(newer, "direct", 7));
        pool_superseded("A", older, 9, published_route(), SupersedeReason::Failure, t0);
        pool_superseded("A", newer, 9, published_route(), SupersedeReason::Failure, t0 + Duration::from_secs(3));

        let gate = ResetGate::default();
        let key = format!("smart:A:{older}");
        let scan = t0 + Duration::from_millis(SUPERSEDED_GRACE_MS + 3_001);
        gate.commit(&key, scan);
        assert!(!gate.ready(&key, scan), "the §15 pass is inside its cooldown");

        let before = reaper_stats();
        assert_eq!(reap_superseded(scan, 1), 1, "one close per scan, oldest superseded_at first");
        assert!(a.cancel_issued(), "the older supersession is the victim, on the domain whose cooldown is spent");
        assert!(!b.cancel_issued(), "the cap holds this one back");
        let held = pool_entry(b.meta.id).expect("a deferred entry stays pooled");
        assert_eq!(held.superseded_at, t0 + Duration::from_secs(3), "with its clocks intact");
        assert_eq!(reaper_stats().deferred_by_cap - before.deferred_by_cap, 1);

        let next = scan + Duration::from_millis(REAPER_SCAN_MS);
        assert_eq!(reap_superseded(next, 1), 1, "and it is examined again on the very next scan");
        assert!(b.cancel_issued(), "a pooled close never waits on a cooldown");
        assert!(!gate.ready(&key, next), "and the pool path spent nothing on it");
        drop((g_a, g_b));
        drain_superseded_pool();
    }

    #[test]
    fn an_ended_or_already_cancelled_flow_leaves_the_pool_without_a_decision() {
        // §10.3 decision 1 + design 78: an entry leaves by ending or by an
        // already-issued cancel, and the pool keeps no handle for a dead flow.
        let _serial = pool_serial();
        drain_superseded_pool();
        let t0 = Instant::now();
        let (g_end, ended) = register_flow(pool_meta("pool-cancelled.example", "direct", 7));
        let (g_gone, _gone) = register_flow(pool_meta("pool-ended.example", "direct", 7));
        pool_superseded("A", "pool-cancelled.example", 9, published_route(), SupersedeReason::Failure, t0);
        pool_superseded("A", "pool-ended.example", 9, published_route(), SupersedeReason::Failure, t0);
        assert_eq!(superseded_pool_stats(t0).entries, 2);

        // The flow's own scope ended: `FlowGuard`'s drop called `unregister_flow`.
        drop(g_gone);
        // And this one was closed by an earlier scan.
        ended.cancel();

        let before = reaper_stats();
        let scan = t0 + Duration::from_millis(SUPERSEDED_GRACE_MS + 1);
        assert_eq!(reap_superseded(scan, RESET_CAP), 0, "a gone flow is removed, not decided");
        assert_eq!(superseded_pool_stats(scan).entries, 0, "the pool holds no Arc for a dead flow");
        assert!(reaper_stats().dropped_ended - before.dropped_ended >= 2);
        drop(g_end);
        drain_superseded_pool();
    }

    #[test]
    fn the_liveness_test_is_the_tcp_state_and_not_the_rtt() {
        // §10.3 (B1) + design 68(d): ESTABLISHED with `rtt_us: 0` is the
        // incident's own shape and is closable; a FIN_WAIT socket (closed by
        // this side) is ended by its own copy loop, never by the reaper.
        // (CLOSE_WAIT is the reaper's: see the close-wait tests below.)
        let _serial = pool_serial();
        drain_superseded_pool();
        let t0 = Instant::now();
        let (g_idle, idle) = register_flow(pool_meta("pool-state4.example", "direct", 7));
        let (g_closing, closing) = register_flow(pool_meta("pool-finwait.example", "direct", 7));
        let no_rtt = TcpSample {
            state: 4, rtt_us: 0, bytes_in_flight: 0,
            bytes_retrans: 0, timeout_episodes: Some(0), bytes_in: 0, bytes_out: 0,
        };
        // `TcpSample::state` is the platform's own enum: 4 = ESTABLISHED on
        // both, FIN_WAIT_1 is 6 on Darwin and 5 on Windows — the constant
        // carries the right one. (`MIB_TCP_STATE`, which numbers ESTABLISHED
        // as 5, is a different enum and is not what this field holds.)
        let fin_wait = TcpSample { state: crate::tcpinfo::TCPSTATE_FIN_WAIT_1, rtt_us: 9_000, ..no_rtt };
        idle.note_established(crate::tcpinfo::tcp_established(&no_rtt));
        closing.note_established(crate::tcpinfo::tcp_established(&fin_wait));
        assert!(
            !crate::tcpinfo::established(&no_rtt),
            "the blame path still refuses a sample that measured no RTT",
        );
        assert!(idle.established() && !closing.established());

        pool_superseded("A", "pool-state4.example", 9, published_route(), SupersedeReason::Failure, t0);
        pool_superseded("A", "pool-finwait.example", 9, published_route(), SupersedeReason::Failure, t0);
        let scan = t0 + Duration::from_millis(SUPERSEDED_GRACE_MS + 1);
        assert_eq!(reap_superseded(scan, RESET_CAP), 1);
        assert!(
            idle.cancel_issued(),
            "state 4 with rtt_us 0 is still a live socket, which is the whole liveness test",
        );
        assert!(!closing.cancel_issued(), "FIN_WAIT_1 is not closed by the reaper");
        assert!(pool_entry(closing.meta.id).is_some(), "a not-due entry stays pooled");
        drop((g_idle, g_closing));
        drain_superseded_pool();
    }

    #[test]
    fn a_mirror_that_advanced_since_the_stored_clock_is_kept() {
        // §10.3 (P7) + design 77: the scan re-reads the mirror at the decision
        // point, so a payload arrival the entry has not stored yet saves the flow.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-race.example";
        let t0 = Instant::now();
        let (g, c) = register_flow(pool_meta(domain, "direct", 7));
        pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0);
        let active_at = t0 + Duration::from_millis(19_000);
        c.note_payload_at(Some(active_at));
        let scan = t0 + Duration::from_millis(21_000);
        assert_eq!(
            reap_superseded(scan, RESET_CAP),
            0,
            "no flow whose mirror advanced past the stored instant is closed",
        );
        assert_eq!(pool_entry(c.meta.id).expect("kept").payload_at, Some(active_at));
        drop(g);
        drain_superseded_pool();
    }

    #[test]
    fn a_pool_insert_at_the_bound_keeps_the_mark_for_the_residency_sweep() {
        // §10.3 (P4) + design 79 + §19.3 (P5): the refusal path is closed, not
        // fatal. The mark stays, so the marked-but-unpooled flow is owned by the
        // residency sweep's silence clock — swept at 300 s, never stranded.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-bound.example";
        // The mark is stamped 301 s behind the wall clock so the sweep calls
        // below straddle LATCHED_FLOW_MAX_MS against real time, the same way
        // §19.3's own sweep test does.
        let t_mark = Instant::now() - Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000);
        let (g_a, a) = register_flow(pool_meta(domain, "direct", 7));
        let (g_b, b) = register_flow(pool_meta(domain, "direct", 7));
        let n = pool_superseded_bounded("A", domain, 9, published_route(), SupersedeReason::Failure, t_mark, 1);
        assert_eq!(n, 1, "one entry fits");
        assert_eq!(superseded_pool_stats(t_mark).entries, 1);
        let refused = if pool_entry(a.meta.id).is_some() { &b } else { &a };
        assert_eq!(
            [&a, &b].iter().filter(|c| c.grace().marked()).count(),
            2,
            "the refused flow keeps its mark",
        );
        let g = refused.grace();
        assert_eq!(g.latch, FlowLatch::Superseded, "the label stays for the sweep to read");
        assert_eq!(g.superseded_at, Some(t_mark), "the mark's stamp is the sweep's anchor");
        assert!(pool_entry(refused.meta.id).is_none(), "and it is not in the pool");
        assert!(!refused.cancel_issued(), "the refusal itself closes nothing");
        sweep_latched(t_mark + Duration::from_millis(LATCHED_FLOW_MAX_MS - 1_000), RESET_CAP);
        assert!(!refused.cancel_issued(), "inside the bound the sweep leaves it open");
        assert!(sweep_latched(t_mark + Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000), RESET_CAP) >= 1);
        assert!(refused.cancel_issued(), "silent past LATCHED_FLOW_MAX_MS, the sweep closes it");
        drop((g_a, g_b));
        drain_superseded_pool();
    }

    #[test]
    fn thirty_three_silent_entries_take_two_scans_and_the_residual_is_not_relabelled() {
        // design 71: one scan closes `RESET_CAP` and leaves the 33rd pooled — same
        // entry, same `superseded_at`, not `Committed`, not swept — and the very
        // next scan, 1 s later in the real loop, closes that one too.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-cap33.example";
        let t0 = Instant::now();
        let mut guards = Vec::new();
        let mut flows = Vec::new();
        for _ in 0..RESET_CAP + 1 {
            let (g, c) = register_flow(pool_meta(domain, "direct", 7));
            guards.push(g);
            flows.push(c);
        }
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Preference, t0), RESET_CAP + 1);

        let scan = t0 + Duration::from_millis(SUPERSEDED_GRACE_MS + 1);
        let before = reaper_stats();
        assert_eq!(reap_superseded(scan, RESET_CAP), RESET_CAP, "one scan closes the cap, no more");
        let closed = flows.iter().filter(|c| c.cancel_issued()).count();
        assert_eq!(closed, RESET_CAP);
        let residual = flows.iter().find(|c| !c.cancel_issued()).expect("one flow is left pooled");
        let held = pool_entry(residual.meta.id).expect("and it stays pooled");
        assert_eq!(held.superseded_at, t0, "with its clocks intact");
        assert_eq!(residual.grace().latch, FlowLatch::Superseded, "the cap residual is not relabelled Committed");
        assert_eq!(reaper_stats().deferred_by_cap - before.deferred_by_cap, 1);

        assert_eq!(reap_superseded(scan + Duration::from_millis(REAPER_SCAN_MS), RESET_CAP), 1);
        assert!(residual.cancel_issued(), "the next scan closes it");
        drop(guards);
        drain_superseded_pool();
    }

    #[test]
    fn the_pool_stays_inside_the_flow_cap() {
        // §10.3 / design 79: the pool is keyed by flow id and can only hold
        // registry-resident flows, so 512 is its bound by construction — and the
        // defensive refusal keeps the mark, leaving exactly one marked-but-
        // unpooled flow for §19.3's sweep to own.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-cap512.example";
        let cap = crate::decision::MAX_CONCURRENT_FLOWS;
        let t0 = Instant::now();
        let mut guards = Vec::new();
        let mut flows = Vec::new();
        for _ in 0..cap + 1 {
            let (g, c) = register_flow(pool_meta(domain, "direct", 7));
            guards.push(g);
            flows.push(c);
        }
        assert_eq!(pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0), cap);
        assert_eq!(superseded_pool_stats(t0).entries, cap, "entries.len() <= MAX_CONCURRENT_FLOWS");
        let pooled = pool().lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            flows.iter().filter(|c| c.grace().marked() && !pooled.contains_key(&c.meta.id)).count(),
            1,
            "the refused insert keeps its mark, outside the pool",
        );
        drop(pooled);
        drop(guards);
        drain_superseded_pool();
    }

    #[test]
    fn the_residency_sweep_closes_latched_flows_and_never_touches_the_pool() {
        // §19.3 + design 81: one pass per scan, one intent per latch, a cap on
        // closes, and a pooled flow is the reaper's business only.
        let _serial = pool_serial();
        drain_superseded_pool();
        let t0 = Instant::now();
        let resident = t0 - Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000);
        let pending_old = t0 - Duration::from_millis(PROBE_PENDING_MAX_MS + 1_000);
        let mut guards = Vec::new();
        let mut due = Vec::new();
        // §3.3: for a monitored domain's direct flow `NoAlternative` and
        // `GateRefused` are this rule's own resting verdicts, and such a flow is
        // exempt from the residency bound (see
        // `no_new_path_flow_not_closed_by_sweep_after_300s`). The two rows that
        // prove those latches are still swept therefore sit on a node flow, which
        // the rule never speaks for.
        let rows: [(FlowLatch, &'static str); 6] = [
            (FlowLatch::NoAlternative, "node"),
            (FlowLatch::Committed, "direct"),
            (FlowLatch::GateRefused, "node"),
            (FlowLatch::HostsFailed, "direct"),
            (FlowLatch::StaleGeneration, "direct"),
            (FlowLatch::Abandoned, "direct"),
        ];
        for (i, (latch, via)) in rows.into_iter().enumerate() {
            let (g, c) = register_flow(pool_meta(&format!("sweep-{i}.example"), via, 7));
            seed_grace(&c, GraceState {
                latch,
                latched_at: Some(resident),
                superseded_at: None,
                supersede_reason: None,
                pending_dropped: false,
            });
            guards.push(g);
            due.push(c);
        }
        // Both ProbePending rows: the dropped intent, and the N2 backstop.
        for dropped in [true, false] {
            let (g, c) = register_flow(pool_meta(&format!("sweep-pending-{dropped}.example"), "direct", 7));
            seed_grace(&c, GraceState {
                latch: FlowLatch::ProbePending,
                latched_at: Some(pending_old),
                superseded_at: None,
                supersede_reason: None,
                pending_dropped: dropped,
            });
            guards.push(g);
            due.push(c);
        }
        // Never swept: Normal, a fresh ProbePending, and the pooled flow whose
        // residency clock is already overdue.
        let (g_normal, normal) = register_flow(pool_meta("sweep-normal.example", "direct", 7));
        let (g_young, young) = register_flow(pool_meta("sweep-young.example", "direct", 7));
        seed_grace(&young, GraceState {
            latch: FlowLatch::ProbePending,
            latched_at: Some(t0 - Duration::from_millis(PROBE_PENDING_MAX_MS - 1_000)),
            superseded_at: None,
            supersede_reason: None,
            pending_dropped: false,
        });
        let (g_pooled, pooled) = register_flow(pool_meta("sweep-pooled.example", "direct", 7));
        pool_superseded("A", "sweep-pooled.example", 9, published_route(), SupersedeReason::Failure, t0);
        seed_grace(&pooled, GraceState {
            latch: FlowLatch::ProbePending,
            latched_at: Some(pending_old),
            superseded_at: Some(t0),
            supersede_reason: Some(SupersedeReason::Failure),
            pending_dropped: false,
        });

        let closed = sweep_latched(t0, RESET_CAP);
        assert!(closed >= due.len(), "the six terminal latches plus both ProbePending rows close, got {closed}");
        for c in &due {
            assert!(c.cancel_issued(), "a {} latch past its bound is swept", c.grace().latch.label());
        }
        for c in [&normal, &young, &pooled] {
            assert!(!c.cancel_issued(), "a {} latch is not swept", c.grace().latch.label());
        }
        assert_eq!(
            pooled.grace().latch,
            FlowLatch::ProbePending,
            "the sweep never relabels a pooled flow, and never reaps it either",
        );
        assert!(pool_entry(pooled.meta.id).is_some(), "the pool still owns it");
        drop(guards);
        drop((g_normal, g_young, g_pooled));
        drain_superseded_pool();
    }

    #[test]
    fn no_new_path_flow_not_closed_by_sweep_after_300s() {
        // §3.2 step 6 + §3.3: a round that found no new path — and a failure
        // request the throttled channel refused — leaves a monitored domain's direct
        // flow running: nothing about its route changed, so the residency bound has
        // no verdict to attribute and the flow stays open until the application or
        // TCP ends it. A flow this rule does not speak for is swept on the same
        // verdicts, which is what keeps the exemption a scope and not a loophole.
        let _serial = pool_serial();
        drain_superseded_pool();
        let t0 = Instant::now();
        let resting = t0 - Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000);
        let mut guards = Vec::new();
        let mut exempt = Vec::new();
        let mut swept = Vec::new();
        for latch in [FlowLatch::NoAlternative, FlowLatch::GateRefused] {
            let (g_open, open) = register_flow(pool_meta(
                &format!("retrans-rest-{latch:?}.example"),
                "direct",
                7,
            ));
            seed_grace(&open, GraceState {
                latch,
                latched_at: Some(resting),
                superseded_at: None,
                supersede_reason: None,
                pending_dropped: false,
            });
            guards.push(g_open);
            exempt.push((latch, open));
            let (g_node, node) = register_flow(pool_meta(
                &format!("retrans-rest-node-{latch:?}.example"),
                "node",
                7,
            ));
            seed_grace(&node, GraceState {
                latch,
                latched_at: Some(resting),
                superseded_at: None,
                supersede_reason: None,
                pending_dropped: false,
            });
            guards.push(g_node);
            swept.push((latch, node));
        }

        assert!(
            sweep_latched(t0, RESET_CAP) >= swept.len(),
            "the node rows are due on their own residency bound",
        );
        for (latch, c) in &swept {
            assert!(c.cancel_issued(), "a {latch:?} verdict on a node flow is still swept at 300 s");
        }
        for (latch, c) in &exempt {
            assert!(
                !c.cancel_issued(),
                "a {latch:?} rest is the retrans rule's no-new-path state: its flow keeps running",
            );
            assert!(!c.is_post_switch_armed(), "and it is spared by the verdict, not by an open window");
        }
        drop((guards, exempt, swept));
        drain_superseded_pool();
    }

    #[test]
    fn a_marked_but_unpooled_flow_is_swept_on_the_pool_s_silence_predicate() {
        // §19.3 (P5): the refusal path's flow and the overdue `ProbePending` row
        // share the pool's clock, so a flow that resumed carrying payload is not
        // swept despite 90 s of `ProbePending`.
        let _serial = pool_serial();
        drain_superseded_pool();
        let t0 = Instant::now();
        let mark = t0 - Duration::from_millis(LATCHED_FLOW_MAX_MS + 1_000);
        let (g_busy, busy) = register_flow(pool_meta("sweep-busy.example", "direct", 7));
        seed_grace(&busy, GraceState {
            latch: FlowLatch::ProbePending,
            latched_at: Some(t0 - Duration::from_millis(PROBE_PENDING_MAX_MS + 1_000)),
            superseded_at: Some(mark),
            supersede_reason: Some(SupersedeReason::Failure),
            pending_dropped: true,
        });
        busy.note_payload_at(Some(t0 - Duration::from_millis(1_000)));
        let (g_quiet, quiet) = register_flow(pool_meta("sweep-quiet.example", "direct", 7));
        seed_grace(&quiet, GraceState {
            latch: FlowLatch::Superseded,
            latched_at: Some(mark),
            superseded_at: Some(mark),
            supersede_reason: Some(SupersedeReason::Failure),
            pending_dropped: false,
        });
        assert!(sweep_latched(t0, RESET_CAP) >= 1);
        assert!(!busy.cancel_issued(), "payload after the mark restarts the silence clock");
        assert!(quiet.cancel_issued(), "silent past LATCHED_FLOW_MAX_MS, the residency pass closes it");
        drop((g_busy, g_quiet));
        drain_superseded_pool();
    }

    #[tokio::test]
    async fn one_reaper_loop_survives_a_panicking_scan_and_closes_on_the_next() {
        // §10.3 (P6) + design 80: this loop is the only thing that closes a
        // superseded socket, so a scan that unwinds is counted, the entry keeps
        // its clocks, and the next scan does the close.
        let _serial = pool_serial();
        drain_superseded_pool();
        let domain = "pool-loop.example";
        let t0 = Instant::now();
        let (g, c) = register_flow(pool_meta(domain, "direct", 7));
        pool_superseded("A", domain, 9, published_route(), SupersedeReason::Failure, t0);

        let scans = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = scans.clone();
        let before = reaper_stats().scans;
        let handle = tokio::spawn(reaper_loop(move |_: Instant| {
            // The loop's own body, one call per tick: the first unwinds, the rest
            // run the real pool pass against a synthetic instant past the grace.
            if counted.fetch_add(1, Ordering::Relaxed) == 0 {
                panic!("planted scan fault");
            }
            reap_superseded(t0 + Duration::from_millis(SUPERSEDED_GRACE_MS + 1), RESET_CAP);
        }));

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!c.cancel_issued(), "a panicking scan decides nothing");
        let held = pool_entry(c.meta.id).expect("the entry survives the panic");
        assert_eq!((held.rev, held.superseded_at), (9, t0), "with its clocks intact");
        assert!(reaper_stats().panics >= 1, "a dead scan is a counter, not a log line");

        tokio::time::timeout(Duration::from_secs(5), c.cancelled())
            .await
            .expect("the following scan closes the flow");
        let stats = reaper_stats();
        assert_eq!(
            stats.scans - before,
            scans.load(Ordering::Relaxed) as u64,
            "exactly one scan counter per tick, whatever the pool holds",
        );
        assert!(pool_entry(c.meta.id).is_none(), "a closed flow leaves the pool");
        handle.abort();
        drop(g);
        drain_superseded_pool();
    }

    #[tokio::test]
    async fn the_tick_mirrors_the_payload_clock_and_the_tcp_state() {
        // §10.3 (S1, B1) + design 68(a),(d): the two mirrors are written by the
        // flow's own tick, from the values that tick already reads.
        let live = Arc::new(LiveBytes::default());
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9040, "hk"));
        assert!(control.established(), "the copy loop only exists after a connected socket");
        assert_eq!(control.payload_at(), None, "a flow that never carried payload has no clock");

        let no_rtt = TcpSample {
            state: 4, rtt_us: 0, bytes_in_flight: 0,
            bytes_retrans: 0, timeout_episodes: Some(0), bytes_in: 0, bytes_out: 0,
        };
        let fin_wait = TcpSample {
            state: crate::tcpinfo::TCPSTATE_FIN_WAIT_1,
            rtt_us: 9_000,
            ..no_rtt
        };
        let source = SwitchSource { first: no_rtt, second: fin_wait, switched: AtomicBool::new(false) };
        let mut w = Watchdog::new(Mode::Node, 500, Instant::now());
        let client_at = Instant::now();
        live.note_app_from_client(3, client_at);

        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            live.clone(), &mut w, control.clone(), None,
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1_200)) => {}
        }
        assert_eq!(control.payload_at(), Some(client_at), "the tick copied the payload clock");
        assert_eq!(control.payload_at(), live.app_times().0);
        assert!(control.established(), "state 4 with rtt_us 0 is still ESTABLISHED");
        assert!(!crate::tcpinfo::established(&no_rtt), "and the blame path still says otherwise");

        let upstream_at = Instant::now();
        live.note_app_to_client(4, upstream_at);
        source.switched.store(true, Ordering::Relaxed);
        tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1_200)) => {}
        }
        assert_eq!(control.payload_at(), Some(upstream_at), "the newest instant of either direction");
        assert!(!control.established(), "the tick that saw FIN_WAIT_1 cleared the liveness mirror");
        assert_eq!(
            control.tcp_state(),
            crate::tcpinfo::TCPSTATE_FIN_WAIT_1,
            "the tick mirrored the raw state, not just the flag",
        );
        control.cancel();
    }

    #[test]
    fn reapable_is_established_or_close_wait_only() {
        use crate::tcpinfo::{TCPSTATE_CLOSE_WAIT, TCPSTATE_FIN_WAIT_1};
        let (_g, control) = register_flow(node_meta(9090, "hk"));
        assert!(control.established() && control.reapable(), "starts live before any sample");
        control.note_tcp_state(TCPSTATE_CLOSE_WAIT);
        assert!(!control.established(), "CLOSE_WAIT is not ESTABLISHED");
        assert!(control.reapable(), "CLOSE_WAIT is closable by the reaper");
        control.note_tcp_state(TCPSTATE_FIN_WAIT_1);
        assert!(!control.reapable(), "a FIN_WAIT socket is left to its copy loop");
        control.note_tcp_state(0);
        assert!(!control.reapable(), "CLOSED has no socket");
        assert!(!control.established());
    }

    #[tokio::test]
    async fn an_unreadable_tcp_info_keeps_the_last_liveness_answer() {
        // §10.3's write rule: `Err` from the sampler leaves `established` alone,
        // and it starts `true` because the copy loop only exists once a socket is
        // connected.
        let live = Arc::new(LiveBytes::default());
        let (mut client, _client_peer) = tokio::io::duplex(64);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        let (_guard, control) = register_flow(node_meta(9041, "hk"));
        let source = LosingSource::new(sample(10_000, 0, 0, 0));
        let mut w = Watchdog::new(Mode::Node, 500, Instant::now());
        let copy = copy_with_watchdog(
            &mut client, &mut upstream, 0 as RawSocket, &source,
            live, &mut w, control.clone(), None,
        );
        tokio::pin!(copy);
        tokio::select! {
            r = &mut copy => panic!("the copy must stay open: {r:?}"),
            _ = tokio::time::sleep(Duration::from_millis(2_200)) => {}
        }
        assert!(source.calls() >= 2, "the sampler was asked, and refused");
        assert!(control.established(), "an unreadable TCP_INFO counts as established");
        control.cancel();
    }
}
}

#[cfg(any(windows, target_os = "macos"))]
pub use shared::*;
#[cfg(all(test, windows))]
pub(crate) use shared::{drain_superseded_pool, pool_test_lock};

#[cfg(not(any(windows, target_os = "macos")))]
mod no_registry {
    //! Platforms without a TCP sampler have no flow registry. The prober still
    //! links against these names; every query answers with the truthful empty
    //! registry result.

    pub use crate::flow_identity::{FlowMeta, ProbeIdentity, ResetScope, SupersedeReason};

    use crate::probe::RoundOutcome;
    use crate::smart::RouteId;
    use std::time::Instant;
    #[cfg(test)]
    use std::sync::{LazyLock, Mutex, MutexGuard};

    /// Same bound as the Windows watchdog: a published outcome and an unmarked
    /// `ProbePending` wait age out on the same clock (§14.4).
    pub const PROBE_PENDING_MAX_MS: u64 = 90_000;

    /// No registered flows can be woken by a publication.
    pub fn publication_wake(_profile: &str, _domain: &str, _slot: &RoundOutcome, _now: Instant) -> usize {
        0
    }

    /// No waiting flows can be re-armed when a round budget expires.
    pub fn rearm_waiting_flows(_profile: &str, _domain: &str, _now: Instant) -> usize {
        0
    }

    /// A commit on this platform retires no flows: there are none to pool.
    pub fn pool_superseded(
        _profile: &str,
        _domain: &str,
        _rev_new: u64,
        _published: RouteId,
        _reason: SupersedeReason,
        _now: Instant,
    ) -> usize {
        0
    }

    /// A commit on this platform retires no flows, so there is none to watch
    /// after a switch either.
    pub fn arm_after_switch(
        _profile: &str,
        _domain: &str,
        _rev_new: u64,
        _published: RouteId,
        _now: Instant,
    ) -> usize {
        0
    }

    /// The pool is always empty and has no silence to report.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PoolStats {
        pub entries: usize,
        pub oldest_silence_ms: u64,
    }

    #[allow(dead_code)]
    pub fn superseded_pool_stats(_now: Instant) -> PoolStats {
        PoolStats { entries: 0, oldest_silence_ms: 0 }
    }

    /// Test seam mirroring the Windows binary's pool lock.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn pool_test_lock() -> MutexGuard<'static, ()> {
        static L: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
        L.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// No pool to drain.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn drain_superseded_pool() -> usize {
        0
    }

    /// The id of a flow that cannot be registered here is meaningless; hand back
    /// the caller's own stamp so tests that only need a guard can still use one.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) struct FlowGuard(u64);

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn register_flow(meta: FlowMeta) -> (FlowGuard, FlowMeta) {
        (FlowGuard(meta.id), meta)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub use no_registry::*;
#[cfg(all(not(any(windows, target_os = "macos")), test))]
pub(crate) use no_registry::{drain_superseded_pool, pool_test_lock, register_flow, FlowGuard};
