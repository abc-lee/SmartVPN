# Per-flow TCP watchdog Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Detect every proxied TCP flow that stops making progress, attribute the failure to the node/direct leg, confirm an alternate path, and close only the eligible flows so applications reconnect.

**Architecture:** Add a pure `watchdog` state machine and a Windows `TCP_INFO_v0` sampler in `sv-net`. Wrap `copy_bidirectional` in a guarded loop that samples the upstream socket, records last activity in `flows`, and emits a reset intent. The CLI owns confirmation (probe/selector), cooldown, and the actual per-flow cancellation. The panel renders live flow metrics and never labels node RTT as target RTT.

**Tech Stack:** Rust 1.80+, Tokio 1.54, netstack-smoltcp, windows-sys 0.59, `SIO_TCP_INFO`/`TCP_INFO_v0`, existing policy/smart/health modules, vanilla JS panel.

**Spec:** `docs/superpowers/specs/2026-11-25-flow-watchdog-design.md`

## Global Constraints

- Do not release, tag, or push a package during implementation.
- Do not add a kernel driver, WFP callout, NDIS filter, or transparent L3 forwarding.
- Monitor every proxied TCP flow; do not gate registration on `wants_domains`.
- Node RTT is **本机↔节点**; never label it target/end-to-end.
- Defaults: no-progress 60s; RTT sustain 30s; IP-only direct 300ms; reset cap 32; cooldown 60→120→240→300s.
- Node reset predicate: actual selected `(node name, endpoint_fp, peer_addr)`, never group/initial candidate.
- Smart reset predicate: `(domain, old state)`.
- No alternate confirmation means no reset.
- Active-flow-first: while a healthy active flow exists for a domain, do not
  run a timed probe for it and do not switch state. A normal state/pin change
  applies to new connections and never resets a healthy existing flow.
- `cargo test --workspace` must stay green; do not run `cargo fmt --all`.

---

### Task 1: Windows TCP_INFO sampler

**Files:**
- Create: `crates/sv-net/src/tcpinfo.rs`
- Modify: `crates/sv-net/src/lib.rs` (add `pub mod tcpinfo;`)
- Test: inline module in `crates/sv-net/src/tcpinfo.rs`

**Interfaces:**
- Consumes: `windows-sys` `Win32_Networking_WinSock`.
- Produces:
  - `TcpSample { state: u32, rtt_us: u32, bytes_in_flight: u32, bytes_retrans: u64, timeout_episodes: u64, bytes_in: u64, bytes_out: u64 }`
  - `trait TcpInfoSource: Send + Sync { fn sample(&self, socket: RawSocket) -> io::Result<TcpSample>; }`
  - `struct WindowsTcpInfo;`
  - `fn established(sample: &TcpSample) -> bool`

- [ ] **Step 1: Write the failing test**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(TcpSample);
    impl TcpInfoSource for Fake {
        fn sample(&self, _socket: RawSocket) -> std::io::Result<TcpSample> {
            Ok(self.0)
        }
    }

    #[test]
    fn a_sample_round_trips_through_the_source_trait() {
        let s = TcpSample {
            state: 4,
            rtt_us: 12_000,
            bytes_in_flight: 4096,
            bytes_retrans: 2,
            timeout_episodes: 1,
            bytes_in: 100,
            bytes_out: 200,
        };
        let got = Fake(s).sample(0).unwrap();
        assert_eq!(got, s);
        assert!(established(&got));
    }

    #[test]
    fn non_established_is_not_a_metric_sample() {
        let s = TcpSample { state: 1, ..Default::default() };
        assert!(!established(&s));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p sv-net tcpinfo -- --nocapture`
Expected: FAIL because module/type does not exist.

- [ ] **Step 3: Write the module**

```rust
//! Windows TCP_INFO_v0 sampling. The relay is the TCP endpoint, so this is
//! the only honest source of upstream RTT/retransmit/in-flight numbers.

use std::io;

#[cfg(windows)]
use std::os::windows::io::RawSocket;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpSample {
    pub state: u32,
    pub rtt_us: u32,
    pub bytes_in_flight: u32,
    pub bytes_retrans: u64,
    pub timeout_episodes: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

pub trait TcpInfoSource: Send + Sync {
    fn sample(&self, socket: RawSocket) -> io::Result<TcpSample>;
}

pub struct WindowsTcpInfo;

/// TCPSTATE_ESTABLISHED is 4 in the Windows enum.
pub fn established(sample: &TcpSample) -> bool {
    sample.state == 4 && sample.rtt_us > 0
}

#[cfg(windows)]
impl TcpInfoSource for WindowsTcpInfo {
    fn sample(&self, socket: RawSocket) -> io::Result<TcpSample> {
        use std::mem::size_of;
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SIO_TCP_INFO, TCP_INFO_v0, WSAIoctl,
        };

        let mut version: u32 = 0;
        let mut info: TCP_INFO_v0 = unsafe { std::mem::zeroed() };
        let mut returned: u32 = 0;
        let rc = unsafe {
            WSAIoctl(
                socket as _,
                SIO_TCP_INFO,
                &mut version as *mut _ as *mut _,
                size_of::<u32>() as u32,
                &mut info as *mut _ as *mut _,
                size_of::<TCP_INFO_v0>() as u32,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(TcpSample {
            state: info.State as u32,
            rtt_us: info.RttUs,
            bytes_in_flight: info.BytesInFlight,
            bytes_retrans: info.BytesRetrans as u64,
            timeout_episodes: info.TimeoutEpisodes as u64,
            bytes_in: info.BytesIn,
            bytes_out: info.BytesOut,
        })
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p sv-net tcpinfo -- --nocapture`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/lib.rs crates/sv-net/src/tcpinfo.rs
git commit -m "feat(net): add Windows TCP_INFO sampler"
```

---

### Task 2: Watchdog trigger state machine

**Files:**
- Create: `crates/sv-net/src/watchdog.rs`
- Modify: `crates/sv-net/src/lib.rs` (`pub mod watchdog;`)
- Test: inline module in `watchdog.rs`

**Interfaces:**
- Consumes: `tcpinfo::TcpSample`, `std::time::Instant`, `sv_smart::State`.
- Produces:
  - `enum Mode { Node, SmartDirect, IpDirect }`
  - `enum Trigger { None, NoResponse, InFlightStall, RttSustained, ResetRequested }`
  - `struct Watchdog::new(mode, threshold_ms, now)`
  - `Watchdog::note_bytes(from_client, to_client, now)`
  - `Watchdog::observe(sample: &TcpSample, now) -> Trigger`

- [ ] **Step 1: Write failing tests**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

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
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p sv-net watchdog::tests -- --nocapture`
Expected: FAIL because `Watchdog`/`Trigger` do not exist.

- [ ] **Step 3: Write the state machine**

```rust
use crate::tcpinfo::{established, TcpSample};
use std::time::{Duration, Instant};

pub const NO_PROGRESS: Duration = Duration::from_secs(60);
pub const RTT_SUSTAIN: Duration = Duration::from_secs(30);
pub const IP_ONLY_RTT_MS: u32 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode { Node, SmartDirect, IpDirect }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger { None, NoResponse, InFlightStall, RttSustained, ResetRequested }

#[derive(Debug, Clone)]
pub struct Watchdog {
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
```

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net watchdog::tests -- --nocapture`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/lib.rs crates/sv-net/src/watchdog.rs
git commit -m "feat(net): add per-flow watchdog state machine"
```

---

### Task 3: Flow control, guarded copy, reset gate

**Files:**
- Modify: `crates/sv-net/src/watchdog.rs` (append registry/copy helpers)
- Modify: `crates/sv-net/src/live.rs` (expose `LiveBytes` clone/totals; add last-byte accessors if needed)
- Test: inline `watchdog::tests`

**Interfaces:**
- Consumes: Task 1/2 types, `live::LiveBytes`, `tokio::io::AsyncRead/AsyncWrite`.
- Produces:
  - `FlowMeta { id, key, domain, state: Option<sv_smart::State>, node, endpoint_fp, peer, target, via }`
  - `FlowControl::cancelled()`, `FlowControl::cancel()`
  - `register_flow(meta) -> (u64, Arc<FlowControl>)` (assigns the id), `unregister_flow(id)`
  - `set_intent_sender(tx)`, `intents() -> mpsc::Sender<ResetIntent>`
  - `ResetScope::{Node, Smart, Target}`, `FlowMeta::matches(scope) -> bool`
  - `ResetGate::allow(scope_key, now) -> bool`
  - `copy_with_watchdog(...) -> CopyOutcome`

- [ ] **Step 1: Write failing tests**

```rust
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
fn reset_gate_doubles_then_caps() {
    let now = Instant::now();
    let g = ResetGate::default();
    assert!(g.allow("n:hk", now));
    assert!(!g.allow("n:hk", now + Duration::from_secs(59)));
    assert!(g.allow("n:hk", now + Duration::from_secs(60)));
    assert!(!g.allow("n:hk", now + Duration::from_secs(179)));
    assert!(g.allow("n:hk", now + Duration::from_secs(180)));
}
```

- [ ] **Step 2: Run tests to see them fail**

Run: `cargo test -p sv-net watchdog::tests -- --nocapture`
Expected: FAIL because registry/gate types are missing.

- [ ] **Step 3: Implement registry, scope, gate, and guarded copy**

```rust
use crate::live::LiveBytes;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::os::windows::io::RawSocket;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};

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

pub struct FlowControl {
    pub meta: FlowMeta,
    cancel_tx: watch::Sender<bool>,
    /// Keep one receiver alive so `send(true)` always updates the value.
    _cancel_rx: watch::Receiver<bool>,
}

impl FlowControl {
    pub async fn cancelled(&self) {
        let mut rx = self.cancel_tx.subscribe();
        if *rx.borrow() { return; }
        let _ = rx.changed().await;
    }
    pub fn cancel(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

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
    pub fn allow(&self, key: &str, now: Instant) -> bool {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (last, streak) = m.get(key).copied().unwrap_or((now - Duration::from_secs(300), 0));
        let wait = Duration::from_secs((60u64 << streak.saturating_sub(1).min(3)).min(300));
        if now.duration_since(last) < wait { return false; }
        m.insert(key.to_string(), (now, streak.saturating_add(1)));
        true
    }
}

static NEXT_FLOW_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static INTENTS: OnceLock<mpsc::Sender<ResetIntent>> = OnceLock::new();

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

pub fn cancel_scope(scope: &ResetScope, cap: usize) -> usize {
    let hits: Vec<Arc<FlowControl>> = registry()
        .lock().unwrap_or_else(|e| e.into_inner())
        .values().filter(|c| c.meta.matches(scope)).cloned().collect();
    let n = hits.len().min(cap);
    for c in hits.into_iter().take(n) { c.cancel(); }
    n
}

pub enum CopyOutcome {
    Done(std::io::Result<(u64, u64)>),
    Stopped(Trigger),
}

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
                        let scope = match control.meta.via {
                            "node" => ResetScope::Node {
                                node: control.meta.node.clone().unwrap_or_default(),
                                endpoint_fp: control.meta.endpoint_fp,
                                peer: control.meta.peer.unwrap_or(control.meta.target),
                            },
                            _ if control.meta.domain.is_some() && control.meta.state.is_some() =>
                                ResetScope::Smart {
                                    domain: control.meta.domain.clone().unwrap(),
                                    state: control.meta.state.unwrap(),
                                },
                            _ => ResetScope::Target(control.meta.target),
                        };
                        let intent = match &scope {
                            ResetScope::Node(_) => ResetIntent::Node(scope),
                            ResetScope::Smart(_) => ResetIntent::Smart(scope),
                            ResetScope::Target(_) => ResetIntent::Target(scope),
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
```

- [ ] **Step 4: Run tests**

Scope mapping is trigger-aware: `NoResponse` never becomes a node intent
(node + domain/state → Smart, otherwise Target); only `InFlightStall`/`RttSustained`
may use the node scope. Use `try_send`, not awaited `send`, so a full channel
cannot stop the copy/cancel branches.

Run: `cargo test -p sv-net watchdog::tests -- --nocapture`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/live.rs crates/sv-net/src/watchdog.rs
git commit -m "feat(net): add guarded flow copy and reset scope"
```

---

### Task 3.5: Design-review contract fixes

**Files:**
- Modify: `crates/sv-net/src/watchdog.rs`
- Test: inline `watchdog::tests`

**Interfaces:**
- Produces: `FlowMeta { profile: String, epoch: u64 }`; `ResetScope::Smart { domain, state, profile, epoch }`; `ResetScope::Node { node, endpoint_fp, peer, domain: Option<String>, state: Option<State> }`; `Watchdog::check_no_response(now) -> Trigger`; `FlowControl::mark_unhealthy()`; `active_domain_count(domain)` counts only healthy flows.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn b_fires_without_tcp_info() {
    let t0 = Instant::now();
    let mut w = Watchdog::new(Mode::Node, 500, t0);
    w.note_bytes(10, 0, t0);
    assert_eq!(w.check_no_response(t0 + Duration::from_secs(60)), Trigger::NoResponse);
}

#[test]
fn smart_scope_includes_profile_and_epoch() {
    let m = FlowMeta { id: 1, key: "d".into(), domain: Some("example.com".into()),
        state: Some(sv_smart::State::Free), profile: "A".into(), epoch: 7,
        node: None, endpoint_fp: 0, peer: None,
        target: "1.1.1.1:443".parse().unwrap(), via: "direct" };
    let same = ResetScope::Smart { domain: "example.com".into(), state: sv_smart::State::Free,
        profile: "A".into(), epoch: 7 };
    let other = ResetScope::Smart { domain: "example.com".into(), state: sv_smart::State::Free,
        profile: "B".into(), epoch: 7 };
    assert!(m.matches(&same));
    assert!(!m.matches(&other));
}

#[test]
fn active_domain_count_ignores_unhealthy_flows() {
    let (id, c) = register_flow(FlowMeta { id: 0, key: "d".into(),
        domain: Some("example.com".into()), state: None, profile: "A".into(), epoch: 1,
        node: None, endpoint_fp: 0, peer: None,
        target: "1.1.1.1:443".parse().unwrap(), via: "direct" });
    assert_eq!(active_domain_count("example.com"), 1);
    c.mark_unhealthy();
    assert_eq!(active_domain_count("example.com"), 0);
    unregister_flow(id);
}
```

- [ ] **Step 2: Run tests to see them fail**

Run: `cargo test -p sv-net watchdog::tests -- --nocapture`
Expected: FAIL for missing fields/method.

- [ ] **Step 3: Implement the contracts**

```rust
pub struct FlowMeta {
    // existing fields...
    pub profile: String,
    pub epoch: u64,
}

pub enum ResetScope {
    Node { node: String, endpoint_fp: u64, peer: SocketAddr,
           domain: Option<String>, state: Option<sv_smart::State> },
    Smart { domain: String, state: sv_smart::State, profile: String, epoch: u64 },
    Target(SocketAddr),
}
```

`FlowControl` gains `healthy: AtomicBool` (start true), `mark_unhealthy()` and
`is_healthy()`. `active_domain_count` filters `c.is_healthy() && domain match`.

`Watchdog::check_no_response(now)` contains the current B block, and `observe`
calls it **before** the `established()` check. The copy tick calls
`check_no_response` every tick even when `source.sample` returns `Err` or
`rtt_us == 0`.

`reset_intent` fills profile/epoch for Smart and domain/state for Node; Node
matching requires the endpoint and, when present, the same domain/state.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net watchdog::tests -- --nocapture`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/watchdog.rs
git commit -m "fix(net): make watchdog B and reset scopes design-review safe"
```

---

### Task 4: Relay direct integration

**Files:**
- Modify: `crates/sv-net/src/relay.rs` (`Action::Direct` branch, imports)
- Test: `crates/sv-net/src/relay.rs` tests for threshold selection

**Interfaces:**
- Consumes: `copy_with_watchdog`, `register_flow`, `FlowMeta`, `Watchdog`, `Mode`.
- Produces: direct flows emit intents; `flows::note` gets RTT/in-flight/state.

- [ ] **Step 1: Write failing unit tests for the threshold helper**

```rust
#[test]
fn ip_only_direct_uses_300ms() {
    assert_eq!(super::direct_threshold(None), 300);
}

#[test]
fn smart_direct_uses_the_baseline_floor() {
    assert!(super::direct_threshold(Some("example.com")) >= 150);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p sv-net direct_threshold -- --nocapture`
Expected: FAIL because the helper is missing.

- [ ] **Step 3: Add helper and guarded copy**

```rust
fn direct_threshold(domain: Option<&str>) -> u32 {
    match domain {
        Some(name) => crate::smart::accept_ms_for(name, crate::local_minute() as u16) as u32,
        None => crate::watchdog::IP_ONLY_RTT_MS,
    }
}
```

In the direct branch, after `live::register()` and `Counted`:

```rust
let mode = if passive_domain.is_some() {
    crate::watchdog::Mode::SmartDirect
} else {
    crate::watchdog::Mode::IpDirect
};
let peer = upstream.peer_addr().ok();
let meta = crate::watchdog::FlowMeta {
    id: 0,
    key: target.to_string(),
    domain: passive_domain.clone(),
    state: smart_entry.map(|e| e.state),
    profile: routing.profile.clone(),
    epoch: routing.epoch,
    node: None,
    endpoint_fp: 0,
    peer,
    target,
    via: "direct",
};
let (flow_id, control) = crate::watchdog::register_flow(meta);
let live_guard = crate::live::LiveGuard::new(live_id);
let outcome = crate::watchdog::copy_with_watchdog(
    &mut stream, &mut upstream, upstream.as_raw_socket(),
    &crate::tcpinfo::WindowsTcpInfo, live.clone(),
    crate::watchdog::Watchdog::new(mode, direct_threshold(passive_domain.as_deref()), Instant::now()),
    control.clone(), &crate::watchdog::intents(),
).await;
```

After the call, snapshot `live.totals()` **before** dropping streams, write `flows::note` with `rtt_ms`/`in_flight`/`state`, call `note_passive`, `unregister_flow(flow_id)`, and drop `live_guard` last.

- [ ] **Step 4: Run direct tests**

Run: `cargo test -p sv-net direct_threshold -- --nocapture`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/relay.rs crates/sv-net/src/watchdog.rs
git commit -m "feat(net): monitor direct flows with TCP_INFO"
```

---

### Task 5: Relay node integration and classification

**Files:**
- Modify: `crates/sv-net/src/relay.rs` (`Action::Proxy` branch)
- Modify: `crates/sv-net/src/watchdog.rs` (classification enum/helper)
- Test: relay tests for actual-endpoint meta

**Interfaces:**
- Consumes: `chosen.name`, `health::endpoint_fp`, `upstream.get_ref().0.peer_addr()`, `group_max_ms`.
- Produces: node flows store actual `(node, endpoint_fp, peer)` and classify errors.

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn a_node_flow_records_the_actual_endpoint_not_the_group() {
    let meta = super::node_meta(
        "hk-1", 42, "2.2.2.2:443".parse().unwrap(), "1.1.1.1:443".parse().unwrap(),
        Some("example.com"), Some(sv_smart::State::Tunnel), "A", 7,
    );
    assert_eq!(meta.node.as_deref(), Some("hk-1"));
    assert_eq!(meta.endpoint_fp, 42);
    assert_eq!(meta.peer, Some("2.2.2.2:443".parse().unwrap()));
    assert_eq!(meta.profile, "A");
    assert_eq!(meta.epoch, 7);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p sv-net node_meta -- --nocapture`
Expected: FAIL because `node_meta` is missing.

- [ ] **Step 3: Implement `node_meta` and use it**

```rust
fn node_meta(
    name: &str,
    endpoint_fp: u64,
    peer: SocketAddr,
    target: SocketAddr,
    domain: Option<&str>,
    state: Option<sv_smart::State>,
    profile: &str,
    epoch: u64,
) -> crate::watchdog::FlowMeta {
    crate::watchdog::FlowMeta {
        id: 0,
        key: target.to_string(),
        domain: domain.map(str::to_string),
        state,
        profile: profile.to_string(),
        epoch,
        node: Some(name.to_string()),
        endpoint_fp,
        peer: Some(peer),
        target,
        via: "node",
    }
}
```

In the Proxy `Ok(mut upstream)` arm, before the copy:

```rust
let peer = upstream.get_ref().0.peer_addr()?;
let meta = node_meta(
    &chosen.name,
    crate::health::endpoint_fp(chosen),
    peer,
    target,
    passive_domain.as_deref(),
    smart_entry.map(|e| e.state),
    &routing.profile,
    routing.epoch,
);
let (flow_id, control) = crate::watchdog::register_flow(meta);
let mode = crate::watchdog::Mode::Node;
let threshold = crate::select::group_max_ms(group as usize) as u32;
```

Replace the copy with `copy_with_watchdog`; use its outcome to classify:

- `CopyOutcome::Done(Err(e))` → inspect `Counted` error flags; if upstream error and client still open, `TransportFailure::Node`; otherwise `ClientClosed`.
- `CopyOutcome::Done(Ok((a,b)))` with `0,0` → existing node zero-byte failure.
- `CopyOutcome::Stopped(_)` → intent already sent; finalize once.

- [ ] **Step 4: Run node tests**

Run: `cargo test -p sv-net node_meta -- --nocapture`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/relay.rs crates/sv-net/src/watchdog.rs
git commit -m "feat(net): monitor node flows by actual endpoint"
```

---

### Task 6: Reset intent coordinator in the CLI

**Files:**
- Modify: `crates/sv-net/src/watchdog.rs` (`active_domain_count`)
- Modify: `crates/sv-net/src/probe.rs` (skip timed rounds while an active flow exists)
- Modify: `crates/sv-cli/src/main.rs` (receiver loop, wire probe/selector, call `cancel_scope`)
- Test: `crates/sv-net/src/watchdog.rs` gate/scope unit tests; `sv-cli` JSON/event test

**Interfaces:**
- Consumes: `ResetIntent`, `ResetScope`, `ResetGate`, `cancel_scope`, `health`, `select::snapshot`, `Dashboard::probe_filtered`.
- Produces: confirmed resets only; timed probes are skipped while a domain has an active flow.

- [ ] **Step 1: Write failing coordinator tests**

```rust
#[test]
fn no_intent_is_consumed_twice() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    tx.try_send(ResetIntent::Target(ResetScope::Target("1.1.1.1:443".parse().unwrap()))).unwrap();
    assert!(rx.try_recv().is_ok());
    assert!(rx.try_recv().is_err());
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p sv-net no_intent_is_consumed_twice -- --nocapture`
Expected: FAIL because `intents` channel is missing.

- [ ] **Step 3: Add the channel and CLI loop**

`Task 3` already installed the channel. In `sv-cli/src/main.rs`, after the engine/dashboard is built, spawn the coordinator with a Dashboard clone:

```rust
let (tx, mut rx) = tokio::sync::mpsc::channel(64);
sv_net::watchdog::set_intent_sender(tx);
let coordinator = engine.clone();
tokio::spawn(async move {
    let mut gate = sv_net::watchdog::ResetGate::default();
    while let Some(intent) = rx.recv().await {
        match intent {
            sv_net::watchdog::ResetIntent::Node(scope) => {
                let sv_net::watchdog::ResetScope::Node { ref node, .. } = scope else { continue };
                let key = format!("node:{node}");
                if !gate.allow(&key, std::time::Instant::now()) { continue; }
                let dash = coordinator.clone();
                let response = tokio::task::spawn_blocking(move || {
                    dash.probe_filtered(&[], &[], false)
                }).await.unwrap_or_default();
                let confirmed = response["rows"].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| r["ok"].as_bool() == Some(true)
                        && r["node"].as_str() != Some(node.as_str()))
                });
                if !confirmed {
                    tracing::info!("watchdog: no alternate node confirmed for {node}");
                    continue;
                }
                let n = sv_net::watchdog::cancel_scope(&scope, 32);
                tracing::info!("watchdog: reset {n} flow(s) for {node}");
            }
            sv_net::watchdog::ResetIntent::Smart(scope) => {
                let sv_net::watchdog::ResetScope::Smart { ref domain, state } = scope else { continue };
                let key = format!("smart:{domain}");
                if !gate.allow(&key, std::time::Instant::now()) { continue; }
                sv_net::probe::request_now(domain);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let now = sv_net::smart_snapshot().domains.iter()
                    .find(|d| d.domain == *domain).map(|d| d.state);
                if now == Some(state) {
                    tracing::info!("watchdog: no smart state change for {domain}");
                    continue;
                }
                let n = sv_net::watchdog::cancel_scope(&scope, 32);
                tracing::info!("watchdog: reset {n} flow(s) for {domain}");
            }
            sv_net::watchdog::ResetIntent::Target(scope) => {
                // No target canary exists yet. Mark only; do not close a flow
                // on an unconfirmed target path.
                tracing::info!("watchdog: target-only stall {scope:?}; no reset");
            }
        }
    }
});
```

`probe_filtered` is synchronous, so it runs in `spawn_blocking`; the coordinator task never blocks the runtime.

Do not add a normal state-change hook. `ResetIntent` comes only from
`copy_with_watchdog` after a real-flow breach. A normal smart update changes
new-connection state only; it does not close healthy flows.

Before any **timed** probe round, skip the domain when
`watchdog::active_domain_count(domain) > 0`. Add the helper and test:

```rust
pub fn active_domain_count(domain: &str) -> usize {
    registry().lock().unwrap_or_else(|e| e.into_inner())
        .values().filter(|c| c.meta.domain.as_deref() == Some(domain)).count()
}

#[test]
fn an_active_flow_suppresses_a_timed_probe() {
    let (id, _c) = register_flow(FlowMeta {
        id: 0, key: "example.com:443".into(), domain: Some("example.com".into()),
        state: Some(sv_smart::State::Free), node: None, endpoint_fp: 0,
        peer: None, target: "1.1.1.1:443".parse().unwrap(), via: "direct",
    });
    assert_eq!(active_domain_count("example.com"), 1);
    unregister_flow(id);
    assert_eq!(active_domain_count("example.com"), 0);
}
```

In `probe::schedule`, before creating the spec:

```rust
if crate::watchdog::active_domain_count(&entry.domain) > 0 {
    return;
}
```

A forced `request_now`/trouble probe must bypass `schedule`; do not add the gate
to `evaluate` itself.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net watchdog::tests -- --nocapture`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/watchdog.rs crates/sv-cli/src/main.rs
git commit -m "feat(cli): confirm watchdog resets before closing flows"
```

---

### Task 7: Flow stats and panel

**Files:**
- Modify: `crates/sv-net/src/flows.rs`
- Modify: `crates/sv-cli/src/main.rs` (`enrich`)
- Modify: `ui/public/policy.html`
- Modify: `crates/sv-control/ui-dist/policy.html` (built artifact)
- Test: browser verification

**Interfaces:**
- Consumes: `FlowStat` from Task 4/5; `live` rows.
- Produces: panel fields and labels.

- [ ] **Step 1: Write failing Rust test**

```rust
#[test]
fn a_sampled_flow_remains_retrievable() {
    let key = "1.1.1.1:443".to_string();
    note(key.clone(), FlowStat {
        dial_ms: 12, via: "node", ttfb_ms: None, outcome: "open",
        rtt_ms: Some(88), retrans: 2, in_flight: 4096,
        last_activity: Instant::now(), state: "stalled", reset_reason: None,
        at: Instant::now(),
    });
    assert!(get(&key).is_some());
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p sv-net a_sampled_flow_remains_retrievable -- --nocapture`
Expected: FAIL because the fields do not exist.

- [ ] **Step 3: Extend `FlowStat` and `enrich`**

```rust
pub struct FlowStat {
    pub dial_ms: u32,
    pub via: &'static str,
    pub ttfb_ms: Option<u32>,
    pub outcome: &'static str,
    pub rtt_ms: Option<u32>,
    pub retrans: u64,
    pub in_flight: u32,
    pub last_activity: Instant,
    pub state: &'static str,
    pub reset_reason: Option<&'static str>,
    pub at: Instant,
}
```

Update every `FlowStat { ... }` constructor in `relay.rs` with `rtt_ms: None,
retrans: 0, in_flight: 0, last_activity: at, state: "open", reset_reason: None,
at` using `rg -n "FlowStat \{" crates/sv-net/src/relay.rs`.

In `enrich`:

```rust
if let Some(f) = sv_net::flows::get(&remote) {
    row["dial_ms"] = json!(f.dial_ms);
    row["via"] = json!(f.via);
    row["outcome"] = json!(f.outcome);
    row["rtt_ms"] = json!(f.rtt_ms);
    row["retrans"] = json!(f.retrans);
    row["in_flight"] = json!(f.in_flight);
    row["flow_state"] = json!(f.state);
    if let Some(t) = f.ttfb_ms { row["ttfb_ms"] = json!(t); }
}
```

- [ ] **Step 4: Update panel rows**

In `LIVE_MAP.set`, carry `rttMs`, `retrans`, `inFlight`, `flowState`, `resetReason`. Render:

```js
const rtt = c.rttMs==null ? "" : (c.via==="node" ? "本机↔节点 " : "本机↔目标 ") + c.rttMs + "ms";
const extra = c.flowState==="stalled" ? `停滞 ${c.age}s` : "";
```

Node rows must use `本机↔节点`; do not reuse a generic “延迟” label.

Build the panel:

```bash
cd ui
node build.mjs
cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html
```

- [ ] **Step 5: Browser verification**

Open the token URL, expand a node flow, and assert the row contains `本机↔节点`, RTT, retrans, in-flight, and a stalled state after the fake stall. Use `ego-browser` and the existing panel task-space workflow.

- [ ] **Step 6: Commit**

```bash
git add crates/sv-net/src/flows.rs crates/sv-cli/src/main.rs ui/public/policy.html crates/sv-control/ui-dist/policy.html
git commit -m "feat(ui): show live watchdog flow metrics"
```

---

### Task 8: End-to-end regression and docs

**Files:**
- Create: `crates/sv-net/tests/flow_watchdog.rs`
- Modify: `docs/STATUS.md`
- Modify: `docs/superpowers/specs/2026-11-25-flow-watchdog-design.md` only if implementation deviates

- [ ] **Step 1: Write the failing integration test**

```rust
use std::net::SocketAddr;
use std::time::Duration;

#[tokio::test]
async fn only_the_confirmed_scope_is_cancelled() {
    let target: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let (id, control) = sv_net::watchdog::register_flow(sv_net::watchdog::FlowMeta {
        id: 0,
        key: target.to_string(),
        domain: Some("example.com".into()),
        state: Some(sv_smart::State::Free),
        node: None,
        endpoint_fp: 0,
        peer: None,
        target,
        via: "direct",
    });
    let scope = sv_net::watchdog::ResetScope::Target(target);
    assert_eq!(sv_net::watchdog::cancel_scope(&scope, 32), 1);
    tokio::time::timeout(Duration::from_secs(1), control.cancelled())
        .await
        .expect("cancelled");
    sv_net::watchdog::unregister_flow(id);
}
```

- [ ] **Step 2: Run it**

Run: `cargo test -p sv-net --test flow_watchdog -- --nocapture`
Expected: PASS after the registry is implemented.

- [ ] **Step 3: Add the negative scope assertion**

Add the same flow with `node: Some("hk")`; assert a `ResetScope::Node { node: "jp", .. }` cancels 0 flows.

- [ ] **Step 4: Run the full suite**

Run: `cargo test --workspace`
Expected: all green.

- [ ] **Step 5: Update STATUS with the new behavior and commit**

```bash
git add crates/sv-net/tests/flow_watchdog.rs docs/STATUS.md
git commit -m "test(net): cover watchdog reset confirmation"
```

## Self-review

- Spec coverage: tasks cover TCP_INFO, B/C/RTT, attribution, classification, confirmation, scoped reset, cooldown/cap, panel labels, and tests.
- No placeholders: all test and implementation steps include concrete code or exact commands.
- Type consistency: `TcpSample`, `Watchdog`, `FlowMeta`, `ResetScope`, `CopyOutcome` are defined before use; `FlowStat` fields match the panel step.
- Known limitation: HTTP/2 stream-level stalls are not detected; this is documented in the spec.
