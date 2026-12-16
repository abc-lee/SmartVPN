# Retrans rule Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A monitored-domain smart direct flow whose `bytes_retrans` grows triggers a throttled path probe; after a verified switch, re-read the counter 20 s later — still larger than the pre-probe value closes the flow immediately.

**Architecture:** `Watchdog` (`Mode::SmartDirect`) detects `bytes_retrans` growth (delta vs previous readable sample) and a 20 s post-switch baseline check; the failure pass requests a probe through a new throttled `request_failure` channel; probe rounds carry an immutable `RoundOrigin::Retrans`; `probe::evaluate` arms affected direct flows at the verified commit point (skipping the superseded pool) with a persistent `post_switch_until` state; the copy loop closes immediately on post-switch growth.

**Tech Stack:** Rust workspace `crates/sv-net`, `crates/sv-cli` (`crates/sv-smart` untouched).

**Spec:** `docs/superpowers/specs/2026-12-16-retrans-rule-solution.md` §3 (approved by RetransRuleDesignReview).

## Global Constraints

- 规则一句话：监测域名的直连流重传数比上次大 → 启动路径探测 → 探到新路径切换后等 20 秒 → 重读：比探测前那一轮大 → 立即中断；没大 → 不动它。没探到新路径 → 不动流。
- 只看重传增量，不看数据流/空闲；没有“第一个 20 秒”。
- 探测前地址检查：流的 IP 不是当前选中地址且不在隧道里 → 立即断流，不探测；是选中地址才探测；`via=="node"` 不适用。
- 隧道：行 state Tunnel 停止本规则探测；原有 60 秒直连复测/回直连（TUNNEL_RETRY_S=60, retry_interval_s, due_domains, classify）不变。节点 10 分钟探测不碰。
- `Mode::Node`/`Mode::IpDirect`/无配置行流保持原判据；SmartDirect 只保留 `NoResponse`（仅 TCP_INFO 读不到时）兜底。
- 用户配置 `request_prompt` 立即生效不受失败限流影响。
- Do not run `cargo fmt --all`; no release build/deploy without user permission; `cargo test` allowed and required.
- Test run syntax: `cargo test -p sv-net --lib -- <filter>` (cargo accepts one filter after `--`).

---

### Task 1: Watchdog retrans delta + after-switch window + armed state (`crates/sv-net/src/watchdog.rs`)

**Files:**
- Modify: `crates/sv-net/src/watchdog.rs` (`Watchdog` struct ~73-100, `observe` ~160-210, `FlowControl` ~215-330, `reset_intent` ~1289, copy loop ~1366-1500, `pool_superseded_bounded` ~1009, `reap_superseded` ~1090, `sweep_latched` ~1181, `no_registry` stubs ~4707)
- Test: inline `#[cfg(test)] mod tests` in `watchdog.rs`

**Interfaces:**
- `Trigger::RetransDetected`, `Trigger::RetransAfterSwitch`; both `label()` return `"retrans-loss"`.
- `ResetIntent::SmartRetrans(ResetScope, Option<SocketAddr>, ProbeIdentity)`; `reset_intent` maps `RetransDetected`/`RetransAfterSwitch` to `ResetIntent::SmartRetrans` for a `via=="direct"` smart flow (node-via stays `ResetIntent::Node`).
- `Watchdog` (SmartDirect only) fields: `prev_retrans: Option<u64>`, `after_switch: Option<AfterSwitch { anchor: Instant, baseline: Option<u64> }>`, `last_sample_ok: bool`.
- `Watchdog::arm_after_switch_at(&mut self, at: Instant, now: Instant, baseline: Option<u64>)`; `Watchdog::after_switch_open(&self) -> bool`.
- `FlowControl`: `post_switch_handoff: Mutex<Option<Instant>>`, `post_switch_until: Mutex<Option<Instant>>`; `pub fn arm_post_switch(&self, now: Instant)`, `pub fn take_post_switch(&self) -> Option<Instant>` (clears handoff only), `pub fn is_post_switch_armed(&self) -> bool` (checks `until`), `pub fn clear_post_switch_window(&self)` (copy loop when window ends).
- `pub fn arm_after_switch(profile: &str, domain: &str, rev_new: u64, published: crate::smart::RouteId, now: Instant) -> usize`.

**Step 1: failing tests** — add to `watchdog.rs` tests:
```rust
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
```
Also `armed_flow_skipped_by_pool_and_sweep`: register a flow via `register_flow(...)` (helper in tests), `c.arm_post_switch(t0)`, call `is_post_switch_armed()` true; after `take_post_switch()` it must still be true until `clear_post_switch_window()`.

**Step 2: run** `cargo test -p sv-net --lib -- watchdog::shared::tests` — FAIL (no such variants/methods).
**Step 3: implement** in `watchdog.rs`:
```rust
// Trigger enum & label
pub enum Trigger { None, NoResponse, InFlightStall, RttSustained, RetransStall, RetransLoss, ResetRequested,
                   RetransDetected, RetransAfterSwitch }
Trigger::RetransLoss | Trigger::RetransDetected | Trigger::RetransAfterSwitch => "retrans-loss",
```
```rust
// Watchdog fields
prev_retrans: Option<u64>,
after_switch: Option<AfterSwitch>,
last_sample_ok: bool,
// AfterSwitch { anchor: Instant, baseline: Option<u64> }
```
In `observe` for `Mode::SmartDirect` (before existing logic):
```rust
if self.mode == Mode::SmartDirect {
    self.last_sample_ok = true;
    if let Some(a) = self.after_switch.as_ref() {
        if let Some(b) = a.baseline {
            if sample.bytes_retrans > b { self.after_switch = None; return Trigger::RetransAfterSwitch; }
        } else { /* set baseline on first readable sample after arm */ }
        if now.saturating_duration_since(a.anchor) >= RETRANS_WINDOW { self.after_switch = None; }
        // flat sample inside window: never fall through to RetransDetected
        self.prev_retrans = Some(sample.bytes_retrans);
        return Trigger::None;
    }
    let grew = match self.prev_retrans {
        None => sample.bytes_retrans > 0,
        Some(p) => sample.bytes_retrans > p,
    };
    self.prev_retrans = Some(sample.bytes_retrans);
    if grew { return Trigger::RetransDetected; }
    // NoResponse fallback only when TCP_INFO unreadable -> handled elsewhere; here None
    return Trigger::None;
}
```
`observe_unreadable` for SmartDirect: `last_sample_ok = false`, check `check_no_response(now)` → `NoResponse` else `None`. For non-SmartDirect keep existing code untouched.
`arm_after_switch_at` sets `after_switch = Some(AfterSwitch{anchor: at, baseline})`.
`FlowControl` methods:
```rust
pub fn arm_post_switch(&self, now: Instant) {
    let until = *self.post_switch_until.lock()... ;
    if until.is_none() { *until = Some(now + RETRANS_WINDOW); }
    let mut h = self.post_switch_handoff.lock()...;
    if h.is_none() { *h = Some(now); }
}
pub fn take_post_switch(&self) -> Option<Instant> { self.post_switch_handoff.lock()....take() }
pub fn is_post_switch_armed(&self) -> bool { self.post_switch_until.lock()....is_some() }
pub fn clear_post_switch_window(&self) { *self.post_switch_until.lock()... = None; }
```
Copy loop: each tick after `note_app_bytes`, `if let Some(at) = control.take_post_switch() { watchdog.arm_after_switch_at(at, now, watchdog.last_sample().map(|s| s.bytes_retrans)); }`; after `observe` when `!watchdog.after_switch_open()` call `control.clear_post_switch_window()`. On `Trigger::RetransAfterSwitch` → `control.mark_breach(Trigger::RetransAfterSwitch); control.cancel(); return CopyOutcome::Stopped(...)`.
`arm_after_switch` + pool: `pool_superseded_bounded` filter `&& !c.is_post_switch_armed()`; `reap_superseded` skip `entry.control.is_post_switch_armed()`; `sweep_latched` skip `c.is_post_switch_armed()`; `arm_after_switch` iterates registry matching `via=="direct" && profile/domain && (route != Some(published) || selection_rev != rev_new) && !cancelled`, calls `c.arm_post_switch(now)`, removes pool entry for id and clears mark (`c.clear_supersede_for_armed()`: whole GraceState snapshot reset to Normal marks None).
Add `no_registry` stubs for `arm_after_switch` and FlowControl methods.

**Step 4: run** `cargo test -p sv-net --lib -- watchdog::shared::tests` → PASS; then `cargo test -p sv-net --lib` and retarget existing tests that asserted old SmartDirect criteria (`Mode::SmartDirect` → `Mode::Node`) to keep old-criteria coverage.
**Step 5: commit** `feat(sv-net): retrans delta trigger, after-switch window and armed state`.

---

### Task 2: Copy loop wiring + pre-probe address check (`watchdog.rs` copy loop, `crates/sv-cli/src/main.rs`)

**Files:** modify `watchdog.rs` (copy loop trigger branch), `main.rs` (`run_reset_pass`, new `run_retrans_pass`); tests inline.
**Consumes:** Task 1 `RetransDetected`, `SmartRetrans`, `is_post_switch_armed`.
**Produces:** `run_retrans_pass` (calls `probe::request_failure` from Task 3; until Task 3 exists use `#[cfg(test)]` seam or add request_failure in same change).

- [ ] **Step 1: failing tests** in `main.rs` tests: 
  - `retrans_not_selected_ip_cancels_without_probe`: flow via direct, profile A domain X, row pin `104.21.45.58`; flow peer `172.67.210.105`; copy loop emits nothing, control cancelled, `prompt_count`/pending unchanged.
  - `retrans_selected_ip_requests_probe`: peer in pin → emits one `SmartRetrans` intent; second tick flat → no second intent.
  - `node_via_unaffected`: via node flows never produce `RetransDetected`.
- [ ] **Step 2: run** `cargo test -p sv-cli --bin smartvpn -- retrans_` → FAIL.
- [ ] **Step 3: implement**:
  - In copy loop before `mark_breach` for `RetransDetected`: read `crate::routing::routing_snapshot()` (in `sv-net` crate: `crate::routing::routing_snapshot()`); find `Domain` by `meta.domain`; `via == "direct"` and (no row / `pin` None / peer ip not in `pin.ips` / `row.state == Tunnel`) → `control.cancel(); return CopyOutcome::Stopped(Trigger::RetransDetected)`; else proceed to `mark_breach` + `arm_probe` + `join_round` + `try_send(reset_intent)`.
  - `main.rs::run_reset_pass` match: `ResetIntent::SmartRetrans(scope, peer, identity) => { if abandon...; run_retrans_pass(gate, &scope, &identity, peer).await }`.
  - `run_retrans_pass`: quarantine (`mark_address_bad`/`mark_pin_bad_for_route`); call `sv_net::probe::request_failure(profile, domain)`; false → `note_flow_outcome(identity.id, FlowLatch::GateRefused, now)` return; true → `await_round_outcome(...)`; outcome Alternative/Tunnel + `round_commit` Some → latch Normal; else StaleGeneration / NoAlternative; budget → `rearm_waiting_flows`. No `close_after_gate`/pool/charge.
- [ ] **Step 4: run** `cargo test -p sv-cli --bin smartvpn` → PASS.
- [ ] **Step 5: commit**.

---

### Task 3: Failure-only throttled channel + immutable RoundOrigin (`crates/sv-net/src/probe.rs`, `decision.rs`)

**Files:** modify `probe.rs` (`drain_prompts` ~1272, scheduler run ~2396, `schedule` ~2496, `begin_round` ~1720, `RoundOutcome` ~1499, `join_round` ~1768, `evaluate` ~2700, `pool_after_commit` ~3845), `decision.rs` (`note_direct_dial_failure`), `main.rs` (`reprobe_scope`); tests inline.
**Interfaces:**
- `pub enum RoundOrigin { Normal, Retrans }`; `RoundOutcome.origin: RoundOrigin`; `begin_round(profile, domain, origin)`; `schedule(..., origin)`; `join_round` does not change origin.
- `pub fn request_failure(profile: &str, domain: &str) -> bool` (throttled `min_gap_ms(row.retry_interval_s())`, `LAST_ROUND_MS`, `FAILURE_REQ` set keyed `profile|domain`, refuses Tunnel/missing/!probing_enabled).
- `run` scheduler: after prompt drain, before passive: failure drain — `in_flight.contains` → drop; `slots == 0` → requeue; revalidate state + throttle; `schedule(..., RoundOrigin::Retrans)`.

- [ ] **Step 1: failing tests** in `probe.rs`: `request_failure_is_throttled_by_min_gap`, `request_failure_refused_for_tunnel_row`, `request_failure_dropped_while_in_flight_not_requeued`, `failure_drain_passes_retrans_origin` (evaluate sees `origin == Retrans`), `join_round_does_not_change_origin`; in `decision.rs`: `dial_failure_uses_failure_channel_not_prompt`.
- [ ] **Step 2: run** `cargo test -p sv-net --lib -- probe::tests` → FAIL.
- [ ] **Step 3: implement** per Interfaces; `request_prompt` untouched; `decision::note_direct_dial_failure` and `main.rs::reprobe_scope` call `request_failure(profile, domain)` instead of `request_prompt`; `evaluate` passes origin to commit decision.
- [ ] **Step 4: run** `cargo test -p sv-net --lib -- probe::tests decision::tests` → PASS.
- [ ] **Step 5: commit**.

---

### Task 4: Commit-point arming by origin + sweep exemption + NoResponse fallback (`probe.rs::evaluate`, `main.rs`, `watchdog.rs`)

**Files:** modify `probe.rs` (`evaluate` after receipt+CAS), `watchdog.rs` (`sweep_latched` exemption for SmartDirect resting flows), `main.rs` (`run_retrans_pass` NoResponse route).
**Interfaces:**
- In `evaluate` after receipt verified and CAS: check live row `selection_rev == receipt.rev` and route == published (same as `round_commit`) inside commit critical section: pass + `origin == Retrans` → skip `pool_superseded`, call `watchdog::arm_after_switch(profile, domain, rev, published_route, now)`; pass + `Normal` → `pool_superseded` only; fail → neither.
- No-new-path/throttled flows: non-terminal resting latch or exemption in `sweep_latched` (SmartDirect flows not closed at 300 s by sweep); test flow still alive after 300 s.
- `NoResponse` for SmartDirect (last_sample_ok false) routed to `ResetIntent::SmartRetrans` (via `reset_intent` mapping for SmartDirect+NoResponse when unreadable).
- [ ] **Step 1: failing tests** in `probe.rs`/`main.rs`/`watchdog.rs`: `retrans_origin_commit_arms_and_skips_pool`, `normal_origin_commit_pools_no_arm`, `stale_commit_between_evaluate_and_coordinator_is_not_armed`, `armed_flow_survives_later_pool_attempt_and_reaper_inside_window`, `no_new_path_flow_not_closed_by_sweep_after_300s`, `noresponse_when_unreadable_uses_retrans_pass`.
- [ ] **Step 2: run** narrow tests → FAIL.
- [ ] **Step 3: implement**.
- [ ] **Step 4: run** `cargo test -p sv-net --lib -- --test-threads=1`, `cargo test -p sv-cli --bin smartvpn` → PASS.
- [ ] **Step 5: commit**.

---

### Task 5: Final verification

- [ ] `cargo test -p sv-net --lib -- --test-threads=1`, `cargo test -p sv-net --tests`, `cargo test -p sv-cli --bin smartvpn`.
- [ ] Scan spec §3 tests coverage; add missing.
- [ ] Final whole-branch review on frozen snapshot.
