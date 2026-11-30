# Agent Tick Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an Agent-only, memory-backed temporary routing override: `ip` pins one domain+address and bypasses all policy; `tunnel` forces the domain through stage 3; both expire in ≤180 s.

**Architecture:** A shared `sv-net::tick` registry sits before smart/gates/stage3 on both relays. `ip` produces a pre-decided Direct flow and overlays the managed hosts block; `tunnel` calls the pipeline's stage-3-only evaluator. A one-second expiry task removes entries and immediately rebuilds hosts. No policy/smart/nodegroups files are written; the registry is memory-only.

**Tech Stack:** Rust workspace, `sv-net` data path, `sv-rules` pipeline/runtime, `sv-control` axum API, existing hosts single-writer, platform-gated Windows/macOS relay code.

**Spec:** `docs/superpowers/specs/2026-11-30-agent-tick-design.md`

## Global Constraints

- Domain is `trim` + lowercase at ingest; matching and hosts use that exact spelling.
- TTL is `1..=180` seconds, default 60; one Tick per domain; replacement overwrites.
- Registry is memory-only. Crash can leave an `ip` hosts pin until the next engine start; startup rebuild removes it. TTL cleanup is guaranteed while the engine runs.
- `ip` mode: bypass smart, both gates, and stage3; direct to the supplied IP; macOS writes the real pin plus opposite-family blackhole; Windows writes only the real pin.
- `tunnel` mode: bypass smart and both gates; run stage3 only. Stage3 may return direct, tunnel N, or block.
- No UI, no policy file mutation, no persistence.
- No SNI/Host or learned name: Tick cannot match; existing routing continues.
- All API calls require the existing bearer token; loopback only.
- Hosts writes go through the existing single writer; never edit the managed block directly.
- Do not run `cargo fmt --all`; use narrow tests then workspace serial.

## File Structure

- Create `crates/sv-net/src/tick.rs` — registry, TTL, lookup/list/remove, active-pin view.
- Modify `crates/sv-net/src/lib.rs` — `pub mod tick;`.
- Modify `crates/sv-net/src/hosts_sync.rs` — merge Tick IP pins, suppress smart pin for that domain, macOS blackhole, expiry rebuild.
- Modify `crates/sv-net/src/decision.rs` — shared Tick trace helper.
- Modify `crates/sv-rules/src/pipeline.rs` — `Trace.tick: Option<TickRoute>`.
- Modify `crates/sv-rules/src/runtime.rs` — Tick accounting independent of stages/unmatched/smart.
- Modify `crates/sv-control/src/lib.rs` — `/api/tick` GET/POST/DELETE handlers and routes.
- Modify `crates/sv-net/src/relay.rs` — Windows pre-smart Tick hook and direct target override.
- Modify `crates/sv-net/src/relay_mac.rs` — macOS same hook.
- Modify `crates/sv-cli/src/main.rs` — one expiry task; startup registry is empty by construction.
- Modify `skill/SKILL.md` — description + Agent Tick section; bump Skill version.

---

### Task 1: Tick registry and TTL

**Files:**
- Create: `crates/sv-net/src/tick.rs`
- Modify: `crates/sv-net/src/lib.rs`
- Test: inline `#[cfg(test)] mod tests` in `tick.rs`

**Interfaces:**
```rust
pub enum Mode { Ip, Tunnel }
pub struct ActiveTick { pub mode: Mode, pub ip: Option<IpAddr>, pub expires_at: Instant }
pub struct TickView { pub domain: String, pub mode: Mode, pub ip: Option<IpAddr>, pub expires_in_s: u64 }
pub struct InstallOutcome { pub domain: String, pub mode: Mode, pub ip: Option<IpAddr>, pub expires_in_s: u64, pub replaced: bool }
pub fn install(domain: &str, mode: Mode, ip: Option<IpAddr>, ttl_s: u64) -> Result<InstallOutcome, String>;
pub fn lookup(domain: &str) -> Option<ActiveTick>;
pub fn list() -> Vec<TickView>;
pub fn remove(domain: &str) -> bool;
pub fn active() -> bool;
pub fn ip_pins() -> Vec<(String, IpAddr)>;
pub fn expire_due() -> Vec<String>;
pub fn clear();
```

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn install_list_replace_and_remove_one_domain() {
    clear();
    let a = install("Example.COM", Mode::Ip, Some("8.8.8.8".parse().unwrap()), 60).unwrap();
    assert_eq!(a.domain, "example.com");
    assert!(!a.replaced);
    assert_eq!(lookup("example.com").unwrap().ip, Some("8.8.8.8".parse().unwrap()));
    let b = install("example.com", Mode::Tunnel, None, 30).unwrap();
    assert!(b.replaced);
    assert_eq!(list().len(), 1);
    assert!(remove("example.com"));
    assert!(lookup("example.com").is_none());
    assert!(!remove("example.com"));
}

#[test]
fn ttl_is_bounded_and_expiry_is_lazy() {
    clear();
    assert!(install("a.example", Mode::Tunnel, None, 0).is_err());
    assert!(install("a.example", Mode::Tunnel, None, 181).is_err());
    assert!(install("a.example", Mode::Ip, None, 60).is_err());
    let at = Instant::now();
    install_at("b.example", Mode::Tunnel, None, at, 1).unwrap();
    assert!(lookup_at("b.example", at + Duration::from_secs(2)).is_none());
}
```

- [ ] **Step 2: Run tests and verify failure**

Run: `cargo test -p sv-net --lib tick::tests -v`
Expected: compile failure, `tick` module/functions absent.

- [ ] **Step 3: Implement registry**

```rust
static TICKS: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
struct Entry { mode: Mode, ip: Option<IpAddr>, expires_at: Instant }
fn normalize(domain: &str) -> Result<String, String> {
    let d = domain.trim().to_ascii_lowercase();
    if d.is_empty() || d.starts_with('.') || d.ends_with('.') || d.contains('/') || d.contains(':') {
        return Err("domain must be a bare hostname".into());
    }
    Ok(d)
}
```

- Validate `ttl_s` in `install`; `Mode::Ip` requires `Some(ip)`, `Mode::Tunnel` requires `None`.
- Use one `Mutex<HashMap>`; `lookup` removes an expired entry under the lock.
- `expire_due` returns removed domains; `ip_pins` returns only unexpired `Mode::Ip` entries.
- Add `#[cfg(test)] install_at(domain, mode, ip, now, ttl)` and `lookup_at(domain, now)` so TTL tests do not sleep. Production calls `Instant::now()`.
- Registry tests must not race: use one test function or a test-only global mutex.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net --lib tick::tests -v`
Expected: 2 passed.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/tick.rs crates/sv-net/src/lib.rs
git commit -m "feat(net): add the memory-only Agent Tick registry"
```

---

### Task 2: Hosts overlay and expiry cleanup

**Files:**
- Modify: `crates/sv-net/src/hosts_sync.rs`
- Modify: `crates/sv-net/src/hosts_file.rs` only if Outcome needs a Tick source; keep `written_pins` semantics.
- Test: existing `hosts_sync` test module

**Interfaces:**
- Consumes: `tick::ip_pins() -> Vec<(String, IpAddr)>`
- Produces: `plan(..., tick_pins: &[(String, IpAddr)])`; `sync_now()` unchanged externally.

- [ ] **Step 1: Write failing tests**

```rust
#[cfg(target_os = "macos")]
#[test]
fn a_tick_ip_pin_overrides_the_smart_pin_and_adds_a_blackhole() {
    let pins = vec![("example.com".into(), "203.0.113.9".parse().unwrap())];
    let plan = plan(Some(&snapshot(vec![v4_smart_row()])), |_| None, &pins);
    assert!(plan.requests.iter().any(|r| r.ips == ["203.0.113.9"]));
    assert!(plan.requests.iter().any(|r| r.ips == ["::"]));
}

#[test]
fn no_tick_pin_leaves_the_smart_plan_unchanged() {
    let plan = plan(Some(&snapshot(vec![v4_smart_row()])), |_| None, &[]);
    assert!(plan.requests.iter().all(|r| r.ips != ["::"]));
}
```

Also test removal: plan with Tick, then plan empty, assert no `::`/`0.0.0.0` remains.

- [ ] **Step 2: Run tests and verify failure**

Run: `cargo test -p sv-net --lib hosts_sync::tests -v`
Expected: compile failure on the new `plan` argument.

- [ ] **Step 3: Implement overlay**

- Extend `plan` with `tick_pins: &[(String, IpAddr)]`.
- Skip the smart row's own pin when its normalized domain is in `tick_pins`.
- Append one `PinRequest` per Tick pin.
- On macOS only, append the opposite-family blackhole (`::` for v4, `0.0.0.0` for v6). Windows appends no blackhole.
- Tick has no aliases; do not invent them.
- All callers pass `&crate::tick::ip_pins()` at write time.
- `sync_now`/`clear_now` remain the only writers.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net --lib hosts_sync::tests -v`
Expected: all passed, including Windows no-blackhole tests.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/hosts_sync.rs crates/sv-net/src/hosts_file.rs
git commit -m "feat(net): overlay Agent Tick pins in the hosts writer"
```

---

### Task 3: `/api/tick` control endpoints

**Files:**
- Modify: `crates/sv-control/src/lib.rs`
- Test: inline control tests

**Interfaces:**
- Consumes: `sv_net::tick::{install,list,remove,Mode}` and `sv_net::hosts_sync::sync_now`
- Produces: `POST /api/tick`, `GET /api/tick`, `DELETE /api/tick?domain=...`

- [ ] **Step 1: Write failing tests**

```rust
#[tokio::test]
async fn tick_post_get_delete_round_trip() {
    let (base, _) = test_server().await;
    let post = post_json(&base, "/api/tick", r#"{"domain":"Example.COM","mode":"tunnel","ttl_s":60}"#).await;
    assert_eq!(post.status(), 201);
    let again = post_json(&base, "/api/tick", r#"{"domain":"example.com","mode":"tunnel","ttl_s":30}"#).await;
    assert_eq!(again.status(), 200);
    assert_eq!(again.json::<serde_json::Value>().await.unwrap()["replaced"], true);
    let list = get_json(&base, "/api/tick").await;
    assert!(list["ticks"].as_array().unwrap().iter().any(|t| t["domain"] == "example.com"));
    let del = delete(&base, "/api/tick?domain=example.com").await;
    assert_eq!(del.status(), 200);
    assert_eq!(get_json(&base, "/api/tick").await["ticks"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn tick_post_rejects_bad_ttl_missing_ip_and_special_use_ip() {
    let (base, _) = test_server().await;
    assert_eq!(post_json(&base, "/api/tick", r#"{"domain":"a.example","mode":"tunnel","ttl_s":181}"#).await.status(), 400);
    assert_eq!(post_json(&base, "/api/tick", r#"{"domain":"a.example","mode":"ip","ttl_s":60}"#).await.status(), 400);
    for ip in ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "fe80::1", "::ffff:127.0.0.1"] {
        let body = format!(r#"{{"domain":"a.example","mode":"ip","ip":"{ip}","ttl_s":60}}"#);
        assert_eq!(post_json(&base, "/api/tick", &body).await.status(), 400, "{ip}");
    }
}
```

- [ ] **Step 2: Run tests and verify failure**

Run: `cargo test -p sv-control --lib tick_ -v`
Expected: 404/compile failure.

- [ ] **Step 3: Implement handlers**

```rust
#[derive(serde::Deserialize)]
struct TickPost { domain: String, mode: String, ip: Option<std::net::IpAddr>, ttl_s: Option<u64> }
```

- Parse mode; reject unknown.
- Validate IP is **public unicast**: reject loopback, link-local, RFC1918/ULA, unspecified, multicast, broadcast, IPv4-mapped IPv6, zone IDs, ports, schemes, and multiple addresses. Apply the same validator in `tick::install` and in the hosts plan so API validation cannot be bypassed. Reject `ip` for tunnel.
- `install`; for `ip`, call `hosts_sync::sync_now()`; if the domain is not in `written_pins`, remove only the tick this request installed and return 409 with the hosts error.
- For `tunnel`, no hosts call.
- GET returns 200 `{"ticks":[...]}`; DELETE returns 200/404 and, for a removed IP Tick, calls `sync_now()`.
- Add routes in the existing router and reuse auth middleware.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-control --lib tick_ -v`
Expected: 2 passed.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-control/src/lib.rs
git commit -m "feat(control): expose the Agent Tick API"
```

---

### Task 4: Tick trace and runtime accounting

**Files:**
- Modify: `crates/sv-rules/src/pipeline.rs`
- Modify: `crates/sv-rules/src/runtime.rs`
- Modify: `crates/sv-net/src/decision.rs`
- Test: tests in those modules

**Interfaces:**
```rust
pub struct TickRoute { pub mode: String, pub decision: Decision }
pub struct Trace { /* existing */ pub tick: Option<TickRoute> }
pub struct TickCounters { pub total: u64, pub direct: u64, pub tunnel: u64 }
```
`Runtime::tick_counters() -> TickCounters`.

- [ ] **Step 1: Write failing test**

```rust
#[test]
fn a_tick_trace_is_not_unmatched_or_smart() {
    let rt = Runtime::default();
    let trace = Trace { steps: vec!["Agent Tick".into()], decision: Decision::Direct,
        visited: vec![], smart: None,
        tick: Some(TickRoute { mode: "ip".into(), decision: Decision::Direct }) };
    rt.record(&trace, "unknown", "203.0.113.9:443", 1, 0, 0);
    assert_eq!(rt.kinds()[1], 1);
    assert_eq!(rt.totals().1.hits, 0);
    assert_eq!(rt.tick_counters().direct, 1);
}
```

- [ ] **Step 2: Run test and verify failure**

Run: `cargo test -p sv-rules --lib tick -v`
Expected: compile failure on `tick`.

- [ ] **Step 3: Implement**

- Add `TickRoute` and `Trace.tick`; update every `Trace` literal (compiler-guided).
- `Runtime::record`: counters/stages only when `trace.smart.is_none() && trace.tick.is_none()`.
- `unmatched` only when both are absent.
- Add `TickCounters`; increment by `trace.tick.decision`.
- Expose `tick_hits` in the runtime JSON without changing existing fields.
- `eval_decide` keeps `tick: None`; Tick callers set it.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-rules --lib tick -v`
Run: `cargo test -p sv-net --lib decision::tests -v`
Expected: pass.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-rules/src/pipeline.rs crates/sv-rules/src/runtime.rs crates/sv-net/src/decision.rs
git commit -m "feat(rules): attribute Agent Tick flows separately"
```

---

### Task 5: Shared Tick decision helper

**Files:**
- Modify: `crates/sv-net/src/decision.rs`
- Test: inline `decision::tick_tests`

**Interfaces:**
```rust
pub(crate) fn tick_trace(
    tick: &crate::tick::ActiveTick,
    pipeline: &sv_rules::pipeline::Pipeline,
    ctx: &sv_rules::FlowCtx,
) -> sv_rules::pipeline::Trace;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn an_ip_tick_is_direct_without_running_stage3() {
    let tick = ActiveTick { mode: Mode::Ip, ip: Some("8.8.8.8".parse().unwrap()),
        expires_at: Instant::now() + Duration::from_secs(60) };
    let trace = tick_trace(&tick, &pipeline_that_blocks_everything(), &ctx());
    assert_eq!(trace.decision, Decision::Direct);
    assert_eq!(trace.tick.as_ref().unwrap().mode, "ip");
    assert!(trace.visited.is_empty());
}

#[test]
fn a_tunnel_tick_runs_stage3_only() {
    let tick = ActiveTick { mode: Mode::Tunnel, ip: None, expires_at: Instant::now() + Duration::from_secs(60) };
    let trace = tick_trace(&tick, &pipeline_with_gate_block_but_decide_tunnel(), &ctx());
    assert_eq!(trace.decision, Decision::Tunnel(0));
    assert!(trace.visited.is_empty());
    assert!(trace.steps.iter().any(|s| s.contains("阶段三")));
}
```

- [ ] **Step 2: Run test and verify failure**

Run: `cargo test -p sv-net --lib decision::tick_tests -v`
Expected: compile failure, helper absent.

- [ ] **Step 3: Implement**

```rust
pub(crate) fn tick_trace(tick: &crate::tick::ActiveTick, pipeline: &sv_rules::pipeline::Pipeline, ctx: &sv_rules::FlowCtx) -> Trace {
    match tick.mode {
        crate::tick::Mode::Ip => Trace {
            steps: vec![format!("Agent Tick: {} -> direct {}", ctx.domain.as_deref().unwrap_or("?"), tick.ip.unwrap())],
            decision: Decision::Direct, visited: vec![], smart: None,
            tick: Some(TickRoute { mode: "ip".into(), decision: Decision::Direct }),
        },
        crate::tick::Mode::Tunnel => {
            let mut trace = pipeline.eval_decide(ctx);
            trace.steps.insert(0, "Agent Tick: 交给阶段三".into());
            trace.tick = Some(TickRoute { mode: "tunnel".into(), decision: trace.decision.clone() });
            trace
        }
    }
}
```

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net --lib decision::tick_tests -v`
Expected: 2 passed.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/decision.rs
git commit -m "feat(net): add the shared Agent Tick decision helper"
```

---

### Task 6: Windows relay hook

**Files:**
- Modify: `crates/sv-net/src/relay.rs`
- Test: existing relay tests plus pure helper test

**Interfaces:**
- Consumes: `tick::active`, `tick::lookup`, `decision::tick_trace`.
- Produces: direct target override for `ip`; stage3-only for `tunnel`.

- [ ] **Step 1: Write failing test**

```rust
#[test]
fn a_tunnel_tick_skips_a_blocking_gate() {
    let pipeline = pipeline_with_blacklist_gate_and_tunnel_decide();
    let trace = tick_trace(&tunnel_tick(), &pipeline, &ctx("example.com", "203.0.113.9:443"));
    assert_eq!(trace.decision, Decision::Tunnel(0), "{trace:?}");
}
```

- [ ] **Step 2: Run test and verify failure**

Run: `cargo test -p sv-net --lib relay::tests::tick -v`
Expected: helper/test missing.

- [ ] **Step 3: Wire Windows**

- At `relay.rs:2315`, include `crate::tick::active()` in `wants_domains`.
- At the learned-name filter (`relay.rs:2332`), accept a name with `crate::tick::lookup(name).is_some()`.
- Immediately before `smart_hit` (`relay.rs:2392`):
```rust
let tick = domain.as_deref().and_then(crate::tick::lookup);
let mut tick_ip = None;
let mut trace = if let Some(t) = tick {
    let trace = crate::decision::tick_trace(&t, &routing.pipeline, &flow);
    tick_ip = t.ip;
    trace
} else {
    super::route_flow(smart_hit, || routing.pipeline.eval(&flow), || routing.pipeline.eval_decide(&flow))
};
```
- Tick paths skip `route_flow` and smart; use `trace.decision` for action.
- `Mode::Ip`: force `Action::Direct` and use `tick_ip.unwrap_or(target)` in the direct dial.
- `Mode::Tunnel`: resolve stage3 with existing `resolve_action` and node-group degradation.
- Keep `trace.tick`; do not set `smart`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net --lib relay::tests -v`
Expected: all passed.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/relay.rs
git commit -m "feat(net): apply Agent Tick in the Windows data path"
```

---

### Task 7: macOS relay hook

**Files:**
- Modify: `crates/sv-net/src/relay_mac.rs`
- Test: inline `relay_mac` tests

**Interfaces:**
- Same as Task 6.

- [ ] **Step 1: Write failing test**

```rust
#[cfg(target_os = "macos")]
#[test]
fn a_tick_ip_is_direct_even_when_the_pipeline_tunnels() {
    let trace = tick_trace(&ip_tick(), &tunnel_everything_pipeline(), &ctx());
    assert_eq!(trace.decision, Decision::Direct);
    assert_eq!(trace.tick.unwrap().mode, "ip");
}
```

- [ ] **Step 2: Run test and verify failure**

Run: `cargo test -p sv-net --lib relay_mac::tests::tick -v`
Expected: failure/compile error.

- [ ] **Step 3: Wire macOS**

- Include `crate::tick::active()` in `wants_domains` (`relay_mac.rs:3244`).
- Extend the learned-domain filter (`relay_mac.rs:4156`) for Tick domains.
- Insert lookup immediately before `smart_hit` (`relay_mac.rs:3284`); use `tick_trace`.
- `Mode::Ip`: force `Action::Direct`; pass Tick IP to `direct_leg`.
- `Mode::Tunnel`: stage3 via `resolve_action`; no gates/smart.
- Attach `trace.tick`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net --lib relay_mac::tests -v`
Expected: pass on macOS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/relay_mac.rs
git commit -m "feat(net): apply Agent Tick in the macOS data path"
```

---

### Task 8: Expiry task, startup cleanup, Skill docs

**Files:**
- Modify: `crates/sv-cli/src/main.rs`
- Modify: `crates/sv-net/src/hosts_sync.rs` (expiry test only)
- Modify: `skill/SKILL.md`
- Test: hosts_sync test module

**Interfaces:**
- Expiry loop calls `tick::expire_due()` then `hosts_sync::sync_now()` when non-empty.
- Skill description advertises temporary access.

- [ ] **Step 1: Write failing test**

```rust
// In `crates/sv-net/src/hosts_sync.rs` tests:
#[test]
fn an_expired_ip_tick_disappears_from_the_next_hosts_plan() {
    crate::tick::clear();
    let at = std::time::Instant::now();
    crate::tick::install_at("example.com", crate::tick::Mode::Ip,
        Some("8.8.8.8".parse().unwrap()), at, 1).unwrap();
    let first = plan(None, |_| None, &crate::tick::ip_pins());
    assert!(first.requests.iter().any(|r| r.ips == ["8.8.8.8"]));

    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_eq!(crate::tick::expire_due(), vec!["example.com".to_string()]);
    let second = plan(None, |_| None, &crate::tick::ip_pins());
    assert!(second.requests.iter().all(|r| r.ips != ["8.8.8.8"]));
}
```

- [ ] **Step 2: Run test and verify failure**

Run: `cargo test -p sv-net --lib hosts_sync::tests::an_expired_ip_tick -v`
Expected: failure.

- [ ] **Step 3: Implement expiry and Skill**

- In `serve`, spawn one tokio interval (1 s):
```rust
tokio::spawn(async move {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    loop {
        tick.tick().await;
        if !sv_net::tick::expire_due().is_empty() {
            sv_net::hosts_sync::sync_now();
        }
    }
});
```
- Do not spawn a loop per flow or per API call.
- Startup registry is empty; `startup_hosts` rebuild removes stale Tick pins.
- `skill/SKILL.md`:
  - Frontmatter `description` must add “开启临时访问权限（Agent Tick）”.
  - Body: endpoints, modes, TTL, stage3 caveat, no-known-name limitation, hosts global effect, examples.
  - Bump `metadata.version` from `0.6.23` to `0.6.24`.
- Do not change product version in this task.

- [ ] **Step 4: Run tests**

Run: `cargo test -p sv-net --lib hosts_sync::tests -v`
Run: `cargo test --workspace -- --test-threads=1`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-cli/src/main.rs skill/SKILL.md
git commit -m "feat: expire Agent Ticks and document the API"
```

---

## Self-Review

- Spec coverage: registry/TTL (Task 1), API (Task 3), hosts overlay/blackhole/cleanup (Task 2), trace/accounting (Task 4), both relays (Tasks 6–7), expiry/restart/Skill (Task 8). Domain normalization and the known-name limitation are in Task 1/Task 5 and Task 8 Skill.
- Placeholders: none; every task names files, interfaces, commands, and expected results.
- Type consistency: `Mode`, `ActiveTick`, `TickView`, `InstallOutcome`, `TickRoute`, `TickCounters` are introduced once and used consistently.
- Known limitation: crash leaves an `ip` hosts pin until the next engine start; documented in the spec and retained because the user chose memory-only state. Startup hosts rebuild is the recovery.
