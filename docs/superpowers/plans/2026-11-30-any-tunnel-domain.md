# ANY→Tunnel Domain Target Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When a flow is actually routed to the tunnel, obtain and send the original TLS SNI / HTTP Host as `Target::Domain`, even when the policy has no domain rules and no smart entries; direct flows must not pay the domain-peek cost.

**Architecture:** Keep the existing pre-decision peek for domain rules and smart routing. After the pipeline and `resolve_action` produce `Action::Proxy`, if the flow still has no domain, perform one bounded peek immediately before the node dial, replay the consumed bytes through `Prefixed`, and use the shared `tunnel_target()` constructor. Direct and rejected flows never take this path.

**Tech Stack:** Rust, Tokio, SmartVPN `sv-net` relay (Windows + macOS), `sv-rules` pipeline, `sv-out` Trojan target.

**Spec:** `docs/BACKLOG.md` B-002 and `docs/STATUS.md` §46. The current behavior is `wants_domains = uses_domains() || smart.is_some()`, so `ANY -> tunnel` without domain/smart sends `Target::Ip`.

## Global Constraints

- Product version is `0.3.0`; do not change it for this fix.
- Do not change the Skill version; Skill and product versions are independent.
- Direct traffic must remain direct-first and must not pay the 60 ms domain peek.
- Only a flow whose effective action is `Action::Proxy(_)` may perform the post-decision peek.
- Every byte consumed by the peek must be replayed before the node/TLS stream is read. Never run the post-decision peek when `wants_domains` is true and `early` may already hold bytes.
- Keep Windows and macOS behavior identical; no Mac-only workaround.
- Do not restart or replace the live engine as part of this plan.
- Do not run `cargo fmt --all`.
- Keep CRLF line endings on the existing files.
- Tests must cover the no-domain/no-smart `ANY -> tunnel` case and prove `Target::Domain` is chosen.

## File Structure

| File | Responsibility |
|---|---|
| `crates/sv-net/src/decision.rs` | Add pure `needs_tunnel_domain()` and `tunnel_target()` helpers, plus unit tests |
| `crates/sv-net/src/relay.rs` | Windows data path: post-decision peek only for `Action::Proxy` |
| `crates/sv-net/src/relay_mac.rs` | macOS data path: same rule, before `Prefixed` wrapping |
| `docs/BACKLOG.md` | Mark B-002 done and record the test evidence |

---

### Task 1: Add the shared proxy/domain helpers and tests

**Files:**
- Modify: `crates/sv-net/src/decision.rs`
- Test: `crates/sv-net/src/decision.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: `sv_rules::Action`, `sv_out::Target`, `std::net::SocketAddr`.
- Produces:
  - `pub(crate) fn needs_tunnel_domain(
    action: &sv_rules::Action,
    domain: Option<&str>,
    pre_decision_peek_ran: bool,
) -> bool`
  - `pub(crate) fn tunnel_target(domain: Option<&str>, target: std::net::SocketAddr) -> sv_out::Target`

- [ ] **Step 1: Write failing tests**

Add a new `#[cfg(test)] mod tunnel_target_tests` at the end of `decision.rs`:

```rust
#[cfg(test)]
mod tunnel_target_tests {
    use super::*;

#[test]
fn a_proxy_without_a_name_needs_a_domain_peek() {
    assert!(needs_tunnel_domain(&sv_rules::Action::Proxy(0), None, false));
    assert!(!needs_tunnel_domain(
        &sv_rules::Action::Proxy(0),
        Some("example.com"),
        false,
    ));
    assert!(!needs_tunnel_domain(&sv_rules::Action::Direct, None, false));
    assert!(!needs_tunnel_domain(&sv_rules::Action::Reject, None, false));
    assert!(!needs_tunnel_domain(
        &sv_rules::Action::Proxy(0),
        None,
        true,
    ));
}

#[test]
fn a_tunnel_target_prefers_the_domain_and_falls_back_to_the_captured_ip() {
    let target: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
    assert_eq!(
        tunnel_target(Some("example.com"), target),
        sv_out::Target::Domain("example.com".into(), 443)
    );
    assert_eq!(tunnel_target(None, target), sv_out::Target::Ip(target));
    assert_eq!(
        tunnel_target(Some(""), target),
        sv_out::Target::Ip(target),
        "an empty name is not a tunnel target"
    );
}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run:

```bash
cargo test -p sv-net --lib decision::tunnel_target_tests
```

Expected: compile failure naming missing `needs_tunnel_domain` and `tunnel_target`.

- [ ] **Step 3: Implement the helpers**

Add near the other shared decision helpers:

```rust
/// A tunnel can carry the original hostname only when the flow revealed one.
/// The pre-decision peek already pays for domain rules and smart rows; this
/// rule covers the remaining case (`ANY -> tunnel` with neither) without
/// making every direct flow wait for a ClientHello.
pub(crate) fn needs_tunnel_domain(
    action: &sv_rules::Action,
    domain: Option<&str>,
    pre_decision_peek_ran: bool,
) -> bool {
    matches!(action, sv_rules::Action::Proxy(_))
        && domain.is_none()
        && !pre_decision_peek_ran
}

/// The node gets the hostname when the flow revealed one; otherwise it gets
/// the address the application dialled. Keeping this in one place prevents the
/// Windows and macOS paths from drifting.
pub(crate) fn tunnel_target(
    domain: Option<&str>,
    target: std::net::SocketAddr,
) -> sv_out::Target {
    match domain {
        Some(name) if !name.is_empty() => sv_out::Target::Domain(name.to_string(), target.port()),
        _ => sv_out::Target::Ip(target),
    }
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run:

```bash
cargo test -p sv-net --lib decision::tunnel_target_tests
```

Expected: both tests pass.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/decision.rs
git commit -m "feat(net): define when a tunnel needs a domain peek"
```

---

### Task 2: Use the post-decision peek on Windows

**Files:**
- Modify: `crates/sv-net/src/relay.rs:2450-2555` (`Action::Proxy` arm and target construction)
- Test: `crates/sv-net/src/relay.rs` (`#[cfg(test)]` helper tests; no live network)

**Interfaces:**
- Consumes: `decision::needs_tunnel_domain`, `decision::tunnel_target`, `sni_of`, `http_host_of`, `peek_head`.
- Produces: when `Action::Proxy` is selected and `domain.is_none()`, `domain` is filled from the client’s first bytes before the node loop; the consumed prefix stays in `early`.

- [ ] **Step 1: Add a helper test for the Windows target path**

Add a new `#[cfg(test)] mod tunnel_target_tests` near the other relay test modules:

```rust
#[cfg(test)]
mod tunnel_target_tests {
    use super::*;

#[test]
fn a_proxy_without_a_learned_name_uses_the_shared_tunnel_target() {
    let target: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
    assert_eq!(
        crate::decision::tunnel_target(Some("example.com"), target),
        sv_out::Target::Domain("example.com".into(), 443)
    );
    assert_eq!(
        crate::decision::tunnel_target(None, target),
        sv_out::Target::Ip(target)
    );
}
}
```

- [ ] **Step 2: Run the test to verify it compiles and passes**

Run:

```bash
cargo test -p sv-net --lib relay::tunnel_target_tests
```

Expected: PASS after Task 1; this is a wiring/characterization test, not a second failing unit.

- [ ] **Step 3: Add the post-decision peek**

In the `sv_rules::Action::Proxy(group)` arm, before building `picks`:

```rust
// The pipeline already ran. If it chose a tunnel but this policy has no
// domain rules and no smart row, the pre-decision path skipped the peek.
// Read the ClientHello now, while the bytes can still be replayed.
if crate::decision::needs_tunnel_domain(
    &sv_rules::Action::Proxy(group),
    domain.as_deref(),
    wants_domains,
) {
    early = super::peek_head(&mut stream, target).await;
    domain = super::sni_of(&early)
        .or_else(|| super::http_host_of(&early))
        .map(|s| s.to_string());
    if let Some(name) = domain.as_deref() {
        crate::note_name(&target.ip().to_string(), name);
        trace.steps.push(format!("隧道目标补读域名 {name}"));
    }
}
```

Replace the inline target choice with:

```rust
let tgt = crate::decision::tunnel_target(domain.as_deref(), target);
```

The later `Prefixed::new(head, stream)` must remain: `early` now carries the post-decision peek bytes and is replayed exactly once.

- [ ] **Step 4: Run the focused tests**

Run:

```bash
cargo test -p sv-net --lib relay::tunnel_target_tests
cargo test -p sv-net --lib
```

Expected: pass; `relay` tests show no lost/replayed-byte failures.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/relay.rs
git commit -m "fix(net): peek the domain only after Windows chooses a tunnel"
```

---

### Task 3: Use the post-decision peek on macOS

**Files:**
- Modify: `crates/sv-net/src/relay_mac.rs:3245-3355` (domain decision and `Prefixed` wrapping)
- Modify: `crates/sv-net/src/relay_mac.rs:3715-3750` (`tunnel_dial` target)
- Test: `crates/sv-net/src/relay_mac.rs` (`#[cfg(test)]` helper tests)

**Interfaces:**
- Consumes: `learn_domain`, `decision::needs_tunnel_domain`, `decision::tunnel_target`.
- Produces: before `Prefixed::new(early, stream)`, a `Proxy` action with no domain runs one `learn_domain`; the returned prefix is wrapped exactly once.

- [ ] **Step 1: Add a helper test for the Mac target path**

Add to `relay_mac.rs` tests:

```rust
#[test]
fn a_mac_proxy_without_a_name_uses_the_shared_tunnel_target() {
    let target: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
    assert_eq!(
        crate::decision::tunnel_target(None, target),
        sv_out::Target::Ip(target)
    );
    assert_eq!(
        crate::decision::tunnel_target(Some("example.com"), target),
        sv_out::Target::Domain("example.com".into(), 443)
    );
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run:

```bash
cargo test -p sv-net --lib relay_mac::tests::a_mac_proxy_without_a_name_uses_the_shared_tunnel_target
```

Expected: PASS after Task 1; the runtime wiring is exercised by the Mac acceptance run and the full suite.

- [ ] **Step 3: Make the domain mutable and add the post-decision peek**

Change:

```rust
let domain = if wants_domains {
```

to:

```rust
let mut domain = if wants_domains {
```

Immediately before:

```rust
let stream = crate::flow_identity::Prefixed::new(early, stream);
```

insert:

```rust
// The pre-decision peek is skipped when the policy has neither domain rules
// nor smart rows. The pipeline has now chosen a tunnel; read the name here,
// before the stream is wrapped, so the prefix is replayed exactly once.
if crate::decision::needs_tunnel_domain(&action, domain.as_deref(), wants_domains) {
    let (learned, head) = learn_domain(
        &mut stream,
        target,
        &routing.pipeline,
        smart.as_deref(),
    )
    .await;
    domain = learned;
    early = head;
    if let Some(name) = domain.as_deref() {
        trace.steps.push(format!("隧道目标补读域名 {name}"));
    }
}
```

- [ ] **Step 4: Use the shared target constructor**

In `tunnel_dial_within`, replace:

```rust
let tgt = match name {
    Some(n) if !n.is_empty() => sv_out::Target::Domain(n.to_string(), target.port()),
    _ => sv_out::Target::Ip(target),
};
```

with:

```rust
let tgt = crate::decision::tunnel_target(name, target);
```

- [ ] **Step 5: Run the focused tests**

Run:

```bash
cargo test -p sv-net --lib relay_mac::tests::a_mac_proxy_without_a_name_uses_the_shared_tunnel_target
cargo test -p sv-net --lib
```

Expected: pass on Windows (macOS module excluded); Mac owner runs the same test on macOS.

- [ ] **Step 6: Commit**

```bash
git add crates/sv-net/src/relay_mac.rs
git commit -m "fix(net): peek the domain only after macOS chooses a tunnel"
```

---

### Task 4: Document and run the merge gates

**Files:**
- Modify: `docs/BACKLOG.md` (B-002)
- Test: workspace serial gate

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces: B-002 marked done with evidence; serial Windows suite and release build.

- [ ] **Step 1: Update B-002**

Replace the B-002 section body with:

```markdown
### B-002 `ANY -> tunnel` 且无域名规则、无 smart 时仍发 `Target::Ip`

- 优先级：P2（DNS 污染边界）
- 状态：**完成**
- 修复：决策为 `Action::Proxy` 且没有域名时，在节点拨号前补一次 SNI/Host peek；直连不 peek；Windows/macOS 共用 `decision::needs_tunnel_domain` / `tunnel_target`。
- 验证：`cargo test --workspace -- --test-threads=1`；Mac 真机假 IP 场景。
```

- [ ] **Step 2: Run the serial Windows gate**

Run:

```bash
cargo test --workspace -- --test-threads=1
cargo build --release -p sv-cli
```

Expected: both exit 0.

- [ ] **Step 3: Commit**

```bash
git add docs/BACKLOG.md
git commit -m "docs: close the ANY-tunnel domain backlog item"
```

---

## Plan Self-Review

- **Spec coverage:** B-002 requires `Target::Domain` for tunneled flows with no domain rules/smart; Tasks 1–3 implement the shared rule and both data paths; Task 4 records the evidence.
- **Placeholder scan:** no TBD/TODO; each task contains exact files, tests, commands, expected results, and commit.
- **Type consistency:** `needs_tunnel_domain(action: &sv_rules::Action, domain: Option<&str>, pre_decision_peek_ran: bool) -> bool` and `tunnel_target(domain: Option<&str>, target: SocketAddr) -> sv_out::Target` are used unchanged in both relays. The third argument is `wants_domains`, so a pre-decision peek that already consumed bytes is never repeated or overwritten.
- **Out of scope:** live deployment and Mac packaging; this plan stops before restarting the engine.

## Execution Addendum (authoritative for Tasks 2–4)

The feasibility review found that helper-only tests do not prove the runtime path. These requirements override the test steps above.

### A. Extract the post-decision peek into a real helper

Windows, in `relay.rs`:

```rust
async fn apply_proxy_domain<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    target: std::net::SocketAddr,
    action: &sv_rules::Action,
    wants_domains: bool,
    domain: &mut Option<String>,
    early: &mut Vec<u8>,
) -> bool {
    if !crate::decision::needs_tunnel_domain(action, domain.as_deref(), wants_domains) {
        return false;
    }
    *early = peek_head(stream, target).await;
    *domain = sni_of(early)
        .or_else(|| http_host_of(early))
        .map(|s| s.to_string());
    true
}
```

The `Action::Proxy` arm must call this helper before building `picks`, and then use `crate::decision::tunnel_target(domain.as_deref(), target)`.

macOS, in `relay_mac.rs`:

```rust
async fn apply_proxy_domain<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    target: std::net::SocketAddr,
    action: &sv_rules::Action,
    wants_domains: bool,
    domain: &mut Option<String>,
    early: &mut Vec<u8>,
    pipeline: &sv_rules::pipeline::Pipeline,
    smart: Option<&sv_smart::Smart>,
) -> bool {
    if !crate::decision::needs_tunnel_domain(action, domain.as_deref(), wants_domains) {
        return false;
    }
    let (learned, head) = learn_domain(stream, target, pipeline, smart).await;
    *domain = learned;
    *early = head;
    true
}
```

Call it immediately before `Prefixed::new(early, stream)`, then use `crate::decision::tunnel_target(domain.as_deref(), target)` in `tunnel_dial_within`.

### B. Required runtime tests

Windows `relay::tunnel_target_tests` must include the existing Mac `client_hello` builder copied into the module, plus:

```rust
#[tokio::test]
async fn a_proxy_without_a_name_peeks_and_targets_domain() {
    let target: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
    let hello = client_hello("docs.example.test");
    let (mut stream, mut app) = tokio::io::duplex(8192);
    app.write_all(&hello).await.unwrap();

    let mut domain = None;
    let mut early = Vec::new();
    assert!(super::apply_proxy_domain(
        &mut stream,
        target,
        &sv_rules::Action::Proxy(0),
        false,
        &mut domain,
        &mut early,
    ).await);
    assert_eq!(domain.as_deref(), Some("docs.example.test"));
    assert_eq!(
        crate::decision::tunnel_target(domain.as_deref(), target),
        sv_out::Target::Domain("docs.example.test".into(), 443)
    );
}

#[tokio::test]
async fn a_pre_decision_peek_is_never_repeated_or_overwritten() {
    let target: std::net::SocketAddr = "203.0.113.10:443".parse().unwrap();
    let (mut stream, _app) = tokio::io::duplex(64);
    let mut domain = None;
    let mut early = vec![0x16, 0x03, 0x01];

    assert!(!super::apply_proxy_domain(
        &mut stream,
        target,
        &sv_rules::Action::Proxy(0),
        true,
        &mut domain,
        &mut early,
    ).await);
    assert_eq!(early, vec![0x16, 0x03, 0x01]);
    assert!(domain.is_none());
}
```

Mac `relay_mac::tests` must cover the same two cases using the existing `client_hello`. In `assert_node_target`, replace the old `wants_domains`/`learn_domain` block with:

```rust
let (mut stream, mut app) = tokio::io::duplex(DOMAIN_PEEK_BYTES * 2);
app.write_all(payload).await.unwrap();
let (mut domain, mut early) = if wants_domains {
    let (name, head) = learn_domain(
        &mut stream,
        target,
        &pipeline,
        smart.has_entries().then_some(smart.as_ref()),
    ).await;
    (name, head)
} else {
    (None, Vec::new())
};
let action = sv_rules::Action::Proxy(0);
apply_proxy_domain(
    &mut stream,
    target,
    &action,
    wants_domains,
    &mut domain,
    &mut early,
    &pipeline,
    smart.has_entries().then_some(smart.as_ref()),
).await;
```

Then `tunnel_attempt` receives `domain.as_deref()`. Change `an_any_only_policy_sends_the_ip_literal_to_the_node` to expect:

```rust
sv_out::Target::Domain("unread.example.test".into(), target.port())
```

The Direct/Reject cases must assert `apply_proxy_domain` returns false and leaves `early` unchanged.

### C. Task 4 Mac gate

Task 4 must additionally run on macOS:

```bash
cargo test -p sv-net --lib relay_mac::tests
cargo build --release -p sv-cli
```

Do not claim B-002 fixed from Windows tests alone.

### D. Exact-once replay

Both platforms must add a test that writes a ClientHello plus trailing bytes to a duplex stream, calls `apply_proxy_domain`, wraps the stream in `Prefixed::new(early, stream)`, drains it into a destination, and asserts the destination received exactly the original bytes once.
