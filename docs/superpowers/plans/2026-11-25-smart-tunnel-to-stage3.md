# Smart Tunnel → Stage 3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A smart-routed domain in the `tunnel` state skips stages 1 and 2 and is decided by stage 3 only; smart routing no longer owns a node group, and a proxy action with no usable nodes falls back to direct.

**Architecture:** `Smart::decide` returns `Direct` for free/force states and `Stage3` for tunnel. The relay evaluates only `Pipeline.decide` for a smart Stage3 hit. Stage 3's `Decision::Tunnel(index)` is resolved only if a usable node exists; otherwise the action becomes direct. `smart.group_id` is removed from model, API and panel.

**Tech Stack:** Rust workspace (`sv-smart`, `sv-rules`, `sv-net`, `sv-control`), static HTML panel.

**Spec:** This plan plus the approved conversation semantics: free/force v4/v6 = direct (skip stages 1–3); tunnel = stage 3 only; no subscription/usable node = direct; tunnel state still does not write hosts pins.

## Global constraints

- Free, ForceV4 and ForceV6 smart hits do not evaluate any policy stage; they remain direct.
- Only State::Tunnel evaluates stage 3. Stage 1/2 are not evaluated for any smart hit.
- Stage 3 uses its own first-match entries and `default`; `miss:` is not consulted for a smart hit.
- A stage-3 proxy decision is direct when there are no live nodes or the chosen group's flow order is empty.
- State::Tunnel keeps clearing/suppressing the smart pin: no hosts record for a tunnel-state domain.
- `smart.group_id` / profile `group_id` are removed; old files may still contain the key and it is ignored and dropped on the next write.
- No threshold/interval changes; no new UI beyond removing the node-group selector.
- TDD per task; focused tests only; full suite and release build in Task 6.
- Commit through the eval `commit` namespace; never stage unrelated files.

---

### Task 1: Smart model and API lose the node group, gain Stage3

**Files:**
- Modify: `crates/sv-smart/src/model.rs` (`Smart`, `Profile`, `Decision`)
- Modify: `crates/sv-smart/src/validate.rs` (no group_id validation; profile construction)
- Modify: `crates/sv-smart/src/lib.rs` (re-exports)
- Modify: `crates/sv-control/src/lib.rs` (smart payload parsing/writing)
- Test: `crates/sv-smart/tests/model.rs`, `crates/sv-control/src/lib.rs` tests

**Interfaces:**
- Produces: `Decision::{Direct, Stage3}`; `Smart { version, resolvers, domains }` and `Profile { group, resolvers, domains }` without `group_id`; `Smart::decide(&self, domain) -> Option<Decision>`.

- [ ] **Step 1: Failing tests**

In `crates/sv-smart/tests/model.rs`:

```rust
#[test]
fn tunnel_state_requests_stage_three() {
    let mut d = Domain::new("example.com");
    d.state = State::Tunnel;
    let smart = smart_with(vec![d]);
    assert_eq!(smart.decide("example.com"), Some(Decision::Stage3));
}

#[test]
fn old_group_id_is_ignored_and_dropped_on_write() {
    let text = r#"{"version":2,"profiles":[
        {"group":"A","group_id":"legacy","resolvers":[],
         "domains":[{"domain":"example.com"}]}
    ]}"#;
    let file = SmartFile::from_json(text).unwrap();
    let smart = file.profile_smart("A").unwrap();
    assert_eq!(smart.domains.len(), 1);
    let mut file = file;
    file.upsert(Profile { group: "A".into(), resolvers: vec![], domains: smart.domains });
    assert!(!serde_json::to_string(&file).unwrap().contains("group_id"));
}
```

In `crates/sv-control/src/lib.rs` tests, add a PUT with a stray `group_id` and assert 200 + response/file has no `group_id`.

- [ ] **Step 2: RED**

```bash
cargo test -p sv-smart --test model tunnel_state_requests_stage_three
cargo test -p sv-smart --test model old_group_id_is_ignored_and_dropped_on_write
cargo test -p sv-control group_id
```

- [ ] **Step 3: Implement**

- Remove `group_id` from `Smart` and `Profile`; delete the empty-group rule in `validate`/`prepare_for_write`.
- `Decision` becomes `Direct | Stage3`; `Smart::decide` maps `State::Tunnel` to `Stage3`, other states to `Direct`.
- `profile_smart` deserializes only `{group,resolvers,domains}`; serde ignores unknown `group_id`.
- Control PUT accepts and drops `group_id`; responses omit it.
- Update every test/fixture that builds Smart/Profile with `group_id`.

- [ ] **Step 4: GREEN**

```bash
cargo test -p sv-smart
cargo test -p sv-control
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-smart/src/model.rs crates/sv-smart/src/validate.rs crates/sv-smart/src/lib.rs crates/sv-smart/tests/model.rs crates/sv-control/src/lib.rs
git commit -m "refactor(smart): tunnel asks for stage 3 and owns no node group"
```

---

### Task 2: Stage-3-only evaluation and no-node fallback

**Files:**
- Modify: `crates/sv-rules/src/pipeline.rs` (`eval_decide`)
- Modify: `crates/sv-net/src/smart.rs` (`Target::Stage3`, `Hit` without group_id)
- Modify: `crates/sv-net/src/relay.rs` (smart path + action fallback)
- Test: `crates/sv-rules/src/pipeline.rs`, `crates/sv-net/src/smart.rs`, `crates/sv-net/src/relay.rs`

**Interfaces:**
- Produces: `Pipeline::eval_decide(&self, ctx: &FlowCtx) -> Trace` (no gates, no `miss`); `Target::Stage3`; `fn resolve_action(decision, live_nodes, groups) -> Action` turning a proxy with no usable nodes into `Direct`.

- [ ] **Step 1: Failing tests**

```rust
#[test]
fn a_smart_stage3_hit_skips_gates_and_uses_the_decide_list() {
    let pipeline = pipeline_with_blocking_gate_and_direct_decide();
    let trace = pipeline.eval_decide(&ctx_with_domain("example.com"));
    assert_eq!(trace.decision, Decision::Direct);
    assert!(trace.steps.iter().all(|s| !s.contains("gate")));
}

#[test]
fn a_proxy_with_no_live_nodes_is_direct() {
    assert_eq!(resolve_action(Decision::Tunnel(0), &[], &groups()), Action::Direct);
}
```

- [ ] **Step 2: RED**

```bash
cargo test -p sv-rules a_smart_stage3_hit_skips_gates_and_uses_the_decide_list
cargo test -p sv-net a_proxy_with_no_live_nodes_is_direct
```

- [ ] **Step 3: Implement**

`sv-rules`:

```rust
impl Pipeline {
    pub fn eval_decide(&self, ctx: &FlowCtx) -> Trace {
        let mut steps = vec!["阶段三".to_string()];
        for (conditions, decision, label) in &self.decide.entries {
            if conditions.matches(ctx) {
                steps.push(format!("命中 {label} → {decision:?}"));
                return Trace { steps, decision: decision.clone(), visited: Vec::new(), smart: None };
            }
        }
        steps.push(format!("未命中 → {:?}", self.decide.default));
        Trace { steps, decision: self.decide.default.clone(), visited: Vec::new(), smart: None }
    }
}
```

`sv-net::smart`: `Target::{Direct, Stage3}`; `Hit` drops `group_id`; `hit` returns Stage3 for `Decision::Stage3` and keeps direct/force explanations.

`sv-net::relay`: for a smart hit, call `eval_decide` when target is Stage3; for Direct keep current direct. When mapping a decision to `Action`:

```rust
fn resolve_action(decision: Decision, nodes: &[Node], groups: &[Cfg]) -> Action {
    match decision {
        Decision::Direct => Action::Direct,
        Decision::Block => Action::Reject,
        Decision::Tunnel(index) => {
            let usable = !nodes.is_empty()
                && groups.get(index as usize).is_some_and(|g| {
                    !crate::select::flow_order_from(index as usize, nodes).is_empty()
                });
            if usable { Action::Proxy(index) } else { Action::Direct }
        }
    }
}
```

Use it for both smart and normal paths so stage 3 proxy degrades consistently. Add a trace note when degraded.

- [ ] **Step 4: GREEN**

```bash
cargo test -p sv-rules
cargo test -p sv-net --lib
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-rules/src/pipeline.rs crates/sv-net/src/smart.rs crates/sv-net/src/relay.rs
git commit -m "feat(routing): smart tunnel goes through stage 3; no-node proxy is direct"
```

---

### Task 3: Tunnel state still suppresses hosts

**Files:**
- Test: `crates/sv-net/src/hosts_sync.rs`

- [ ] **Step 1: Failing test**

```rust
#[test]
fn a_tunnel_state_domain_has_no_hosts_record() {
    let mut entry = domain(State::Tunnel, false, Some("203.0.113.9"));
    entry.aliases = vec!["www.example.com".into()];
    let plan = super::plan(Some(&snapshot(vec![entry])), |_| None);
    assert!(plan.requests.is_empty());
}
```

- [ ] **Step 2: Run RED**

```bash
cargo test -p sv-net --lib hosts_sync::tests::a_tunnel_state_domain_has_no_hosts_record
```

- [ ] **Step 3: Verify code**

`hosts_sync::plan` must `continue` for `State::Tunnel` before choose/pin; `chosen_pin` must not produce a pin for Tunnel. Keep behavior; only add the test if the existing code already does this.

- [ ] **Step 4: GREEN**

```bash
cargo test -p sv-net --lib hosts_sync::tests
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/hosts_sync.rs
git commit -m "test(hosts): a tunnel-state domain writes no pin"
```

---

### Task 4: Panel removes the smart node-group selector

**Files:**
- Modify: `ui/public/policy.html`
- Verify: `crates/sv-control/ui-dist/policy.html`

- [ ] **Step 1: Remove UI**

- Delete the smart dialog row `节点组` / `#sm-group` and its fill/read code.
- Remove `group_id` from `smartDraftFrom`, `collectSmartDraft`, and the PUT body.
- Keep `resolvers` and domains unchanged.
- Add a short note in the dialog: `Tunnel-state domains enter stage 3; stage 3 decides direct / node group / block.`
- The smart card must no longer mention a tunnel group.

- [ ] **Step 2: Check**

```bash
node scripts/check-page.mjs ui/public/policy.html
cd ui && node build.mjs && cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html
```

- [ ] **Step 3: Commit**

```bash
git add ui/public/policy.html crates/sv-control/ui-dist/policy.html
git commit -m "feat(ui): remove smart node group; tunnel state is decided by stage 3"
```

---

### Task 5: Docs and Skill

**Files:** `README.md`, `skill/SKILL.md`

- [ ] **Step 1: Update**

- Smart routing: free/force states direct, tunnel state goes to stage 3 only.
- No smart node group; stage 3 decides direct/node/block.
- Stage 3 proxy with no subscription/live nodes degrades to direct.
- Tunnel state writes no hosts pin (stage 3 decides).
- Remove all `smart.group_id` / smart `节点组` documentation; old field ignored.

- [ ] **Step 2: Verify**

```bash
rg -n "smart.*group_id|group_id.*smart|智能路由.*节点组" README.md skill/SKILL.md
rg -n "stage 3|阶段三|tunnel" README.md skill/SKILL.md | head -20
```

- [ ] **Step 3: Commit**

```bash
git add README.md skill/SKILL.md
git commit -m "docs: smart tunnel enters stage 3; no smart node group"
```

---

### Task 6: Integration and live acceptance

- [ ] **Step 1:** `cargo test --workspace`.
- [ ] **Step 2:** quit engine, `cargo build --release -p sv-cli`, start, `/api/state` `tun=true`.
- [ ] **Step 3:** smart row in tunnel state; verify trace shows stage-3 evaluation and no stage 1/2.
- [ ] **Step 4:** stage 3 first entry direct → domain direct; proxy → node; block → rejected.
- [ ] **Step 5:** empty/unavailable node group → direct, smart probing/hosts still work.
- [ ] **Step 6:** tunnel-state domain has no managed hosts record.
- [ ] **Step 7:** `/api/smart` has no `group_id`; old v2 file with group_id loads and writes without it.
