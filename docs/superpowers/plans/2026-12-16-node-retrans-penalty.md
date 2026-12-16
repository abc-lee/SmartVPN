# 节点重传惩罚、页面顺序选节点、10 分钟定时探测 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 节点出问题时只写 4 秒延时惩罚并按页面排序选下一个；节点侧只保留每 10 分钟一次全量探测（含 Parked/Penalized）；删除所有失败触发探测路径。

**Architecture:** 健康表 `Health` 增加持久惩罚字段 `penalty_ms`，`apply_penalty` 带 endpoint token 校验；`select.rs` 新增 `NodeState::Penalized` 档并把 `selected` 改为排序第一个非 Parked 行；`watchdog.rs` 给 `ResetIntent::Node` 带 `NodeTrigger` 且每 breach episode 只发一次；`main.rs` Node 分支只写惩罚/按 `NoResponse` 直接关流、释放 latch，并新增 10 分钟定时探测轮，删除 trouble watcher/cooldown 及 `note_flow_latency`/`bump_trouble_for` 链；页面给 `penalized` 加标签并重新 build `ui-dist`。

**Tech Stack:** Rust workspace (`crates/sv-net`, `crates/sv-cli`, `crates/sv-smart`), tokio, `node ui/build.mjs` + `node scripts/check-page.mjs`.

**Spec:** `docs/superpowers/specs/2026-12-16-node-retrans-penalty-design.md`（与计划同目录；executor 两个都要读）

## Global Constraints

- 节点侧**自动**探测只有 10 分钟定时轮（`NODE_PROBE_INTERVAL_S = 600`，`force=true` 显式全量节点名，包含 Parked/Penalized）。
- **不允许**任何失败/重传触发探测：重传只写 4 秒惩罚，`NoResponse` 写惩罚 + 直接关流。
- 惩罚值固定 `PENALTY_MS: u32 = 4000`，**不设过期**，只在探测结果应用路径清除。
- `Penalized` 排在 `Dead` 之后、`Parked` 之前；`usable` 仍只对 `Alive` 为真；`selected` = 排序第一个非 Parked。
- `Health::succeed` / `note_ok`（真实流量成功）不清惩罚、不清 `parked_at`。
- 不加用户没说的节流/时间门/新探测触发；不动监测域名（smart）重传规则。
- 不 `cargo fmt --all`；每步只跑相关测试，最后跑全量。
- 不填真实订阅/地址/密码；测试用 `example.com` / `*.test.invalid` / `FAKE-*`。
- `skill/SKILL.md` 是 `include_str!` 嵌入；改它后要重新 build 才生效。

---

### Task 1: 健康表惩罚字段与探测结果清惩罚

**Files:**
- Modify: `crates/sv-net/src/health.rs`
- Test: `crates/sv-net/src/health.rs`（`mod tests`）

**Interfaces:**
- Produces: `Health.penalty_ms: Option<u32>`、`pub const PENALTY_MS: u32 = 4000`、`pub fn apply_penalty(node: &str, token: u64, ms: u32)`。
- 现有 `apply_probe_round(&[(String, u64, Option<f64>)])` 成功清 `penalty_ms`+`parked_at`，失败清 `penalty_ms` 并经 `probe_failed()` 写 `parked_at`。

- [ ] **Step 1: 写失败测试（加到 `crates/sv-net/src/health.rs` 的 `mod tests`）**

```rust
#[test]
fn penalty_persists_through_traffic_success_and_clears_only_on_probe_result() {
    crate::health::reset("h-pen");
    crate::health::apply_penalty("h-pen", 0, crate::health::PENALTY_MS);
    assert_eq!(crate::health::get("h-pen").unwrap().penalty_ms, Some(4000));

    // A real dial success must not wash the penalty away.
    crate::health::note_ok("h-pen", 0, 50.0);
    assert_eq!(crate::health::get("h-pen").unwrap().penalty_ms, Some(4000));

    // A probe result (success) clears it.
    crate::health::apply_probe_round(&[("h-pen".to_string(), 0, Some(80.0))]);
    let h = crate::health::get("h-pen").unwrap();
    assert_eq!(h.penalty_ms, None);
    assert_eq!(h.parked_at, None);

    // A probe failure clears penalty and parks.
    crate::health::apply_penalty("h-pen", 0, crate::health::PENALTY_MS);
    crate::health::apply_probe_round(&[("h-pen".to_string(), 0, None)]);
    let h = crate::health::get("h-pen").unwrap();
    assert_eq!(h.penalty_ms, None);
    assert!(h.parked_at.is_some(), "probe failure puts the node in the pool");
}

#[test]
fn apply_penalty_drops_stale_endpoint_token() {
    crate::health::reset("h-pen-tok");
    crate::health::note_ok("h-pen-tok", 5, 60.0);
    crate::health::apply_penalty("h-pen-tok", 6, 4000);
    assert_eq!(
        crate::health::get("h-pen-tok").unwrap().penalty_ms,
        None,
        "old endpoint cannot penalise the new endpoint"
    );
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-net --lib -- health::tests::penalty_persists_through_traffic_success_and_clears_only_on_probe_result health::tests::apply_penalty_drops_stale_endpoint_token`
Expected: 编译失败（`PENALTY_MS`/`apply_penalty`/`penalty_ms` 不存在）。

- [ ] **Step 3: 实现**

在 `Health` 结构体加字段：

```rust
    /// 4 s artificial latency penalty written by a node breach; stays until
    /// the next probe result (success or failure) clears it.
    pub penalty_ms: Option<u32>,
```

在常量区加：

```rust
/// Artificial latency a penalised node carries in the ranking.
pub const PENALTY_MS: u32 = 4000;
```

在 `apply_probe_round` 之前加：

```rust
/// Write the 4 s ranking penalty, tagged with the endpoint it was observed on.
pub fn apply_penalty(node: &str, token: u64, ms: u32) {
    let mut applied = false;
    if let Ok(mut m) = table().write() {
        let e = m.entry(node.to_string()).or_default();
        if e.endpoint != 0 && e.endpoint != token {
            return;
        }
        e.endpoint = token;
        e.penalty_ms = Some(ms);
        applied = true;
    }
    if applied {
        bump_rev();
    }
}
```

把 `apply_probe_round` 的 `match best` 改为：

```rust
            match best {
                Some(ms) => {
                    e.succeed(*ms);
                    e.penalty_ms = None;
                    e.parked_at = None;
                }
                None => {
                    e.probe_failed();
                    e.penalty_ms = None;
                }
            }
```

`Health::succeed` 保持现状（不清 `parked_at`，也不加清 `penalty_ms` 的代码）。`reset()` 用 `*e = Health { endpoint, ..Default::default() }`，默认 `penalty_ms: None`，已覆盖。

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p sv-net --lib -- health::tests`
Expected: PASS（health 全部测试）。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-net/src/health.rs
git commit -m "feat(sv-net): persistent node penalty field with probe-result clearing"
```

---

### Task 2: 选择器 Penalized 档与“选页面第一个非 Parked”

**Files:**
- Modify: `crates/sv-net/src/select.rs`
- Test: `crates/sv-net/src/select.rs`（`mod tests`）

**Interfaces:**
- Consumes: `Health.penalty_ms: Option<u32>`（Task 1）。
- Produces: `NodeState::Penalized`、`state_of`/`evidence_state` 识别惩罚、`Ranking.selected` = 第一个非 Parked、`next_to_try = None`。

- [ ] **Step 1: 写失败测试（加到 `crates/sv-net/src/select.rs` 的 `mod tests`）**

```rust
#[test]
fn selected_is_first_non_parked_even_when_slow_or_dead_or_unverified() {
    let nodes = vec![node("p-slow", 0), node("p-dead", 1), node("p-ok", 2)];
    let mut c = cfg(&["cost"], None);
    c.max_ms = 500;
    let h = map([
        ("p-slow", Health { ewma_ms: Some(900.0), probe_ok: Some(true), ..Default::default() }),
        ("p-dead", Health { fails: 1, ..Default::default() }),
    ]);
    let r = rank(&c, &nodes, &h);
    let first = r.rows[0].name.clone();
    assert_ne!(first, "p-ok", "Alive remains ahead of Slow/Dead by class");
    assert_eq!(r.selected.as_deref(), Some(first.as_str()), "first ranked row is selected regardless of colour");
    assert_eq!(r.next_to_try, None);
}

#[test]
fn penalized_sits_after_normal_rows_before_parked() {
    let nodes = vec![node("pen-a", 0), node("pen-b", 1), node("pen-p", 2)];
    let c = cfg(&["cost"], None);
    let h = map([
        ("pen-a", Health { ewma_ms: Some(50.0), penalty_ms: Some(4000), probe_ok: Some(true), ..Default::default() }),
        ("pen-b", Health { ewma_ms: Some(80.0), probe_ok: Some(true), ..Default::default() }),
        ("pen-p", Health { parked_at: Some(std::time::Instant::now()), ..Default::default() }),
    ]);
    let r = rank(&c, &nodes, &h);
    let names: Vec<&str> = r.rows.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, ["pen-b", "pen-a", "pen-p"]);
    assert_eq!(r.rows[1].state, NodeState::Penalized);
    assert!(!r.rows[1].usable, "penalised is not green");
    assert_eq!(r.selected.as_deref(), Some("pen-b"));
}
```

再把 `all_unverified_has_no_selected` 改成新语义（保留函数名或改名 `all_unverified_selects_first_row`）：

```rust
    assert_eq!(r.selected.as_deref(), Some("c-0x"));
    assert_eq!(r.next_to_try, None);
```

`above_threshold_is_not_selectable` 的 `cost` 断言改：`0x-600` 是 Slow 但排在 `1x-80` 后；增加只用 Slow 节点的用例：

```rust
    let solo = vec![node("solo-600", 0)];
    let only_slow = map([("solo-600", Health::ok(600.0))]);
    let r = rank(&c, &solo, &only_slow);
    assert_eq!(r.selected.as_deref(), Some("solo-600"));
    assert_eq!(r.next_to_try, None);
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-net --lib -- select::tests::penalized_sits_after_normal_rows_before_parked select::tests::selected_is_first_non_parked_even_when_slow_or_dead_or_unverified`
Expected: 编译失败（`Penalized` 不存在）。

- [ ] **Step 3: 实现**

`NodeState` 加 `Penalized`（放在 `Dead` 后 `Parked` 前）：

```rust
pub enum NodeState {
    Unverified,
    Alive,
    Slow,
    Dead,
    Penalized,
    Parked,
}
```

`as_str` 加 `NodeState::Penalized => "penalized"`；`class` 加 `NodeState::Penalized => 4, NodeState::Parked => 5`。`usable()` 保持 `matches!(self, NodeState::Alive)`。

`reason_of` 加：

```rust
        NodeState::Penalized => Some("惩罚：延时 4 秒"),
```

`state_of` 与 `evidence_state` 在 `parked_at` 之后、`probe_ok==false || fails>0` 之前加：

```rust
    if h.penalty_ms.is_some() {
        return NodeState::Penalized;
    }
```

`rank()` 里构造 `RankRow` 时 `latency_ms` 用显示值：

```rust
                latency_ms: h.and_then(|h| match h.penalty_ms {
                    Some(pen) => Some(pen as f64),
                    None => h.ewma_ms,
                }),
```

比较器里的 `let inside = if a.usable { ... }` 改为：

```rust
        let inside = if matches!(a.state, NodeState::Alive | NodeState::Penalized) {
            match mode {
                Mode::Cost => a
                    .multiplier
                    .cmp(&b.multiplier)
                    .then_with(|| latency_key(a).cmp(&latency_key(b))),
                Mode::Latency => latency_key(a)
                    .cmp(&latency_key(b))
                    .then_with(|| a.multiplier.cmp(&b.multiplier)),
                Mode::Config => a.config_index.cmp(&b.config_index),
            }
        } else {
            std::cmp::Ordering::Equal
        };
```

`selected`/`next_to_try` 改为：

```rust
    let selected = rows
        .iter()
        .find(|r| r.state != NodeState::Parked)
        .map(|r| r.name.clone());
    let next_to_try = None;
```

删除 `debug_assert!(selected.is_none() || rows.first().map(|r| r.usable).unwrap_or(false));`。更新模块顶部不变量注释 `select.rs:9-13`（改为：`selected` 是排序中第一个非 Parked 行；`Parked` 永不被选）、`usable` 注释（只表示 Alive/绿色）、`flow_order` 注释（含 Penalized，仅跳过 Parked）。

- [ ] **Step 4: 跑相关测试并修旧断言**

Run: `cargo test -p sv-net --lib -- select::tests`
Expected: 新增测试 PASS；按失败信息把旧测试（`select.rs:888,900,966,1032,1252,1297` 等）改为新语义：`selected` 可为 Slow/Dead/Unverified、`next_to_try` 恒 None、`parked` 仍不选。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-net/src/select.rs
git commit -m "feat(sv-net): select first non-parked row and add Penalized rank tier"
```

---

### Task 3: watchdog 给 Node intent 带触发类型并每 breach 只发一次

**Files:**
- Modify: `crates/sv-net/src/watchdog.rs`
- Test: `crates/sv-net/src/watchdog.rs`（`mod tests`）

**Interfaces:**
- Produces: `pub enum NodeTrigger { Retrans, NoResponse, Other }`；`ResetIntent::Node(ResetScope, NodeTrigger, ProbeIdentity)`；`NodeTrigger` 由 `Trigger` 映射（`RetransStall|RetransDetected|RetransAfterSwitch` → `Retrans`，`NoResponse` → `NoResponse`，其余 → `Other`）。
- Produces: `FlowControl` 每个 breach episode 只发一次 Node intent。

- [ ] **Step 1: 写失败测试**

在 watchdog 测试里找到构造 node meta 的辅助（现有 `node_meta`/`smart_node_meta`），加：

```rust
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
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-net --lib -- watchdog::tests::node_intent_carries_the_trigger_that_produced_it`
Expected: 编译失败（`NodeTrigger` 不存在，元组元数不对）。

- [ ] **Step 3: 实现**

加枚举与映射：

```rust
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
```

`ResetIntent::Node` 改为 `Node(ResetScope, NodeTrigger, ProbeIdentity)`；`reset_intent` 的 node 返回改为：

```rust
        return ResetIntent::Node(
            ResetScope::Node {
                node: meta.node.clone().unwrap_or_default(),
                endpoint_fp: meta.endpoint_fp,
                peer: meta.peer.unwrap_or(meta.target),
                domain: meta.domain.clone(),
                state: meta.state,
            },
            node_trigger(trigger),
            identity,
        );
```

每 breach episode 只发一次：`FlowControl` 加字段 `node_intent_emitted: AtomicBool`（`new` 里 `AtomicBool::new(false)`），方法：

```rust
    /// `via == "node"` flows emit one Node intent per breach episode.
    pub fn take_node_intent_slot(&self) -> bool {
        !self.node_intent_emitted.swap(true, Ordering::Relaxed)
    }
    pub fn reset_node_intent_slot(&self) {
        self.node_intent_emitted.store(false, Ordering::Relaxed);
    }
```

在 `observe` 里，**先判 slot 再 arm_probe**（绝不能先 arm 后丢 intent，否则 latch 停在 `ProbePending` 无处理、90 s 后被 sweep）：

```rust
let node_allowed = control.meta.via != "node" || control.take_node_intent_slot();
if node_allowed && control.arm_probe(now) {
    // ... existing arm_probe body unchanged ...
}
```

若 `node_allowed == false`：既不 `arm_probe` 也不发 intent，flow 保持原 latch（不进入 `ProbePending`），等 breach 清掉后的 `else` 分支复位 slot。在 `else` 分支（tick 不 blame 任何东西）里，`control.clear_current();` 后加 `control.reset_node_intent_slot();`。

更新全部 `ResetIntent::Node` 模式匹配/构造（`watchdog.rs:2801,2814,2839,2847,2859,3397,5019` 与 `main.rs:4563,4618,9774`）增加第三个字段。

- [ ] **Step 4: 跑测试**

Run: `cargo test -p sv-net --lib -- watchdog::tests`
Expected: 新测试 PASS；旧 node intent 测试按新元组改后 PASS。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-net/src/watchdog.rs
git commit -m "feat(sv-net): carry NodeTrigger on node intents and emit once per breach"
```

---

### Task 4: Node 分支只写惩罚 / NoResponse 直接关流，删除 node pass 探针

**Files:**
- Modify: `crates/sv-cli/src/main.rs`
- Test: `crates/sv-cli/src/main.rs`（`mod tests`，现有 `a_node_flow_with_no_group_latches_itself_instead_of_resting` 约 9597 行）

**Interfaces:**
- Consumes: `ResetIntent::Node(scope, NodeTrigger, identity)`（Task 3）、`health::apply_penalty`（Task 1）。
- Produces: `handle_node_intent(scope: &ResetScope, trigger: NodeTrigger) -> usize`（在 `run_reset_pass` 调用）。

- [ ] **Step 1: 写失败测试**

在 main.rs 测试里加（可仿现有 node 测试构造 `ResetScope::Node`）：

```rust
#[tokio::test]
async fn node_retrans_intent_penalises_without_probing_or_closing() {
    sv_net::health::reset("np-retrans");
    let scope = sv_net::watchdog::ResetScope::Node {
        node: "np-retrans".into(),
        endpoint_fp: 0,
        peer: "203.0.113.1:443".parse().unwrap(),
        domain: None,
        state: None,
    };
    handle_node_intent(&scope, sv_net::watchdog::NodeTrigger::Retrans);
    let h = sv_net::health::get("np-retrans").expect("penalty written");
    assert_eq!(h.penalty_ms, Some(4000));
    assert!(h.parked_at.is_none());
}

#[tokio::test]
async fn node_no_response_penalises_and_closes_without_probe() {
    sv_net::health::reset("np-noresp");
    let scope = sv_net::watchdog::ResetScope::Node {
        node: "np-noresp".into(),
        endpoint_fp: 0,
        peer: "203.0.113.2:443".parse().unwrap(),
        domain: None,
        state: None,
    };
    handle_node_intent(&scope, sv_net::watchdog::NodeTrigger::NoResponse);
    assert_eq!(sv_net::health::get("np-noresp").unwrap().penalty_ms, Some(4000));
}
```

（若 `FlowState` 名称在 `ResetScope::Node` 中不同，按现有测试的构造照抄该字段类型。）

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-cli --bin smartvpn -- node_retrans_intent_penalises_without_probing_or_closing`
Expected: 编译失败（`handle_node_intent` 不存在）。

- [ ] **Step 3: 实现**

在 `main.rs` 加（`#[cfg(any(windows, target_os = "macos"))]` 与现有 pass 一致）：

```rust
#[cfg(any(windows, target_os = "macos"))]
fn handle_node_intent(
    scope: &sv_net::watchdog::ResetScope,
    trigger: sv_net::watchdog::NodeTrigger,
) -> usize {
    let sv_net::watchdog::ResetScope::Node { ref node, endpoint_fp, .. } = *scope else {
        return 0;
    };
    sv_net::health::apply_penalty(node, endpoint_fp, sv_net::health::PENALTY_MS);
    let closed = if trigger == sv_net::watchdog::NodeTrigger::NoResponse {
        sv_net::watchdog::cancel_unhealthy_scope(scope, sv_net::watchdog::RESET_CAP)
    } else {
        0
    };
    // Release the waiting flows so the 90 s residency sweep cannot cancel them.
    sv_net::watchdog::note_scope_outcome(scope, sv_net::watchdog::FlowLatch::Normal, Instant::now());
    tracing::info!(
        "watchdog: node {node} {trigger:?}: penalised {} ms; closed {closed} flow(s); no probe",
        sv_net::health::PENALTY_MS
    );
    closed
}
```

`run_reset_pass` 的 `ResetIntent::Node(scope, trigger, identity)` 分支改为（去掉 `abandon_if_identity_moved` 对纯惩罚不需要？保留 identity 校验以避免旧请求误写——保留调用即可，但函数结束后仍需保证释放；为简单起见不提前 return：先校验，若 abandon 也由 abandon_if_identity_moved 处理，保持现有语义）：

```rust
        sv_net::watchdog::ResetIntent::Node(scope, trigger, identity) => {
            if abandon_if_identity_moved(&identity) {
                return;
            }
            handle_node_intent(&scope, trigger);
        }
```

`intent_label` 改为 `ResetIntent::Node(scope, _, _) => ("node", scope)`。

`run_no_response_pass` 的 `ResetScope::Node { .. }` 分支改为直接调用 `handle_node_intent(scope, NodeTrigger::NoResponse)`，不要再调 `run_node_pass`。

**删除**：
- `node_reset_pass` 函数、`run_node_pass` 函数、`NodePass` 枚举、`log_node_pass` 函数及它们的 `#[cfg]` 块；
- `run_no_response_pass` 里对 `run_node_pass` 的引用；
- 测试 `a_node_flow_with_no_group_latches_itself_instead_of_resting`（删除或改写为断言 node intent 不触发 probe 的测试）。

- [ ] **Step 4: 跑测试**

Run: `cargo test -p sv-cli --bin smartvpn`
Expected: 新测试 PASS；删除/改写的旧测试后编译通过。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-cli/src/main.rs
git commit -m "feat(sv-cli): node breach only penalises; NoResponse closes directly; drop node probe pass"
```

---

### Task 5: 10 分钟节点定时探测并删除失败触探链

**Files:**
- Modify: `crates/sv-cli/src/main.rs`（`main.rs:5403-5480` 的 trouble watcher 与 cooldown 块，新增定时轮）
- Modify: `crates/sv-net/src/health.rs`（删除 `TROUBLE`/`TROUBLE_NODE`/`SLOW_STREAK`、`bump_trouble`/`bump_trouble_for`/`trouble_node`/`trouble_count`/`note_flow_latency` 及对应测试）
- Modify: `crates/sv-net/src/relay.rs`（删 `note_flow_latency`/`bump_trouble_for` 调用）
- Modify: `crates/sv-net/src/relay_mac.rs`（同上）
- Test: `crates/sv-cli/src/main.rs`

**Interfaces:**
- Consumes: `probe_filtered(names, only, force)`（现有）、`record_probe`、`probe_all_req` 机制。
- Produces: `const NODE_PROBE_INTERVAL_S: u64 = 600;`（可被 `SMARTVPN_NODE_PROBE_SECS` 覆盖，测试用）。

- [ ] **Step 1: 写失败测试**

在 main.rs 测试加一个纯函数测试（把间隔解析与调用参数抽成 helper）：

```rust
#[test]
fn node_timer_defaults_to_ten_minutes() {
    std::env::remove_var("SMARTVPN_NODE_PROBE_SECS");
    assert_eq!(node_probe_interval(), Duration::from_secs(600));
    std::env::set_var("SMARTVPN_NODE_PROBE_SECS", "1");
    assert_eq!(node_probe_interval(), Duration::from_secs(1));
    std::env::remove_var("SMARTVPN_NODE_PROBE_SECS");
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-cli --bin smartvpn -- node_timer_defaults_to_ten_minutes`
Expected: 编译失败（`node_probe_interval` 不存在）。

- [ ] **Step 3: 实现**

在 main.rs 加 helper 与常量：

```rust
const NODE_PROBE_INTERVAL_S: u64 = 600;

fn node_probe_interval() -> Duration {
    Duration::from_secs(
        std::env::var("SMARTVPN_NODE_PROBE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(NODE_PROBE_INTERVAL_S),
    )
}
```

**删除** 整个 trouble watcher 块（`main.rs:5398-5434` 的 `// Passive evidence -> active probe...` `tokio::spawn`）和整个 cooldown 块（`main.rs:5435-5481` 的 `// Cooldown retry...` `tokio::spawn`）。用新的定时轮替换（放在原位置附近）：

```rust
    // The only automatic node probe: every 10 minutes, every node, including
    // parked/penalised, force=true so probe_targets cannot skip Parked.
    {
        let engine = engine.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(node_probe_interval()).await;
                let names: Vec<String> = sv_net::live_nodes()
                    .into_iter()
                    .map(|n| n.name)
                    .collect();
                if names.is_empty() {
                    continue;
                }
                let dash = engine.clone();
                let response = tokio::task::spawn_blocking(move || {
                    dash.probe_filtered(&names, &[], true)
                })
                .await
                .unwrap_or(serde_json::Value::Null);
                record_probe(&engine, &response, "节点定时");
                tracing::info!("probe: 10-minute node timer round");
            }
        });
    }
```

删除 `health.rs` 中的 `TROUBLE`/`TROUBLE_NODE`/`SLOW_STREAK` 静态、`bump_trouble_for`、`trouble_node`、`bump_trouble`、`trouble_count`、`note_flow_latency`、`streaks()`、`clear_streak`、`parked_due`、`unpark`（cooldown 删除后无调用点）及其调用点（`note_fail`/`note_probe_failed`/`park`/`reset` 里的 `clear_streak` 调用一并删除）；删除相关测试（`health.rs:442,453,548,552-557` 等）。删除 `relay.rs:2669-2676,2805,2855` 与 `relay_mac.rs:3924,3942,4111` 的调用。

保留启动/刷新全量轮（`probe_all_req`，`main.rs:5515-5535`）和普通启动轮（`5550-5560`）不动；保留 `POST /api/probe` 不动。

- [ ] **Step 4: 跑测试**

Run: `cargo test -p sv-cli --bin smartvpn`，再 `cargo test -p sv-net --lib -- --test-threads=1`
Expected: PASS（删掉的测试同步删/改）。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-cli/src/main.rs crates/sv-net/src/health.rs crates/sv-net/src/relay.rs crates/sv-net/src/relay_mac.rs
git commit -m "feat(sv-cli): 10-minute node probe timer; remove failure-triggered probes"
```

---

### Task 6: 页面支持 penalized 与文案对齐

**Files:**
- Modify: `ui/public/policy.html`
- Build artifact: `crates/sv-control/ui-dist/policy.html`（构建生成，不手改）

- [ ] **Step 1: 改源文件**

`stateTag(r)`（约 1871 行）加：

```js
  if(r.state==="penalized")return " · 惩罚";
```

`outletStateText(sg)`（约 1856 行）去掉 `next_to_try` 分支，改为：

```js
function outletStateText(sg){
  if(!sg)return "等待引擎快照…";
  if(sg.selected)return "生效（新连接） "+shortName(sg.selected);
  return "无可用节点";
}
```

`renderOutlet` 里 `probenote` 文案（约 1919 行）中 `sg.next_to_try` 相关分支保留不会命中即可，或改为 `sg&&!sg.selected&&sg.basis==="none"?"探测中 · 首轮完成前不选定节点":probeNote()`（删除 `next_to_try` 引用）。

- [ ] **Step 2: 构建并检查页面**

Run: `cd ui && node build.mjs && cd .. && node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html`
Expected: 构建成功、check-page 通过。

- [ ] **Step 3: 打开实际页面验证**

Run: 启动/打开 `http://127.0.0.1:17890/policy.html`（引擎运行时），确认节点行能显示 `· 惩罚` 标签、无 `next_to_try` 残留文案。
Expected: 页面正常渲染，无 JS 报错。

- [ ] **Step 4: 提交**

```bash
git add ui/public/policy.html crates/sv-control/ui-dist/policy.html
git commit -m "feat(ui): render penalized node state and drop next_to_try wording"
```

---

### Task 7: 文档与 Skill 同步

**Files:**
- Modify: `skill/SKILL.md`
- Modify: `README.md`（节点段落相关，如已有描述）

- [ ] **Step 1: 更新 `skill/SKILL.md`**

改节点探测/惩罚描述：
- 删除“cooldown 循环 / trouble watcher / 失败触发探测 / node pass 候选验证”相关描述；
- 改为：“节点侧自动探测只有每 10 分钟一次全量轮（含 Parked/Penalized）；重传（`RetransStall`）或 `NoResponse` 只写 4 秒延时惩罚并排最后；`NoResponse` 60 秒直接关闭受影响流；`selected` = 排序第一个非 Parked 行；不可用池 `Parked` 由下一轮 10 分钟探测成功清出。”
- `metadata.version` 升一位（0.6.27 → 0.6.28）。

- [ ] **Step 2: 更新 README 中节点/冷却描述（如有旧说法）**

搜索 `README.md` 里“节点探测 / 冷却 / 10 分钟”等句子，按新规则改写；不改用户已定首句与平台说明。

- [ ] **Step 3: 提交**

```bash
git add skill/SKILL.md README.md
git commit -m "docs: describe 10-minute node probe and 4s penalty behavior"
```

---

### Task 8: 全量验证

- [ ] **Step 1: 跑格式化检查（不自动改）**

Run: `cargo check --workspace`
Expected: 无错误。

- [ ] **Step 2: 跑全量测试**

Run:
```bash
cargo test -p sv-net --lib -- --test-threads=1
cargo test -p sv-net --tests
cargo test -p sv-cli --bin smartvpn
cargo test --workspace
```
Expected: 全部通过。

- [ ] **Step 3: 构建 release（仅在用户要求部署时）**

Run: `cargo build --release -p sv-cli`
Expected: 成功。

- [ ] **Step 4: 最终存在性断言**

Run:
```bash
rg -n "trouble_node|trouble_count|bump_trouble_for|note_flow_latency|run_node_pass|node_reset_pass|node_candidates|cooldown:" crates
```
Expected: 节点侧无匹配（仅 `probe.rs` 里 `node_candidates` 若已随 node pass 删除则也无；若保留函数须确认无调用点）。
