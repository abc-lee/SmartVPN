# 子工程 2：探测语义与 pin 持久化

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.

**Goal:** 探测按用户意图工作（自动/强制/隧道），每轮产出可被规划器与卡片消费的 `LastProbe`，并把选中的地址持久化为 `pin`。

**Architecture:** `sv-smart` 增加 `NotMeasured`、`carry_hysteresis_from` 与 `apply` 的保留规则；`sv-net::probe` 负责范围/投票/`record_last_probe`/pin 更新，`sv-net::smart` 负责 `install_smart` 的抖动保留与"状态变化立即探测"。

**Spec:** §8.2/§9.2（子工程 1 已修正）

## 全局约束

见 `2026-11-23-hosts-0-overview.md`。

---

### Task 1: `NotMeasured`、抖动保留与 `apply` 规则

**Files:** Modify `crates/sv-smart/src/model.rs`；Test `crates/sv-smart/tests/model.rs`

**Interfaces:**
```rust
pub enum Sample { Fast, Slow, Absent, Inconclusive, NotMeasured }
impl Domain { pub fn carry_hysteresis_from(&mut self, old: &Domain); }
```

- [ ] **Step 1: 失败测试**

```rust
#[test]
fn not_measured_never_votes_and_keeps_the_streak() {
    assert_eq!(classify(Sample::NotMeasured, Sample::Fast), None);
    let mut d = Domain::new("a.example.com");
    d.apply(Sample::Fast, Sample::Fast, 0);            // streak = 1
    let before = d.clone();
    d.apply(Sample::NotMeasured, Sample::Fast, 1);
    // 未测的一轮不得把 pending/streak 清零（与 Inconclusive 的"无效票"不同）
    assert_eq!(d.pending_state(), before.pending_state());
    assert_eq!(d.streak(), before.streak());
}
```

- [ ] **Step 2:** FAIL。
- [ ] **Step 3:** 增加变体（serde `not_measured`）；`classify` 遇 `NotMeasured` 返回 `None`；`apply` 在 `None` 且原因是 `NotMeasured` 时**保留** `pending/streak`（`Inconclusive` 仍清空）；`carry_hysteresis_from` 仅在用户字段与 `generation` 完全一致时拷贝。
- [ ] **Step 4:** 测试：classify 真值、apply 保留、carry 正例、用户字段变化重置。
- [ ] **Step 5:** 提交 `feat(smart): not_measured sample, streak preservation, hysteresis carry`

---

### Task 2: 范围/投票/被动/周期调度

**Files:** Modify `crates/sv-net/src/probe.rs`、`crates/sv-net/src/smart.rs`

**Interfaces:**
```rust
pub fn probing_enabled(domain: &Domain) -> bool;                // !(manual && tunnel)
pub struct Scope { pub v4: bool, pub v6: bool, pub votes: bool }
pub fn probe_scope(state: State, manual: bool) -> Scope;
```

- [ ] **Step 1: 失败测试**

```rust
#[test]
fn scope_depends_on_manual() {
    assert_eq!(probe_scope(State::Free, false), Scope { v4: true, v6: true, votes: true });
    assert_eq!(probe_scope(State::Tunnel, false), Scope { v4: true, v6: true, votes: true });
    assert_eq!(probe_scope(State::ForceV4, true), Scope { v4: true, v6: false, votes: false });
    assert_eq!(probe_scope(State::Tunnel, true), Scope { v4: false, v6: false, votes: false });
}
```

- [ ] **Step 2:** FAIL。
- [ ] **Step 3: 三处接线（缺一不可）**

1. **周期调度循环**：`for entry in &snapshot.domains` 前加 `if !probing_enabled(entry) { continue; }`；
2. **被动触发**：`smart::record` 的返回条件由 `slow && !manual` 改为 `slow && probing_enabled(entry)`；`probe.rs` 的被动循环同一谓词；
3. **`evaluate` 使用 `probe_scope`**：范围外的族直接记 `ProbeFamily { sample: NotMeasured, addr: None, ms: None }`，不拨号；`votes=false` 时不调用 `apply`（只更新 `last`/pin）。

- [ ] **Step 4: 更新两个现有测试（必须点名）**

- `crates/sv-net/src/smart.rs` 中 `a_manual_domain_records_samples_but_never_asks_for_a_probe`：手动**强制族**现在会请求探测；改为分别断言 manual force 会、manual tunnel 不会。
- `crates/sv-net/src/probe.rs` 中 `the_pin_records_the_exit_each_state_would_use`：`Free` 由 `None` 改为 `Some`（见 Task 3）。

- [ ] **Step 5:** 测试：手动隧道不产生 `probe_family` 调用（注入计数器断言为 0）；手动 `force_v4` 收到 `request_now`；自动 `force_v4` 双栈投票。
- [ ] **Step 6:** 提交 `feat(smart): probe scope by intent; scheduler and passive triggers honour it`

---

### Task 3: `LastProbe`、pin 选择与持久化

**Files:** Modify `crates/sv-net/src/probe.rs`、`crates/sv-net/src/smart.rs`；Test 同文件

**Interfaces:**
```rust
pub struct ProbeFamily { pub sample: Sample, pub addr: Option<String>, pub ms: Option<u64> }
pub struct LastProbe { pub at_ms: u64, pub v4: ProbeFamily, pub v6: ProbeFamily }
pub fn record_last_probe(domain: &str, probe: LastProbe);     // 每轮都调用，成功/失败/不可信都写
pub fn last_probe(domain: &str) -> Option<LastProbe>;
pub(crate) fn chosen_pin(state: State, v4: &ProbeFamily, v6: &ProbeFamily, source: &str, now_ms: u64) -> Option<Pin>;
```

- [ ] **Step 1: 失败测试**

```rust
#[test]
fn free_pin_prefers_fast_over_a_quick_slow() {
    let v4 = ProbeFamily { sample: Sample::Slow, addr: Some("203.0.113.9".into()), ms: Some(400) };
    let v6 = ProbeFamily { sample: Sample::Fast, addr: Some("2001:db8::9".into()), ms: Some(500) };
    let pin = chosen_pin(State::Free, &v4, &v6, "probe", 1).unwrap();
    assert_eq!(pin.family, Family::V6);
    assert_eq!(pin.ips, vec!["2001:db8::9".to_string()]);
}

#[test]
fn a_failed_round_overwrites_the_previous_last_probe() {
    record_last_probe("a.example.com", last(Sample::Fast, Some("203.0.113.9"), 10));
    record_last_probe("a.example.com", last(Sample::Absent, None, 0));
    assert!(last_probe("a.example.com").unwrap().v4.addr.is_none());
}
```

- [ ] **Step 2:** FAIL。
- [ ] **Step 3: 实现**

- `Chosen` 增加 `sample: Sample, ms: Option<u64>`（或 `chosen_pin` 直接收 `ProbeFamily`）；`free` 取 fast 且 ms 小者（无 fast 用 slow）；强制族取该族；`tunnel` 返回 `None`。
- `evaluate` 每轮顺序：`update_live` → **`record_last_probe`（无条件）** → 若 pin/状态变化则 `persist_transition` →（子工程 3 在此接 `sync_now`）。
- `pin` 每次变化都持久化；失败轮保留旧 `pin`，但当前轮 fresh failure 不覆盖（`plan` 会因本轮无地址而 skip）。
- `smart.rs::install_smart`：按名字配对旧/新条目，用户字段与 `generation` 相同则 `carry_hysteresis_from`；`state` 或 `manual` 变化时把 `next_check_ms=0` 并 `probe::request_now(domain)`。
- 保留 `resolve::invalidate` 供子工程 3 的两次失败重解析使用。

- [ ] **Step 4: 测试**

fast/slow、tunnel 清空、失败轮 `last_probe` 被覆盖、pin 变化后 `install_smart` 保留 `pending/streak`（正例）与用户字段变化重置（对照）、状态变化立即请求探测。

- [ ] **Step 5:** 提交 `feat(smart): record last probe, persist pins, keep hysteresis`

## 验收

- `cargo test -p sv-net -p sv-smart` 全绿；
- 本子工程不调用 `hosts_file`/`hosts_sync`（`grep -n "hosts_" crates/sv-net/src/probe.rs` 无输出）；
- `record_last_probe` 在 `evaluate` 中被调用且无条件执行。
