# 智能路由直连失败直接切隧道（方案 B）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** 直连全挂（含 DNS 解析失败）且用户勾了隧道时，智能行直接切 `Tunnel`，不要求隧道腿先验证；等待流也按 Tunnel 处理。

**Architecture:** `sv-smart::classify` 去掉 tunnel sample 门控；`sv-net` 解析失败在勾隧道时映射为 `Failed`；`round_publication` 对 `row.state==Tunnel` 有收据即发布 `Outcome::Tunnel`；`main.rs` `tunnel_ok` 对直连源 flow 返回 true。

**Tech Stack:** Rust workspace (`sv-smart`, `sv-net`, `sv-cli`).

**Spec:** `docs/superpowers/specs/2026-12-16-smart-tunnel-direct-failure-fallback.md`

## Global Constraints

- 只改方案 B：直连失败（Failed/Absent/勾隧道时的解析失败）+ `tunnel:true` → `State::Tunnel`；未勾隧道保持原行为。
- 其他 `Inconclusive`（前置条件/无效目标/未勾隧道的解析失败）不变成 `Failed`。
- 不改隔离/pin/hosts/节点选择/节点惩罚。
- 不 `cargo fmt --all`；测试用 `example.com` / `*.test.invalid`。
- 不改用户已定的首句/README 定位。

---

### Task 1: `sv-smart` classify 直连失败直接 Tunnel

**Files:**
- Modify: `crates/sv-smart/src/model.rs`
- Test: `crates/sv-smart/src/model.rs`（`mod tests`）

**Interfaces:**
- Produces: `classify(exits, v4, v6, tunnel)` 在 `direct_failure_vote` 为真且 `exits.tunnel` 时返回 `Some(State::Tunnel)`，不看 `TunnelSample`。

- [ ] **Step 1: 写失败测试**

在 `crates/sv-smart/src/model.rs` 的测试模块加：

```rust
#[test]
fn direct_failure_with_tunnel_exit_switches_to_tunnel_without_validated_leg() {
    let exits = Exits::new(vec![Family::V4], true);
    for leg in [
        TunnelSample::NotMeasured,
        TunnelSample::Failed,
        TunnelSample::Inconclusive,
        TunnelSample::Validated,
    ] {
        assert_eq!(
            classify(&exits, Sample::Failed, Sample::NotMeasured, leg),
            Some(State::Tunnel),
            "direct failure + tunnel exit must switch regardless of tunnel leg: {leg:?}"
        );
    }
    let no_tunnel = Exits::new(vec![Family::V4], false);
    assert_eq!(
        classify(&no_tunnel, Sample::Failed, Sample::NotMeasured, TunnelSample::NotMeasured),
        Some(State::Free)
    );
    // Inconclusive from a non-resolution source still casts no vote.
    assert_eq!(
        classify(&exits, Sample::Inconclusive, Sample::NotMeasured, TunnelSample::Validated),
        None
    );
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-smart --lib -- direct_failure_with_tunnel_exit_switches_to_tunnel_without_validated_leg`
Expected: FAIL（当前返回 None）。

- [ ] **Step 3: 实现**

把 `crates/sv-smart/src/model.rs` `classify` 里的：

```rust
    if direct_failure_vote(exits, v4, v6) {
        if !exits.tunnel {
            return Some(State::Free);
        }
        return match tunnel {
            TunnelSample::Validated => Some(State::Tunnel),
            TunnelSample::NotMeasured | TunnelSample::Failed | TunnelSample::Inconclusive => None,
        };
    }
```

改为：

```rust
    if direct_failure_vote(exits, v4, v6) {
        if !exits.tunnel {
            return Some(State::Free);
        }
        return Some(State::Tunnel);
    }
```

（`tunnel` 参数保留供签名/展示；更新 `classify` 上方 doc 注释说明新行为：直连全挂 + 勾隧道即切 Tunnel，隧道腿不再是否决条件。）

- [ ] **Step 4: 运行测试并修旧断言**

Run: `cargo test -p sv-smart --lib`
Expected: 新测试 PASS；把原先断言 `TunnelSample::Failed/Inconclusive/NotMeasured → None/保持原状态` 的旧测试改为新行为。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-smart/src/model.rs
git commit -m "fix(sv-smart): direct failure with tunnel exit switches to Tunnel without tunnel-leg validation"
```

---

### Task 2: `sv-net` 解析失败样本 + `round_publication` 发布 Outcome::Tunnel

**Files:**
- Modify: `crates/sv-net/src/probe.rs`
- Test: `crates/sv-net/src/probe.rs`（`mod tests`）

**Interfaces:**
- Consumes: `classify` 新行为（Task 1）。
- Produces: `pub(crate) fn resolve_family_error_sample(err: &crate::resolve::ResolveError, tunnel: bool) -> Sample`；`round_publication` 在 `row.state == Tunnel` 且 `Some(receipt)` 时总是 `Outcome::Tunnel`。

- [ ] **Step 1: 写失败测试**

在 `crates/sv-net/src/probe.rs` 测试加：

```rust
#[test]
fn resolve_error_is_failed_when_tunnel_enabled_and_absent_stays_absent() {
    use crate::resolve::ResolveError as E;
    assert_eq!(super::imp::resolve_family_error_sample(&E::Timeout, true), Sample::Failed);
    assert_eq!(super::imp::resolve_family_error_sample(&E::Timeout, false), Sample::Inconclusive);
    assert_eq!(super::imp::resolve_family_error_sample(&E::NoAddress, true), Sample::Absent);
    assert_eq!(super::imp::resolve_family_error_sample(&E::Rcode(3), true), Sample::Absent);
}
```

并在 `round_publication` 测试附近加：

```rust
#[test]
fn tunnel_row_publishes_tunnel_outcome_even_when_tunnel_leg_unvalidated() {
    let spec = make_spec("tunnel-b", 1);
    let row = row(State::Tunnel);
    let receipt = tunnel_receipt_for(&row); // 用现有测试 helper 构造收据
    for verdict in [
        None,
        Some(TunnelVerdict::Failed { node: "n".into(), why: "x".into() }),
        Some(TunnelVerdict::Inconclusive),
    ] {
        let (outcome, rev) = super::imp::round_publication(
            &spec, Some(&row), Some(&receipt), verdict.as_ref(), true, false,
        ).expect("publication");
        assert!(matches!(outcome, Outcome::Tunnel { .. }), "got {outcome:?}");
        assert_eq!(rev, receipt.rev());
    }
}
```

（若现有测试 helper 名称不同，照抄 `probe.rs:10579-10645` 附近的构造方式；`TunnelVerdict::Failed` 字段按实际枚举定义填写。）

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-net --lib -- resolve_error_is_failed_when_tunnel_enabled_and_absent_stays_absent tunnel_row_publishes_tunnel_outcome_even_when_tunnel_leg_unvalidated`
Expected: 编译失败（`resolve_family_error_sample` 不存在）或断言失败。

- [ ] **Step 3: 实现**

在 `resolve_error_sample` 旁加：

```rust
pub(crate) fn resolve_family_error_sample(
    err: &crate::resolve::ResolveError,
    tunnel: bool,
) -> Sample {
    let base = resolve_error_sample(err);
    if tunnel && matches!(base, Sample::Inconclusive) {
        Sample::Failed
    } else {
        base
    }
}
```

在 `resolve_family` 的 `Err(err)` 分支把 `let sample = resolve_error_sample(&err);` 改为：

```rust
let sample = resolve_family_error_sample(&err, spec.tunnel);
```

`round_publication` 的 `if row.state == sv_smart::State::Tunnel` 分支改为：

```rust
                if row.state == sv_smart::State::Tunnel {
                    let (group, node) = match verdict {
                        Some(TunnelVerdict::Validated { group, node, .. }) => (*group, node.clone()),
                        _ => {
                            let name = resolve_name(&spec.domain, &spec.target);
                            tunnel_decision(
                                &live.pipeline,
                                &name,
                                &crate::live_nodes(),
                                &crate::select::installed_groups(),
                            )
                            .map(|(group, node)| (group as u32, node.name))
                            .unwrap_or((0, String::new()))
                        }
                    };
                    (
                        Outcome::Tunnel {
                            group,
                            node,
                            route: crate::smart::route_id_for(row),
                        },
                        receipt.rev(),
                    )
                } else {
```

（`TunnelVerdict::Validated` 的 `group` 类型是 u16 时按 `group as u32` 转换，以现有代码类型为准。）

- [ ] **Step 4: 运行测试并修旧断言**

Run: `cargo test -p sv-net --lib -- probe::tests`
Expected: 新测试 PASS；把 `probe.rs:10579-10645` 附近原先“未验证 verdict → Inconclusive”的旧断言改为 `Outcome::Tunnel`。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-net/src/probe.rs
git commit -m "fix(sv-net): resolve failure as direct failure with tunnel; publish Tunnel outcome without validated leg"
```

---

### Task 3: `main.rs` tunnel_ok 直连源放行

**Files:**
- Modify: `crates/sv-cli/src/main.rs`
- Test: `crates/sv-cli/src/main.rs`（若有 pass 单测；否则加最小单元测试/改现有测试）

**Interfaces:**
- Consumes: `Outcome::Tunnel { group, node, .. }`（Task 2）。

- [ ] **Step 1: 写失败测试**（若现有测试能直接构造 `smart_reset_pass` 场景则加；否则改现有 `tunnel_ok` 测试）

```rust
#[test]
fn direct_origin_flow_accepts_tunnel_outcome_without_node_order_check() {
    // 直接调用 run_smart_pass 的 tunnel_ok 闭包逻辑不易单测；
    // 至少用现有 smart_reset_pass 单测框架：identity.node = None + Outcome::Tunnel
    // 应进入 Committed/关闭路径，而不是 NoAlternative。
}
```

（按现有 `smart_reset_pass` 测试模式构造 `slot`/`identity`；若闭包不可直接单测，把 `tunnel_ok` 逻辑抽成 `fn tunnel_outcome_ok(identity_node: Option<&str>, outcome: &Outcome) -> bool` 并单测。）

- [ ] **Step 2: 运行确认失败（或编译失败）**

Run: `cargo test -p sv-cli --bin smartvpn -- direct_origin_flow_accepts_tunnel_outcome_without_node_order_check`
Expected: FAIL / compile fail。

- [ ] **Step 3: 实现**

把 `run_smart_pass` 的 `tunnel_ok` 闭包改成（或抽 helper）：

```rust
        |slot| match &slot.outcome {
            Some(Outcome::Tunnel { .. }) if identity.node.is_none() => true,
            (Some(Outcome::Tunnel { group, node, .. }), Some(blamed)) => {
                sv_net::probe::node_order_fixed(*group, node, blamed)
            }
            _ => false,
        },
```

注意匹配写法按 Rust 语法修正为 `match (&slot.outcome, identity.node.as_deref()) { ... }`：

```rust
        |slot| match (&slot.outcome, identity.node.as_deref()) {
            (Some(Outcome::Tunnel { .. }), None) => true,
            (Some(Outcome::Tunnel { group, node, .. }), Some(blamed)) => {
                sv_net::probe::node_order_fixed(*group, node, blamed)
            }
            _ => false,
        },
```

- [ ] **Step 4: 运行测试**

Run: `cargo test -p sv-cli --bin smartvpn`
Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-cli/src/main.rs
git commit -m "fix(sv-cli): direct-origin flows accept Tunnel outcome without node order check"
```

---

### Task 4: 全量验证

- [ ] **Step 1: 跑测试**

Run:
```bash
cargo test --workspace
```
Expected: 全部通过。

- [ ] **Step 2: 提交文档（spec/plan）**

```bash
git add docs/superpowers/specs/2026-12-16-smart-tunnel-direct-failure-fallback.md docs/superpowers/plans/2026-12-16-smart-tunnel-direct-failure-fallback.md
git commit -m "docs: design and plan direct-failure tunnel fallback"
```
