# 子工程 4：生命周期与接口

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.

**Goal:** 正确时机重建/清除托管段；引擎自身退出与外部停止是两套函数；接口暴露 `hosts` 与 `probe`。

**Architecture:** `sv-cli` 组织启动顺序与退出；`hosts_sync` 是唯一写入路径；`sv-control` 只做字段覆盖（`hosts` 缺失时返回默认对象）。

**Spec:** §8.2

## 全局约束

见 `2026-11-23-hosts-0-overview.md`。

---

### Task 1: 启动顺序、两套退出函数

**Files:** Modify `crates/sv-cli/src/main.rs`

**Interfaces:**
```rust
fn exit_engine_self();          // 只调 hosts_sync::shutdown()，绝不 POST /api/quit、绝不等待自己
fn stop_external_engine(url: &str) -> Result<(), String>; // POST /api/quit，等端口与 pid 都消失，失败 Err
```

- [ ] **Step 1: 失败测试（可执行断言）**

```rust
#[test]
fn startup_sequence_repairs_then_installs_then_syncs_once() {
    let log = run_startup_with_test_hooks();   // 注入事件日志
    assert_eq!(log, vec!["repair", "install", "sync"]);
}

#[test]
fn exit_engine_self_never_touches_the_control_port() {
    let hits = run_self_exit_with_fake_control_port();
    assert_eq!(hits, 0);
}
```

- [ ] **Step 2:** FAIL。
- [ ] **Step 3:** 启动顺序固定 `repair()` → `install_smart` → `sync_now`；删除安装后的第二次 repair；`install_smart` 之后（含热加载/PUT）也调 `sync_now`；武装 `HostsExitGuard`（`Drop` → `exit_engine_self`）。
- [ ] **Step 4:** 外部路径：`quit`/`repair`/`install --uninstall` 用 `stop_external_engine`；无引擎时直接 `clear_now`；失败中止且不清除。
- [ ] **Step 5:** 测试：自身退出清理、强制清理、外部 repair 端口仍开则中止、无引擎可清除；`stop_external_engine` 的超时分支。
- [ ] **Step 6:** 提交 `feat(cli): hosts lifecycle ordering, split self and external exit`

---

### Task 2: 接口字段

**Files:** Modify `crates/sv-control/src/lib.rs`、`crates/sv-cli/src/main.rs`

**Interfaces:** `/api/smart` 根 `domains[]` 覆盖 `probe`；`hosts = {applied, written, conflicts, skipped, written_pins, pending, error}`；**`hosts` 永不为 null**（首次同步前返回 `applied:false, written:0, ...`）。

- [ ] **Step 1: 失败测试**

```rust
#[test]
fn hosts_is_never_null_and_probe_is_overlaid_only_on_the_root_domains() {
    // 首次同步前 GET → hosts.applied == false, error == None
    // smart.domains 里没有 probe/hosts
}
```

- [ ] **Step 2:** FAIL。
- [ ] **Step 3:** 组装 `hosts`（`last_outcome().unwrap_or_default()` + `pending_retry()`），`probe` 来自 `probe::last_probe`；不写入 `smart` 编辑基座。
- [ ] **Step 4:** 测试形状与"零写入也报告 `written_pins`"。
- [ ] **Step 5:** 提交 `feat(control): expose hosts outcome and probe addresses`

## 验收

- 有 pin 时启动后托管段在首轮探测前出现；
- 自身退出路径的测试证明没有控制端口连接；
- `GET /api/smart` 在首次同步前也返回完整 `hosts` 对象。
