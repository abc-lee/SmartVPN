# 子工程 1：托管段纯函数与写入器

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use `- [ ]`.

**Goal:** 提供托管 hosts 段的纯文本操作与安全的 Windows 写入器；本子工程是库切片，第一个生产调用者出现在子工程 3（`sync_now`）。

**Architecture:** `sv-smart::hosts` 做字节级文本变换；`sv-net::hosts_file` 读、合并、原子替换、刷 DNS。两者都是 `pub`，因此不是 dead code；本子工程用公开 API 的集成测试证明它们可被调用。

**Tech Stack:** Rust、windows-sys。

**Spec:** `docs/superpowers/specs/2026-11-22-smart-routing-design.md`（Task 0 先修正）

## 全局约束

见 `2026-11-23-hosts-0-overview.md`。

---

### Task 0: 修正 spec 的反向指令（只改文档）

**Files:** Modify `docs/superpowers/specs/2026-11-22-smart-routing-design.md`

- [ ] **Step 1:** §4 两行改为"Windows hosts 托管段（仅直连态）"、"确切主机名"。
- [ ] **Step 2:** §8.1 删除"`free` 必须从托管段删除"，改为"删除的域名与 `tunnel` 才移除；`free` 写当前最优族一条"；签名改为 `block(entries)`/`merge`/`clear`/`conflicts`。
- [ ] **Step 3:** §8.2 增加"`free` 与 `force_*` 都持久化 pin；启动按 pin 重建；pin 是探测缓存不是用户锁"。
- [ ] **Step 4:** §8.2 失败规则改为"写入失败/无地址只报错并保留用户状态；不得把手动 `force_*` 改回 `free`"。
- [ ] **Step 5:** §9.2 改为"自动态双栈+投票；手动强制族单族不投票但参与变慢触发；手动隧道不探测；自动隧道继续；每轮同步"。
- [ ] **Step 6:** §10 删除"应用为状态/取消手动固定"，改为"状态只有一个下拉"。
- [ ] **Step 7:** §5 改为"条目只接受确切主机名"；样本改为五值（含 `not_measured`）。
- [ ] **Step 8:** §12 改为"`force_v6` 只在 `last.v6 == absent` 时由界面禁用；加载/保存不以引擎私有 `last` 为门槛"。
- [ ] **Step 9:** §13 删除"不含 hosts、不含探测"；§14 删除"hosts 方案弃用"。
- [ ] **Step 10:** 验证：

```bash
grep -nE "hosts 方案|应用为状态|取消「手动固定」|不含 hosts|确切主机名或后缀|样本四值|保持 .free.|无 v6 样本" docs/superpowers/specs/2026-11-22-smart-routing-design.md
```
Expected: 无输出。

- [ ] **Step 11:** 提交 `docs(spec): align hosts rules with the user's requirements`

---

### Task 1: 纯文本模块

**Files:**
- Create `crates/sv-smart/src/hosts.rs`
- Modify `crates/sv-smart/src/lib.rs`：**`pub mod hosts; pub use hosts::{Entry, block, clear, conflicts, merge, validate_names, START_MARKER, END_MARKER};`**
- Test `crates/sv-smart/tests/hosts.rs`

**Interfaces:**
```rust
pub struct Entry { pub ip: IpAddr, pub names: Vec<String> }
pub fn validate_names(names: &[String]) -> Result<(), String>;
pub fn block(entries: &[Entry]) -> String;
pub fn merge(existing: &str, block: &str) -> String;
pub fn clear(existing: &str) -> String;
pub fn conflicts(existing: &str, names: &[String]) -> Vec<String>;
pub const START_MARKER: &str;
pub const END_MARKER: &str;
```

- [ ] **Step 1: 失败测试**

```rust
use sv_smart::{block, clear, merge, Entry};

#[test]
fn block_is_sorted_and_unbracketed() {
    let entries = vec![
        Entry { ip: "2001:db8::1".parse().unwrap(), names: vec!["b.example.com".into()] },
        Entry { ip: "203.0.113.9".parse().unwrap(), names: vec!["a.example.com".into()] },
    ];
    assert_eq!(
        block(&entries),
        "# >>> SmartVPN smart-routing (managed) >>>\n203.0.113.9\ta.example.com\n2001:db8::1\tb.example.com\n# <<< SmartVPN smart-routing <<<\n"
    );
}

#[test]
fn clear_restores_the_user_bytes() {
    let before = "127.0.0.1 localhost\r\n# 中文注释\r\n";
    let merged = merge(before, &block(&[Entry { ip: "203.0.113.9".parse().unwrap(), names: vec!["a.example.com".into()] }]));
    assert_eq!(clear(&merged), before);
}
```

- [ ] **Step 2:** Run `cargo test -p sv-smart --test hosts` → FAIL（模块不存在）。
- [ ] **Step 3:** 实现：一行一条 `ip\tname`；IPv6 不加方括号；排序/去重；`validate_names` 拒绝非 ASCII、<2 级、标签>63、总长>253、`*`、前导点、空白/控制字符、`#`/`:`/`/`、首尾连字符；`merge` 删除旧段（含截断）、保持 EOL、恰好一个空行、幂等；`clear` 精确还原；`conflicts` 无后缀语义。
- [ ] **Step 4:** 测试清单（空、v4、v6、截断段、CRLF/LF、幂等、往返、冲突、validate）→ 全绿。
- [ ] **Step 5:** 提交 `feat(smart): pure text for the managed hosts block`

---

### Task 2: 写入器

**Files:**
- Create `crates/sv-net/src/hosts_file.rs`
- Modify `crates/sv-net/src/lib.rs`：**`pub mod hosts_file;`**（公开，避免 dead-code 争议）
- Modify `Cargo.toml`（`Win32_System_SystemInformation`）
- Test 同文件（单元）+ `crates/sv-net/tests/hosts_file_public.rs`（公开 API）

**Interfaces:**
```rust
pub struct PinRequest { pub name: String, pub ips: Vec<String> }
pub struct SkippedPin { pub domain: String, pub reason: String }
pub struct WrittenPin { pub domain: String, pub ip: String }
pub struct Outcome {
    pub applied: bool, pub written: usize,
    pub conflicts: Vec<String>, pub skipped: Vec<SkippedPin>,
    pub written_pins: Vec<WrittenPin>, pub error: Option<String>,
}
pub fn apply(requests: &[PinRequest]) -> Outcome;
pub fn clear() -> Outcome;
```

- [ ] **Step 1: 失败测试（两条都要）**

```rust
#[test]
fn non_utf8_bytes_survive_apply_and_clear() { /* 0xD6 0xD0 字节往返 */ }

#[test]
fn a_noop_apply_still_reports_written_pins() {
    let path = temp_path("noop");
    std::fs::write(&path, "").unwrap();
    let first = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
    let again = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
    assert_eq!(first.written_pins, again.written_pins);
    assert_eq!(again.written_pins[0].ip, "203.0.113.9");
}
```

- [ ] **Step 2:** FAIL。
- [ ] **Step 3:** 实现路径（`%SystemRoot%`/`GetWindowsDirectoryW`；`SMARTVPN_HOSTS` 仅 debug）、字节级解码、UTF-16 拒绝、写前 `validate_names`、非法条目 `skipped`、随机临时文件 + `create_new`、`ReplaceFileW` 带备份（目标消失还原、目标缺失不删 temp）、成功删备份、50ms 重试、`DnsFlushResolverCache`、零写入也扫描托管段得到 `written_pins`。
- [ ] **Step 4:** 测试（首写、幂等、零写入、冲突、锁文件、缺目录、UTF-16、临时清理）→ 全绿。
- [ ] **Step 5: 公开 API 集成测试**

`crates/sv-net/tests/hosts_file_public.rs`（`SMARTVPN_HOSTS` 指向临时目录）：

```rust
#[test]
fn the_public_apply_writes_the_block_and_clear_removes_it() {
    std::env::set_var("SMARTVPN_HOSTS", tempfile_path());
    assert!(sv_net::hosts_file::apply(&[sv_net::hosts_file::PinRequest {
        name: "a.example.com".into(), ips: vec!["203.0.113.9".into()],
    }]).applied);
    assert!(sv_net::hosts_file::clear().applied);
}
```

- [ ] **Step 6:** 提交 `feat(smart): atomic hosts writer with DNS flush`

## 验收

- `cargo test -p sv-smart -p sv-net` 全绿；
- `pub mod hosts` / `pub mod hosts_file` 都在 `lib.rs` 中；
- 没有测试触碰真实 `System32`；
- 明确记录：本子工程结束时写入器尚无生产调用者，子工程 3 接入（这是计划中的库切片，不是死代码——两者都是 `pub` 且有公开 API 测试）。
