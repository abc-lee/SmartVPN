# SmartVPN Backlog

> 状态：`master` 已合并 macOS 移植，产品版本已升到 `0.3.0`；live 已部署并验证。
> 本文记录合并后仍未完成、需要逐项立项的事项；不要只记在对话里。

## 合并后验证状态

- 已合并：`021dc76`（macOS 移植 + 两处验收修补 + README 解决）
- 已部署：live PID `9372`，版本 `0.3.2`，SHA256 `5d482c7d…`
- 启动时间：2026-11-30 14:08
- 验证：`/api/state` 返回 `0.3.2`、`tun:true`、`ipv6:true`、79 nodes；百度直连 200、Google 隧道 302

### B-001 合并后二进制部署与运行验证

- 优先级：P0（合并验证）
- 状态：**完成**
- 已部署 v0.3.0，PID `15684`，hash `e2328b07…`
- 验收：
  1. 记录重启前内存（已记录：Private 64.3 MB / WS 30.6 MB / Handles 597 / Threads 51）
  2. 停止 live，替换 `target/release/smartvpn.exe` 为合并构建
  3. 重启引擎，确认 `/api/state`：`0.3.0`、`tun:true`、`ipv6:true`
  4. 验证直连、隧道、假 IP/DNS、面板、退出清理
  5. 记录新 PID、二进制 SHA256、内存
- 前置：需要用户明确同意重启 live

---

## 行为/决策遗留

### B-002 `ANY -> tunnel` 且无域名规则、无 smart 时仍发 `Target::Ip`

- 优先级：P2（DNS 污染边界）
- 状态：**完成**（Windows + macOS 均验收）
- 修复：决策为 `Action::Proxy` 且没有域名时，在节点拨号前补一次 SNI/Host peek；直连不 peek；Windows/macOS 共用 `decision::needs_tunnel_domain` / `tunnel_target`。
- Windows（2026-11-30）：`cargo test --workspace -- --test-threads=1` 860 passed；release 构建通过。
- macOS（2026-11-30，HEAD `0a17422`）：`relay_mac::tests` 62 passed；workspace 917 passed；release 构建通过。
- Mac 真机：仅 `ANY -> tunnel 0`、无域名规则、无 smart，`www.google.com`/`www.youtube.com` 均为假 IP，但节点日志 `as=www.google.com` / `as=www.youtube.com`，curl 200；直连 baidu 无新增 60ms；退出后进程/utun 路由/hosts 全清。
- 已知 minor（不阻塞）：生产调用点未被测试直接钉住；Windows 可能两次 60ms peek；补读 trace 仅 flow end 可见；helper 参数命名。

### B-003 macOS 直接连接建立失败时遥测不完整

- 优先级：P3
- 状态：**完成（生产代码）；最终 HEAD `3a33354` 的 Mac 测试未复跑**
- 位置：`crates/sv-net/src/relay_mac.rs` `direct_leg`
- 修复：`note_direct_dial_failure` 统一记录 `dial_failed` flow + `note_passive`；`prepare_direct_stream` 覆盖 `set_nonblocking` / `from_std`；`DirectSetup` 允许测试注入。
- 验证（Windows）：`sv-net --lib` 445 passed；workspace serial 全绿；release 构建通过。
- 验证（macOS，`52b9cc7`）：`relay_mac::tests` 438 passed / 0 failed / 6 ignored；release 构建通过；变异删除 `direct_leg` booking 后 wiring 测试红、恢复后全绿。
- 最终清理：重复 `#[test]` 已删除（`3a33354`）；该提交只删一个属性，预期 Mac 计数 437，但**尚未在 3a33354 上复跑**。

---

## 测试/质量遗留

### B-004 Windows 并行测试 flake

- 优先级：P2（测试稳定性）
- 状态：**完成**
- 测试：`crates/sv-net/src/smart.rs:1077`
  `smart::tests::an_exit_change_lands_on_the_prompt_channel`
- 根因：该测试首次 `install` 时，若其他测试留下非空 profile-A smart 快照，`carry_hysteresis` 会把新域名当新条目先排一次 prompt；首断言偶发为 1。
- 修复：测试在首装前先 `install(Smart::default(), "A")` 清空 profile 基线，再 clear prompt/pending，再装被测模型。
- 验证：修复前 `cargo test -p sv-net --lib` 10 次中失败 2 次；修复后 20 次 0 失败。
- 备注：纯测试修复，不改生产代码、不升版本、不重启 live。

### B-005 Windows 仍保留一份 direct-dial 目标规则

- 优先级：P3（共享路径完整性）
- 位置：`crates/sv-net/src/relay.rs:2787-2790`
- 现状：Windows 内联 TEST-NET-3 → `1.1.1.1:80` 替换；共享实现在 `decision.rs:74`，Mac 使用
- 影响：当前行为一致，未来修改共享函数不会影响 Windows
- 位置细节：Windows 内联在 `crates/sv-net/src/relay.rs:2799-2805`；共享实现在 `crates/sv-net/src/decision.rs:74-91`。
- 设计警告：不能直接把 Windows 内联替换改成 `direct_dial_target(target, inside_capture, capture)`。
  - `inside_capture=false` 时共享函数原样返回 target，不会把 TEST-NET-3 换成 `1.1.1.1:80`
  - `inside_capture=true` 时共享函数会拒绝所有非 TEST-NET-3 目标
  - Windows 需要“只替换 TEST-NET-3，其余原样通过”的模式；应先给共享 helper 增加显式模式，或保留 Windows 本地替换
- 验收：新增模式后 Windows/Mac 行为一致，且 scoped test 与 full-takeover 都不回归

### B-006 `sv-netinfo` 文档注释挂错函数

- 优先级：P3（文档）
- 位置：`crates/sv-netinfo/src/lib.rs:51-54`
- 现象：`io_bytes` 的说明挂在 `snapshot()` 上
- 验收：把说明恢复到 `io_bytes`，`snapshot()` 单独一行

### B-007 `Utun::configure` 的 `prefix_len` 未使用

- 优先级：P3（API 清晰度）
- 位置：`crates/sv-os-mac/src/tun.rs:176-190`
- 现状：校验 `prefix_len`，但 `ifconfig_args` 不使用；路由单独安装
- 验收：删除参数或文档说明“不在这里设置 netmask”

### B-008 `package-mac.sh` 的 helper 创建在 icon 分支内

- 优先级：P3（打包健壮性）
- 位置：`scripts/package-mac.sh:67-84`
- 现状：`Contents/Helpers/smartvpn-engine` 创建位于 `if [ -d "$iconset" ]` 内；当前 `else` 会退出，所以暂不出错
- 风险：未来若图标缺失改为继续，会生成没有 helper 的 App，codesign 失败
- 验收：helper 创建移出 icon 条件

### B-009 Task 4 commit message 未记录 caller 文件

- 优先级：P3（历史可读性）
- 现状：`e1a74a6` 的提交信息没有记录 `watchdog.rs` / `tests/flow_watchdog.rs` 的 `Some(...)` 适配
- 影响：只在报告里有，历史里看不到
- 验收：后续相关提交保持 caller 变更写入 commit body

---

## 不属于问题

- `github.com` smart 行 `force_v4` 直连：直连能通就不进 VPN，符合产品原则；瞬时 TLS 失败不应自动把可用站点塞进隧道
- `feat/macos-port`：Mac 原分支保留
- `origin/fix/audit-blockers`：更早的旧分支，不是这次合并产生
