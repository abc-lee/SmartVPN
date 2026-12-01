# SmartVPN Backlog

> 状态：`master` 已合并 macOS 移植，产品版本已升到 `0.3.0`；live 已部署并验证。
> 本文记录合并后仍未完成、需要逐项立项的事项；不要只记在对话里。

## 合并后验证状态

- 已合并：`021dc76`（macOS 移植 + 两处验收修补 + README 解决）
- 已部署：live PID `23048`，版本 `0.4.2`，SHA256 `c564f99e…`
- 已公开发布：GitHub Release `v0.4.2`（Windows x64 + macOS Intel；Apple Silicon 待补）
- 启动时间：2026-12-01（当前进程）
- 验证：`/api/state` 返回 `0.4.2`、`tun:true`、`ipv6:true`、75 nodes；Agent Tick POST/GET/DELETE 实测通过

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
- Mac 真机：仅 `ANY -> tunnel 0`、无域名规则、无 smart，`service.example.test`/`video.example.test` 均为假 IP，但节点日志 `as=service.example.test` / `as=video.example.test`，curl 200；直连 alternate.example.test 无新增 60ms；退出后进程/utun 路由/hosts 全清。
- 已知 minor（不阻塞）：生产调用点未被测试直接钉住；Windows 可能两次 60ms peek；补读 trace 仅 flow end 可见；helper 参数命名。

### B-003 macOS 直接连接建立失败时遥测不完整

- 优先级：P3
- 状态：**完成（生产代码 + Mac 复跑）**
- 位置：`crates/sv-net/src/relay_mac.rs` `direct_leg`
- 修复：`note_direct_dial_failure` 统一记录 `dial_failed` flow + `note_passive`；`prepare_direct_stream` 覆盖 `set_nonblocking` / `from_std`；`DirectSetup` 允许测试注入。
- 验证（Windows）：`sv-net --lib` 445 passed；workspace serial 全绿；release 构建通过。
- 验证（macOS，`52b9cc7`）：整包测试通过；release 构建通过；变异删除 `direct_leg` booking 后 wiring 测试红、恢复后全绿。
- 更正：旧记录里的 `438 passed / 6 ignored` 是 `sv-net --lib` 整包计数，不是 `relay_mac::tests` 过滤计数。
- 最终复核（macOS，`6cff098`）：`sv-net --lib` 439 passed / 0 failed / 6 ignored；`relay_mac::tests` 64 passed / 0 failed / 3 ignored；workspace 921 passed / 0 failed / 10 ignored；release 构建成功。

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
- 状态：**完成**
- 位置：`crates/sv-net/src/relay.rs:2803-2809`；共享实现在 `crates/sv-net/src/decision.rs:76-114`
- 修复：共享函数改为 `direct_dial_target(target, DirectDialMode, capture)`：
  - `DirectDialMode::Takeover`：只替换 TEST-NET-3 为 `1.1.1.1:80`，其余目标原样通过
  - `DirectDialMode::Scoped { inside_capture }`：保留 macOS 语义；捕获内非 TEST-NET-3 拒绝
  - Windows full takeover 调用 `Takeover`；macOS 包装调用 `Scoped`
- 验证（Windows）：`decision::direct_dial_tests` 2/2；`sv-net --lib` 447 passed；workspace serial exit 0
- 验证（macOS，`6cff098`）：`direct_dial_tests` 2/2；`sv-net --lib` 439 passed / 0 failed / 6 ignored；`relay_mac::tests` 64 passed / 0 failed / 3 ignored；workspace 921 passed / 0 failed / 10 ignored；release 构建成功
- 备注：TEST-NET-3 是测试替身路径，不改变生产目标；不升版本、不重启 live

### B-006 `sv-netinfo` 文档注释挂错函数

- 优先级：P3（文档）
- 状态：**完成**
- 位置：`crates/sv-netinfo/src/lib.rs`
- 修复：`io_bytes` 的说明移回 `io_bytes`；`snapshot()` 使用独立一行说明
- 验证：`cargo test -p sv-netinfo --lib` 2/2
- 备注：纯文档修正，不升版本

### B-007 `Utun::configure` 的 `prefix_len` 未使用

- 优先级：P3（API 清晰度）
- 状态：**完成**
- 位置：`crates/sv-os-mac/src/tun.rs`
- 处理：保留参数并在文档中说明——`prefix_len` 只在这里校验，路由宽度由调用方独立管理；生产以 `/32` 配置地址，scoped 路由按自己的长度单独安装；utun 是 point-to-point，不带 netmask，`ifconfig` 不接收该参数
- 验证：`cargo test -p sv-os-mac --lib` 编译通过（Windows 上 0 tests）
- 备注：纯文档修正，不改行为，不升版本

### B-008 `package-mac.sh` 的 helper 创建在 icon 分支内

- 优先级：P3（打包健壮性）
- 状态：**完成**
- 位置：`scripts/package-mac.sh`
- 修复：`Contents/Helpers/smartvpn-engine` 的创建移到 icon 条件之外；icon 缺失仍会让打包失败，但不会连带跳过 helper
- 验证：`tr -d '\r' < scripts/package-mac.sh | bash -n` 语法通过
- 备注：Mac 实机打包未在本轮运行

### B-009 Task 4 commit message 未记录 caller 文件

- 优先级：P3（历史可读性）
- 状态：**已收口（历史不改写）**
- 现状：`e1a74a6` 的提交信息没有记录 `watchdog.rs` / `tests/flow_watchdog.rs` 的 `Some(...)` 适配
- 处理：不重写已推送历史；从 B-005 起，caller 变更写入 commit body
- 验收：后续相关提交保持 caller 变更写入 commit body

---

## 不属于问题

- `github.com` smart 行 `force_v4` 直连：直连能通就不进 VPN，符合产品原则；瞬时 TLS 失败不应自动把可用站点塞进隧道
- `feat/macos-port`：Mac 原分支保留
- `origin/fix/audit-blockers`：更早的旧分支，不是这次合并产生

---

## 智能路由全链路审查（2026-12-01）

- F1（critical，已修未部署，`b653e44`）：probe 自写 `smart.json` 被 watcher 当外部修改，全局 epoch +1，in-flight round 被丢弃或回退；source 已修，live 仍 `0.4.5`。
- F2（high，已修源码 `60efaeb`，未部署）：`update_live` 的 dropped sample 不再发布 `NoAlternative`。
- F3（high，已修源码 `60efaeb`，未部署）：`PUT /api/smart` 的 live read、generation 推进与 `invalidate_probes` 进入同一 config lock。
- F4（high，已修源码 `9d772b7`，未部署）：probe 的 `hosts_sync::sync_now` 有 3s 超时，不再无限占槽。
- F5（medium）：probe scheduler 一次性 `tokio::spawn`，无 supervisor；panic 后探测永久停止。
- F6（medium，已修源码 `af95ae1`，未部署）：backoff 拒绝的 passive 触发重新入队，不再丢边沿。
- F7（medium，已修源码 `af95ae1`，未部署）：被丢弃的 round 不再更新 `last_probe` 或 trigger backoff。
- F8（medium）：quarantine 的 route/profile TOCTOU，可能隔离新健康 pin 或写错 profile key。
- F9（medium）：一个 probe task panic 清空整个 `in_flight`，允许重复轮。
- F10（medium）：coordinator rearm/publication 按 `(profile,domain)` 而非 join set/intent time，可能搁置 flow。
- F11（medium）：切换 profile 后旧 flow 的 reset pass 每 19.25s 超时重排，livelock + prompt spam。
- F12（low，已修源码 `9d772b7`，未部署）：IP Tick 被 Tunnel Tick 替换时同步 hosts；删除 Tick 一律同步。
- F13（low）：shutdown 与 in-flight hosts sync 竞态；poisoned gate 路径绕过 writer lock。
- F14（info）：未发现锁顺序环。
- 测试缺口：无 `fail_events -> prompt/round -> state move` 端到端测试；无 `smart_reset_pass` 决策表测试；无 100 次稳定性 gate。
- 复现约束：只 `PUT /api/smart` 改 `pin` 不会重建 hosts；必须走 probe/prompt 或测试 seam，确认 hosts 已是坏 IP 后再驱动流量，否则测的还是旧健康 pin。
- 公开 Release 仍 `v0.4.2`；Apple Silicon DMG 待补。
- 当前源码 HEAD `af95ae1`；live 仍 `0.4.5`，以上修复均未部署。
