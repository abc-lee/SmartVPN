# 智能路由托管 hosts · 子工程索引

> **For agentic workers:** 本文件是索引，不是执行计划。按顺序执行子方案（每份都可独立测试、独立提交）：
> 1. `2026-11-23-hosts-1-foundation.md`
> 2. `2026-11-23-hosts-2-probe.md`
> 3. `2026-11-23-hosts-3-sync.md`
> 4. `2026-11-23-hosts-4-lifecycle.md`
> 5. `2026-11-23-hosts-5-ui.md`
> 6. `2026-11-23-hosts-6-acceptance.md`

**Goal:** 按 `自动 / 强制 IPv4 / 强制 IPv6 / 隧道` 持续探测域名，把最优地址写入 Windows hosts 托管段；界面每行只有一个**状态**下拉。

**Spec:** `docs/superpowers/specs/2026-11-22-smart-routing-design.md`（子方案 1 第一步先修正其中与用户口径相反的条目）

## 为什么拆成六个

每个子工程都满足"独立可测、可单独合并"：

| # | 子工程 | 产出 | 依赖 | 单独可验证 |
|---|---|---|---|---|
| 1 | 基础设施 | `sv_smart::hosts`（纯文本）+ `sv_net::hosts_file`（原子写） | 无 | `cargo test -p sv-smart -p sv-net` |
| 2 | 探测语义 | `Sample::NotMeasured`、`LastProbe`、`probing_enabled`、`probe_scope`、`free/forced` 的 `pin` 持久化、抖动保留 | 1 | 单测（不写真实 hosts） |
| 3 | 规划与同步 | `hosts_sync`（plan/sync/clear/shutdown/retry）、确切匹配、删除继电器换族 | 1、2 | 单测 + 临时 hosts 路径 |
| 4 | 生命周期与接口 | 启动重建、引擎内外退出分离、`/api/smart.hosts` 与 `probe` 字段 | 3 | 单测 + 接口形状 |
| 5 | 界面 | 单状态下拉、结构守卫、卡片文案 | 4（字段） | `check-page` + 真实 DOM 断言 |
| 6 | 验收与文档 | 真机验收、STATUS 记录 | 1–5 | 只读命令 |

## 接口契约（各子方案引用本表，不各自发明）

| 符号 | 产出 | 签名 / 形状 |
|---|---|---|
| `sv_smart::hosts::*` | 1 | `Entry{ip,names}`、`block/merge/clear/conflicts/validate_names`、`START/END_MARKER` |
| `sv_net::hosts_file::*` | 1 | `PinRequest{name,ips}`、`SkippedPin{domain,reason}`、`WrittenPin{domain,ip}`、`Outcome{applied,written,conflicts,skipped,written_pins,error}`、`apply/clear` |
| `Sample::NotMeasured`、`Domain::carry_hysteresis_from` | 2 | serde `not_measured`；`apply` 对未测保留 streak |
| `Scope`、`probing_enabled` | 2 | `probing_enabled(&Domain)->bool`；`probe_scope(State,bool)->Scope{v4,v6,votes}` |
| `ProbeFamily`、`LastProbe`、`record_last_probe`、`last_probe` | 2 | `{sample,addr,ms}`、`{at_ms,v4,v6}`、每轮无条件写入 |
| `chosen_pin` | 2 | `(State,&ProbeFamily,&ProbeFamily,&str,u64)->Option<Pin>`；free 也产生 pin |
| `hosts_sync::{plan,sync_now,clear_now,shutdown,last_outcome,pending_retry}` | 3 | `plan(smart, probe_lookup)->Plan`；`pending_retry()->Option<u64>` 毫秒 |
| `exit_engine_self`、`stop_external_engine` | 4 | 前者绝不 POST `/api/quit`；后者等端口与 pid 都消失 |
| `/api/smart.hosts`、`probe` | 4 | `hosts` 永不为 null；`probe` 只在根 `domains[]` |
| `sm-choice` | 5 | 唯一状态控件，选项顺序 `["auto","v4","v6","tunnel"]` |

## 中间提交的可用性

- 子工程 1 是**库切片**：`pub mod hosts` / `pub mod hosts_file`，有公开 API 集成测试；第一个生产调用者是子工程 3 的 `sync_now`。仓库没有 `-D warnings`/CI lint 门禁，公开项不算 dead code。
- 子工程 2 结束时 `record_last_probe` 已在 `evaluate` 调用；`LastProbe` 不是无人使用的 getter。
- 子工程 3 结束时 hosts 写入已端到端生效（force 与 free 都在 Plan 3 接入，不做"先强制后 free"的两段式，避免中间提交行为不完整）。

## 全局约束（每份子方案都适用）

- 每行只有一个**状态**选择控件：`自动 / 强制 IPv4 / 强制 IPv6 / 隧道`；方式下拉 `sm-method` 保留。
- 源码禁止 `sm-state`、`sm-mode`、`sm-manual`；必须有且只有一处 `smartSelect(["auto","v4","v6","tunnel"], …, "sm-choice")`。
- hosts 只写直连态（`free`/`force_*`）；`tunnel` 不写；只写确切实名与排名第一的地址。
- `pin` 是探测缓存，不是用户锁：`free` 与强制族都持久化、每轮刷新；`tunnel` 清空。
- 探测：自动态双栈+投票；手动强制族单族不投票但仍参与变慢触发；手动隧道不探；自动隧道继续。
- 每轮顺序：`update_live` → `record_last_probe` → 持久化（若变化）→ `sync_now`；一轮一次。
- 引擎自写盘不得重置 `pending/streak`（`install_smart` 对用户字段与 `generation` 未变的条目拷贝旧抖动）。
- 失败/冲突/跳过必须出现在 `/api/smart` 与卡片；`written_pins` 零写入也要报告。
- 引擎自身退出不得向自己发 `/api/quit`；外部 quit/repair/卸载才"先停引擎、等端口与 pid 消失，失败中止"。
- 任何真实 hosts 写入测试前先备份并比对 sha。
