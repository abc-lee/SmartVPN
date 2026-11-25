# M0b 切片一：抓取、连接观测与按需控制面 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 M0a 的模型接上真实网络与真实系统：订阅能定时抓取、能列出本机全部连接（含进程名）、控制面能在被请求时启动并在空闲后彻底退出。

**Architecture:** 三个新 crate。`sv-sub::http` 是订阅抓取与 `Source` 的驱动器；`sv-netinfo` 用 Windows IP Helper 读 TCP/UDP 表并按 5 元组反查 PID→进程路径；`sv-control` 是独立线程 + 独立 tokio runtime 的 axum 服务，持有一次性 token、校验 Origin/Host、空闲自毁。SPA 页面不在本切片。

**Tech Stack:** Rust 2021、reqwest(rustls)、axum 0.8(ws)、windows-sys、tokio。

**Spec:** `docs/superpowers/specs/2026-11-20-smartvpn-design.md`（§4.1、§5、§7、§12）

## Global Constraints

- 真实订阅 URL 的 token 不得写日志、不得进仓库；测试只用本地 HTTP 假服务端。
- 控制面只绑 `127.0.0.1`；所有 `/api/*` 校验 `Authorization: Bearer <token>`；WS 用 `Sec-WebSocket-Protocol: smtv.<token>`（浏览器无法给 WebSocket 设 Authorization 头，服务端必须回显子协议）；带 `Origin` 的请求必须等于 `http://127.0.0.1:<port>`。
- 静态壳（`GET /` 与 `/assets/*`）匿名可访问且不含数据；`Host` 校验对壳同样生效。
- 控制面必须能在独立线程里启动并在空闲后**线程退出**（不是只停 listener）。
- IP Helper 轮询是只读操作，不得需要管理员权限；失败必须降级为"无数据"而不是 panic。
- 本切片仍然不接管流量、不建 TUN、不需要管理员。

---

### Task 1: `sv-sub::http` 抓取与刷新驱动

**Files:** Create `crates/sv-sub/src/http.rs`；Modify `Cargo.toml`、`crates/sv-sub/Cargo.toml`、`crates/sv-sub/src/lib.rs`。
**Interfaces:** `HttpFetcher::new()`、`async fn fetch(&self, url) -> Result<String, FetchError>`、`async fn refresh(src: &mut Source, f: &HttpFetcher, url: &str, now: Instant) -> RefreshOutcome`。

要点：

- `reqwest::Client` 超时 10s，UA `SmartVPN/0.1`；非 2xx → `FetchError::Http(status)`；网络错误 → `FetchError::Network`。
- 正文先过 `parse_subscription`；`ParseError::NoNodes` → `FetchError::NoNodes`（覆盖 `No nodes were found!` 这种 200 空壳），`NotYaml` → `FetchError::NotYaml`。
- `refresh` 成功则 `Source::on_success` 并返回 `Applied(Subscription)`，失败则 `Source::on_failure` 并返回 `Failed(FetchError)`。它**不做**任何 sleep —— 调度仍由调用方按 `Source::next_at()` 决定。

测试（本地 `TcpListener` 手写 HTTP 响应，不联网）：

1. 200 + 合法 fixture → `Applied`，`last_good().is_some()`，`next_at == now + 300s`。
2. 200 + `No nodes were found!` → `Failed(NoNodes)`，`last_good` 保持旧值，`next_at == now + 120s`。
3. 503 → `Failed(Http(503))`，`next_at == now + 120s`（地板）。

### Task 2: `sv-netinfo` 本机连接表

**Files:** Create `crates/sv-netinfo/{Cargo.toml,src/lib.rs}`。
**Interfaces:** `snapshot() -> Vec<Conn>`、`struct Conn { proto: Proto, local: SocketAddr, remote: Option<SocketAddr>, state: TcpState, pid: u32, process: Option<Arc<str>> }`、`Poller::new(interval)` + `Poller::snapshot()`（200ms 缓存）。

要点：

- `GetExtendedTcpTable(..., TCP_TABLE_OWNER_PID_ALL, ...)` 与 `GetExtendedUdpTable(..., UDP_TABLE_OWNER_PID, ...)`，端口取 `ntohs(dwPort as u16)`。
- PID → 路径：`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`；失败返回 `None`，仍保留 pid。
- 表可能在使用中增长：传 `None` 取所需长度 → 分配 → 重试一次；仍 `ERROR_INSUFFICIENT_BUFFER` 则返回空表（不 panic）。
- 非 Windows 编译为返回空 `Vec`，保证 workspace 能跨平台 `cargo test`。

验收：本进程监听 `127.0.0.1:0` 并连接它，`snapshot()` 里能同时找到监听与已建立两条记录，且 `pid == std::process::id()`、`process` 以 `sv_netinfo` 结尾。

### Task 3: `sv-control` 按需控制面

**Files:** Create `crates/sv-control/{Cargo.toml,src/lib.rs}`。
**Interfaces:**

```rust
pub struct ControlConfig { pub token: String, pub port: u16, pub idle: Duration }
pub trait Dashboard: Send + Sync { fn state_json(&self) -> serde_json::Value; fn connections_json(&self) -> serde_json::Value; }
pub struct ControlHost;
impl ControlHost {
    pub fn start(cfg: ControlConfig, dash: Arc<dyn Dashboard>) -> std::io::Result<ControlHandle>;
}
pub struct ControlHandle { pub addr: SocketAddr, pub join: std::thread::JoinHandle<()> }
```

要点：

- 独立 OS 线程 + `Builder::new_current_thread().enable_all()` runtime；`axum::serve(...).with_graceful_shutdown(...)`。
- token 校验：`Authorization: Bearer` 精确匹配；`Origin` 存在时必须等于 `http://127.0.0.1:{port}`；`Host` 必须是 `127.0.0.1:{port}`（挡 DNS rebinding）。
- 空闲：`AtomicU64` 记 last-activity（毫秒），每个通过鉴权的请求与每条 WS 消息刷新；看门狗每 200ms 检查，超过 `idle` 触发 shutdown。
- 路由：`GET /api/state`、`GET /api/nodes`、`GET /api/connections`、`WS /api/events`（每 500ms 推一次 `state_json`）。

验收（测试用 reqwest，端口 0 自动分配）：

1. 无 token → 401；错误 token → 401；正确 token → 200。
2. `Origin: http://evil.example` → 403。
3. `idle = 1s`：一次请求后静置 1.5s，`join` 已结束（`is_finished()`），原端口不可再连。

**SPA 已随切片一落地**（不是留到切片二）：`ui/` 是 Vite + React + TS 源码，`npm run build` 输出到 `crates/sv-control/ui-dist/`；`build.rs` 在编译期扫该目录生成 `include_bytes!` 资产表，目录缺失时退化为提示页，保证任何机器 `cargo build` 都不会因缺资源失败。切片二只做功能扩展（规则页/试算器），不再改资产管线。

浏览器验收（2026-11-20）：真实订阅 59 节点 + 本机 189 条连接在总览/连接页正常渲染，WS 子协议握手成功并持续推送；`#t=` 在页面加载后即从地址栏清除。

## Execution Status（切片一，已完成）

`cargo test --workspace` 35 passed。除上述三条外，实际还落地了两条设计决策：

- **WS 鉴权**：浏览器无法给 `new WebSocket()` 设 `Authorization`，改为 `Sec-WebSocket-Protocol: smtv.<token>`，服务端必须回显该子协议（否则浏览器会丢弃连接）。测试用 `tokio-tungstenite` 覆盖"错误子协议被拒 / 正确子协议握手成功 / WS 开着超过 idle 不退出 / 断开后到点退出"。
- **静态壳不鉴权**：`GET /` 与 `/assets/*` 无需 token（壳里没有数据），所有 `/api/*` 与 WS 仍强制鉴权；`Host` 校验对壳也生效。

真机验收：`conns` 310 行含进程名；`serve` 401/403/200 正确、`idle` 后 `ConnectionRefused` 而主进程仍在；发现本机已有 `198.18.0.1` 的另一套 TUN（Clash Verge），已写入 spec 的共存检查项。
