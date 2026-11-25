# HTTP 探测项改为标准 URL（2026-11-23，v2 经审后修订）

## 0. 用户原话（验收基准）

- 「做 HTTP 探测的时候，你底下的那个 URL 栏仍然看不懂，还是你旧的东西没改。」
- 「我要的是真正的网址。」
- 「我说的是真正的 URL，不管是 HTTP 还是 HTTPS，后面还可以加后缀，还可以加端口号，这些都要是按标准的 URL 走，你听懂了吗？」

## 1. 目标

每行 HTTP 探测目标 = 标准 URL：`https://host[:port][/path][?query]`、`http://…`。

- scheme 决定明文或 TLS（SNI = host，不带方括号）；`http` 缺省 80，`https` 缺省 443。
- 端口参与候选排序 **和** 拨号；重试路径同源。端口 0 拒绝。
- path/query 原样进请求行，空则 `/`。
- Host 头 = URL host；显式非默认端口追加 `:port`；IPv6 加 `[]`。
- 空请求（method=http）= `https://<行域名>/`，**唯一含义，不产生“空=错误”**，也不再需要隐藏的 `auto_http` 开关。
- 原始报文保留在「高级」，按 GET/HEAD 模板处理，固定 443/TLS、`{host}` 替换语义不变。

## 2. 现状（审稿确认的事实）

- `sv-net/src/probe.rs:722` 常量 443；`:1465` rank、`:1498` 拨号都用它。
- `:1546`、`:1607` 无条件 TLS。
- `:303-321` `http_request` 自带 URL 分支（Host 无端口、fragment 入请求行、scheme 被忽略）。
- `sv-control/src/lib.rs:747` 保存只调 `prepare_for_write`；其 URL 分支仅前缀判断，**不做任何校验**。
- `sv-smart/src/validate.rs:245-256` `Domain::validate` 只服务加载与 `/api/smart/test`，且 `auto_http` 时跳过 request 校验。
- 加载失败会被 `sv-cli/src/main.rs:1314-1334` 改名 `.bad` 并清空模型；`probe.rs:394` 的 `persist_transition` 也用严格 `from_json`。
- `policy.html` 有三处会写回原始报文：`1163-1174`（syncReq）、`1250-1252`（测试）、`1406-1408`（保存）；`2340` 的删除循环依赖 `.smreq`/`.smtest` 兄弟节点。

## 3. 设计（含审稿修订）

### 3.1 一个解析结果，三处使用

```rust
pub enum Kind { Url, Template, Invalid(String) }
pub struct Target {
    pub kind: Kind,
    pub tls: bool,            // Url: scheme=="https"；Template: true
    pub host: String,         // 无括号、小写、去尾点（SNI 用）
    pub host_header: String,  // IPv6 带 []；非默认端口带 :port
    pub port: u16,            // Invalid 时为 0，表示“不许拨号”
    pub path_and_query: String,
}
pub fn target_of(domain: &str, request: &str, method: Method) -> Target;
```

**模式由字符串推导，不看 `auto_http`**：

0. `method != Http` → 默认 `Kind::Template`（443/TLS，忽略 request）。
1. `request.trim()` 为空 → `Kind::Url`，`tls:true, host:行域名, port:443, path:"/"`（空=默认 `https://<域名>/`，**不是 Invalid**）。
2. 非空且能 `url::Url::parse`、scheme ∈ {http, https} → `Url`。
3. 非空且以 `GET `/`HEAD ` 开头 → `Template`。
4. 其余 → `Invalid(原因)`。

`target_of` 内部同样比较 URL host 与归一化后的行域名：不一致直接 `Invalid`（加载路径保留的旧条目也不会拨错对象）。`auto_http` 在写路径上按推导结果归一化（Url→true，其余→false），API 调用方不再需要理解这个开关。`method != Http` 时 request 一律忽略，`Target` 为默认 `{tls:true, host:domain, port:443}`，`kind: Template`。

**URL 解析失败绝不回退 443**：`family_attempt` 看到 `Invalid` 直接返回 `Sample::Inconclusive` + `reason: "URL 无效：…"`，不 `resolve`、不 `rank`、不拨号。保存与 `/api/smart/test` 先行 400。

### 3.2 拨号

- `ProbeSpec` 增加 `target: Target`；`family_attempt` 只用 `spec.target.port`：`rank(spec.target.port, …)`、`SocketAddr::new(best.addr, spec.target.port)`。删除 `PROBE_PORT`。
- 重试（`attempt_with_two_strikes`）复用同一个 `family_attempt`，端口自然一致。
- `DIAL_STRIKES` 的键从 `(domain, family)` 改为 `(domain, family, port)`：8443 失败不得被 443 的成功清零。
- `probe_family` 解析仍用行域名（URL host 已被写路径强制等于行域名）。

### 3.3 TLS / 明文 / 请求字节

- `target.tls` → `tls_handshake(tcp, &target.host)`；否则明文。
- 读写循环抽成 `async fn exchange<S: AsyncRead+AsyncWrite+Unpin>(stream, request) -> io::Result<()>`，两路共用。
- URL（含空请求的默认值）字节来自唯一实现 `url_request(&target)`：`GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n`。
- `http_request` 收缩为**模板专用**：签名改为 `http_request(domain, template)`（去掉 `auto_http`），删除 URL 分支**和空请求默认 GET 分支**；`{host}` 替换与固定头保留。旧的空请求测试迁移到 `url_request`，确保只存在一个“默认请求”实现。

### 3.4 校验：写路径严格，加载路径宽松

写路径（`PUT /api/smart` → `prepare_for_write`，以及 `/api/smart/test`）：

- `method=http`：
  - 空 request → 合法，归一化为 `request:""`, `auto_http:true`（默认 URL）。
  - `Url` → scheme 仅 http/https；拒绝 userinfo；拒绝 0 端口；host（去尾点）必须等于行域名；fragment 忽略。
  - `Template` → 沿用现有 GET/HEAD 校验。
  - `Invalid` → 拒绝并给出原因。
- `method != http`：request 归一化为 `""`（不是报错），`auto_http=false`；用户界面同时发空值并隐藏 URL 框。
- 新增 `validate_http_request(request, domain, method)`，**在 `prepare_for_write` 的逐域循环与 `/api/smart/test` 各调用一次**（修正审稿第 1 条：当前保存路径完全没校验）。

加载路径（`Smart::from_json` / `Domain::validate` / `persist_transition`）：

- **不得新增 `LoadError`**，否则旧文件会被改名 `.bad`、智能路由停摆。
- 宽松规则（**不以 `auto_http` 作开关**）：`method != http` 忽略 request；`method=http` 且 request 为空 → 合法（默认 URL）；request 能解析为 http(s) URL → 合法加载（host 不符也照常加载，探测时 `Invalid` 记 warning、不拨号）；否则才按 GET/HEAD 模板校验。`auto_http` 仅作为展示字段，加载时不参与判定。补 `from_json` 用例：空+`auto_http:false`、URL+`auto_http:false` 都必须加载成功。
- 老配置三类（host 不符的 URL、tcp/tls+URL、auto_http+模板）都能启动。

### 3.5 UI（`ui/public/policy.html` + dist）

- 单行 `input[type=url]`，placeholder `https://<行域名>/`；「高级」折叠块放原始报文。
- 加载：`Kind::Url`（即能解析为 http/https URL）填入 URL 框，否则填入「高级」。
- 保存/测试：
  - URL 框空 → `request:""`, `auto_http:true`。
  - 非空 → 先判断是否已带 scheme（`^[a-z][a-z0-9+.-]*://`）：没有才补 `https://`；`/path` 拼 `https://<行域名>`，`?query` 拼 `https://<行域名>/`+query；**然后**才 `new URL()`。`new URL("example.com:8443")` 会把 `example.com:` 当 scheme，所以顺序不能反。host（小写、去尾点）必须等于行域名，否则页面报错、不发请求。
  - 高级非空且 URL 框非空 → **报错**，不静默择一。
  - 高级非空 → 原样 request。
  - `method != http` → 发 `request:""`，隐藏 URL/高级。
- **删除**三处模板合成（`syncReq`、测试、保存）与复选框、`.sm-auto-line` CSS；同步修正 `2340` 的兄弟节点删除循环。
- **新行粘贴完整 URL**：行域名为空时自动用 URL host 填充；仅差 `www.` 时提示一键改用 URL host。
- 测试结果区显示本次实际 `port` 与 `tls`（`TestReport` 新增字段），让用户能看见“到底打了哪个端口、有没有 TLS”。

### 3.6 `TestReport` 增加观测字段

`port: u16`、`tls: bool`、`kind: "url" | "template" | "invalid"`；页面渲染。这样 443 回退、TLS-on-http、端口未生效都能被用户和我直接看到，而不是只能靠外部推断。

## 4. 测试

### 单测

1. `target_of`：空请求（method=http）→`Url`/443/TLS/path `/`；`https://a.test/`→443/TLS/host_header `a.test`；`https://a.test:8443/p?q=1`→8443/`a.test:8443`/`path_and_query=="/p?q=1"`；`http://a.test/`→80/明文；`https://[::1]:8443/x`→host `::1`、host_header `[::1]:8443`；`ftp://`→Invalid；缺 host→Invalid；0 端口→Invalid。
2. `url_request` 字节级（CRLF、Host、Connection: close）。
3. 非 http method + URL → `target_of` 返回默认 443/TLS（忽略 request）。
4. 写路径：host 不符 400；userinfo 400；空+http 合法并归一化；tcp+URL 归一化为空；`auto_http` 被推导值覆盖。
5. 加载路径：三类老配置都能 `from_json` 成功；host 不符的 URL 探测返回 `Invalid` 且不拨号（用假 rank 不可行时断言 `Target.kind`）。
6. `DIAL_STRIKES` 端口隔离：`(a, v4, 8443)` 失败不清除 `(a, v4, 443)`。

### 真机（必须成对，证明不是 443/TLS 回退）

1. `http://example.com/` 成功，且测试结果 `port=80, tls=false`。
2. `https://example.com:80/` **失败**（TLS 打到明文端口）；`http://example.com:443/` **失败**（明文打到 TLS 端口）。这两条同时成功才证明协议/端口真的生效。
3. `https://www.baidu.com/s?wd=1` 成功，`port=443, tls=true`，路径进入请求。
4. 保存 `https://m.baidu.com/` 到 `www.baidu.com` 行 → 400 + host 不一致原因；页面同样拒绝。
5. `method=tcp` + URL → 归一化为空，探测 `port=443, tls=true`（不按 URL 拨 8443）。
6. 页面：选 HTTP 时框里是 URL 而不是 `GET /`；保存后刷新页面，URL 原样回显。

### 验收对照用户原话

| 原话 | 证据 |
| --- | --- |
| 「真正的网址」 | 页面是 URL 输入框；回显与保存都是 URL |
| 「不管是 HTTP 还是 HTTPS」 | 真机第 1、2 条成对通过 |
| 「后面还可以加后缀」 | `/s?wd=1` 进入请求行；页面回显 |
| 「还可以加端口号」 | 8443 出现在 `TestReport.port`；真机第 2 条反向证明端口生效 |
| 「都要是按标准的 URL 走」 | `url` crate 解析；scheme/userinfo/0 端口/host 不符均拒绝；空=默认 URL 语义唯一 |

## 5. 文件清单

- `Cargo.toml`、`crates/sv-net/Cargo.toml`、`crates/sv-smart/Cargo.toml`：`url = "2"`（缓存已有 2.5.8）。
- `crates/sv-net/src/probe.rs`：`Target`/`Kind`/`target_of`/`url_request`/`exchange`、`ProbeSpec.target`、删 `PROBE_PORT` 与 `http_request` 的 URL 分支、`DIAL_STRIKES` 键加端口、`TestReport` 新字段。
- `crates/sv-smart/src/validate.rs`：`validate_http_request`；`prepare_for_write` 调用（严格）；`Domain::validate` 保持宽松，只做“形状”检查。
- `crates/sv-control/src/lib.rs`：`/api/smart/test` 复用写路径校验；返回新字段。
- `ui/public/policy.html` + `crates/sv-control/ui-dist/policy.html`：URL 输入、高级块、删除三处合成、新行粘贴自动填域名、测试结果显示 port/tls。
- `docs/STATUS.md`：语义与验收证据。

## 6. 风险与边界

- 旧文件中的 `auto_http=true` + 模板：探测按模板（443/TLS）走，行为不变。
- URL host 与行域名不符的旧条目：可加载，但探测记 `Invalid` 不拨号，页面显示 warning；保存时要求修正。
- URL 只是探测目标，不是路由维度；端口不写入 hosts、不改变流量端口。
- `http://` 的 80 若被网络阻断，会在 `rank` 阶段失败，报告会写“所有候选无法建连”，与 HTTP 方法失败区分。
