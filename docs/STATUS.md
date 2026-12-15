# SmartVPN 开发历史与验收记录

> **隐私说明：** 本文历史真机记录中的真实主机名、IP、服务商名与配额已归一化为文档/合成值；保留行为、时序和判定语义，不是原始抓包。

> **当前：v0.4.2 已公开发布（Windows + macOS Intel）；仓库已转 public；Apple Silicon DMG 待补。**
>
> 远端 Release 仍为空；tag `v0.1.0`–`v0.2.6` 保留，但没有可下载资产。
>
> 当前已合并：单 EXE/单任务/单进程、出口集合、全地址探测、坏 pin 隔离、`retrans-stall` watchdog；
> 按完整请求时间（`method_ms`）选路、`Failed`/`Slow` 分离、定时轮不因健康 flow 停摆、
> 换路前先评测并用该行自己的请求验证隧道、被淘汰直连连接进池由 1s 清理器在静默 ≥20s 时关闭、
> 选择诊断（行上的 `selection_rev`/`receipt`/`round` 与卡片根 `diagnostics`）。
> 最新代码另含控制台闪窗修复：不再调用 `wintun` 内部无 `CREATE_NO_WINDOW` 的 `netsh`。
>
> **live：PID `23048`（`0.4.2`），`tun:true`；持久日志默认关闭，`run.log` 不增长。**
>
> 最新状态见文末「五十五、v0.4.2 公开发布（2026-12-01）」；前面章节按时间保留，作为开发历史，不代表当前能力。

最后更新：2026-11-30

## 一、现在能做什么（已实测）

| 能力 | 状态 | 证据 |
|---|---|---|
| 解析 Clash/Mihomo 订阅（trojan 节点、组、规则、账号元数据） | ✅ | 全部真节点解析成功，伪节点→元数据 |
| 抓取/刷新调度（5min、120s 地板、退避、last-known-good） | ✅ | 12 个单测 |
| trojan 客户端（SHA224 + TLS + CONNECT） | ✅ | 真节点 350ms 取 204 |
| 本机连接表（进程名、5 元组、状态，含 IPv4+IPv6 TCP/UDP） | ✅ | 真机 165 条连接；IPv6 表已接入 |
| 按需控制面（token、Origin/Host、空闲自毁、端口释放） | ✅ | 401/403/200 + 空闲后 ConnectionRefused |
| 单页控制台 `/policy.html`（原型直连真实接口，无标签页） | ✅ | 真浏览器验收：增删改条目落盘 |
| 有序规则引擎（first-match、遮蔽检测） | ✅ | 9 个单测 |
| TUN → netstack → 规则 → {代理/直连/拒绝} | ✅ | 真机 204 / 301 / 空回复 |


## 二、绝不能做的事（血的教训）

1. **自动化流程一律不得请求订阅 URL**（脚本、测试、采样器都禁止）。实测：短时间反复抓取后服务商会返回空配置 `No nodes were found!`，继续刷有封号风险。需要刷新只能由用户手动在 Clash Verge 里点。
2. **测试脚本只读本地克隆**：`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\<local-profile>.yaml`（Clash 现有配置副本），不要用真实 URL。
3. **不提权测试时不要留后台进程**。单实例互斥（`Local\SmartVPN-Relay`）+ `--suicide-after` + `--max-mb` 是强制手段。
4. 每次跑完必须输出后置条件：`0 进程 / 0 网卡 / 0 路由`。
5. 不要在用户的紧张环境里"大概试一下"——每次真机测试前确认它不会切断用户自己的网络。

## 二点一、路由策略模型（2026-11-21 定稿）

订阅里的 `rules:` 是**服务商自己的策略**：目标是他们的组、默认成员也是他们选的。
本产品不使用这份列表，改用自己的策略文件 `%LOCALAPPDATA%\SmartVPN\policy.cfg`
（测试可用 `SMARTVPN_POLICY` 覆盖）。真实格式（`sv_rules::policy`）：

```
active: 默认
miss: direct

group: 默认
[gate] 准入
mode: blacklist
[gate] 拦截
mode: blacklist
[decide] 分流
GEOIP: CN -> direct
ANY:  -> tunnel 0
```

- **三段流水线**：`[gate] 准入` → `[gate] 拦截` → `[decide] 分流`，每段 `mode: blacklist|whitelist`；
  条目动作 `-> direct | tunnel N | reject | continue`，最后未被任何条目处置的走 `miss:`。
- **条目的条件写在冒号后、动作写在 `->` 之前**，多条件用 ` + ` 连接（AND）：
  `PROCESS: chrome.exe + DST-PORT: 443 -> tunnel 0`。
- 支持的条件名：`PROCESS`、`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`DST-PORT`、`GEOIP`（目前只有 `CN`）、`ANY`。
  GEOIP 写作 `GEOIP: CN`，不是 Clash 的 `GEOIP,CN,DIRECT`。
- 首次运行自动生成上面这份 seeded 内容（国内直连、其余走 tunnel 0）。
- **改完文件 1 秒内热重载，不用重启**（服务端轮询 mtime）。
- 组内 `active:` 指向生效组；节点组（`nodegroups.txt`）决定 tunnel N 用哪个节点。

## 二点二、订阅拉取策略（2026-11-20 定稿）

- **每小时拉取，失败也按小时重试**：`RefreshPolicy` 的 interval / empty_retry / after_giveup
  均为 3600 s，退避 3600/7200/14400/28800 s。手动刷新受 600 s（10 分钟）地板限制。
- **落盘缓存**：`%LOCALAPPDATA%\SmartVPN\sub-cache.yaml`（测试可用 `SV_CACHE_DIR` 覆盖）。
  以文件 mtime 作为拉取时间，重启不会提前拉取；写入走临时文件 + rename，崩了也不会留半截。
- **只有解析成功的响应才写缓存**：限流返回的 `订阅过于频繁` / `No nodes were found!`
  一律不覆盖上一份可用副本（Clash Verge 的副本就是这样被毁的）。
- 启动时用缓存播种：缓存新鲜时 `is_due=false`，不会立刻发请求。
- **失败也算一次拉取**：每次请求前写 `sub-attempt.ts`，门闸取"缓存年龄"和"上次尝试年龄"中较新的那个，
  所以被限流的失败不会让下一次调用立刻再打一次。
- 所有入口都过这道闸：`serve` 与 `sub` 共用同一逻辑。
- **门闸在 `refresh()` 内部**（`RefreshOutcome::Skipped { next_in }`），任何调用点都绕不过去。
- 两条路径都已用本地 mock 服务器验证（`SV_CACHE_DIR` 指到临时目录，绝不碰真实缓存）：
  * 正常订阅：连续两次 `smartvpn sub`，服务端命中 **1** 次；第二次输出 `(no request: ... )`。
  * 限流响应（`No nodes were found!`）：第一次报解析错误且**不创建** `sub-cache.yaml`，
    第二次输出 `no fetch allowed for another 599s`，服务端命中仍为 **1**。

## 二点五、验收命令与期望结果（压缩后照这个核对，别重复造）

```powershell
cargo test --workspace          # 期望 total_passed = 59，0 failed
cargo build --workspace         # 期望无 error（少量 unused-mut 警告不影响）
cargo run -q -p sv-cli -- probe --sub "%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\<local-profile>.yaml"
                                # 期望：节点数、组数、基础规则数、账号/套餐/剩余/重置日
```

**端到端测试不需要服务商**：`scripts\m1-tun-relay.cmd fake [guard]` 会用进程内的假 trojan
节点（`crates/sv-net/src/fake.rs`，127.0.0.1 + 自签证书）代替真实节点，并临时写一份单节点
profile 给它，因此不碰订阅 URL、不消耗套餐、也不依赖本地 profile 是否还有效。
注意本地 `profiles\<local-profile>.yaml` 已被服务商的限流响应覆盖（第一条节点叫“订阅过于频繁”），
真节点路线在用户手动刷新订阅前不可用。

真机 `scripts\m1-tun-relay.cmd [fake] [guard]`（需管理员，脚本自带提权）期望报告：

```json
{ "ok": true, "accepted": 3,
  "proxied_ok": 1, "direct_ok": 1, "rejected": 1,
  "last_response_head": "HTTP/1.1 204 No Content",
  "last_direct_head": "HTTP/1.1 301 Moved Permanently",
  "bytes_from_client": 75, "bytes_to_client": 824,
  "cleanup_ok": true }
```

三条自检（每次真机测试后必须全 0）：`smartvpn` 进程 0、`SmartVPN-Smoke` 网卡 0、`203.*` 路由 0。

`scripts\m1-tun-smoke.cmd` 期望：`captured_to_dest > 0`、`external_ok = true`、`cleanup_ok = true`、`ok = true`。

## 三、怎么跑（命令）

```powershell
# 只看订阅（不发网络请求，读本地副本）
cargo run -q -p sv-cli -- probe --sub "%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\<local-profile>.yaml"

# 本机连接
cargo run -q -p sv-cli -- conns

# 控制台（浏览器打开打印的 URL）
cargo run -q -p sv-cli -- serve --idle 300

# 真机转发测试（需要管理员；脚本自带 UAC 提权与自清理）
scripts\m1-tun-relay.cmd
```

真机测试的判据：`203.0.113.9:80 → 204`、`:8080 → 301`、`:22 → 空回复`，报告里 `ok=true`、`cleanup_ok=true`。

## 四、已知缺陷 / 下一步

1. "断网保护"已从代码、界面、脚本中删除（2026-11-20）。转发语义见 §七。
   与之相关的"启动后第一个连接失败"现象：guard 存在时 12 次运行里出现 9 次；
   删除后连续 3 次运行未出现。样本量不足以证明因果，仅记录观察。
2. 单实例互斥已补自动化测试（`crates/sv-net/src/relay.rs` 的 `single_instance_tests`）：子进程占锁→嵌套进程必须被拒；子进程退出→下一轮必须能再拿到锁。已用"禁用互斥"的变异验证会变红。
3. **relay 尚未接成常驻引擎**：现在是一个测试命令；下一步把它变成"启动即接管 + 控制面驱动"。
5. `crates/sv-net/src/relay.rs` 被早期 python 补丁反复改过，已于压缩前复核：删除了重复的 suicide 线程、重复的计数器声明和未使用的克隆；`cargo build --workspace` 无 error、53 个测试通过。若后续再改该文件，优先整段 `write` 而不是叠加补丁。
6. `Cargo.lock` 与 `ui-dist/` 未进仓库（提交工具有归属限制）；M5 打包时用 `cargo generate-lockfile` + `npm run build` 解决。

## 五、关键文件

```
crates/sv-model     节点/组/元数据类型与名称解析
crates/sv-sub       订阅解析 + 抓取 + 刷新状态机
crates/sv-out       trojan 请求头与 TLS 往返
crates/sv-probe     探测状态机（EWMA、软/硬切换判据）
crates/sv-rules     有序规则引擎 + 遮蔽检测
crates/sv-netinfo   Windows IP Helper 连接表
crates/sv-control   按需控制面 + 内嵌 SPA
crates/sv-net       TUN 冒烟、TUN→netstack→trojan 转发
crates/sv-wfp       WFP 探针（K1/K2/K3 结论在此）
crates/sv-cli       smartvpn 可执行（probe/sub/conns/serve/tun-smoke/tun-relay）
ui/                 单页控制台原型（npm run build 输出到 crates/sv-control/ui-dist，再被 include_bytes! 嵌入）
scripts/            真机测试脚本（均已改为读本地配置副本）
docs/superpowers/   spec 与实施计划
```

## 六、WFP 实验结论（省去重复试错）

- 接口条件 `IP_LOCAL_INTERFACE` 在 `ALE_AUTH_CONNECT_V4` 精确可用；
- 我方 app-id blob 与内核一致（用同 blob 的 BLOCK 能拦住引擎）；
- 同子层无条件 PERMIT 可覆盖 BLOCK；**带条件的 PERMIT 不可**；独立高权重子层也不可；
- `FWP_MATCH_NOT_EQUAL` 对 app-id 实际表现为"全匹配"；
- 结论：用户态无法表达"只放行自己"；要流量级放行/阻断只能走内核驱动，本项目不做。

## 七、转发语义（定稿）

- 只有真路由：把流量导到我们的虚拟网卡，由引擎处理。
- 引擎退出或崩溃 → 该路由消失 → Windows 自动回到默认路由 → 直连上网。
- 不实现 fail-closed：不写假路由，也不做策略路由。

## 八、全量接管与恢复（2026-11-21）

- `serve --tun` 默认只接管 `203.0.113.0/24`；`SMARTVPN_SCOPE=all` 才装 `0.0.0.0/1` + `128.0.0.0/1`。
- 安装前先钉 `127.0.0.0/8 → 127.0.0.1`；DNS 里若出现 `127.x`，**绝不**为它加出口路由（否则回环会被送到网关）。
- 装完立刻用**自己进程内的监听器**自检回环：连不上就整组撤销并记录 `rolled back`。
  （不要用"连接被拒绝"判断，坏掉的回环也会表现为拒绝。）
- 退出（含面板空闲关停）时先退路由、删网卡再退出。
- 万能恢复：`smartvpn repair` —— 删除遗留在 `0.0.0.0/1`、`128.0.0.0/1`、`203.0.0.0/16` 的路由，
  删掉残留的 `SmartVPN-Smoke` 网卡，若回环不通则重新注册 `127.0.0.1/8`（无需重启）。
- 重启安全性（已核对）：无持久路由、无残留网卡、无自建 WFP 过滤器、防火墙三个配置均启用、回环配置为默认值。

## 九、压缩前状态（2026-11-21 22:40）

### 现在怎么跑

```
cargo build --release -p sv-cli
target\release\smartvpn.exe          # 双击 = 托盘；右键 打开设置 / 退出
```

- 托盘常驻，控制面 `idle=0`（永不空闲关闭），端口随机、token 在 URL 的 `#t=` 里。
- 页面 = `ui/public/policy.html`（原型设计，已接真实接口）→ `npm run build` 拷进 `ui-dist` → `cargo build` 嵌进二进制。
- 改了页面必须走：`npm run build` → `cargo build --release -p sv-cli` → 重启托盘，否则看到的是旧页面。

### 已验证可用

- 策略文件读写（`/api/policy` GET/PUT/activate）、seeded 首次生成、坏文本 400 且不落盘。
- 弹窗新增/编辑/删除条目；多字段合成一条 `PROCESS: x + DST-PORT: 443 -> direct`；新条目插在 `ANY` 之前。
- 编辑回填：值不在候选里也保留（`fillModalDatalists(f)`）。
- 保存队列：`chain.catch` + 8 秒超时，一次失败不会卡死后续写入。
- 底栏：引擎未接管时显示本机连接，按进程聚合并按进程 IO 增量每秒重排；接管后切换为逐阶段判定。
- 验收：`scripts\accept.cmd`（单元测试 77 + 三路转发 + 收尾检查，返回 0/1）。

### 未解决（压缩后先看这里）

1. **端口下拉已改为纯观测值**（2026-11-21 修正）：删掉了手写的"常用端口" 22/53/80/8080，
   现在按出现频次排序、只保留 1–49151 的服务端口。根因还有一条：`sv-netinfo` 之前**只读 IPv4 表**，
   而这台机器的浏览几乎全走 IPv6，所以 80 端口事件根本进不来——已补 `MIB_TCP6TABLE/UDP6TABLE`，
   `is_visible()` 也放行 TimeWait/CloseWait 等短命状态（一次 HTTP 请求只活几毫秒）。
2. **连接列表改为"打开页面才开始采样"**（2026-11-21）：系统表是瞬间快照，一次 100ms 的 HTTP 请求
   两次轮询之间就消失了，看起来像"只有 443"。现在服务端在最近 15 秒内有人请求过 `/api/connections`
   时以 100ms 频率采样，并把消失的流保留 10 秒（带 `age` 字段，>0 表示已关闭）；没人看页面时采样停摆，
   空闲零开销。
3. **目的下拉只有 IP、没有域名**：`/api/connections` 来自系统连接表，只有 IP。域名要等引擎接管后从判定轨迹（traces 里的 `dst`）里拿，或在 TUN 层记录 SNI/HTTP Host。IPv6 字面量现在也作为候选（`2001:...`），回环与 `::1` 仍排除。
4. **计数与轨迹需要引擎接管**：`serve --tun` 未接管时 `kinds/stages/entries` 全是 0。
5. **全量接管真机验证未做**：`SMARTVPN_SCOPE=all` 有护栏（回环钉住、进程内自检、失败回滚、dry-run），但没有在用户机器上再验证；此前的测试曾弄坏回环，恢复方法是重注册 `127.0.0.1/8`（`smartvpn repair` 已实现）。

### 给 Agent 的启用指令（一次 curl）

改完 `%LOCALAPPDATA%\SmartVPN\policy.cfg` 之后，一条命令让核心重新加载：

```
curl -X POST "http://127.0.0.1:<端口>/api/reload" \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d "{}"
```

- 端口与 token 在 `%LOCALAPPDATA%\SmartVPN\panel.url` 里（每次启动写一次）。
- 不带 `text` 时只重读磁盘文件；带 `{"text":"..."}` 则先校验、写盘，再装载（一步到位，坏文本 400 且不落盘）。
- 返回 `{ok, group, entries, generation, tun, path}`；`generation` 每次装载 +1，可用来确认生效。
- 页面右上角的 **保存**（写文件）/ **启动**（写文件并装载）走的就是这两个接口。

### 真机接管实测（2026-11-22，管理员 TUN + 假节点）

```
ok=true proxied_ok=16 direct_ok=16285 rejected=0 cleanup_ok=true
captured 48542 / accepted 16303
分流: 命中 GEOIP: CN -> direct（示例站点 198.51.100.10:443）
清理: adapters=0 routes=0
```

- **`cn-cidr.txt` 现在随二进制内嵌**（`include_bytes!`），首次启动写入 `%LOCALAPPDATA%\SmartVPN\cn-cidr.txt`；
  文件存在时仍然以磁盘为准，可随时替换。没有这张表时 `GEOIP: CN -> direct` 永远不命中，国内流量会被静默塞进隧道。
- **IPv6 按原路直出，不接管**（2026-11-22 决定）：接管期间 `curl -6 https://alternate.example.test` 两次都是 200，
  而 v4 只有刚装好路由那一瞬间会失败（旧 socket 保留原下一跳），随后正常。WFP 过滤层是 `ALE_AUTH_CONNECT_V4`，
  路由也只加 IPv4 半默认，所以 v6 既不进隧道也不被拦。界面徽章在接管时显示「引擎运行中 · IPv6 直通」。
  （注意 `ipv6.example.test` 在无接管时也返回 000，不能用来判断接管行为，要用示例站点这类可达站点。）
- 直连测法有讲究：接管生效前发起的 curl 不会被抓到（旧 socket 保留原下一跳），
  要在接管装上之后再发请求。

- IPv4 数据面走通：28 条流判定 `Tunnel(0)`，假节点回复正常。
- 清理干净：`cleanup_ok=true`，事后 0 路由 / 0 网卡。
- **`direct_ok=0` 的原因是 IPv6**：接管只装了 IPv4 半默认路由（`0.0.0.0/1`、`128.0.0.0/1`），
  而 alternate.example.test 走 ``[2001:db8:...]:80/443``，根本不经隧道。要真正做到"全量"，需要同时接管 IPv6
  （`::/1`、`8000::/1` 并把 `::1` 钉在回环），或者明确声明只接管 IPv4。
- `routes` 删除现在按接口索引（`route delete … if <idx>`），并只清 `SmartVPN*` 适配器上的路由，
  不会误删 Clash/mihomo 的同类前缀。

### 域名从哪来（2026-11-22）

连接表只有 IP。域名只有两个真实来源，都已接上：

1. **TLS SNI**（接管后）：转发时读取客户端首个报文里的 ClientHello，解析 SNI，
   存进 `sv_net::note_name`，`/api/connections` 的 `name` 字段直接用它。实现在
   `crates/sv-net/src/relay.rs`（`sni_of` + `Prefixed` 读回应答流），有单测。
2. **Windows 解析缓存**（需要管理员）：`Get-DnsClientCache → Entry,Data`，
   在采样循环里每 15 秒刷一次。非提权时该命令返回空（`ipconfig /displaydns` 更是直接要提权），
   所以普通权限下这条拄不上。

实测（提权 `serve --tun --fake-node`）：`/api/connections` 出现
`203.0.113.30:443 → api.example.com`、`203.0.113.31:80 → cdn.example.com`。
反向 DNS 不可用（`192.0.2.53 → ...adsl-pool.example.invalid`，且每次 4 秒），没有采用。

### 为什么其他 VPN 不用管理员（2026-11-22）

Clash Verge 装的是一个**常驻的提权服务**（安装时一次 UAC，之后以 SYSTEM 运行），
GUI 自己不提权，只是这个服务的客户端。系统代理型 VPN 更简单：它们本身就是代理端点，
应用把域名直接发给它们，所以看得到域名。

本项目的对应实现（已落地）：

- `smartvpn install` → `schtasks /Create /SC ONLOGON /RL HIGHEST /RU SYSTEM` 注册任务
  `SmartVPN Engine`，运行 `serve --tun --idle 0 --port 17890 --publish %PROGRAMDATA%\SmartVPN\engine.json`；
- 引擎以 SYSTEM 常驻，数据文件（`wintun.dll`、`cn-cidr.txt`、`policy.cfg`、`sub-cache.yaml`）统一放
  `%PROGRAMDATA%\SmartVPN`，普通权限可读；
- 托盘无参数启动时先读 `engine.json`，能连上就把面板指向引擎（`http://127.0.0.1:17890/#t=…`），
  自己不再起一个废权控制面；
- `smartvpn install --uninstall` 删除任务与发布文件。

**不做隐式订阅拉取**：安装时只从本机已有的 Clash 配置副本里挑一个含 `proxies:` 的文件复制为
`sub-cache.yaml`，绝不请求订阅 URL。若那份配置是服务商的限流占位（`订阅过于频繁`），
`tun_note` 会直接显示"请在 Clash Verge 里手动刷新订阅后再启动"。

### 进程纪律（用户明确要求）

- 每次测试后必须输出：`0 进程 / 0 网卡 / 0 路由`（托盘在运行时允许 1 个，脚本用 `-AllowTray`）。
- 提权进程杀不掉时用 `Start-Process taskkill -Verb RunAs`。
- 测试前先确认服务端进程还活着（端口 000 说明实例已死，别在死实例上判断写入）。

## 十、压缩前快照（2026-11-22）

### 当前进程与地址

- 引擎：`target/release/smartvpn.exe`，SYSTEM 权限，单实例（`Local\SmartVPN-Serve` 互斥）。
  双击 = 自动 UAC 提权后运行（`ShellExecuteW runas`，隐藏控制台），不需要安装。
- 面板 URL：`%LOCALAPPDATA%\SmartVPN\panel.url`（同时写 `%PROGRAMDATA%\SmartVPN\panel.url`）。
- 最新实测：`tun:true`、`nodes:58`、`active_node` 会随真实流量更新。
- 停止：`taskkill /IM smartvpn.exe /F`（管理员）后 `smartvpn.exe repair`。

### 数据文件（注意：只有一个真相）

| 文件 | 位置 | 谁写 |
|---|---|---|
| `policy.cfg` | `%PROGRAMDATA%\SmartVPN`（存在时优先）否则 `%LOCALAPPDATA%\SmartVPN` | 面板 PUT / `/api/reload` |
| `nodegroups.json` | 同上（`ProgramData` 优先，启动时从用户目录复制一次） | 面板 PUT |
| `sub-cache.yaml` | `%PROGRAMDATA%\SmartVPN`（引擎以 SYSTEM 跑时） | 手动放入或 `install` 复制 |
| `engine.json` | `%PROGRAMDATA%\SmartVPN` | 引擎启动时 |
| `panel.url` | 两处都写 | 引擎启动时 |

**不要**再让两处各写一份：之前 API 写用户目录、relay 读 ProgramData（或反之），导致“面板改了没生效”。

### 已验证可用

- IPv4 全量接管 / 恢复：`0.0.0.0/1`+`128.0.0.0/1`、回环钉住、canary（节点+国内地址各探一次，失败自动回滚）。
- 规则：`PROCESS`（文件名或全路径）、`DOMAIN-SUFFIX`（TLS SNI + 明文 HTTP Host）、`IP-CIDR`、`DST-PORT`、`GEOIP: CN`、`ANY`；条件用 ` + ` 表示 AND。
- 三段流水线：`[gate] 准入`（whitelist 命中→继续，miss→`miss:`）→ `[gate] 拦截`（blacklist 命中→`miss:`）→ `[decide] 分流`（first-match，`default:` 可写 direct/block/tunnel N）。
- 分流的 `default:` 缺省是 **direct**（未设计的分流=bypass，不是 block）。
- 连接表：进程/域名/IP/端口/协议/状态/拨号耗时（`N ms`，标注 直连/节点）/结果（传输中/已转发/无响应/连接失败/已拦截）。
- 域名学习：name↔IP 表，30 分钟 TTL；命中规则时跳过等首包（trace 写“域名来自已学地址表”）。
- 节点选路：`组内顺序` / `计费优先`（倍率升序、档内按延时）/ `延时优先`（全组按延时）；`max_ms` 阈值（默认 500，最低 50）。
- 探测：真实 trojan 握手 + 204 往返（不是裸 TCP connect——中间设备会 0ms 应答）。只探测列表里（符合“限定名称含”）的节点。
- 被动→主动（实测闭环）：真实流失败（拨号失败/零字节）或连续 3 次超过 `max_ms` → `park` 该节点；
  冷却（默认 600 秒，`SMARTVPN_PARK_SECS` 可覆盖）→ 只做 TCP 连通性检查 → 通就 `note_probe(true)+unpark`。
  实测：`max_ms=50` 三次访问 → `parked:[hk-example-1]`；冷却 5 秒后 → `parked:[]`，日志
  `cooldown: … answered again, back in rotation`。
- 前端：2 秒轮询 `/api/state`（无专门推送；`/api/events` WS 只用于事件），出口“生效”显示 `active_node`。
- 节点列表顺序：**不通（`alive:false`，即 parked / 探测失败 / 连续失败）永远排在最后**，与
  `组内顺序 / 计费优先 / 延时优先` 无关；活节点内部才按所选模式排。`未探测` 不等于 `不通`。
  `/api/nodes` 带 `alive`、`parked`、`latency_ms`（探测值或 EWMA），页面每 20 秒或节点数变化时重取。
- 所有 API 响应带 `Cache-Control: no-store`（之前浏览器启发式缓存会让面板的节点顺序和计数“冻结”）。
- 节点组文件**热加载**：relay 每 2 秒看 `nodegroups.json` 的 mtime，变了就换内存里的配置，
  所以面板改 `order` / `max_ms` / `限定名称含` 不用重启引擎。
- 一次失败的探测不会把节点永久拉黑：真实流量走通（`note_ok`）会清掉 `probe_ok=false` 和 `fails`。
- 拨号有上限：`SMARTVPN_DIAL_MS`（默认 4000）包住 `open_tunnel`，黑洞节点不会拖到系统 SYN 超时；
  超时算一次失败并**在同一条连接里**换下一个候选。实测（`SMARTVPN_DIAL_MS=1500`，组内顺序 =
  [死节点, 活节点]）：第一条请求 2.4s 由活节点返回 302，三次后死节点 `parked`，之后只用活节点。
- 三次真实失败（不只是慢）也会 `park`：以前只把 `fails` 加上去，节点从此不进候选却永远不会被
  重新探测，等于永久拉黑；现在第 3 次即进入冷却，冷却后才重新探测。
- 面板高亮跟随**实际在用的节点**（`active_node`）；配置的起始节点只留一道细边，不再把死节点
  画成“生效”。
- **启动/刷新后自动全量探测**：等接管起来、节点集合稳定 8 秒后跑一轮（不与 canary、订阅写入抢），
  结果写进健康表，所以第一次打开面板就有延时数据，不用手动点「节点探测」。
- **订阅条**（页面顶部第二行）：地址输入框（`type=password`，只存本机 `subscription.url`）+
  「保存地址」+「重新获取订阅」。`GET /api/subscription` **只回掩码**（`https://host/…`），
  完整地址不落日志、不回显；`PUT` 校验 http(s) 并重置 10 分钟节流（换供应商不该被旧节奏挡住）；
  `POST /api/subscription/refresh` 只置标志，由持有节流器的循环真去取，取完自动再跑一轮全量探测。
- 探测失败先重试一次（换 `static.example.test` 目标），仍失败才算不通——避免一次抖动就把节点停用。
- 面板不再把展开后的 58 个名字写回文件：`GET /api/nodegroups` 带 `all` 标记，页面 PUT 时对
  “全部节点”的组发送 `members: []`，所以改排序/阈值不会把订阅钉死在当时那批节点上。
- 探测**不是定时轮询**：只在启动一次、刷新订阅一次、真实流失败后（≥15 秒限流）各一轮；空闲时
  `/api/subscription.probes` 不增长（实测 45 秒内保持 3）。唯一持续探测的是手动打开的「节点探测」
  窗口（1.3 秒一轮），关窗即停。该计数也显示在订阅条上（“探测 N 轮”）。
- 刷新后**不用重启**：解析出的节点通过 `sv_net::set_live_nodes` 交给转发面，relay 每条流读最新快照
  （名字/密码/端口都可能换）；新节点地址用 `sv_net::refresh_node_exempts` 补 host 路由（网关+物理网卡
  索引在接管时记下），否则我们自己的拨号会绕回自己的 TUN。面板拉完订阅会一并重取 `/api/nodegroups`
  （空 members 由服务端按当时的节点名展开，不重取就会显示旧名字）。
- 验收：`cargo test --workspace` 全绿（sv-net 24 项）；`scripts/accept.cmd` 三步判红；`scripts/check-page.mjs` 校验页面内联脚本语法。

### 已知缺陷 / 下一步

1. **传输层，不是包级路由**：直连和走节点都是“接住 TCP → 重新拨号”（tun2socks）。TLS 字节和 SNI 保留，源端口不保留；UDP/QUIC 完全不转发。要真路由需 WinDivert/WFP callout 驱动。
2. **IPv6 不接管**：只走 IPv4 半默认路由；v6 走原路（用户决定）。
3. **节点恢复只验证连通性**：转发能力无法探测，所以 10 分钟后探通就放回，可能仍不好用（用户已接受）。
4. **探测/选路的持久化**：`parked` 状态只在内存，重启丢失（可接受，重启即重新开始）。
5. **面板排序 UI**：延时优先会写完 members 顺序；计费优先同理。列表里的“生效”是 `active_node`，可能与配置的起始节点不同，属预期。
6. **`default:` 与 UI**：面板会写 `default: direct`；旧的 `default: block` 文件仍能读。

### 环境变量

- `SMARTVPN_SCOPE=all`：`--tun` 时自动设置，全量接管；手动改为其它值可做范围测试。
- `SMARTVPN_PARK_SECS`：节点冷却秒数（默认 600，测试用 5）。
- `SMARTVPN_LOCK_NAME`：单实例互斥名（测试用，避免和运行中的引擎冲突）。
- `SMARTVPN_TAKEOVER_DRYRUN=1` / `SMARTVPN_TAKEOVER_PROBE=force-fail`：接管演练。
- `SMARTVPN_POLICY` / `SMARTVPN_NODEGROUPS` / `SMARTVPN_CN_TABLE`：覆盖文件路径。
- `SMARTVPN_FETCH=0`：禁止自动拉订阅（默认开启：缓存超过 1 小时即拉取，启动时判断一次，运行中也每小时判断）。

### 代码审查（2026-11-22，四路并行）已修

- 引擎监督循环：`run_relay` 每 120 秒正常返回一次，旧代码把“正常结束”算成一次中断，六次后（约 12 分钟）
  永久放弃转发。现在成功返回会清零重试计数。（**已过时**：清零只是把每小时一次的拆机容忍下来，引擎后来传的是
  3600；2026-11-28 起引擎传 `0`，根本没有时钟 —— 见 §四十）
- `measure()` 旧实现把参数 `nodes` 用整份订阅覆盖，所以“只探一个节点”实际探了全部 58 个，`probe_ok()`
  还取第一个完成的节点结果；现在只探传入的列表，`probe_ok` 按名字取行。
- `dial_out` 在被 TUN 接管时不再回退到普通 `connect`（那会连进自己的 netstack，死节点探测成“通”）。
- 接管只在两条半默认路由确实添加成功时才 `mark_takeover(true)`；半默认缺失会明确写 notes。
- 豁免路由只在 `route add` 成功后才记为已豁免（失败会一直重试而不是永久跳过）。
- `copy_bidirectional` 的错误不再被吞掉：记一次节点失败并写进轨迹（客户端连接已被消费，无法同连接换节点）。
- 显式成员列表全部失配（订阅改名/删除）时回退到 fallback，不再悄悄扩大成“全部节点”。
- 单实例互斥量改为 `Global\`（会话 0 的 SYSTEM 任务与用户会话共享），并在 `CreateMutexW` 前 `SetLastError(0)`。
- 面板保存新订阅地址时若正好有拉取在跑，门限重置会被记住而不是丢掉；自动刷新循环每次重读 `subscription.url`。
- `--fake-node` 或占位（127.0.0.1）订阅不再发布给转发面。
- 面板：`未命中` 下拉改绑 `[decide] default:`（原来只写全局 `miss:`，删掉 ANY 兜底后默认仍在走隧道）；
  `ANY` 兜底识别兼容 `RAW "ANY:"`；正在输入的阈值/搜索框不再被轮询重建冲掉；节点恢复后红点会清；
  `active_name` 优先于索引显示；拉取等待循环等“获取中”出现再判断结束。

### 安全检查（第三路）已修

- 所有配置写入改为“私有临时名 + `create_new` + rename”（`sv_model::atomic_file::write`）：固定 `.tmp`
  在用户可写目录里是硬链接目标，提权进程会顺着链接覆盖任意可写文件。
- 订阅拉取：禁用跟随重定向（避免从 SYSTEM 打本机/内网，SSRF）、限制响应 8 MiB、reqwest 错误用
  `without_url()`（否则日志和 `/api/state.last_error` 里带完整订阅 token）。
- `PUT /api/nodegroups` 校验结构（三个对象、字段类型），`GET` 对旧的非对象数据跳过而不是 panic。
- 订阅节点名在解析时剥掉控制字符（防日志伪造 / 终端转义注入）；面板对 `max_ms` 做数值化与转义。

### 不做的事（明确禁止）

- **不要自动改全局 IPv6 路由**。试过“接管时把 `::/1`、`8000::/1` 指到 TUN，强制浏览器回落 IPv4”：
  本机 IPv6 本身不通，装上后等于把整机 IPv6 黑洞，强杀引擎还会把路由留到接口消失，用户因此断网重启。
  已全部回退；`repair` 里只保留“删除 SmartVPN* 适配器上的这两条”的清理逻辑。
  页面半加载的正解是用户自己在网卡属性里禁用 IPv6（或换有 IPv6 的网络），我不代劳。

### 仍未处理（已知风险）

- 接管时先枚举**本机真实解析器**（IP Helper `GetAdaptersAddresses`），再补 `SMARTVPN_DNS` / 114/202，
  并把“解析节点主机名”挪到任何路由安装之前——否则主机名节点在 half-default 之后解析会被自己的 TUN 吞掉。
- **接管 canary 在 `start_session` 之前跑**：此时 TUN 适配器还没有会话，Windows 会退回物理路由，
  检查偏宽松（不会误报失败，但也没证明 TUN 这一跳通）。建议在会话起来后再跑一次真正穿过 TUN 的探测。
- **崩溃后 `/32` 豁免只靠进程内记录**：`repair` 看不到进程已死的记录（运行期新增的有 `EXTRA_EXEMPTS`，
  初始那批没有）。彻底做法是把已加豁免写进文件，`repair` 读取后删除。
- 豁免/探测都只处理前 64 个节点；超过 64 个的订阅末尾节点可能没有 /32。
- **令牌与订阅地址落在 `%PROGRAMDATA%`（Users 可读）**：同一台机器的其他本地用户能读
  `engine.json` / `panel.url` / `engine.log` 并驱动 SYSTEM 引擎。单用户机器上可接受，多用户机器需要
  收紧 ACL（只给 SYSTEM + 当前用户）或把控制面改成命名管道 + 用户 SID 校验。
- 引擎监督循环原来把“正常运行到时间预算”当失败，六次后放弃转发；已在 `report.ok` 分支清零（连带把
  `run_relay` 的 120 秒硬上限去掉，它每两分钟会掐断所有连接）。（**已过时**：那条“去掉”只是换成 3600，
  机器仍然每小时被拆一次；现在 `seconds = 0`，生产路径上没有任何 deadline —— 见 §四十）

### 退出与清理（实测）

- 退出有三条入口：托盘菜单「退出」、瘦托盘（双击时复用已在跑的引擎）退出、`smartvpn.exe quit` /
  `POST /api/quit`（带 token）。三条都会让引擎 `request_stop()` → 删路由/适配器 → 进程退出。
- relay 的 accept 循环原来只在超时分支看“流量上限”标志，不看全局 `stop_requested()`，所以托盘退出后
  线程要等满预算（一小时），`join` 卡住、路由留在机器上——这正是“退出后 IPv4 仍被劫持”。
- 收尾有界：relay 10 秒不退出就强制 `repair()`；最后 `std::process::exit(0)`，避免 Runtime drop 等
  不可取消的 `spawn_blocking`（托盘消息循环）而永不退出。
- 实测：托盘引擎与无托盘引擎都在 `/api/quit` 后 1 秒内进程消失、两条 `/1` 路由归零，`alternate.example.test` 302。

### IPv6 接管（2026-11-22 实测）

- TUN 配 `fd00:53::1/64`（关闭 DAD），装 `::/1`、`8000::/1` 指向 TUN，与 v4 半默认路由同表登记、同路径删除。
- MTU 1280：smoltcp 在 `Medium::Ip` 下会丢弃超过接口 MTU 的 v6 出站包，而 TUN 侧收不到 ICMPv6，PMTUD 无从工作。
- v6 canary 拨号到自家 `/64` 内的 `fd00:53::2:80`：只有真的进了 TUN 才能完成握手；失败只回滚 v6，不影响 v4。`SMARTVPN_V6_CANARY=off|<addr:port>` 可关或改用真实目标。
- 直连 v6 的出口也 pin（`IPV6_UNICAST_IF`，索引用主机字节序），否则直连会绕回自己的 netstack。
- 实测：v6 请求 `[2001:db8::10]:443` 出现在轨迹里并走节点（`tw-example-2`），TLS 0.97s、首字节 1.6s；`/api/quit` 后进程、v4/v6 路由、v6 地址、适配器全部归零；`taskkill /F` 后同样为 0，`repair` 报 `Z left = 0`。
- 规则：`IP-CIDR` 支持 v6 且不跨族匹配，非法前缀在解析期报错；`GEOIP: CN` 对 v6 明确为假（表只有 v4）。

### IPv6 直连：能通，但出境丢包极高（2026-11-22 更正）

- IPv6 本身是通的：国内目标正常；出境（联通方向）**丢包率极高**，所以跨境 v6 直连会超时或截断。
- v4/v6 默认路由都在同一块物理网卡（`ifIndex 9`）；`IPV6_UNICAST_IF` 用 host 字节序被接受（net 序返回 10022）。
- 直连拨号有 4 秒预算（`SMARTVPN_DIRECT_DIAL_MS`，下限 500ms），失败写进轨迹：
  `direct dial [2606:…]:443 failed: connect to … timed out after 4000 ms`，流记 `dial_failed`。
- 之前观察到的 v6 "成功"（404 / 4.5s）是**走隧道**的；直连到跨境 v6 目标在当前链路下基本都会失败。这是链路质量，不是引擎缺陷。
- 结论：跨境 v6 想稳定，需要走隧道；智能路由探测到 v6 高丢包/慢 → 判 `tunnel` 即可。

### 两份列表的语义（旧文档写错过，以此为准）

- `[gate] 准入` 与 `[gate] 拦截` 是**访问控制列表**，不是路由段。
  - **空列表 = 该段不生效**（直接放行到下一段）。
  - **有内容 = 生效**：白名单模式下"命中 → 继续下一段"，未命中 → 走 `miss:` 的处置；黑名单模式相反。
- `[decide] 分流` 才是选路：first-match，未命中用 `default:`。
- 因此 `miss: direct` 的含义是"被生效的准入列表拒绝的流量 → 直连"，这是设计意图，不是短路 bug。
- 想让某个域名走隧道：把它加进生效的白名单（命中 → 继续 → 分流 → `ANY -> tunnel`），或者把 `miss:` 改成走节点。

## 十一、压缩前状态（2026-11-23）智能路由

### 已实现（有提交）

| 提交 | 内容 |
|---|---|
| `44eec75` | `crates/sv-smart` 纯模型：四态、`classify` 真值表、两次迟滞 + 60s 驻留、手动锁定、后缀匹配、请求模板/解析来源校验；22 项测试，无 I/O |
| `e44eca6` | 接线：`sv-net` 进程内 `Arc<Smart>` 快照；relay 在 `eval` 前问智能阶段，命中不调 `eval`；按 `group_id` 解析节点组；`smart.json` 热加载；`/api/smart`；`domain_unknown` 计数 |
| `25c4b8e` | 轨迹与统计：`Trace.smart = {entry, decision}`；`Runtime` 单独计 `smart_hits`，不进 `unmatched`/`stage:entry`；轨迹行带 `smart` |
| `05abaa2` | 页面只读「智能路由」卡（lane 第一个子元素）：域名、状态、方法、间隔、命中数；空态提示 |
| `389e153` | `/api/runtime` 返回完整 200 条轨迹环（原来只切 40 条） |
| `0686fd9` | `sv-net/src/resolve.rs`：A/AAAA 查询（多解析来源、CNAME 一跳、v4 pin）、候选并行测速、缓存 60s 下限/300s 上限；仅在 `force_v4`/`force_v6` + 有域名时替换直连目标。真机已验证：alternate.example.test→v4 `198.51.100.20`（4 候选/15ms）、v6 `2001:db8::20`（2 候选/17ms） |
| `90d28b4` | `PUT /api/smart`：`sv-smart::prepare_for_write` 纯校验（版本/组/64 上限/去重/裸主机名/间隔下限/强制族必须手动/字面 IP 解析器/HTTP 模板），原子写；GET 增加无损 `smart` 基座与 `smart_problem` |
| `03a5df3` | `sv_smart::Window`：5 分钟被动窗口（边界含 300s、64 条上限、中位拨号、失败/截断占比）；`summary` 必须带阈值，和 `verdict` 同一口径 |
| `1739c8b` | 主动探测调度：每域名按 `interval_s`±10% 抖动、≥60s、并发 4；tcp/tls/http；失败=慢、无地址=缺席、不可 pin/接管未就绪=inconclusive 不投票；**只在 `apply()` 提交迁移时**合并写盘（否则 2s 热加载会把 pending/streak 冲掉） |
| `e4658dc` | 页面配置弹窗：节点组、解析来源、域名行（方法/间隔/状态/手动/删除）、行内 400 错误、保存后刷新卡片；真机走通「添加 alternate.example.test force_v4 → 2s 热加载生效 → 删除 → 空态」 |

### 做完验证（§13）

- 自动迁移实测：`service.example.test` 两族直连都不通 → 两轮后 `free → tunnel`，`generation=1` 落盘，用户字段不变，卡片无「手动」徽章。
- `pin` 不再恒为 null：探测把实际拨通地址/来源/耗时写进去；`tunnel` 清空，`free` 取更快族。
- 卡片每行显示最近一次两族结论（快/慢/无地址/不可信）与当前出口。
- 被动闭环实测：3 次被墙流量 → `samples 6 / triggers 1` → 探测执行 → `free→tunnel`。
- HTTP 探测实测（`auto_http`）与请求编辑器实测（`HEAD /robots.txt` + `{host}` 原样往返）。
- 「测试」按钮已接线：每行立即双栈探测，显示两族 kind/建连耗时/选中地址与可展开候选表（`来源 → 地址 → 建连ms → 选中/未选中`）；`POST /api/smart/test` 复用调度器的 resolve/rank/method 探测与预算，不写 `smart.json`、不调用 `Domain::apply`。路由单测覆盖 200/400 与只读性；真实接管下的双栈实测留给整机验收。
- 节点组缺失时卡片显示「节点组缺失 → 直连」。

### 域基线（2026-11-24，未提交；**2026-11-28 已作废并整条删除**，见文末「四十二」）

- 每个智能域名一条**自适应分段折线**：`t`=本地当天分钟，初始单段 800ms 水平线；`α=0.05`；只存控制点（≤32），不存样本数组。
- 只喂真实直连流的 `dial_ms`；探测的 TLS/HTTP 往返（method 总耗时）和隧道节点握手都不进曲线。
- 键 = `(domain, egress_fp)`；换网卡/默认网关重置为 800ms；pin/DNS 变化不清空。
- 连续 3 个**向上**越界样本才分裂（取三样本中位数）；持续变快用 EWMA 收敛，保证「0–8 点一条直线」。容差 `max(50ms, 20%)`；值域 50–4000ms；首尾环形连续（`last(1440)==first.v0`）。
- 突发：5 分钟桶，失败桶或 `ewma > max(150ms, 基线×1.5)` 计 breach；连续 2 桶触发一次 `request_now`，5 分钟冷却（取调度器真实 `last_probe`）。
- `Window` 只保留失败通道：`verdict` 的 `slow_ms` 固定 4000（拨号预算），延迟判定只有基线一条。
- 持久化 `smart-baseline.json`（version 1，原子写，5 分钟/32 样本/退出落盘；`install_smart` 按当前域名裁剪）。卡片每行多一行只读 `基线 HH:MM Nms · 当前 Nms（N×）· 突发 n/2`，无可编辑输入。
- 测试：`crates/sv-smart/tests/baseline.rs` 15 项（平直/分裂/合并/插值/收敛/上下限/突发冷却/真实探测冷却/degraded/键失效/序列化/失败桶/跨零点）；`sv-net` 覆盖 `Window` 只保留失败触发与直连才喂基线。
- 验收：`cargo test -p sv-smart -p sv-net -p sv-cli -p sv-control`；`cd ui && node build.mjs && node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html && cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html`。

### 未实现（§13 剩余）

1. 长连接说明与「探测结果 → 已有连接不重连」的界面提示；
2. 长期观察：真实网络下的自动迁移/恢复是否抖（驻留 60s + 两次一致已生效）；
3. `degraded` 目前只在卡片显示，策略流水线里没有对应可视化。

### 关键语义（不要再搞错）

- 智能阶段**优先于** `[gate]` 与 `[decide]`；命中即决定，命中域名原有规则（含拦截）不生效。
- 空 `members` = 全部节点（默认 A/B/C 都是空成员）；只有 id 不存在才降级。
- `[gate]` 空列表 = 该段不生效（已修，`f2d1ec1`）；有内容才按名单判定，未命中走 `miss:`。
- `miss: direct` 是"被准入名单拒绝 → 直连"，不是 bug。
- `force_v4`/`force_v6` 由**托管 hosts 段**实现；继电器不再替换直连目标。

### SmartEgress 自报限制（写进实现说明）

CNAME 只跟一跳；有物理 pin 时跳过 v6 解析器；系统解析器路径无法 pin（公网系统 DNS 会被 TUN 捕获）；无 DoH/TCP 回退/EDNS 选项处理；缓存键不含解析器集合与端口（改解析器 60–300s 后生效）。

### 当前运行时事实

- 引擎运行的是**当前代码**（主动探测 + 被动窗口 + 触发 + 测试按钮 + 模式下拉）。
- `smart.json` **有用户自己加的 `service.example.test` 条目**（`state: free`、`manual: false`）——不要再用"还原为空"覆盖它。
- 面板地址每次重启都变，以 `%LOCALAPPDATA%\SmartVPN\panel.url` 为准；根路径现在直接服务控制台。
- 卡片上的 `命中 / 直连 / 隧道 / 无域名` 都是**进程内累计**，重启归零；`无域名` 只在至少有一个配置条目时增长（UDP 不经过中继，只算 TCP 流）。
- hosts 里的手工行 `203.0.113.9 api.app.example.com` **已删除**（备份 `hosts.smartvpn-<timestamp>.bak`）。
- `smart.json` 目前只有 `service.example.test`（`free`）。`app.example.com` / `api.app.example.com` **不再由智能路由管理**；两者实测仍可直连（`/v1/models` 401、apex 200，apex 偶尔 10s）。因为条目现在**只接受确切主机名**，若要接管子域必须逐个添加（例如 `api.app.example.com`）。
- 手动语义：手动 `force_v4/v6` 只探该族、不投票，但仍会被"变慢"提前触发；**手动隧道不探测**（自动推导的隧道继续探测以便恢复）。
- 匹配：`NAME_IPS`（IP→域名，30 分钟 TTL）仍可能把同一 CDN IP 的其他站点归到已学名字上，命中只决定走向，不改变实际连接目标。
## 十六、订阅自动拉取与流量读数（2026-11-23 晚）

- **自动拉取恢复为产品默认**：`subscription.url` 由面板维护；`seed_from_cache` 按缓存年龄决定 `next_at`（间隔 1 小时）。启动时缓存 >1 小时立即拉取，运行中满 1 小时再拉；失败路径仍是 600s 短重试。`SMARTVPN_FETCH=0` 可关闭自动拉取（测试/离线）。
- **真机**：缓存 2.5 小时 → 启动即拉取（`sub-cache.yaml` mtime 22:28:12，节点 75→74，无错误），`/api/state.next_refresh_s=3574`（约 1 小时后）。
- **流量读数**：`/api/subscription.traffic` 暴露 `left/total/expires_in_days/reset_day`；面板第一行「应用」按钮前显示 `流量 <已用流量>/<总流量> · <剩余天数> 天到期`（剩余 <15% 变红）。数据来自订阅里的「流量重置」说明行，不额外请求。

## 十五、节点排序与当前节点判定重写（2026-11-24）

方案：`docs/superpowers/plans/2026-11-24-node-selection.md`（两轮审查后实施，再经代码/对齐审查修一轮）。

- **唯一判定者**：`sv-net::select`。`rank()` 输出确定全序；`selected = rows 中第一个 usable`，usable 仅 `Alive`（已验证且延时 ≤ max_ms）。
- **状态类**：Alive → Slow → Unverified → Dead → Parked。超过阈值的 Slow 与「不通」同待遇：排最后、不被选中；全部超阈值时 `selected=null`。
- **模式 key（仅可用段）**：cost=`(multiplier, latency)`；latency=`(latency, multiplier)`；配置序=`config_index`。`max_ms` 默认 500、下限 50，不再有任何「起始节点豁免」。
- **删除**：`ACTIVE_NODE` 全家、`groups::candidates`、`health::rank`、probe 缓存、`recover_from_trouble`、裸 TCP 冷却、面板 `rowsFor/liveNode/effName/latOf/isDeadNode/nodeUsable/syncOutlet/sett`。
- **面板零排序**：出口栏只读 `/api/selection`（原子快照，含 rows/selected/phase/revision），revision 变化才重画；`health_rev` 只更新延时文本。
- **证据一致性**：探测轮与真实流都带 `nodes_rev`/endpoint token；改名但端点唯一相同的节点沿用证据（含 parked）；整轮探测原子写入；常规/按组探测跳过 parked，只有冷却/trouble 显式 `names` 可以强制探测（`force`）。
- **探测生命周期**：`probe_all_req` 粘性到真正开始；`probe_pending/inflight` 在空轮/stale 也清零；stale 轮不再把 `0/0 可用` 写进订阅状态。

真机：`/api/selection` 三组 invariant 全真（selected=首个 usable、可用段在前、cost 单调）；`max_ms=1` 时三组 `selected=null`（39 个 Slow + 36 个 parked），恢复 500 后重新选中首个 Alive；面板显示「生效（新连接）」，文案为「超过该值视为不可用：排到最后，不选中」，无「自动切换」。`cargo test --workspace` 25 个目标全绿。

## 十四、HTTP 探测改为标准 URL（2026-11-23）

方案：`docs/superpowers/plans/2026-11-23-http-probe-url.md`（两轮审查后实现，再经代码/对齐审查修一轮）。

- UI：每行一个真实网址输入（`https://host[:port][/path][?query]`），原始报文折叠进「高级」；空=默认 `https://<行域名>/`；网址主机必须等于行域名，页面与服务端都拒绝；新行粘贴完整 URL 自动填行域名；测试结果显示“目标 TLS/明文 :port”。
- 引擎：`url` crate 解析出 `Target{kind,tls,host,host_header,port,path_and_query}`，排序、拨号、重试、SNI、Host 全部取它；`PROBE_PORT` 删除；`http` 走明文、`https` 才 TLS；非默认端口进 Host；`Kind::Invalid` 绝不回退 443。
- 校验：写路径/测试接口严格（scheme、userinfo、端口 0、host 一致、GET/HEAD）；加载路径宽松，旧文件（host 不符、tcp+URL、大写 scheme）照常加载，探测时记 Invalid 不拨号。`is_http_url` 用 URL 解析判定，scheme 大小写不敏感。
- DNS 缓存键加入解析器指纹（改解析器立即生效，不再等 60–300s TTL），并清理过期项。
- 测试隔离：发布全局快照的测试统一先拿提示通道锁，修复偶发红与自锁死锁。

真机证据：`http://example.com/` → port 80、tls=false、fast；`https://example.com:80/` → 建连后失败；`https://alternate.example.test:8443/` → 报告 8443 且无法建连；`https://alternate.example.test/s?wd=1` → 443/TLS/fast；host 不符与 `ftp://` → 400；`tcp`+URL → 归一化为空、443/TLS；`HTTPS://` → 接受并 443/TLS。解析器列表切换后测试来源立即随之变化。

## 十三、压缩前快照（2026-11-23 晚）

### 已完成的实现（Plan 1–6，全部提交）

- 纯文本托管段 `sv_smart::hosts`、写入器 `sv_net::hosts_file`（ReplaceFileW 带备份/恢复、字节级保留、UTF-16 拒绝、刷缓存可重试）；
- 单状态下拉 `自动/强制 IPv4/强制 IPv6/隧道`，`check-page.mjs` 结构守卫（禁用 `sm-state/sm-mode/sm-manual`，正则断言唯一选项表）；
- 探测语义：自动双栈投票、手动强制族单族不投票但参与变慢触发、手动隧道停探、自动隧道继续；状态变化走 `request_prompt` 独立通道；
- 每轮探测结束同步一次；启动 `repair→install→sync`；退出/`repair`/卸载先停活引擎再清理；
- `pin` 持久化（同地址不重写，忽略 `at_ms`）；free 也写 hosts；候选上限 4；两次失败重解析；
- 审查修复：族错配、失败分类（方法失败保留旧 pin + warning，硬拨号失败跳过）、`written_pins` 零写入扫描、release 测试安全、反向顺序同步测试。

提交尾部：`78ae163`（审查修复）、`48f65c6`（退避/flush/测试安全）、`030a57b`（验收记录）。

### 当前运行时

- 以下真机证据中的主机名、IP 与 CDN 名称已归一化为文档/合成值；保留测量语义，不是原始抓包。
- 引擎重启后复用 `engine.json` 的 `port`/`token`（`cf4c80a`）：`pid` 会变，`port`/`token`/`panel.url` 不变，已开标签页 2 秒内自行恢复；显式 `--port` 仍优先，端口绑不上才退回随机。
- `smart.json`：仅 `service.example.test`（`free`，auto），pin `192.0.2.10`；
- hosts 托管段：`192.0.2.10	service.example.test` 一条；
- 桌面残留一个模态错误框 pid 26080（`错误: …smartvpn.exe`，来自重建期间重复启动），杀不掉，需手动 Esc/确定。

### 未闭环（下一会话从这些开始）

1. ~~状态切换 prompt 延迟未证明~~ —— 已闭环（`interval_s=3600` 排除周期探测干扰）：PUT accepted 09:04:43.676 → `prompt requested` 09:04:44.721 → `prompt -> probing` 09:04:44.721，**请求到消费 <1ms，PUT 到请求约 1.04s**，这 1s 来自 smart 文件 watcher 的重新加载节拍，不是调度器周期。新增条目同样 <1ms（38.719034→38.719145）。日志行覆盖 `prompt requested` / `prompt requeued` / `prompt -> probing` 三段，可区分「没发」与「发了但排队」。写日志用 `Mutex<File>` 作 writer，锁覆盖整条事件，避免多线程交错。
2. **仍无真机证据**：变慢触发提前探测、写失败 5s→30s→5m 退避、DNS flush 失败重试、用户冲突跳过、自动隧道继续探测（github 自动隧道样本当时 hosts 为空是正确行为）。
3. `pin.source` 仍是常量 `probe`，丢失真实解析来源；系统解析器为空时直接写 hosts 的污染风险仍在（已记录）。
4. `degraded` 仅数据层，无界面呈现。

### 验收已证明（详见 §十二）

启动重建 7.26s 且 `probe:null`；free/force v4/force v6 写入与解析器只返回该条；v6→v4 切换后 hosts 改写；手动隧道 130s 内 `probe.at_ms` 不变；quit 后进程 0、托管段消失、sha 回基线；单下拉 DOM；实时字节增长。

## 十二、托管 hosts 验收记录（2026-11-23 实机）

基线（无托管段）sha：`3e9feafa1eecb71c5f7412c42d180d4f17b5a97d9f7bf4521733afde77c5ee78`

- **启动即刻重建（排除首轮探测的干扰）**：把 `next_check_ms` 推到 10 分钟后重启；托管段在 **7.26 秒**出现，且同一时刻 `/api/smart.probe == null`（首轮探测根本没跑），`hosts.written=1`——证明写入来自启动重建，而不是探测。
- **free 写最优地址**：`service.example.test` → `198.51.100.10`；`GetHostAddresses('service.example.test')` 只返回该条；HTTPS 200（证书对 service.example.test 有效，属示例 CDN 承载，不是污染答案）。
- **强制族**：临时加 `alternate.example.test` 强制 v4 → 5 秒内写入 `198.51.100.20`；删除条目后托管段只剩 `service.example.test`，alternate 解析恢复正常多地址。
- **退出清理**：`POST /api/quit` → 进程 0、托管段消失、sha 回到基线。
- **单下拉**：真实页面每行 `select.sm-choice` 恰好 1 个、无 `sm-state/sm-mode/sm-manual`、选项序列 `auto,v4,v6,tunnel`；卡片显示 `hosts 钉住 <ip>`（无“出口”误导）。
- **实时字节**：下载期间 `/api/runtime.live` 与 totals 同步增长（采样 91KB→1.6MB/10s）。
- **族互换**：`alternate.example.test` 强制 v6 → 5 秒写入 `2001:db8::20`，`GetHostAddresses` 只返回该 AAAA；切强制 v4 → 45 秒后托管段变为 `198.51.100.21`，解析只返回该 A。
- **手动隧道停探**：`alternate.example.test` 设为手动隧道后等待 130 秒，`probe.at_ms` 完全不变（自动隧道仍会探测，由单测覆盖）。
- **当前线上**：`service.example.test` 为自动 `free`，pin `192.0.2.10`（探测 135ms），托管段只有这一条。

已知限制：解析来源为空时使用系统解析器（本机解析可被污染）。当前 `service.example.test` 的归一化实测记录为可验证地址（证书有效），但"把单一系统解析结果直接写 hosts"仍是风险面；后续可选：要求至少两个来源一致，或对 443 做证书校验后再钉。

### 关键命令

```
# 构建（顺序不能错：先杀进程，否则 release exe 被占用）
taskkill /IM smartvpn.exe /F
cd ui && npm run build
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
cargo build --release -p sv-cli

# 启动（双击等价）
target\release\smartvpn.exe            # 自动 UAC + 托盘 + 引擎

# 单实例验证：第二个实例会打印并退出
target\release\smartvpn.exe serve --tun

# 测试 / 验收
cargo test --workspace
scripts\accept.cmd

# 清理
taskkill /IM smartvpn.exe /F   # 管理员
target\release\smartvpn.exe repair
```

### 环境事实（别再猜）

- 本机 DNS 被污染：`nslookup service.example.test 192.0.2.53` → `198.51.100.53`（Twitter 段）/`2001:db8::53`。
  所以“google 打不开”多半是 DNS，不是规则；隧道按域名 CONNECT 可绕开。
- 代理/系统代理已移除（用户明确：我们做路由/转发，不做代理），`ProxyEnable=0`。
- 订阅：`%PROGRAMDATA%\SmartVPN\sub-cache.yaml`（58 节点，真实）。不要自动拉订阅。
- 旧文件：`%LOCALAPPDATA%\SmartVPN\nodegroups.json.bak` 已无意义（可删）。

## 十七、断网事故：资源耗尽与拆除缺陷（2026-11-24）

事故：断网后用户关掉 SmartVPN，之后整机网络（含局域网）全死，禁用网卡都挂住，直到断电重启才恢复。
用户态无法证明根因；代码审计找到具体贡献项，本轮改掉它们——不是“再加固一层”。

接管写的是半默认路由：`0.0.0.0/1` + `128.0.0.0/1`（v4）、`::/1` + `8000::/1`（v6）。
文档里永远不要写成 `0.0.0.0/0`。

### 缺陷 → 修法

| # | 缺陷（旧行为） | 现在的实现 |
| --- | --- | --- |
| A | Wintun→netstack 用 `unbounded_channel` + 每包 `to_vec()`：netstack 排不动时无界积压，死链变成内存/CPU 螺旋 | `channel(RX_QUEUE_CAPACITY=2048)` + `try_send`；满了丢弃并累加 `RX_DROPPED`，日志 ≤1 次/秒（带累计值）；`rx_dropped` 进 `RelayReport` 和 `/api/state` |
| B | 诊断用 `seen` map（captured→目的）无界 | `SEEN_CAP=2048`，满了不再插入，只累加 `seen_overflow`，报告里写清“计数未记录” |
| C | 拆除只在 `run_relay` 末尾；`Cleanup::drop` 只有 `Arc::try_unwrap` 成功才删 adapter；路由在尾巴上删 | `Cleanup` 同时持有 adapter 与路由表；`teardown_routes()` 无条件先删路由（与 adapter 引用计数无关），`teardown_adapter()` 之后尽力删设备（`session.shutdown()` 后有界等待 1.5 s + 重试一次 + 每步记日志）；早退路径与 panic 走 `Drop`，同一顺序 |
| D | tokio 运行时之外没有任何看门狗 | `sv-cli` serve 路径起一条**独立 OS 线程**看门狗：arm 条件是 `QUIT_REQ` **或** `SHUTDOWN_REQ`（serve 拆除开头同步置位，`ShutdownArmGuard` 保证任何 `?` 早退也置位），绝不看 `sv_net::stop_requested`。判据是**心跳**而不是墙钟：`sv_net::relay::progress()` 每完成一步（删路由、删 adapter、adapter 等待轮询、session 起/重试、退避 sleep 每 500 ms）就 +1，只要它在动就不算卡死；连续 `WATCHDOG_IDLE_BOUND=10s` 无变化才清扫（`repair_bounded(10s)`）并 `exit(1)`。relay 线程返回、`CLEAN_SHUTDOWN` 置位、或清扫已被别人认领 → stand down。不依赖 tokio |
| P0-2 | serve 发现 relay 没回来时只打一条 warn 就 `exit(0)`：可能和看门狗同时扫，也可能在清扫进行中就退出 | 清扫只有一个主人：`TEARDOWN_CLAIMED` 原子认领，`TEARDOWN_DONE` 表示落地。抢到的一方同步跑 `repair_bounded(10s)`，没抢到的一方有界等它完成；两条路都不再 `exit(0)`，而是 `exit(1)`，且绝不把 `CLEAN_SHUTDOWN` 置位 |
| P1-3 | `repair` 的 30 s 预算不覆盖豁免 /32 清扫；relay 尾巴的 `remove_extra_exempts()` 也无界，失败/没跑到的条目被忘掉 | `remove_extra_exempts_bounded(deadline) -> (removed, left)`：每条命令取 `min(剩余预算, 3s)`，**没跑到的尾巴和删除失败的条目都重新登记**，下一轮 `repair` 仍看得见。`repair_bounded` 第一步与 relay 尾巴（5 s）都走这个版本 |
| U2 | 节点 dial 是普通 `TcpStream::connect`，不钉出口网卡，而且**解析两次**：dial 前查一次路由、`sv_out` 内部再解析一次名字。多 A 记录 / TTL 轮换时，被豁免的和被 dial 的可能不是同一个地址，SYN 回到自己的 TUN，握手被自家 netstack 完成、流死掉而节点看起来健康 | dial 前 `ensure_node_addr(&node, 2s)`（`spawn_blocking` + 2.5 s 超时）：**解析一次**（≤4 个 A 记录），`pick_exempt_addr` 按顺序试，`route print` 查是否已有路由，没有就 `route add`（非 0 退出 = 这个地址不可 dial，换下一个 A 记录），成功才登记 `EXEMPT_DONE`/`EXTRA_EXEMPTS`（**已存在但没记录的路由也补登记**），并把**它豁免的那个地址**返回给调用方；地址进 `sv_out::Endpoint.addr`，`roundtrip`/`open_tunnel` 直接 `connect(addr)`，不再解析。`Err` ⇒ **不 dial**，trace 写 `node X skipped: <原因>` 并换下一个候选。`probe_pass`（引擎里持续跑的探测轮）先做同样的「解析+豁免」预处理再把地址交给 dial：探测自己拨进 TUN 会伪造出一个健康节点 |
| U1 | netstack 每 socket 收/发缓冲用 crate 默认 `0x3FFF*20`（≈327 KiB/方向），SYN 阶段、accept 之前就分配 | `tcp_recv_buffer_size = tcp_send_buffer_size = 64 KiB`，`tcp_buffer_size = 1024`。**内存的主约束就是这里**：有界收包队列只兜住收包路径，单独不能防 OOM |
| U3 | accepted flow 无并发上限，“小缓冲 × 无界”仍是无界 | `MAX_CONCURRENT_FLOWS = 512` 信号量，permit 活在 flow task 里；超限拒绝新流并计数，收尾写进 notes |
| U3-前 | 512 信号量在 **accept 之后**才计数：SYN 阶段 netstack 已经为每条流分配了 socket 缓冲，所以那道闸不防内存——无界的新流 SYN 仍然能把机器压死 | Wintun reader 线程里的 `FlowGate`（**进栈前**，单线程独占，无锁）：只有新流的 SYN（`SYN && !ACK`）要过闸，按 `flow_key` 记活跃流 + 时间戳，`FLOW_GATE_CAP=512` 到顶就丢弃这个 SYN，累加 `SYN_DROPPED`，日志 ≤1 次/秒（带累计值）；已在表里的流（重传 SYN、数据、FIN/RST）一律放行，FIN/RST 立刻释放槽位，`FLOW_GATE_TTL=120s` 无刷新则回收。`syn_dropped` 进 `RelayReport` 和 `/api/state` |
| U4/F1 | 拆除路径上的 `route`/`netsh`/`powershell` 全是无界 `Command::output()`；且先跑豁免/地址命令再删路由 | `run_bounded(program,args,budget)`（轮询 `try_wait`，超时 `kill`+`wait`；不用 unstable 的 `ChildExt::wait_timeout`）；`ROUTE_CMD_BUDGET=3s`；`repair()` 外层再加 `REPAIR_BUDGET=30s` 墙钟，超时步骤计数并报告；**顺序固定：路由 → 豁免/地址 → adapter** |
| F2 | `wintun::Adapter::delete()` 只是丢掉句柄，`is_ok()` 不等于设备没了 | 删除后向驱动核实（`Adapter::open` 再试一次），notes 写 `adapter still present after delete = <bool>`；`cleanup_ok` 也要求它真的没了 |
| U5 | `repair` 遇到“活着但卡死”的引擎只能报错退出，机器保持被接管 | 先 `engine.json` 的 pid（按端口匹配）→ `pid_alive` 已消失就直接说明“没什么可杀” → `QueryFullProcessImageNameW` 必须等于本 exe → 控制端口**发一个真 HTTP 请求**并读回任何字节才算活着（只 `connect` 不算：卡死的引擎 backlog 仍能完成握手）。三条都过才 `taskkill /F /PID`（有界 + 等 pid 消失）。任一不过：**不杀**，只扫路由/adapter/hosts 并说明原因；杀失败（如 access denied）= 明确失败且不扫描 |
| U6 | Wintun `try_receive` 报错直接 `break`，数据面死了但路由/netstack/面板都还说“已接管” | `data_plane_failed` 标志：reader 线程置位（`Offer::Closed` = netstack 不再收包，是数据面死亡而不是背压，不计入 `rx_dropped`），桥接任务（netstack 停止消费）与 netstack→Wintun 任务（出向侧结束）也置位；accept 循环退出，报告写“数据面已死”，强制 `ok=false` |
| E | 外部恢复没有开机入口 | 调查结论：这个入口不需要。引擎加的路由全部易失（`route add` 不带 `-p`，v6 地址 `store=active`），蓝屏/断电/重启后系统自己就清掉；唯一的持久产物是 hosts 托管段，引擎下次启动时清扫。`install` 在引擎任务命令里先跑 `"<exe>" repair&` 再 `serve --tun`（`&` 不是 `&&`：清扫失败不能让用户连不上 VPN）——这是引擎任务内部的启动前清扫，不是单独的开机任务；`repair` 保留为手动应急工具 |

### 保证（有测试或有实测）

- 正常退出、报错退出、`/api/quit`/托盘退出：路由一定被删（与 adapter 引用计数无关），删不掉的条目留在跟踪表里并写进报告，`repair` 能再扫。relay 的早退（session 起不来、runtime 报错）走 `abort_teardown`：路由 → v6 地址 → adapter，并把 `mark_takeover(false)`/`set_v6_status(false)` 一起做掉；panic 走 `Drop`，同一顺序，结果整条写进日志。
- 收包队列、`seen` map、并发流、socket 缓冲、每条路由命令、`repair` 整体（含豁免 /32 清扫）：全部有界，并有计数/说明。
- 看门狗在独立 OS 线程上，不依赖 tokio；`QUIT_REQ` 或 `SHUTDOWN_REQ` 之后 arm；**判据是心跳**：relay 只要还在动（每完成一步 / 每 500 ms 退避）就重置静默时钟，连续 10 s 无变化才清扫。relay 返回、`CLEAN_SHUTDOWN` 置位、或清扫已被认领 → stand down。
- 兜底清扫只有一个主人（`TEARDOWN_CLAIMED`/`TEARDOWN_DONE`）：serve 与看门狗不会同时扫，谁都不会在清扫进行中 `exit(0)`。
- `repair` 在没有引擎运行时可用（测试 + 实机），不创建 TUN；杀进程前一定先验身（pid 存活 + 镜像路径 + 真 HTTP 探测无响应）。
- 节点 dial 只在“地址确实有 /32 豁免路由”时发生；拿不到路由就换节点，绝不把 SYN 打进自己的 TUN。
  而且**豁免哪个地址就 dial 哪个地址**：`ensure_node_addr` 解析一次、把选中的地址交出去，`sv_out` 用 `Endpoint.addr` 直连，不再有第二次解析（多 A / TTL 轮换不再能挑到没豁免的地址）。引擎的探测轮次走同一条路。
- 新流 SYN 在进入 netstack **之前**就被限流：`FlowGate` 到 512 条活跃流后丢弃新 SYN（`syn_dropped` 计数、日志限速），已在表里的流一律放行，FIN/RST 或 120 s 静默释放槽位。这是唯一在 socket 缓冲分配之前的闸。

### 不保证（必须写清）

- **强杀不算**：`taskkill /F`、断电、蓝屏不跑任何析构，半默认路由可能留在设备上——但这些路由是易失的，重启即自动清除；hosts 托管段在下次引擎启动时被清扫。`repair` 是引擎卡死又不想重启时的手动兜底，不需要任何开机任务兜底。
- 看门狗不能救“进程整体不存在”的场景；它也不看 `sv_net::stop_requested`（那是 serve 循环设的，卡死的运行时到不了）。10 s 是**静默**上限，不是“10 s 内一定扫完”：清扫本身有界 10 s，最坏情况路由在请求退出后 ~20 s 才落地。
- adapter 删除仍是尽力而为：设备可能被别的句柄占住，此时只报告，不假装成功。
- 内存约束来自 U1 + U3 + U3-前；有界队列本身不防 OOM。
- `ensure_node_addr` 每次 dial 只豁免**一个** A 记录（按解析顺序第一个能装下路由的），不是全部；出口仍然靠那条 /32 主机路由，没有 `IP_UNICAST_IF` 级别的钉死（`sv_out` 是 tokio 异步拨号，`connect_via_if` 这类阻塞调用插不进去）。
- `probe --live`（独立 CLI 进程）没有接管状态，既不知道物理网关也加不了主机路由，仍按名字解析：它依赖引擎为整张节点表装好的豁免路由。
- `FlowGate` 按 `目的IP:端口|源端口` 计数，不区分进程；客户端被强杀（没发 FIN/RST）时，那条流最多占住槽位 `FLOW_GATE_TTL=120s`。闸门只限**新**连接，不追踪回程，所以计数是近似值——它要兜的是内存，不是精确记账。

### 新接口

- `GET /api/state` 增加 `rx_dropped` 与 `syn_dropped`（都是进程累计，跨 relay 重启不清零）。
- `sv_net::repair_bounded(Duration)`；`sv_net::relay::rx_dropped()`；`sv_net::relay::syn_dropped()`；`sv_net::relay::run_bounded(...)`。
- `sv_net::relay::note_progress()` / `progress()`（看门狗心跳）；`sv_net::remove_extra_exempts_bounded(Option<Instant>) -> (removed, left)`；`sv_net::relay::Offer::{Sent,Dropped,Closed}`。
- `sv_net::ensure_node_addr(&Node, Duration) -> Result<Option<SocketAddr>, String>`（`Ok(Some(addr))` = 豁免了这个地址、请 dial 它；`Ok(None)` = 没有需要豁免/钉住的东西，可按名字 dial；`Err` = 不要 dial）；`sv_out::Endpoint` 新增 `addr: Option<SocketAddr>`，`roundtrip`/`open_tunnel` 优先用它。
- `sv_net::relay::FlowGate` + `FLOW_GATE_CAP`/`FLOW_GATE_TTL`（进栈前的新流闸，reader 线程独占）。

### 验证

- `cargo test --workspace` 全绿：sv-net 185（lib）+ 1（集成），sv-cli 22，sv-out 3，sv-control 13，其余 crate 全绿。新增判据：队列满丢弃计数、日志限速、`seen` 上限、`Offer::Closed` 不计入 `rx_dropped`、`run_bounded` 超时杀进程、有界豁免清扫把没跑到的条目留在跟踪表、无接管时 `ensure_node_addr` 返回 `Ok(None)` 不拦 dial、**多 A 记录 dial 的是拿到路由那条**（试过的顺序 + 返回地址）、**没有可豁免地址 ⇒ `Err`（不 dial）**、loopback 不碰路由表也被钉住、预算耗尽不再调用 `route`、**进栈前闸门：到顶丢弃新 SYN 并计数、日志 ≤1/秒、已 admitted 的流（重传/数据）照过、FIN 立刻释放槽位、TTL 回收静默流**、`/api/state` 带 `rx_dropped` 与 `syn_dropped`、`sv_out` 用 `Endpoint.addr` 直连（`server` 故意写成解析不了的名字仍然成功 = 没有第二次解析）、看门狗边界/心跳 stand down/认领竞争/进程级只扫一次、控制端口“接得上但不回答”= 卡死、控制端口回答 = 活着、repair 四个分支、引擎任务命令里 repair 先于 serve 的顺序。
- 实机（本机无引擎、无 SmartVPN 网卡、hosts 无托管段）：`smartvpn repair` 输出 `routes on SmartVPN adapters: 0 v4 removed, ipv6 blackhole: 0 removed (0 left)` + `loopback healthy`，没创建网卡。

## 十八、压缩前快照（2026-11-24 下午）

### HEAD 与工作区

- `950055e`：canary 成功写回 `note_ok`；`6335c6b`：进栈前 512 流闸 + 节点 dial 解析一次 + canary 候选调度 + 移除 boot-repair；`3694a7a`：资源/拆除加固（§十七，现已提交，标题里的“未提交”作废）。
- 工作区仅剩用户的未跟踪 `empty`。

### 当前运行

- 引擎 pid 15616，端口 56269；`tun=true`、`syn_dropped=0`、`rx_dropped=0`。
- `/api/selection`：`phase=ready`，三组 `selected=hk-example-1`（证据来自探测轮，canary 也会写 note_ok）。
- 配置：smart.json 三个域名（`service.example.test` free、`app.example.com`/`api.app.example.com` force_v4），hosts 托管段按探测重建。

### 本轮真机证据

- 正常 quit → 3.28s 进程归零，4 条半默认路由全删，无看门狗误触。
- 300 并发 curl：峰值 RSS 45.9MB，`rx_dropped=0`。
- 900 条 asyncio 持续连接（非单测）：`syn_dropped=1637`、峰值 RSS 197.6MB、TUN 保持 up，512 流硬上限真实生效；该计数包含被拒 SYN 的重传，可能高于被拒连接数。
- 挂起引擎 + `smartvpn repair`：真实 HTTP 探针判定 silent → 杀该 pid → 路由 0 → loopback healthy → ping 通。
- canary：首个节点 203.0.113.20 TCP 不通；现在按选择器顺序试 6 个候选并写 health，接管成功、`tun=true`。

### 已知残留（非阻塞）

- `probe --live` 独立进程仍按名字解析（无豁免上下文），不保证不回环；引擎内探测/流量已改为“解析一次、dial 该地址”。
- 节点 dial 未用 `IP_UNICAST_IF` 硬绑物理网卡；靠 /32 豁免 + 失败不拨号。
- `syn_dropped` 计入被拒 SYN 的重传，数值会高于“被拒连接数”。
- 适配器删除尽力而为；强杀/断电不执行用户态清理，路由易失、重启自动消失；hosts 托管段由下次启动清理。
- `smart-baseline.json` 的互斥写入与面板保存互不影响。（**已作废**：该文件不再写；启动时尽力删除残留，见文末「四十二」。）

### 下一步（压缩后第一个话题）

**智能路由一行输入多个域名的可行性**，需要先定：

1. 输入语法：逗号/空格/换行分隔 → 展开为多条独立条目（每条仍独立探测、独立 pin、独立基线），还是共享一条探测结果？
2. hosts 支持一行多个主机名（`IP a b c`），可以按 IP 合并写入以减少行数；但每条域名仍需自己的探测/状态。
3. 子域无法枚举（DNS NXDOMAIN/AXFR 拒绝已实测）；批量输入只能来自用户显式提供或 Agent 从实际流量分析。
4. 上限仍 64 条配置条目；建议输入框一次最多 N 个（如 16），超出提示。

## 十九、组内智能路由与确认激活（2026-11-24 晚）

- `smart.json v2`：一个文件、`profiles[]` 按策略组名分组；v1 自动迁给当前的激活组。
- 每组独立域名/解析器/隧道节点组/状态/pin；只有激活组探测并写 hosts。
- 基线仍按域名全局共享，内存只装激活组（≤64）；文件不再全局裁剪。
- 查看组 ≠ 激活组；打开面板查看激活组，点组只切换编辑内容；激活按钮 + 确认窗。
- 新建组：空组/复制当前组；复制含三段策略（含 default/miss）与智能路由配置，重置状态/pin/最近样本；订阅/节点组全局，不复制。
- `POST /api/activate` 唯一激活路径；`PUT /api/policy` 与 `/api/reload` 改 active 一律 400；旧接口 410。
- 真机验收：创建副本组（active 不变）、取消激活、确认激活、切回、删除；policy 与 smart 同步，hosts 跟随激活组。
- `cargo test --workspace` 26 个目标全绿；引擎 pid 17052，tun=true。

## 二十、压缩前快照（2026-11-25 晚）

### 代码与仓库

- `master` 工作区干净；无 remote、无 tag。
- 最近提交：质量审计修复 `b73e843`、`51c69d8`；安全清洗 `1063bcb`；恢复公开服务商名 `0a93b63`；策略组场景说明 `7015c66`；压缩前快照 `658c63d`。
- 私有仓库已推送：**https://github.com/example/SmartVPN**（PRIVATE，默认分支 `master`）。
- 推送内容为清洗后的分发树本地副本（单提交，99 个文件，作者 `example-user <example-user@example.com>`，无旧历史/tag/运行配置），不是原仓库。
- 决策：原仓库历史仍含旧订阅 token、节点密码和旧作者身份，因此**不推原仓库**；Mac 适配从私有仓库 clone 后开 `macos` 分支。两边稳定后直接把该私有仓库转为 public。

### 本轮完成

- 智能路由：多域名行、别名、URL 原样、Profile v2、查看/激活分离、tunnel 只进阶段三、无节点降级直连、无订阅也能接管直连。
- 首次启动：ProgramData 确定性种子（CN 直连 / ANY tunnel / default tunnel）；旧 LOCALAPPDATA 不再抢首次启动；旧 policy.txt 先迁移。
- 桌面体验：智能路由窗口可拖动/缩放、域名列表独立滚动；探测间隔按分钟（默认 10）。
- 质量审计：watcher 串组、GET policy 覆盖、tun-relay 默认组、reload/PUT 改组、CN 空表、配置锁、订阅 URL 校验、失败退出码等全部修复。
- 安全审计：当前树已去除真实订阅/节点凭据、邮箱、IP、节点名、配额、内部域名、本机路径；订阅服务商名已泛化。
- 引擎运行：pid 25604，`tun=true`；`cargo test --workspace` 26 个目标全绿；公开仓库同样全绿。

### 压缩后的工作（按顺序）

1. ~~推送私有仓库~~：已完成，推的是清洗后的单提交历史；原仓库不设 remote。
2. **打包 Release**：版本号/构建脚本、zip（exe + 必要说明；wintun 自动下载说明）、SHA256、发布说明；从 `git archive` 构建，不 zip 工作树。
3. **自动升级**：尚未设计；需要签名/校验的 manifest、版本比较、下载到临时目录、校验、替换运行中 exe（或提示重启）、失败回滚、与单实例/TUN 拆除的协调。
4. **完成 README/Skill**：补齐安装/升级/无订阅模式/策略组场景/故障排查，确保与代码一致。

### 已知残留

- 自动升级未实现；当前只能手动替换 exe。
- 原仓库历史敏感数据未重写；公开仓库是干净历史。
- 面板 UI 的创建/删除组仍只有 check-page 与有限真机验证，升级功能落地后需再跑一次完整 UI 验收。

## 二十一、v0.2.1 发布与自动更新（2026-11-25 晚）

### 已交付

- Git 私有仓库 `example/SmartVPN`；远端 master 通过 GitHub API 持续更新（README 主页、许可证、截图、图标与本次代码）。
- `v0.2.0` Release：tag `751872c`，资产 zip、sha256、`latest.json`、`latest.json.sig`；远端重新下载验签通过。
- `v0.2.1` Release：tag 指向远端源码 `4739867`，资产 zip、sha256、`latest.json`、`latest.json.sig`；远端重新下载验签通过，运行版本 0.2.1。
- 自动更新：24h 检查签名 manifest、验签、SHA256、白名单解包、`pending.json`；下次启动自改名 `smartvpn_old.exe`，替换 exe/dll，健康门要求 `pid + version + tun:true`，失败回滚；三次失败清 pending。
- 真机验收：修复后的 0.2.0 applier 在缺失 `wintun.dll` 的目录完成替换；`wintun.dll` 被安装、pending 清除、旧 exe 下次启动清理。
- 面板：`/api/state.version` 与顶栏 `v0.2.1`；当前引擎 0.2.1，`tun:true`。
- Skill：源码与已安装文件均为 `0.6.0`，无备份。
- README：主页化，MIT badge + `LICENSE`、主面板截图、智能路由截图、Mermaid 流程图、快速开始/自动更新/Skill/API/限制。

### hosts 语义修正

- 探测拨号失败不再删除上一轮 pin；只有双栈 `Absent` 才移除。
- 失败保留上次地址并提示“本轮无法建连，保留上次地址”。
- `cargo test --workspace` 29 个目标全绿。

### 仍需注意

- 自动更新在私有 Release 阶段静默休眠；仓库转公开后才可匿名拉取 feed。
- 90s 健康窗口对首次 TUN 适配器创建/杀软扫描的余量未长期验证。
- SYSTEM 登录任务跳过用户 Skill 目录；由用户态托盘同步。
- 本地 public 仓库与 API 提交的远端历史不同步；后续推送前先对齐远端 master。

### v0.2.1 智能路由修正（已发布）

- 探测方式删除 `tcp`：默认 `tls`，保留 `http` 自定义 URL/模板；旧 `tcp` 配置不兼容，当前机器已改为 tls/http。
- 自动挡一次探测结果即切换：一次失败 → `tunnel`；一次成功 → `free`；不再需要 2 票/60 秒驻留。
- `Absent/Absent` 计入失败；`Inconclusive` 仍不投票；单族可用时走对应 force 族，不隧道。
- 自动隧道每 60 秒重探普通路径，成功一次立即切回；手动隧道仍不自动迁移。
- UI 只保留 TLS/HTTP；`probe.ms` 是 TLS/HTTP 完整方法往返时间，不用于直连基线。
- 图标资源 `assets/icons/` 已生成；托盘已按 DPI 加载内置 `smartvpn-tray.ico`（有单测）；exe 文件图标尚未接入（本机无 rc.exe/Windows SDK）。
- 基线只从真实直连流量学习；`probe.ms` 是 TLS/HTTP 往返时间，不喂基线；HTTP 5xx 视为探测失败。
- 候选全部并发跑 TLS/HTTP，不设 4/16 上限；判定用同一次探测的 `tcp_ms` 对比直连基线 `max(150ms, 基线×1.5)`，`method_ms` 只判服务成功/4 秒超时。第一个方法成功即判定并取消其余。
- 真机：`opencode.example.test` 的 `tcp_ms=213`、`method_ms=612`、`accepted=true`；GitHub 该轮三候选全部方法超时，正确判失败。报告输出 `tcp_ms/method_ms/method_ok/ok/attempts`，手动测试只读。
- 保存竞态：live profile 的 PUT 写完后立即用文件状态重装并 bump epoch，在飞探测的结果会被丢弃。
- 当前源码已含：DNS 候选全部并发跑 TLS/HTTP、用 TCP `tcp_ms` 对比直连基线、`method_ms` 只判服务成功/4 秒超时、失败候选明确标注。
- v0.2.2 已从远端 `56ff405` 重打包并发布：zip、sha256、`latest.json`、`latest.json.sig` 均远程验签通过。

## 二十二、压缩前快照（2026-11-25 晚，v0.2.2）

### 代码 / 仓库

- 开发树（本仓库）：快照基线 `5f76a66`，随后只有 STATUS/AGENTS 文档提交；工作区干净；无 remote；历史仍含旧敏感数据，**永不上传**。
- 分发树（本地副本）：本地仍停 `92641df`；快照写入时远端为 `55119f5`。本次快照文档提交后远端还会再前进一格，但只改文档。GitHub fetch 被 TLS 重置，恢复后先 `git fetch origin && git reset --hard origin/master`。
- `v0.2.2` 资产来自 `56ff405`；tag 之后只有文档提交，不重打资产。
- `AGENTS.md` 已改为平台中立（sh、TUN 的 Wintun/utun、通用发布工具）；Windows 专属内容在本机 `.agent-local/AGENTS.md`，该目录已 gitignore，不上传。Mac 分支自建同名目录。
- 远端 master 的提交多为 GitHub API 提交（git push 被网络阻断时），本地分发树只需对齐远端，不要 force 覆盖。

### 发布

- `v0.2.2`：tag `56ff405`，资产 zip/sha256/`latest.json`/`latest.json.sig`；远端重新下载验签通过。
- 包内 `VERSION.json`：`0.2.2` / `56ff40576c60`；zip SHA256 `2504d79c…`。
- `v0.2.1` 及更早资产是旧探测逻辑；`v0.2.2` 才包含本次探测重构。
- 本机 `dist/SmartVPN-v0.2.2-win-x64.zip` 与 `target/release/smartvpn.exe` 均已是 0.2.2；引擎运行 `version=0.2.2`、`tun:true`、IPv6 up。

### 探测 / 智能路由（v0.2.2）

- 删除 TCP 预排名、旧 `resolve::rank` 智能探测路径；`packet-test` 仍保留 rank 作为只读首包诊断。
- DNS 每族返回多少唯一地址，就全部并发跑选定 TLS/HTTP（无 4/16 上限）。
- 一次探测同时采：`tcp_ms`（TCP 建连）与 `method_ms`（TLS/HTTP 完整方法）。
- 选路只看 `tcp_ms`：`accept_ms = max(150ms, 直连基线×1.5)`；第一个**方法成功**用其 `tcp_ms` 判定，通过就选中并取消其余，超过就失败并取消其余。（**2026-11-28 作废**：自适应基线与 TCP 接受门已删除，选路改看完整请求时间 `method_ms`，`tcp_ms` 只做并列时的次级判据，见文末「四十二」。）
- `method_ms` 只作服务响应参考；4 秒方法超时视为不可用（防火墙内容过滤排队）。（**2026-11-28 作废**：`method_ms` 已是选路的排序键，不再是参考值；4 秒是连接 + 完整方法的唯一预算，预算内没跑完就是 `Failed`，见文末「四十二」。）
- 取消的候选 `tested=false`；超时的候选 `tested=true, reason="方法超时"`；面板显示 `TCP xms / 方法 yms`。
- 真机：GitHub `tcp_ms=89`、`method_ms=357`、`accepted=true`；opencode.example.test `tcp_ms=209`、`method_ms=655`、`accepted=true`；失败/取消候选明确列出。
- 自动挡一次探测失败→tunnel，成功→free/强制族；自动 tunnel 60 秒重探；manual 锁死；Inconclusive 不投票。
- 基线只来自真实直连流量，探测不回喂。（**2026-11-28 已作废**：自适应基线整体删除，没有回喂对象；被动侧只剩连续失败计数，见文末「四十二」。）

### 质量 / 测试

- `cargo test --workspace`：29 个目标全绿（最后确认于 v0.2.2 代码）。
- 保存 live smart profile 后 bump epoch，在飞探测结果丢弃；不替换 smart 快照。
- HTTP 5xx 判失败；401/403/404 仍算路径可用；HTTP EOF 有返回测试。
- 图标：托盘已用内置 `smartvpn-tray.ico`（DPI 选帧，有单测）；exe 文件图标未接（本机无 rc.exe/SDK）。

### 已知残留 / 下一步

1. 本地分发树落后远端；网络恢复后 fetch/reset，再决定是否推新提交。
2. exe 文件图标未嵌入；需要 Windows SDK/resource compiler，或后续单独用 PE 资源工具。
3. 0.2.2 Release 构建后只有文档提交（AGENTS/STATUS），资产不需要重打；若改代码，下一版 0.2.3。
4. 多候选并发无上限；异常大的 DNS 应答的并发/线程流控未单独压测。
5. 私钥在 `%USERPROFILE%\.smartvpn-release\ed25519.secret`；丢失无法发新版，泄露等于更新链被接管。
6. 原仓库历史敏感数据未重写；公开只推 `smartVPN-public`。

## 二十三、v0.2.3 发布：install 任务注册（2026-11-25）

- 问题：`smartvpn install` 用 `schtasks /TR` 传引擎命令行；命令含嵌套引号和 `&`，
  且整串超过 `/TR` 的 261 字符上限。`schtasks` 报
  `Invalid argument/option - 'SMARTVPN_SCOPE=all&&'`，任务未创建。
- 修复：改为生成 UTF-16 XML（`%ProgramData%\SmartVPN\engine-task.xml`），
  `schtasks /Create /XML /F` 注册；`<Command>cmd.exe</Command>`、
  `<Arguments>/c "..."</Arguments>`，XML 转义 `& < > " '`。
- 任务：`SmartVPN Engine`，`BootTrigger` + 10 秒延迟，`SYSTEM`，
  `HighestAvailable`，先 `repair` 再 `serve --tun --idle 0 --port 17890`。
- `install` 现在检查 `schtasks` 退出码，失败直接返回错误，不再只打印空 stdout。
- 验证：`smartvpn install` 退出 0；任务创建并启动；引擎 `0.2.2`、`tun:true`、
  Session 0；`cargo test --workspace` 全绿。
- 仍是绿色应用：没有安装目录/卸载项；`install` 只是注册开机任务和同步
  ProgramData 数据。
- 已发布 `v0.2.3`：tag `cc2849d`，zip SHA256 `65f7563f…`；下载的
  `latest.json` 已用内置公钥验签。

## 二十四、v0.2.4 发布：托盘随开机启动（2026-11-25）

- 问题：`install` 只注册 `SmartVPN Engine`（SYSTEM、无窗口 `serve --tun`），
  不创建托盘启动项；开机后引擎在跑，但桌面没有托盘。
- 修复：`install` 现在按顺序执行：
  1. 停掉已发布引擎；
  2. 注册 `SmartVPN Engine` 开机任务；
  3. 等 `engine.json` 可连；
  4. 写当前用户启动目录 `SmartVPN.lnk`；
  5. 通过 Explorer 以当前用户启动托盘。
- `install --uninstall` 同时删除引擎任务和托盘启动项。
- 托盘和引擎仍是同一个 `smartvpn.exe`：Session 0 跑引擎，Session 1 无参数跑托盘。
- 打包脚本改用 .NET SHA256，避免本机 PowerShell 缺少 `Get-FileHash`。
- 验证：`smartvpn install` 输出 `engine: ready` / `tray: ...`，任务与启动项均存在；
  引擎 `0.2.4`、`tun:true`，托盘 PID 在 Session 1。
- 发布：tag `6660380`，zip SHA256 `2054076b…`，下载 manifest 已验签。

## 二十五、v0.2.5 发布：域名通配符与托盘控制台（2026-11-25）

- 阶段一/二此前只把 `DOMAIN-SUFFIX` 映射为精确后缀；`DomainMatch::Glob` 已存在但解析器从不生成。
- `DOMAIN` 和 `DOMAIN-SUFFIX` 的值含 `*` 或 `?` 时改为 glob；普通 `DOMAIN` 精确、普通 suffix 仍匹配 apex + 子域。
- 两道 gate 与 decide 共用 `merge_conditions`，所以三处行为一致。
- 托盘无参数启动时，`GetConsoleProcessList` 为 1（控制台由本进程独占）才隐藏窗口；从已有终端启动不动父终端。
- 测试：两道 gate、普通/通配 suffix、精确域名、`*.openai.example.test` 反例，共 6 个；全 workspace 全绿。
- 发布：tag `c4954d7`；zip SHA256 `ee207619…`；引擎 `0.2.5`、`tun:true`，托盘 Session 1。
- 单工作区已对齐 `origin/master`，标签 `v0.2.1`–`v0.2.5` 已拉回本地。

## 二十六、v0.2.6 发布：托盘脱离控制台（2026-11-25）

- 只 `ShowWindow(SW_HIDE)` 不够：Windows 11 的 Windows Terminal 标签由
  `WindowsTerminal` 宿主持有，隐藏 `PseudoConsoleWindow` 不会关闭标签。
- 托盘无参数启动时先隐藏本进程独占的控制台，再 `FreeConsole` 脱离；从已有
  终端启动只 detach 本进程，不关闭父终端。
- 启动快捷方式设置 `WindowStyle=7`，减少启动闪烁。
- 真实验证：`install` 走 Explorer 启动托盘后，窗口枚举中只有另一个
  Windows Terminal（模型服务），没有 `smartvpn` 的 Console/PseudoConsole。
- 发布：tag `8161ffc`；zip SHA256 `c9cf40f9…`；引擎 `0.2.6`、`tun:true`，
  托盘 Session 1。

## 二十七、流级看门狗：采样刷新与确认式重置（2026-11-26，未发布）

> **未发布**：本节全部行为在 `feat/flow-watchdog` 分支，未进任何 tag，也不在
> v0.2.6 的 zip 里；下面的验收是自动化测试，不是实机发布验收。

- 每条流每秒采一次 TCP_INFO（`sv_net::watchdog::copy_with_watchdog`）：B（客户端发了请求、60 秒没有一个上游**应用**字节，见下面的 R7）、C（在途字节与累计字节同时冻结 60 秒）、RTT 连续 30 秒超过该路由自己的预算。B 只看应用负载计数，读不到 TCP_INFO 的腿（TLS、节点隧道）照样判，读不到的数字一律不报，绝不写 0。
- 触发只发 `ResetIntent`，不自己关流：CLI 协调器先用探测确认，`ResetGate` 按 60/120/240/300 秒退避；确认后才 `cancel_unhealthy_scope` —— **只关被看门狗判定异常、且落在确认范围内的流**（节点范围点名到 节点+配置指纹+peer，智能范围点名到 域名+profile+路由身份），同一端点上的健康流和范围外的停滞流都不动，单次最多 `RESET_CAP=32` 条。**B 是唯一不等确认的触发**，见下条。
- **R6：B（`NoResponse`）直接关掉那条死流，不派探测、不等路由动**。新增 `ResetIntent::NoResponse(scope)`：`reset_intent` 把 `Trigger::NoResponse` 映射成它，范围仍是「有路由身份 → 智能范围，否则 → 自己的 target」，**永远不会是节点范围**。协调器收到它就走 `ready` → `cancel_unhealthy_scope` → `commit`，不 `probe_filtered`、不 `request_prompt`、不轮询路由：这条停滞的证据就是流自己（发了请求、60 秒没有一个上游字节），别的节点通不通、路由换没换地址都不能证实也不能证伪它，等下去只是把一条已经死了的流再挂 10 秒（`SMART_CONFIRM_BUDGET`）。约束换成范围本身兜底：只关被看门狗判定异常的流、单次 `RESET_CAP=32`、退避阶梯按 `node:{节点}` / `smart:{profile}:{domain}` / `target:{addr}` 记（`reset_gate_key`），**只有真关到东西（n>0）才消耗冷却**，关 0 条的这一次阶梯一步都不动（`close_after_gate` 返回 `None` 才是闸门拒绝）。C（`InFlightStall`）与持续 RTT 的节点/智能/目标三种意图语义不变，仍要先确认；目标那条照旧只记录不关流（没有 target canary）。
- **R7：B 数的是「应用负载」，不是任何上游字节**。根因：`live::Counted` 把两条腿经过的每一个字节都记进 `to_client`，而 B 就用这些字节判定 —— TLS 1.2 握手记录、alert、change cipher spec、HTTP/2 控制帧、读了一半的记录头统统把 B 的计时器清零，于是「请求发出去了、60 秒没有一个答案」的流永远不死，节点只要还在重握手/发票据就显成「传输中」。现在 `live::TlsSniff` 每个方向跑一个状态机：头两个字节定协议（首字节 `0x14..=0x17` 且次字节 3 → TLS，否则明文；只有一个字节时先按住不判），TLS 的 5 字节记录头跨多次写入拼接，只有内容类型 23（`application_data`）的 body 计成应用负载，明文流每一字节都算。`LiveBytes` 因此多了 `from_client_app`/`to_client_app` 两个计数和 `client_app_at`/`upstream_app_at` 两个**到达时刻**（`app_totals()`/`app_times()`）；原始字节计数一个都没动，仍然只负责流记录里的字节数。`Watchdog::note_bytes` 换成 `note_app_bytes(from_app, to_app, client_at, upstream_at)`，B 只看这四样：客户端确实发过应用负载（计数为 0 时那个时刻不作数）、且它的时刻不比上游最近一次应用负载新，满 60 秒即触发；时刻是字节真正经过的那一刻，不是 tick 的时刻，所以一条一分钟前的请求不会因为这一秒读到了握手字节就变新鲜。`None` 只表示「这一方向从没带过负载」，绝不把另一方向已经写下的时钟抹掉。C 与持续 RTT 的判定一个字都没改。已知限制仍是那条：HTTP/2 的 SETTINGS/PING/WINDOW_UPDATE 就装在 `application_data` 里面，这一层看不出来，照样能让 B 闭嘴。
- 智能重置的范围点名的是**路由身份**，不再是 profile+epoch：`sv_net::smart::RouteId { state, pin_fp }`，`route_id(domain)` 从当前快照按**精确域名**取那一行。`pin_fp` 只哈希 family + 排序后的 ips，**忽略 `at_ms`、`source`、`target`**（只重打时间戳的刷新、换个来源学到同一批地址、同一批地址换个测量名，都还是同一条路由），没有 pin 记 0。**R3 P3**：`target` 曾经进过哈希，而它是后来才长出来的字段 —— 存量的旧行 target 是空的，同一批地址「空 target」与「填上名字」必须算同一条路由，否则停滞流登记的是旧行的身份、探测写回的是新行的身份，谁也匹配不上，这次重置永远确认不了；`source` 同理，是「谁学来的」不是「去哪儿」。旧写法两头都错：pin 刷新只换地址、状态不动，epoch 又每次安装都 bump —— 路由真的动了看不见（该重置的不重置），无关的安装反倒被当成动了（不该重置的假确认）。`FlowMeta.epoch` 换成 `route: Option<RouteId>`，`ResetScope::Smart { domain, profile, route }`；没有路由身份的流（smart 关着，或那一行已经不在）不发智能范围，回落到自己的 target，节点流的 C/RTT 照旧点名自己的端点。中继两条腿取的是**这次决策匹配到的那一行**（`route_id_for(entry)`），不是再查一次快照：注册前恰好落地的重载不会把流挪到它没拨过的路由上（挪过去就等于这次停滞永远确认不了）。协调器删掉 epoch 捷径：先 `request_prompt`，再轮询 `route_id(domain)` 与当前 profile，只有「同一个 profile 且路由身份变了」才确认重置；profile 变了是另一组接管这个名字，不是这条路由动了，不重置。
- 流记录（`sv_net::flows`）现在有三个写者：拨号时写一次（dial/via），看门狗每秒刷新一次（RTT/重传/在途/状态），收尾时写一次（outcome/reset_reason）。
- 新增 `flows::refresh(key, rtt_ms, retrans, in_flight, state, via, now)`：只改 `last_activity`、RTT、重传、在途、`state`；`dial_ms`/`outcome`/`ttfb_ms`/`reset_reason`/`at` 一个都不动，`via` 只在插入那一行写（拨号路径已经说过是哪条腿，采样不覆盖它）。行已经过期但流还活着时被救回（不是替换），行不存在时插一条最小记录（`dial_ms: None`、`via` 取这条流自己的腿、`outcome:"open"`），不假装测过拨号。`Some(0)` 与 `None` 不合并：测到 0 是测量，读不到是不报。
- `FlowStat.dial_ms` 是 `Option<u32>`：只有真的拨过的路径写 `Some(dial_ms)`，被策略拒绝的流和采样器自己开的行是 `None`；`flow_json` 没测过就不输出 `dial_ms` 键，面板的毫秒芯片只渲染拿到的数字 —— 绝不出现「0 ms 握手」这种假测量。
- 注册表不再泄漏：`register_flow` 返回 `(FlowGuard, Arc<FlowControl>)`，`FlowGuard` 的 `Drop` 就是注销；中继的节点流与直连流各持一个 guard 直到收尾写入，之后早退、`?`、panic 都不会把死流留在表里。旧写法在 arm 末尾显式 `unregister_flow(flow_id)`，早退就漏，漏掉的域永远压制该域的定时探测。`FlowGuard` 是 `Send`（中继任务跨 await 点搬线程）。
- 非 Windows：`tcpinfo`/`watchdog` 按 `#[cfg(windows)]` 声明（采样器是 `TCP_INFO_v0`，句柄是 Windows `SOCKET`），`probe::timed_probe_suppressed` 在非 Windows 返回 `false`（**历史记录**：这个函数与它的调度作用已删除，定时轮不再被健康 flow 抑制，见文末「四十三」），CLI 的重置协调器同样只在 Windows 编译。中继里仍有未门控的 Windows 代码（`connect_via_if`、`best_route`、`tun_index` 以及 `direct_threshold`/`node_meta`/`node_blames_endpoint`），所以 sv-net 整体在非 Windows 仍编不过 —— 那是另一件事，本机也装不上交叉 target 验证（rustup 镜像 404）。
- 这条刷新是「活过 5 分钟的流」唯一的续命来源：TTL 从 `last_activity` 起算 300 秒，而中继只在拨号和收尾两处写记录 —— 之前一条长流在第五分钟会从面板上掉下去（延迟芯片先没），socket 却还在传数据。
- 看门狗把「这一秒判定什么」和「曾经判定过什么」分开记：`FlowControl` 有 `current_trigger` 与 `last_trigger`，`mark_breach(trigger)` 同时写下两者并把探测闸门拉下（单向闩，永不复位），一个不判定的 tick 只 `clear_current()`。流记录的 `state` 读 current：流量重新动起来，下一个 tick 就回到 `open`。之前 `state` 读的是那个闩，一条流只要停滞过一次就永远挂着「停滞」，旁边的 RTT/重传芯片说的却是反话。
- 被重置关闭的流带的是**真正判定它的那个触发器**：`copy_with_watchdog` 被 cancel 时回报 `last_trigger()`，只有从没被判定过的流才回退到 `reset-requested`；`CopyOutcome::Stopped(trigger)` 直接进 `reset_reason`。旧写法一律写 `reset-requested`，面板「已重置」后面永远只有「收到重置请求」，看不见是 B、C 还是 RTT 要走了这次重置。
- `state` 与 `outcome` 只有一个来源：`relay::flow_verdict(outcome, a, b)` 一次决定 `state`/`outcome`/`reset_reason`，节点腿与直连腿共用同一个函数。词表固定：`state` ∈ `open|stalled|stopped|closed`，`outcome` ∈ `ok|closed|stopped|dial_failed|rejected`（流还在跑时 `outcome` 是 `open`）。搬到字节才算 `ok`；零字节收尾与拷贝报错都是 `closed`；拨号失败、被策略拦截的流 `state` 是 `closed` —— 它们从没开过，也就没有可停滞或可重置的东西。之前两条腿各写各的，收尾一律 `state:"ok"`。
- `FlowStat.retrans`/`in_flight` 是 `Option`：读不到 TCP_INFO 的腿一个数字都不报，`Some(0)` 仍是测到的值。`flow_json` 每个键只在 `Some` 时输出，不再把三个数字捆在 `rtt_ms` 后面 —— `retrans: 0`（内核说没重传）与没有这个键（没人测过）从此在面板上是两回事。
- 面板直接渲染引擎的 `flow_state`/`outcome`/`reset_reason`，不再自己推断：删掉 `flowState==="ok"` 那条遮蔽，也删掉「OS 表说关了就算关了」的兜底；收尾措辞读 outcome（搬到字节 → 已收尾，零字节或拷贝报错 → 已关闭），停滞标签由 `state` 渲染，并会随流量恢复而消失。
- 测试：新增 `crates/sv-net/tests/flow_watchdog.rs`（公开 API 级，从 crate 外看）——节点范围只关被判定异常的那条，同端点健康流与范围外停滞流都不动，点名错节点（`jp`）关 0 条；目标范围同理；guarded copy 的每秒刷新把一条 301 秒前的行救回，并带上最后一次真实采样（`rtt_ms=10`、`retrans=3`、`in_flight=8192`）和 `stalled` 判定，且不改写 dial/via/outcome。`flows` 单测新增 3 条：刷新救回过期行、没人刷新的行照旧过期、未知 key 插最小记录。R1 再补：guard 在 drop／早退／panic 三种收尾都注销、`FlowGuard: Send`、采样器自己开的行没有 dial 且 `via` 是这条流自己的腿、刷新不改写已有行的 dial/via（tick 故意报另一条腿也不覆盖）、`flow_json` 没测过就没有 `dial_ms` 键。R2/R4 再补：`mark_breach` 同时写下 current/last 两个触发器，不判定的 tick 只清 current 且闸门不复活；guarded copy 被取消时回报真正判定它的那个触发器（没判定过才回退 `reset-requested`）；采样换回前进后流记录从 `stalled` 回到 `open`（`crate::sv-net` 单测里用可切换的采样源把这条走通，并断言 `last_trigger` 仍在）；`flow_verdict` 四条判据（搬字节 → `ok`、零字节 → `closed`、拷贝报错 → `closed`、被停 → `stopped` + 触发器标签）；`refresh` 没有采样时三个数字全是 `None`、`Some(0)` 不塌成缺失；`flow_json` 把「测到的 0」与「没有这个键」分开。
- R3 补测：`route_id` 八条（pin 换地址 → 身份变；无关安装 bump epoch → 身份不变；只重打 `at_ms` → 不变；地址换序 → 不变；状态变 → 变；无 pin → `pin_fp=0`；名字不再被管 → `None`；手里那一行的身份与实时查询一致，且重载不改写它）；watchdog 补两条（智能范围只关旧路由上的流，pin 刷新之后开的停滞流活着；没有路由身份的流回落到自己的 target，节点流的 C 仍点名端点）；CLI 补确认判据（同 profile 且身份变才确认，profile 不符一律不确认）与注册表一条（另一个 profile、另一条路由上的流都活着）。
- R6 + R3 P3 补测：watchdog 改四条意图映射断言（B 的智能流 → `NoResponse(Smart)`、B 的无路由身份流 → `NoResponse(Target)`、B 的节点流也永不 → `Node`；guarded copy 的 B tick 发的是 no-response 智能意图），smart 补四条指纹（旧行空 target 与填上 target 的同址行 → 同一路由；target 换成别的名字 → 不变；`source` 换 → 不变；family 换 → 变），CLI 补协调器三条（智能范围 B：不探测、不等路由动、500 ms 内就关掉本路由的停滞流，同路由健康流与 pin 刷新之后开的流活着；裸 target 的 B 关掉自己那条，同 target 的健康流与别的 target 上的停滞流活着；B 这一趟只有 n>0 才消耗冷却，关 0 条之后闸门仍 `ready`，真关到才进 60 秒阶梯）。
- 全绿（R6 + R3 P3 之后重跑）：`cargo test -p sv-net` 312（lib）+ 3（flow_watchdog）+ 1（hosts_file_public）；`cargo test -p sv-cli` 72；`cargo test --workspace` 全绿 0 失败。本轮只改 Rust，面板没动，下面这条面板验收是前一轮的，未重跑：`node ui/build.mjs` 后 `ui-dist/policy.html` 与 `ui/public/policy.html` 逐字节一致，`scripts/check-page.mjs` 通过，判定链用引擎的 11 组 `flow_state`/`outcome` 组合跑过（含恢复后的 `open`、零字节的 `closed`、被停 + 触发器）。
- R7 补测：`live` 新增 9 条（TLS 只计 23 的 body、22/21/20 一律不计；5 字节记录头拆成 1/2/1/4 次写入仍解析对；body 拆两次只计一次；按住的首字节在判成明文之后照样是负载；明文流每字节都计；`app_totals`/`app_times` 各跟自己的方向走、原始 `totals` 一个都不动；负载为 0 的写入不下时钟；`Counted` 写出握手/CCS/alert 时 `to_client_app` 仍是 0 而原始计数照加，写出 `application_data` 才下时钟；`Counted` 读到的请求同样只有应用记录计成负载），watchdog 新增 3 条（guarded copy：上游只发 TLS 协议记录时 B 仍然触发并发出 `NoResponse(Smart)`，且 `app_totals().1 == 0` 而原始字节确实动过、停滞仍是 current；上游发 `application_data` 之后下一秒的 tick 不再判定这条流，但 `last_trigger` 与探测闸门都留着那次判定；计数为 0 的两个时钟不武装 B），watchdog 原有 6 条 B 断言迁到 `note_app_bytes`。
- 全绿（R7 之后重跑）：`cargo test -p sv-net` 324（lib）+ 3（flow_watchdog）+ 1（hosts_file_public）；`cargo test -p sv-cli` 72；`cargo test --workspace` 全绿 0 失败。本轮只改 Rust，面板没动，上一条面板验收仍未重跑。

## 二十八、未发布：单 EXE、单任务、单进程、无控制台（2026-11-26）

分支 `feat/single-exe`，未合并、未发布。

- `wintun.dll` 已用 `include_bytes!` 内嵌进 `smartvpn.exe`；启动最早阶段释放到
  `%ProgramData%\SmartVPN\wintun.dll`，SHA256 校验后复用。发布 zip 与更新资产
  不再携带外部 DLL。
- 只剩一个用户登录任务 `SmartVPN Engine`：当前用户 SID、`InteractiveToken`、
  `HighestAvailable`、`Hidden`、LogonTrigger + 10 秒、直接执行
  `smartvpn.exe --boot`；旧 SYSTEM 任务和 Startup 快捷方式由 install/uninstall
  显式删除。
- `--boot` 同进程运行 TUN 引擎、控制面和托盘；实测只有一个 Session 1 进程、
  托盘图标已加、无可见窗口、无 Startup 快捷方式。
- 主程序是 GUI 子系统；CLI 用 `AttachConsole(ATTACH_PARENT_PROCESS)` 借用父终端，
  绝不 `AllocConsole`。无控制台时 stderr/panic 追加到 `run.log`。
- `sv-net` 的 route/netsh/powershell/ping/fltmc 与更新器的新进程统一
  `CREATE_NO_WINDOW`。
- 自动更新链改为单 exe 资产、单哈希、单 exe 槽；旧带 DLL 的 `pending.json`
  按未知字段丢弃。
- 从 0.2.6 或更早升级必须覆盖 exe 后管理员执行一次 `smartvpn.exe install`：
  旧版 updater 不认识无 DLL 的包，且只有 install 会删除旧 SYSTEM 任务与
  Startup 快捷方式、注册唯一登录任务。
- 验证：干净目录删掉外部 DLL 后运行 exe，自释放 DLL 哈希与 vendor 一致；
  包内无 `wintun.dll`；`cargo test --workspace` 全绿。


## 二十九、压缩前快照：单 EXE 架构（2026-11-26，未发布）

### 分支 / 仓库

- 当前分支 `feat/single-exe`，HEAD `a5bf89e`，工作区干净；**该分支没有任何远端跟踪分支**。
- `feat/flow-watchdog` 同样只存在本地，没有远端分支。
- 本地 `master` 仍为 `e0db675`（`origin/master` 跟踪 `98db902`，但远端 API master 是 `4cae892`）；三套 HEAD 不一致，**不要据此判断发布源**。
- 远端 `example/SmartVPN` 的 Release 列表为空；tag `v0.1.0`–`v0.2.6` 保留。自动更新 feed 当前不存在，私有内测阶段可接受。
- 公开后的第一个正式 Release 建议直接用单 EXE 架构，例如 `v0.3.0`；不要再补发 0.1/0.2 历史包。

### 已实现并本机验证

- `wintun.dll` 内嵌进 `smartvpn.exe`，启动最早阶段释放到
  `%ProgramData%\SmartVPN\wintun.dll`，SHA256 校验；包内无外部 DLL。
- 自动更新链收敛为单 exe 资产、单哈希、单 exe 槽；旧带 DLL 的 `pending.json`
  按未知字段丢弃。
- 唯一用户登录任务 `SmartVPN Engine`：当前用户 SID、`InteractiveToken`、
  `HighestAvailable`、`Hidden`、LogonTrigger + 10 秒、直接执行
  `smartvpn.exe --boot`；install/uninstall 删除旧 SYSTEM 任务和 Startup 快捷方式。
- 一个进程同时运行 TUN 引擎、控制面、托盘。实测：PID `23544`，Session 1，
  `0.2.7`、`tun:true`，托盘 icon added，MainWindowHandle 0，无 Startup 快捷方式。
- GUI 子系统；CLI `AttachConsole(ATTACH_PARENT_PROCESS)`；无控制台时 stdout→NUL，
  stderr 纯 append 到 `run.log`；所有子进程 `CREATE_NO_WINDOW`。
- 单 EXE 包检查：zip 内只有 exe/README/Skill/许可证/VERSION，无 `wintun.dll`；
  删掉 ProgramData DLL 后运行 exe 会自释放同哈希 DLL。
- Skill `0.6.4`：新增「VPN vs 智能路由」决策表。国内出口拒绝的站点
  （Google、Hugging Face）必须加阶段三 `tunnel N` 规则，不加智能路由；
  直连可达但慢的站点（GitHub、OpenDesign）才加确切主机名的智能路由。
  加 VPN 规则前必须删除同域名的既有 smart 行/别名（智能命中先于阶段三），
  直连判定必须用只读 `/api/smart/test`（卡在响应体用 `packet-test`），
  不能用 TUN 下的浏览器/curl 结果。README 同步该规则。

### 测试

- `cargo test --workspace` 全绿：326 个 `sv-net` 测试 + 集成测试，0 失败；`sv-cli` 72。
- Phase A 审查：spec ✅、quality 发现 P2（无控制台日志）已修。
- Phase B 独立审查：发现 stdout 空句柄（已修）、stderr 覆盖（已改 append）、
  DLL 候选顺序（已改 ProgramData 优先）、旧版迁移（已改为首次升级必须 `install` 并写文档）。
- Phase B 修复后的独立复审尚未重新出结论。

### 遗留 / 下一步

1. 对 Phase B 修复后的单 EXE 分支做最后一次独立审查。
2. 决定合并顺序：`feat/single-exe` 基于 `feat/flow-watchdog`，先合并/发布新架构，再处理 master。
3. 首次公开前创建干净 Release（建议 `v0.3.0`）。
4. 从 0.2.6 或更早升级必须覆盖 exe 后执行一次 `smartvpn.exe install`；旧 updater 不认识无 DLL 包。
5. TLS 1.3 后握手记录 / HTTP2 控制帧仍可能掩盖“无响应”；裸重传仍只作诊断，但累计重传 ≥1024 且 60 秒无上游应用数据会触发 `retrans-stall`。
6. 共享主机上的旧 tag 与本地 `master`/远端 HEAD 关系仍不一致，发布前必须重新对齐，避免拿错源码。

## 三十、智能路由出口集合（2026-11-26，未发布）

- 每条智能路由从“自动/强制族/隧道”单选改为 IPv4/IPv6/隧道多选。
- 持久化 `exits:{families,tunnel}`；`state` 由探测推导但仍参与判定，`manual` 只用于迁移。
- 只探测勾选族；实现判据：只勾隧道，或状态为隧道且勾选隧道，才进阶段三（改出口/迁移保留的旧隧道状态在下一轮探测出结论前仍然生效）；未勾隧道永远直连。
- 只勾隧道不探测。
- 本节起（2026-11-26），此前章节里的单下拉「自动/强制 IPv4/强制 IPv6/隧道」、`manual` 锁状态与「手动隧道停探」语义只作历史记录；现行契约以 README「智能路由」与 `skill/SKILL.md`（Skill `0.6.7`）为准。

## 三十一、全地址探测（2026-11-26，未发布）

- 删除每族 4 个候选的固定上限；DNS 返回多少唯一地址就全部进入探测。
- 取消“第一个方法成功即取消其余”：所有候选完成后，只在方法成功且 `tcp_ms` 在
  `max(150ms, 基线×1.5)` 内的地址中选择最快的；不再用首个成功掩盖其他地址。
- 手动 `/api/smart/test` 只测该行 `exits.families` 勾选的族；只勾 IPv4 不测 IPv6。
  只有未配置的临时域名才测双栈。
- 已知未修：真实长连接卡死时，watchdog 仍可能判定 `flow_state=open`
  （`in_flight=0`、历史回包、RTT 未持续超阈值），随后 `timed_probe_suppressed`
  又会抑制定时探测；该检测缺口见本节后续工作。（**历史记录**：`timed_probe_suppressed`
  连同它的调度作用已删除，勾选了地址族的行一律按自己的间隔评测，健康 flow 不再让它停轮，
  见文末「四十三」；上面那半条采样缺口不在本次范围。）

- 真实业务流失败时隔离当前 pin；下一轮探测排除该地址，替代地址成功后才清除。
- 新增 watchdog `retrans-stall`：累计重传 ≥ 1024 字节且 60 秒没有新的上游应用数据，即判定半死长连接（累计值可持平）；
  关闭该流、隔离当前 pin、请求下一轮探测。裸重传仍不单独触发。
- 智能直连强制执行勾选族：v4-only 行拒绝 IPv6 目标；隔离记录 pin 和实际 flow peer。


## 三十二、压缩前快照：master 内测版（2026-11-26）

### 仓库

- 分支 `master`，已推送到 `origin`；压缩前代码 HEAD `96b4278`。
- 工作区干净；`origin/master` 与本地一致。
- 远端 Release 为空；tag `v0.1.0`–`v0.2.6` 保留，无 `v0.2.7` tag/Release。
- `feat/single-exe` 已快进合入 `master`；`feat/flow-watchdog` 仍只存在本地。
- 旧备份目录（本机，已 gitignore）；旧历史只在备份，绝不能再加 remote/推送。

### 已实现

- 单 EXE：`wintun.dll` 内嵌；发布 zip 只含 exe/README/Skill/许可证/VERSION，无外部 DLL。
- 单用户登录任务 `SmartVPN Engine`：`--boot`，同进程 TUN + 控制面 + 托盘，GUI 子系统。
- 智能路由出口集合：`exits:{families:["v4"|"v6"],tunnel:bool}`；只探测勾选族。
- 全地址探测：每族无固定上限；所有唯一地址测完，选 `tcp_ms` 在
  `max(150ms, 基线×1.5)` 内最快的成功地址；不再首个成功即取消其余。
- 手动 `/api/smart/test` 只测匹配行的勾选族；未配置的临时域名才测双栈。
- 坏 pin 隔离：真实流失败后按 profile+domain 记录坏地址；下一轮排除；只有替代地址
  成功才清除。隔离按 flow 的实际 peer 记录，避免 pin 已刷新时标错地址。
- `retrans-stall` watchdog：累计 `bytes_retrans ≥ 1024` 且 60 秒没有新的上游应用数据，
  判定半死长连接；关闭该流、隔离实际 peer、请求重测。裸重传仍不单独触发。
- v4-only 行拒绝 IPv6 直达目标，让应用回到勾选族。
- 文档/Skill：Skill `0.6.6`；README 截图已更新为当前面板和三个出口复选框。

### 本机 live

- `smartvpn.exe` PID `28476`，Session 1，`0.2.7`，`tun:true`，IPv6 已接管。
  （历史快照；已被 §33 的 PID `3628` 重启取代。）
- 运行二进制构建对应 `3578913`；之后的提交只改测试/文档/合并，没有生产行为变化。
- 单进程、托盘、无 Startup 快捷方式。
- 最近一次 `cargo test --workspace` 全绿。

### 压缩后下一步

1. 观察 24 小时：`retrans-stall` 误杀、v4-only 是否仍有 IPv6、坏 pin 隔离能否选到替代地址、
   无隧道行失败是否保持直连、托盘/单进程/更新链。
2. 明天无异常再决定是否创建正式 Release（建议 `v0.3.0`）。
3. Mac 端从远端 `master`（`96b4278`）建自己的分支；macOS 启动器不在本仓库，
   若 Mac 端口硬编码 Chrome，需在 Mac 分支定位文件/行号。
4. 代码审查剩余 Minor：隔离生命周期/族拒绝的端到端测试还可补；部分旧注释仍可清理。


## 三十三、控制台闪窗根因：wintun 内置 netsh（2026-11-26）

- 现象：TUN 接管/重启时仍闪一次控制台或 Windows Terminal 窗口。
- 根因：`wintun` 0.5.1 的 `Adapter::set_network_addresses_tuple`
  (`~/.cargo/registry/.../wintun-0.5.1/src/adapter.rs:263` -> `util.rs:401`)
  自己 `Command::new("netsh")`，没有 `CREATE_NO_WINDOW`；GUISubsystem 进程下
  Windows 11 会为它弹出默认终端。不是 smartvpn 自己的 spawn 点漏了。
- 修复：`sv-net` 新增 `set_adapter_v4_address`，用 `relay::run_bounded("netsh", ...)`
  设置 IPv4 地址；`relay.rs` 和 `TunSmoke` 两处调用都改走它。不再调用 wintun
  的 netsh 方法。`set_dns_servers`/`set_mtu`/`set_name` 本仓库未使用。
- 名称：用 `adapter.get_name()`（失败才回退 `ADAPTER_NAME`），与 wintun 原实现一致；
  Windows 给重名适配器加后缀时不会把地址设到不存在的接口。IPv6 设置也用实际名称。
- 启动面复查：唯一自启任务仍是直接 `smartvpn.exe --boot`，没有 `cmd.exe` 旧任务；
  HKCU/HKLM Run 和开始菜单/桌面快捷方式没有指向 SmartVPN 的旧入口。`dist/v0.2.*`
  仍是 console 子系统，但没有任务/快捷方式使用它们。
- 回归：`adapter_v4_address_command_matches_the_adapter_name` 固定 netsh 参数。
- 验收：`target/release/smartvpn.exe`（SHA256
  `a89b6fdbb24c7f1e6b8380d0184a40025b6f4b88f8d99943837240dd3b43d2f9`）已由任务启动，
  PID `3628`，`tun:true`；重启窗口监听未记录控制台/终端窗口。旧二进制保留为
  `smartvpn.exe.pre-console-fix` 作为回滚。


## 三十四、撤回域名通配符（2026-11-27）

- 历史：`c4954d7` 给 `DOMAIN`/`DOMAIN-SUFFIX` 增加了 `*`/`?` glob；
  `80c03a7` 又放宽了面板规则表单，允许输入星号。用户要求恢复到变更前。
- 现行后端：`DOMAIN` 只做精确匹配；`DOMAIN-SUFFIX` 只做点边界后缀匹配，
  自动覆盖根域和所有子域。规则不再解析 glob；原始文件里写 `*`/`?` 会在解析期
  返回带行号的错误，不再静默变成永不匹配的字面量。
- 现行面板：`destOk()` 恢复为普通主机名正则，手动输入 `*.service.example.test` 会被标红；
  `ui/public/policy.html` 与生成的 `crates/sv-control/ui-dist/policy.html` 一致。
- 当前 policy：`DOMAIN-SUFFIX: *.service.example.test` 已通过 API 改为
  `DOMAIN-SUFFIX: service.example.test`；备份在
  `<program-data>/policy.cfg.bak-<timestamp>`。
- 测试：完整流水线覆盖 `service.example.test`/`translated.example.test`、精确 `DOMAIN`、
  非 CN → `ANY -> tunnel`、CN → `GEOIP -> direct`，以及面板手动输入星号被拒绝；
  `cargo test --workspace` 全绿。
- live：PID `20060`，`0.2.7`，`tun:true`；二进制 SHA256
  `9eee23fa6132143ebeb0bde40319444adc337fae8d7c62174e89b9801d78c632`。
  `https://service.example.test/` 返回 301，`https://translated.example.test/` 返回 200。
- Skill 升到 `0.6.8`，已同步到用户安装目录；README、发布说明已去掉通配符用法。


## 三十五、配置写入 revision 防覆盖（2026-11-27）

- 问题：面板只在 `boot()` 读一次 policy；外部 Agent 改文件后，旧页面点“应用”或自动保存会整份覆盖。
- 后端：`GET /api/policy` 返回 `revision`；`PUT /api/policy` 接受 `base_revision`，
  在 config lock 内比较并写入，不一致返回 `409`，不写文件。成功返回新 revision。
  `base_revision` 缺失时保留旧客户端兼容行为；面板始终发送。
- 面板：启动/重载/保存都保存最新 revision；“应用”使用单次
  `POST /api/reload {text, base_revision}`，后端在同一 config lock 内比较、写入并装载。
  新增“重载配置”按钮。
- 验证：错误 revision 的 PUT 返回 409 且文件不变；真实面板中把 revision 改旧后点应用
  显示“配置已被其他进程修改”，点“重载配置”后 revision 恢复。
- 范围：本次只覆盖 `policy.cfg`。smart 对话框保存前已重新读取并合并；nodegroups 的
  同等保护尚未实现，后续按同一模式补。
- Skill 升到 `0.6.17`，要求 Agent 写 policy 前读取 revision 并携带 `base_revision`；
  应用使用单次 `POST /api/reload {text, base_revision}`。
- live：PID `3748`，二进制 SHA256
  `a1e743eabcfdb5831338b35f5d5cc2bd4c30c317812c9d060f1f398a8729579f`，内嵌 Skill `0.6.17`，
  `tun:true`；source/installed Skill 为 `0.6.17`；`cargo test --workspace` 全绿。


## 三十六、内存异常与 learned-name 上限（2026-11-27）

- 历史告警：2026-11-22 18:03，Windows `Resource-Exhaustion-Detector` 2004
  记录 `smartvpn.exe CommitCharge = 39,300,915,200`（39.3GB），当时
  `strata.exe` 73.8GB，系统 commit 已到 138GB 上限。39.3GB 是真实提交量，
  不是单纯地址空间预留。
- 旧版路径：Wintun→netstack 的 RX 队列曾是无界 channel，netstack 不消费时
  每个包都常驻；并发 accept 也曾无界。当前代码已分别限制为
  `RX_QUEUE_CAPACITY=2048` 和 `MAX_CONCURRENT_FLOWS=512`，TCP buffer 64KiB。
  这些上限晚于 11/22 的事件，旧构建可能没有。
- 当前另发现：SNI 学习表 `NAMES`/`NAME_IPS` 原先无界或只在读取时清理。
  已加 16,384 条目上限和 30 分钟 TTL；超限时清空提示缓存，随后按需重新学习。
  回归测试：`learned_name_tests` 覆盖上限；清理只在达到上限时执行，读路径只做 TTL 判断，避免每个流 O(n)。
- 自动内存日志：`serve` 启动后每 60 秒写 `run.log`
  `memory: private=... working_set=... pagefile=...`，private 超过 512MiB 时打 WARN。
- 当前 live：PID `3748`，`0.2.7`，`tun:true`；私有内存约 26MB，Working Set
  约 40MB，Virtual 约 4.35GB（地址空间预留），36 秒采样无增长。
- 2026-11-27 重启：`Kernel-Power 41`，`BugcheckCode=0`，无当天 minidump；
  WER 的 `9f` 报告附件是 `111926-7921-01.dmp`（11/19 旧记录）。无法由此
  证明是 SmartVPN 或断电；8:34 关机与 13:42 启动的间隔仍待解释。
- 仍需做：高负载长时间采样 private/commit、线程/句柄/流数；下次异常保留
  dump。不能把当前 36 秒稳定当作 39GB 泄漏已完全修复。


## 三十七、压缩前快照（2026-11-27）

- 仓库：最新功能提交 `faf662b`，之后是压缩快照文档提交；工作区干净；远端 Release 为空，
  tag 到 `v0.2.6`；无正式发布。
- live：PID `3748`，`0.2.7`，`tun:true`；二进制 SHA256
  `a1e743eabcfdb5831338b35f5d5cc2bd4c30c317812c9d060f1f398a8729579f`；
  内嵌/安装 Skill 均为 `0.6.17`。
- 内存：每 60 秒写 `run.log` 的
  `memory: private=... working_set=... pagefile=...`；最近约 `private=30MB`。
  历史 11/22 的 39.3GB commit 事件仍是真实 bug；已限制 RX 队列 2048、
  并发流 512、learned-name 表 16k/TTL，仍需高负载 soak。
- 当前任务：无进行中的代码任务；等待内存 soak、Mac 分支推送/合并、发布决策。
- 测试：最近 `cargo test --workspace` 全绿；新增 `learned_name_tests` 覆盖 16k 上限。
- 已知风险/未完成：
  - 今天 8:34 异常关机/13:42 启动间隔未解释；无当天 minidump，Kernel-Power 41
    BugcheckCode=0；WER 9f 是 11/19 旧 dump。
  - policy 的 revision 保护已做；smart/nodegroups 的同等 CAS 尚未做。
  - 禁止在本机启动第二个 `serve`：它的启动 repair 会删除 live 路由（已发生过并恢复）。
- 下一步：
  1. 观察内存日志，确认 private 不持续增长；异常时保留 dump。
  2. Mac 分支改完提交并推送后，再合并最新 `master`；不要让 Mac 重写。
  3. 稳定一天后再决定是否发布（建议 `v0.3.0`）。


## 三十八、netstack socket 生命周期修复（2026-11-27）

- 根因（独立 Agent 审计确认，机制级高置信）：`netstack-smoltcp 0.2.5`
  对每个纯 SYN 无条件新建一个 smoltcp socket，并分配两组 64KiB
  `TcpSocketBuffer` + 两组 64KiB `RingBuffer`，即 **每 socket 256KiB**。
  它不按 4-tuple 去重；重复/重传 SYN 会再建一个 shadow `LISTEN` socket。
  socket 只在整个连接到达 `Closed` 时删除，`set_timeout(7200s)`，而
  `LISTEN` 状态没有超时。上游 `stream_tx`/`socket_tx` 也是无界 channel。
- 为什么 `FlowGate` 不是内存上限：它只保存 4-tuple key（512 个、TTL 120s），
  不是 resident socket 表；重传 SYN 被明确放行，FIN/RST 立即释放 key，
  socket 却可继续存活 2 小时。按 gate×timeout 上限，
  120s 内 512 个新 key × 2h 可堆到约 30,720 个 socket；旧 327,660B
  buffer 下约 40.3GB，11/22 的 39.3GB 正好是它的 97.6%（历史归因是推断，
  不是抓到的 profile）。
- 修复：新增 `vendor/netstack-smoltcp`，并在根 `Cargo.toml` 用
  `[patch.crates-io]` 指向它。修复内容：
  1. 共享 4-tuple 表；重复纯 SYN 只交给已有 socket，不再分配第二组 buffer。
  2. resident socket 硬上限 1024，在分配前检查；超限 SYN 直接丢弃。
  3. `LISTEN`/`SYN-RECEIVED` 120s 半开回收；`ESTABLISHED` 恢复 7200s
     idle timeout；关闭/回收时从 4-tuple 表删除。
  4. netstack 的 interface ingress 从无界 channel 改为有界 1024 帧；
     egress 卡住时 `handle_packet` 在 `send().await` 上背压，不再让
     `VirtualDevice::in_buf` 无限增长。
  5. 新增 `resident_sockets()` 计量，内存日志每 60s 输出
     `resident_sockets=N`。
- 回归测试（在 vendored crate）：
  - `duplicate_syn_yields_one_tcp_stream`：修复前确认会红，第二个 SYN
    产生第二个 stream；修复后通过。
  - `half_open_socket_is_reaped`：50ms 半开超时后读到 EOF。
  - `resident_sockets_are_capped`：8 个槽位只产生 8 个 stream。
  - `ingress_queue_is_bounded_when_egress_is_stalled`：out_buf 满时
    ingress 第 3 帧返回 `Full`；把容量改回 1024 后该测试确认会红。
  - 原 `bug1_poll_ready...` 仍通过。
- 验证：`cargo test --workspace` 全绿；vendored 4 个 regression 测试全绿。
  release 构建已替换 live 二进制并重启任务；PID `21888`，`0.2.7`，`tun:true`；
  首条新日志：
  `private=26024 KiB resident_sockets=17`（启动后约 1 分钟）。
- 仍需做：高负载/长时间观察 `resident_sockets` 是否在 1024 以下回落，
  private 是否稳定；若 resident 持续增长，保留现场。39GB 历史事件仍是
  推断归因，不能宣称已用 profile 复现。


## 三十九、默认关闭持久日志（2026-11-27）

- 问题：常驻引擎默认 `info`，每 60 秒写内存采样，`run.log` 会随运行时间增长；
  只在启动时检查 8MiB 并改名，不能约束长时间运行的单个文件。
- 现在默认 **off**：不创建 `run.log`，不重定向 stderr，也不启动内存采样。
  配置入口：
  - `%ProgramData%\SmartVPN\log.cfg`：`off`（默认）/ `warn` / `info` / `debug`
  - `SMARTVPN_LOG` 环境变量优先
  - `info`/`debug` 才启用内存采样
- 启用日志时，`run.log` 每 30 秒检查一次，超过 8MiB 原地截断；
  不再依赖下一次启动。无控制台且无日志文件时，stdout/stderr 指向 `NUL`，
  避免 `serve()` 的 `println!` 因空句柄 panic。
- 验证：
  - `logging_is_off_by_default_and_explicitly_enableable`
  - `oversized_log_is_truncated_at_runtime`（持有 append 写句柄时截断后继续写）
  - live 重启后 PID `21888`，`run.log` 大小/时间戳保持不变，`tun:true`
- 旧的 `run.log` 不会被自动删除；需要清理时由用户删除。

## 四十、引擎不再按时钟拆机（B1，2026-11-28）

- 问题：`serve` 的转发监督循环把 `run_relay` 的 `seconds` 传成 **3600**（更早是 120）。到点之后 accept
  循环退出，尾巴上的 `teardown` 删掉**全部**路由并丢掉当时正在跑的所有连接，监督循环 200 ms 后又把机器
  装回去。于是每小时一次「断网」；120 s 那版就是用户报的「每两分钟断一次」。
- 契约现在写死在一处：`sv_net::relay::relay_run_budget(seconds)`（`crates/sv-net/src/relay.rs`）。
  - `0` = **没有 deadline**。引擎传 `ENGINE_RELAY_SECONDS = 0`，只会因为这些原因结束：用户退出
    （`stop_requested()`）、调用方自己要的流量上限（引擎传 `None`，所以引擎永远不走这条）、
    数据面死了（Wintun 接收失败 / netstack 不再收包 / `Offer::Closed`）、accept 流自己关掉、
    或者订阅/adapter/会话在启动阶段失败。
  - 这条判断（`relay_run_over`）在 **每一轮 accept 循环开头**和空转拍各问一次。以前只在
    「等流超时」那条分支问：机器每秒都在建新连接时那一支永远不超时，于是 `tun-relay --seconds N`
    会在负载下超窗，退出请求也要等包路径排空才被看见。现在最坏只多等一次 500 ms 的 accept 等待。
  - 非 `0` = 有界窗口，给一次性的 `tun-relay` 用。`tun-smoke` 走的是另一个函数（`sv_net::run`，自带
    30 s 上限），不受这次改动影响，照旧一定有界。
  - `0` 绝不再被 `.max(1)` 抬成 1 秒：那等于把「每小时拆一次」改成「每秒拆一次」。
- 监督循环（`crates/sv-cli/src/main.rs`）：没有时钟之后 `run_relay` 自己返回就是真事件，所以「正常结束 →
  200 ms 后重启」这条老路取消了。现在只有 `ok` 且跑满 `ENGINE_RELAY_MIN_HELD = 60s` 的运行算一次会话
  （清零退避、200 ms 后重启）；其余全部走 2→4→…→30 s 退避，永不放弃 —— 否则「起来就死」的循环会每秒
  增删默认路由，比安静地停着更伤机器。等待仍然用 `relay_beating_sleep` 打心跳，watchdog 不会把退避误读成卡死。
- 判据（纯函数，不碰 TUN，不联网）：
  - `relay::run_budget_tests::zero_seconds_arms_no_deadline`
  - `relay::run_budget_tests::nonzero_seconds_stay_bounded`
  - `tests::the_engine_relay_run_arms_no_deadline` —— 先红过：`ENGINE_RELAY_SECONDS` 还是 3600 时它失败
  - `tests::only_a_run_that_held_the_machine_restarts_promptly` —— 先红过：老实现只看 `ok`，不看时长
- 验证：`cargo test -p sv-net -p sv-cli` 与 `cargo test --workspace` 全绿。**未**重启/停止 live，**未**跑
  `repair`，**未**起第二个 boot，**未**改 policy/hosts/routes。本条只改代码与文档，线上进程要拿到它需要
  用户自己批准的重启。

## 四十一、压缩前状态（2026-11-28）

- live：PID `16956`，`0.2.7`，`tun:true`；构建自 `70ff61a`（B1+B2），
  SHA256 `302c241946436223de4f507e161a8a171e959cefa3a65db682712976d687f80c`。
  默认日志关闭；`run.log` 冻结在 1,384,744 字节。
- 13:05 内存：private 52.8MB，WS 48.5MB，virtual 4.46GB，
  resident_sockets 25，connections 54，handles 617，threads 52。
- 分支 `fix/audit-blockers`：文档提交后的 HEAD（见 `git log`），远端分支 `70ff61a`；
  后续提交未推送。工作区有 13 个 Task A（基线删除 + 方法延迟选路）未提交文件。
  当前 `sv-smart` 测试通过、`sv-net` lib check 通过，但 `sv-net --all-targets`
  仍有 41 个测试编译错误；sv-cli/workspace/UI 未迁移；**未提交**。
- 已提交并复审：B1 无定时拆 relay（`98390b8`/`d5e228b`）、B2 隔离 TTL/
  fallback（`67471d0`/`70ff61a`）、B2b pin_fp=0（`72b8f5f`）、
  sv-cli 测试截断修复（`2c23487`）。
- 设计 v9 已批准：自适应基线全删；完整请求 `method_ms` 选路；`Failed` 与
  `Slow` 分离；4.2s=Failed；probe-first；全失败不切/reset/关闭；隧道用同一
  请求验证；正常优选择不立即 reset；旧 direct flow 进 bounded
  SupersededPool，独立 1s reaper 在静默 ≥20s 且 Established 时关闭；有应用
  进展不关闭；tunnel-origin 永不因 direct 恢复关闭；pool 不碰 ResetGate；
  每个 `rev_new` 最多一次 charge。共 81 个设计测试。
- 当前 live 仍是旧 TCP-only 选路；opencode 五条 `.10.66` Established 无进展
  连接需要 v9 的 pool/reaper，尚未实现。`timed_probe_suppressed` 仍会冻结
  健康 flow 的定时轮询，v9 删除。（**2026-11-28 快照，已过时**：选路核心见「四十二」，
  池/清理器/probe-first/隧道同请求验证/`timed_probe_suppressed` 删除与选择诊断见「四十三」；
  线上进程仍是 `70ff61a` 构建，要用户批准的重启才拿到这些改动。）
- 控制台闪窗：live 生产 `Command::new` 均有 `no_window`；抓到的 conhost
  父进程是 `gh.exe`/`git.exe`/`NETSTAT.EXE`/`Strata-LAN.bat`，不是
  `smartvpn.exe`。Wintun 内部 `run_command` 未加标志，但当前未调用其
  set_address/set_mtu/set_dns/set_name。
- 文档：Skill/README 已更新为正向操作说明；Skill 源码 `0.6.19`，
  安装目录仍为 `0.6.18`，构建/重启后才同步。
- 下一步：完成 Task A 并复审 → 实现 v9 的
  probe/tunnel/latch/selection_rev 与 SupersededPool/reaper → Task5 v6/AAAA、
  Task4 watcher → 72h soak。未重启 live，未跑 repair。

## 四十二、自适应基线全删：按完整请求时间选路（2026-11-28，Task A，已提交 `41182d7` + `e39f7fd`）

作废的旧契约（前面「域基线」「探测 / 智能路由（v0.2.2）」两节的对应条目已标作废）：
自适应分段折线、`accept_ms = max(150ms, 直连基线×1.5)` 的 TCP 接受门、
`stall_pct`/`min_samples` 被动阈值、`smart-baseline.json` 持久化。

- 删除：`crates/sv-smart/src/baseline.rs`、`src/window.rs` 及其两个测试文件；
  `Thresholds` 只剩 `slow_ms`；`WindowSummary`/`looks_slow`/`egress_fp`/`local_minute`
  全部消失；`Observation`/`Outcome` 从被删的 `window.rs` 移到 `sv-net::smart`。
- 选路（一个预算，无自适应门）：连接与完整方法共用 `METHOD_BUDGET_MS = 4000`
  （`SMARTVPN_DIAL_MS`，地板 500）。只有**在预算内跑完选定方法**的候选才有资格；
  胜出按 `method_ms` 最小，并列时看 `tcp_ms`；`tcp_ms` 永不作为门槛或判定。
  成功按 `slow_ms` 标 `Fast`/`Slow`（两边都承载流量，900ms 的可用地址仍走直连），
  预算内没跑完就是 `Failed`（4.2s 是 `Failed`，不是 `Slow`）；`Inconclusive`/
  `NotMeasured` 不投票。`ProbeFamily`/`FamilyOutcome`/attempt 字段改成
  `method_ms` + `tcp_ms`，attempt 标 `chosen`；hosts 发布的是本轮最快完整请求的地址。
- 被动侧改成 §11 的失败计数：`FAILURE_STREAK = 2` 次连续失败流程（300s 视野）
  触发一次带 `TriggerGate` 的探测，流程提交或 `rearm_fail_streak` 重新装填；
  不再有窗口、样本数或倍率。直连 watchdog 的 RTT 线就是该行 `slow_ms`，地板 300ms。
- 迁移：`smart.json` 里带 `stall_pct`/`min_samples` 的老行照样加载（未知字段被忽略），
  写入只回 `slow_ms`；启动时尽力删除残留的 `smart-baseline.json`（失败只 warn），
  并断言它不再被重建：探测提交（sv-net `persist_merges_only_engine_owned_fields`）、
  激活（`activating_b_moves_both_halves_in_one_epoch`）与被拒绝的激活
  （`an_unusable_target_profile_refuses_the_activation_and_leaves_the_pair_alone`）、
  watcher 重载（sv-cli `a_pipeline_only_install_never_anchors_a_real_edit_away`）。
  写入者本身已删除，重建只剩“代码里不存在”这一层保证。
- 面板：删掉基线一行与 `.sbase`、删掉 `stall_pct`/`min_samples` 两个输入；
  候选行显示 `TCP xms / 方法 yms` 与「通过 · 选中 / 通过 · 未选中」。
- 面板补 `failed` 样本（`e39f7fd`）：`SMART_SAMPLES` 加 `failed`、`SMART_SAMPLE_ZH` 加
  「失败」。缺这条时面板保存走整份 `PUT`，`smartDraftFrom` 会把实时的
  `last.v4/v6 = failed` 悄悄改写成 `absent`，行上也不再显示这一族的结论。
  取证：对提交前的面板源码求值 `smartDraftFrom` 得 `{"v4":"absent","v6":"absent"}`、
  中文标签 `undefined`；修复后得 `{"v4":"failed","v6":"absent"}`、标签「失败」。
  同一轮复跑：四个 crate 558 passed、`cargo test --workspace` 728 passed，0 failed。
- 判据（示例）：`choice_ranks_by_the_full_method_not_the_tcp_leg`（172 的 TCP 更快、
  方法更慢 → 输给 104）、`sample_mapping_is_strict_at_the_threshold_and_the_budget`
  （4000→`Slow`、4001/4200→`Failed`）、`a_slow_success_stays_direct_and_never_votes_as_a_failure`、
  `the_removed_threshold_fields_are_ignored_and_never_written`、
  `startup_removes_a_legacy_curve_file`、`hosts_is_never_null_and_probe_overlays_only_the_root_domains`
  （卡片只出 `method_ms`/`tcp_ms`）。
- 验证（只跑测试与静态检查，**未**触碰 live、**未**跑 repair、**未**起第二个 boot）：
  `cargo test -p sv-smart -p sv-net -p sv-cli -p sv-control` → 11 个 run 全部
  `test result: ok`（sv-cli 90、sv-control 40、sv-net 346+3+1、sv-smart 12+66）；
  `cargo test --workspace` → 28 个 run 全部 `test result: ok`，0 failed；
  `scripts/check-test-result.ps1 -Package sv-cli` → ok（1/1 有最终 summary）；
  `cd ui && node build.mjs` + `node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html`
  → 通过，`cmp` 源文件与产物一致。
- 符号 grep（`\bWindow\b`、`WindowSummary`、`Window::`、`Baseline[A-Za-z_]*`、`\bbaseline\b`、
  `accept_ms`、`smart-baseline`、`stall_pct`、`min_samples`、`looks_slow`、`egress_fp`、
  `local_minute`）在 `crates/**/*.rs`、两份 `policy.html`、`skill/SKILL.md`、`README.md`、
  `AGENTS.md` 上只剩三类：迁移必需的 `smart-baseline.json` 文件名字面量共 6 处 ——
  启动删除调用 `crates/sv-cli/src/main.rs:3361`、它的测试夹具 `main.rs:4854`，
  加上**四条**「不再产生」断言 `main.rs:5331`（watcher 重载）、
  `crates/sv-net/src/probe.rs:4143`（探测提交）、`crates/sv-net/src/routing.rs:585`
  （激活）与 `routing.rs:708`（拒绝激活）；上面那条老格式加载测试里的两个已删字段名
  （`sv-smart/tests/model.rs:656,668,672`）；以及 CSS 的 `align-items:baseline`
  （源文件与产物各三处）。没有任何 `Baseline*`/`WindowSummary`/`accept_ms`/`looks_slow`/
  `egress_fp`/`local_minute` 标识符残留。
- 仍未实现（后续任务，非本条）：probe-first 的 reset/tunnel/node 归属、
  latch/`selection_rev` 提交回执、SupersededPool 与 1s reaper、`timed_probe_suppressed`
  的删除。本条只完成选路核心；线上进程仍是旧构建，要到用户批准的重启才拿到这些改动。
  （**历史记录**：这几项已在「四十三」列出的提交里落地，本段只保留当时的进度。）

## 四十三、已接受的选择与换路契约（2026-11-29，代码已进 `9b72ecd`；本条为文档收口）

下面这份是已接受且已在源码里的现行行为，README「智能路由」、「它解决什么问题」、
`skill/SKILL.md`（`0.6.20`）与 AGENTS §5 都按它写；判据与逐条复审记录在
`.superpowers/sdd/smartvpn-audit/` 的 brief/report/review patch 与对应 commit message 里。

- **选路**：一轮把该行选定的 TLS/HTTP 方法跑遍解析出的每个地址，全部跑完才排名；
  `method_ms`（完整请求时间）最小者胜出，并列才看 `tcp_ms`（只用于并列与诊断，永不做门槛）。
  连接与方法共用 `METHOD_BUDGET_MS = 4000`：预算内跑完是成功，按该行 `slow_ms` 标
  `Fast`/`Slow`（两边都承载流量），跑不完是 `Failed`；`Inconclusive`/`NotMeasured` 不投票。
  （`41182d7` + `e39f7fd`，见「四十二」）
- **定时轮不停摆**：勾选了地址族的行按自己的 `interval_s` 照常评测，一条健康的活流不会把它的
  轮次推后 —— 结论晚一秒落地也能给这次换路覆盖到的流打标签。due/cap 选择移进
  `probe::due_domains`；`MIN_GAP_MS` 60s、`TUNNEL_RETRY_S` 60s 不变；`timed_probe_suppressed`
  随两个 cfg 变体一起删除，`active_domain_count` 先只剩「一次重置读到几条健康流」的计数、
  随后整个删除。（`375536a`、`fef1a02`）
- **换路先评测（probe-first）**：真实流失败 → 隔离它用的地址、走 prompt 通道开一轮 → 协调器等
  **那一轮自己发布的结论**（`PROBE_PASS_BUDGET_MS = 19250`）→ 用 `probe::round_commit` 核对
  （结论的 rev、它点名的路由与实时行三者一致）→ 才把被淘汰路由上的直连流放进池 → 才走闸门，
  只关看门狗点名的流。一个 `rev_new` 最多消耗一级退避（60→300s，`RESET_CAP = 32`）。收尾分四种：
  **全失败**（这一轮没有可用替代）——不提交、不改 pin/hosts、不关流，覆盖到的流闩 `no-alternative`，
  现有连接照原路径活到 TCP 或应用自己超时；**提交已确认但闸门还在退避里**（`gate-refused`）——路由已经
  落地，只有这次的关闭被拒：换成直连地址的那次提交改过 pin/hosts，也把被淘汰路由上的直连流放进了池；
  隧道结论反过来，不写 pin 也不进池（阶段三是撤掉 pin 而不是换地址，没有可与条目 `rev` 相比的
  `rev_new`）；覆盖到的流闩 `gate-refused`，进池的连接仍由 20 秒静默扫描关闭而不是退回 300 秒清扫，
  这一分退避也不消耗；**预算内轮还没跑完**——不写、不关、不下终闩，等这一轮的流回到发意图前的闩；
  **结论比实时行旧**——`stale-generation`，同样一分不消耗。（`aa6fd06`、`ef0ead3`、`e2ac74e`、`c305838`、
  `a79af91`、`506455c`、`918984c`、`d0894b0`、`0427339`、`2ecd936`、`feb96b8`）
- **隧道切换用该行自己的请求验证**：勾选族全部失败且该行允许隧道时，同一轮把该行的 TLS/HTTP 请求
  走隧道跑一遍（`https`/tls 行在隧道流上再套 TLS，plain http 保持明文），`TUNNEL_PROBE_CAP_MS =
  13000` 之内含节点地址豁免检查那一腿（`NODE_ADDR_CHECK_MS = 2500`）；只有验证过的结论能把行切到
  `tunnel`，没拿到预算就没起跑的那条腿记 `Inconclusive`，既不投隧道的票也不 park 没测过的节点。
  （`e2ac74e`、`a79af91`）
- **被淘汰的直连连接**：只有拿到 §7 提交回执、且路由被这次提交换掉的 direct-origin 流进池；
  1 秒一轮的 reaper 在「静默 ≥ `SUPERSEDED_GRACE_MS`（20s）且仍 ESTABLISHED / CLOSE_WAIT」时关闭，有应用负载
  进展就不关，`RESET_CAP` 放不下的下一拍再关；隧道 origin 的连接永不因直连恢复被关，池也不碰
  `ResetGate`。（`bb815b9`）
- **pin / hosts**：没有赢家的轮保住上一次确认的地址与 hosts 记录（全族 `Absent` 算失败测量，
  不撤回记录），被重测采纳的 pin 连它的 `rev_stamp` 一起持久化。（`4c8c83a`）
- **选择诊断（只读）**：`/api/smart` 每行带 `selection_rev`、`receipt`（`verified` / `inconclusive` /
  `none`）与 `round`（`outcome` ∈ `running`/`alternative`/`tunnel`/`no-alternative`/`inconclusive`、
  `base_rev`、`validated_rev`、`joined`、`age_ms`）；卡片根带 `diagnostics`
  （`superseded_pool{entries, oldest_silence_ms}`、`reaper{scans, closed, deferred_by_cap,
  dropped_ended, panics}`）。两者都是引擎实时状态：不进编辑基座、不落 `smart.json`，`PUT` 回显也
  不写。面板把它们接在该行结论末尾，只画 live 行，缺字段就不画那一段。每流闩
  （`normal`/`probe-pending`/`superseded`/`no-alternative`/`committed`/`gate-refused`/`hosts-failed`/
  `stale-generation`/`abandoned`）没有 API 字段，只在 `log.cfg` = `info` 的 `run.log` 里读。
  （`eb69d3d`、`954b6a0`、`65afbd1`、`3b857cc`、`9b72ecd`）
- 文档：`skill/SKILL.md` `0.6.19` → `0.6.20`（新增「Reading one selection round」一节、行级
  `selection_rev`/`receipt`/`round` 与卡片根 `diagnostics` 的字段说明、probe-first/隧道验证/全失败
  不关流/永不停轮的行为描述与对应误读纠正）；README 补「不会停轮」与面板选择诊断一段；AGENTS §5
  补 poll/probe-first/隧道验证/reaper/诊断五条。历史章节里 `timed_probe_suppressed` 的四处提法
  （二十七、三十一、四十一，以及四十二那条「仍未实现」）已标历史记录，正文一字未改写。
- 本条只改文档：未跑构建或测试、未重启或停止 live、未跑 `repair`、未起第二个 boot、未动
  policy/hosts/routes、未跑真机弱网验收。线上进程仍是 `70ff61a` 构建，上面这些行为要用户批准的
  重启或更新才生效；发布与 72 小时弱网/漫游数据积累仍未做。



## 四十四、压缩前状态（2026-11-29）

- 源码：`master`，`origin/master` 已同步；工作区干净（HEAD 见 `git log`）。
- live：PID `21892`，`0.2.7`，构建自 `0677087`（策略组激活按钮移到组卡片右上角），`tun:true`，IPv6 up。
- 重启前（PID 12088，43.3 分钟）：Private 39.2 MB，Working Set 23.6 MB，
  Handles 547，Threads 57。
- 重启后（PID 21892，2.3 分钟）：Private 40.1 MB，Working Set 79.2 MB，
  Handles 569，Threads 61；Virtual 约 4.45 GB 是保留地址空间。
- Skill：源码/安装 `0.6.22`；第三阶段统一称“阶段三「策略路由」”，并记录首次
  运行 seed：`GEOIP: CN -> direct`、`ANY: -> tunnel 0`、`default: tunnel 0`。
- 订阅：自动成功/失败重试均 ≥1h；手动刷新仍允许 10 分钟后重试。
- UI：智能路由「配置」按钮为主操作（`btn sm pri`）；阶段三标题为
  `策略路由（逐条 first-match）`。
- 全量模块切片代码质量审查已做 14 个切片；workspace 29/29 `test result: ok`，
  0 failed。审查后修复了 join-set、tunnel verdict、pool 上限、coordinator panic、
  control `selection_rev`、测试隔离等 P2。
- **仍开放、需要设计裁决的 P2**：
  1. stage-three 行每轮花最多 13s 做隧道验证，但 `update_live` 无 commit，
     verdict 不记录/不发布。
  2. smart pass 的 `Tunnel` 回答受 `identity.node=None` 限制，§17 顺序检查
     无法关闭流。
- 其余 P3：marked flow 在 leave_round 后失去 `Committed`；node dropped intent
  无 re-arm；`HostsFailed` 未写入；若干测试覆盖缺口。
- 发布：仍未发布；未跑 72h soak/弱网漫游。
- 禁止：未获批准不要重启/停止 live、不要起第二个 serve、不要跑 `repair`。

## 四十五、macOS 适配分支（`feat/macos-port`，2026-11-30）

**范围：** 主仓产品在 macOS 上的移植，一个二进制、一套业务代码；只有转发层分叉。

- 转发层（唯一允许不同）：`sv-net/src/relay_mac.rs` + `sv-os-mac`（utun、PF_ROUTE、DNS/出口）+ `route_journal`。
  生产代码 3,981 行。
- 其余全部共享：策略/智能路由/探测/解析/存储/面板/路径/锁——macOS 侧只在同一实现里加 `cfg` 分支。
- 外壳（macOS 必需，另算）：`Contents/MacOS/smartvpn`（界面）+ `Contents/Helpers/smartvpn-engine`（引擎）、
  菜单栏、启动控制、DMG（项目自签名）。

**权限模型（实测倒逼）：** macOS 拒绝 setuid 进程使用 AppKit（`running setugid(), which is not allowed`），
所以 4750 只能给 `Contents/Helpers/smartvpn-engine`，绝不能给 App 本体；helper 免密启动引擎，界面保持用户身份。

**真机验收（本机 macOS 15.8，Intel）：**

- 免密启动 → 接管 9 条 IPv4/IPv6 路由 → `tun:true`、`nodes:78`；
- `命中 DOMAIN-SUFFIX: service.example.test → 走节点`、`智能路由: 命中 service.example.test → 直连 v4`，
  `tunnel_ok node=🇭🇰 香港 I0A`；
- alternate.example.test / example / api.service.example.test / cdn.example.test 均 200；
- 逐流遥测：`TCP_CONNECTION_INFO` 采样，`/api/connections` 实测 `rtt_ms` 199/39/66、
  `retrans`/`in_flight`/`flow_state`；`/api/runtime` 的 `live.bytesIn/bytesOut` 与真实下载一致
  （8 MB 下载 → `bytesOut 8,036,124`）；
- 退出：路由 0、hosts 托管段 0、进程 0，网络不受影响；
- `cargo test --workspace`：906 passed / 0 failed。

**已知限制：** 进程归因来自 libproc 连接表（无按进程流量字节）；`DNS 缓存刷新` 只用
`dscacheutil`，`killall -HUP mDNSResponder` 在新系统上不可用。
- `policy.cfg` 与 `nodegroups.json` 的带外磁盘编辑在 macOS 上不会由转发层轮询热重载；只经 `sv-control` 的 `/api/reload` 与 `/api/nodegroups` 保存接口生效（否则重启引擎）。

**合并注意：** `relay.rs` 的三个纯函数（`resolve_action`、`degrade_to_direct`、`MAX_FLOW_NODE_ATTEMPTS`）
已搬到共享 `decision.rs`，Windows 侧只改成 `use`，行为不变；合并时由主仓确认这一处。



## 四十六、v0.3.0 合并上线（2026-11-30）

- `master` / `origin/master`：`ac001d9`（macOS 移植、两处验收修补、版本号 0.3.0）。
- live：PID `15684`，版本 `0.3.0`，二进制 SHA256 `e2328b07…`，`tun:true`、`ipv6:true`、`nodes:79`。
- 实测：示例站点直连 200；Google 隧道 302；面板 smart 6 行。
- 重启前内存：Private 26.7 MB / WS 40.6 MB / Handles 336 / Threads 49；重启后约 26.1 / 43.2 / 352 / 56。
- Mac 验收：`edb5365`，910 passed / 0 failed，release 成功，五项真机场景通过。
- Windows：`cargo test --workspace -- --test-threads=1` 通过；并行仍有已知 smart prompt 测试隔离 flake。
- 遗留事项见 `docs/BACKLOG.md`；v0.3.0 发布说明见 `docs/releases/v0.3.0.md`。


## 四十七、v0.3.1 B-002 上线（2026-11-30）

- 版本：`0.3.1`；live PID `25184`；SHA256 `58638674…`；`tun:true`、`ipv6:true`、`nodes:79`。
- B-002：`ANY -> tunnel` 且无域名规则、无 smart 时，补读 SNI/Host 后发 `Target::Domain`；直连不补读。
- Windows：860 passed / 0 failed（serial），release 通过。
- macOS：`relay_mac::tests` 62 passed / 0 failed / 3 ignored；workspace 917 passed；release 通过。
- Mac 真机：假 IP 的 Google/YouTube 均 200，节点日志 `as=<域名>`；直连无新增 60ms；退出清理干净。
- 当前 live 冒烟：示例站点直连 200；Google 隧道 302；smart 6 行。
- 重启前内存：Private 38.9 MB / WS 30.3 MB / Handles 345 / Threads 49；重启后约 22.9 / 39.8 / 348 / 56。
- 已知 minor 见 `docs/BACKLOG.md`；无阻塞。


## 四十八、v0.3.2 B-003 上线（2026-11-30）

- 版本：`0.3.2`；live PID `9372`；SHA256 `5d482c7d…`；`tun:true`、`ipv6:true`、`nodes:79`。
- B-003：macOS `direct_leg` 的 `set_nonblocking` / `from_std` 失败现在写 `dial_failed` flow + `note_passive` + trace/error；`DirectSetup` 可注入，direct_leg 级 wiring 测试通过。
- Windows：`sv-net --lib` 445 passed；workspace serial 全绿；release 构建通过。
- macOS：整包测试通过（`52b9cc7`）；release 构建通过；变异删除 booking 后 wiring 测试红。
- 更正：旧记录的 `438 passed / 6 ignored` 是 `sv-net --lib` 整包计数，不是 `relay_mac::tests` 过滤计数。
- 重启前内存：Private 42.3 MB / WS 34.7 MB / Handles 541 / Threads 50；重启后约 22.3 / 39.2 / 350 / 57。
- 当前 live 冒烟：示例站点直连 200；Google 隧道 302。


## 四十九、B-005..B-009 收口（2026-11-30）

- `master` / `origin/master`：`2a36e94`，已推送。
- B-005：共享 `direct_dial_target` 增加 `DirectDialMode::Takeover` / `Scoped`；Windows 使用 `Takeover`，macOS 包装使用 `Scoped`。
- B-006：`io_bytes` 文档移回 `io_bytes`；`snapshot()` 单独一行说明。
- B-007：`Utun::configure` 文档明确 `prefix_len` 只做校验，不传给 `ifconfig`；路由宽度由调用方独立管理。
- B-008：`package-mac.sh` 的 engine helper 创建移到 icon 条件之外；脚本语法通过 CRLF 剥离后的 `bash -n`。
- B-009：历史提交信息不改写，后续 caller 变更写入 commit body。
- Windows 验证：`direct_dial_tests` 2/2；`sv-net --lib` 447 passed；workspace serial exit 0；`sv-netinfo --lib` 2/2；release 构建成功（独立 `target/release-check`，live 未覆盖）。
- macOS 验证（临时 worktree，HEAD `6cff098`）：
  - `direct_dial_tests`：2 passed / 0 failed / 0 ignored
  - `sv-net --lib`：439 passed / 0 failed / 6 ignored
  - `relay_mac::tests`：64 passed / 0 failed / 3 ignored
  - workspace serial：921 passed / 0 failed / 10 ignored
  - `cargo build --release -p sv-cli`：成功，9,448,224 字节
- `6cff098` 之后只改文档和 macOS 打包脚本；Mac 实机打包未运行。
- B-003 最终 HEAD 未复跑的尾巴关闭；旧 `438/6` 实际是 `sv-net --lib` 整包计数。
- live 未重新部署：Windows `0.3.2` PID `9372`；Mac 引擎 PID `56789` 未动，`example.com` 200。


## 五十、v0.3.3 安全/隐私加固上线（2026-11-30）

- 版本：`0.3.3`；live PID `31848`；SHA256 `f990a6a8b3da823725f18bac2acf55f644c70a50293e565fcc8417a7dfac3a38`。
- 启动时间：2026-11-30 20:17:52；`/api/state`：`version:0.3.3`、`tun:true`、`ipv6:true`、79 nodes、`resident_sockets:4`。
- 备份：`target/release/smartvpn.exe.pre-0.3.3`（旧 0.3.2，SHA256 `5d482c7d…`）。
- 构建：`cargo build --release -p sv-cli --target-dir target/release-deploy`，12,389,888 字节；安装后 SHA256 与构建产物一致。
- 测试：`cargo test -p sv-cli` 101 passed；`cargo test -p sv-net --lib` 447 passed；`sv-os-mac` Apple target check 通过。
- 安全改动：setuid 永久降权、路径变量清理、token 日志/argv 清理、helper 权限收紧、keychain 密码随机化。
- 冒烟：`https://www.baidu.com/` 200，trace 为 `Direct`；`https://www.google.com/` 302，trace 为 `DOMAIN-SUFFIX: google.com` → `ANY: -> tunnel 0`（Tunnel(0)）。
- 托盘：同一 PID `31848` 的进程在运行，`MainWindowHandle:0`（托盘程序无主窗口）；计划任务 `SmartVPN Engine` State `Running`。
- Mac 实机仍需复核 setuid、NSWorkspace 打开面板与 `package-mac.sh`。
- 未打 tag、未发布 Release；72h soak 未完成。


## 五十一、v0.4.0 Agent Tick 上线（2026-12-01）

- 版本：`0.4.0`；live PID `4980`；SHA256 `9b127c23038dc643ce2f19c9d3f06c8a634297b6c844608b0c4960f2d40554d9`。
- 启动时间：2026-12-01；`/api/state`：`version:0.4.0`、`tun:true`、`ipv6:true`、75 nodes。
- 新增 `/api/tick`：域名级临时 Tick，TTL 1–180 秒，默认 60；`ip` 直连，`tunnel` 强制阶段三。
- 实测：POST `example.com` tunnel 10 秒返回 201；GET 返回剩余 9 秒；DELETE 成功；百度 200 直连、Google 200 隧道。
- 备份：`target/release/smartvpn.exe.pre-0.4.0`（0.3.3）。
- 提交：`a8dcad8 release: bump to 0.4.0 for Agent Tick`。
- Mac 实机编译和 Tick 行为仍未复核；未打 tag、未发布 Release。


## 五十二、v0.4.1 Agent Tick 质量修正（2026-12-01）

- 版本：`0.4.1`；live PID `25864`；SHA256 `8271e697a2d543d4fb19e0d37b36de227b63b507a17f958d5678682548184374`。
- 修正：IP Tick receipt 同时校验 domain+IP；hosts 重建走 `spawn_blocking`；`expires_at_ms` 安装时持久化；API 与 registry 共用 canonical domain。
- 实测：`example.com -> 8.8.8.8`，TTL 3 秒；POST/GET `expires_at_ms` 完全相等；到期后 Tick 为空、hosts 无 `example.com`。
- 备份：`target/release/smartvpn.exe.pre-0.4.1`。
- 验证：workspace serial exit 0；`sv-net tick` 9、`sv-control tick_` 3、`sv-cli` 102。
- Mac 实机仍未复核。


## 五十三、v0.4.2 Agent Tick 控制面回滚修正（2026-12-01）

- 版本：`0.4.2`；live PID `23048`；SHA256 `c564f99e2f710e85fdba2910dbf9fd11491bce43caffd6c565db248520a81a7b`。
- 修正：`POST /api/tick` 的 `spawn_blocking` hosts 重建失败/恐慌时，先按 domain+mode+ip 回滚本次 Tick，再返回 500，不留下“已注册但没有 hosts 写入”的 Tick。
- 验证：`sv-control tick_` 3 passed；`sv-net tick` 9 passed；workspace serial exit 0。
- README 增加 Agent Tick 使用说明，工作方式流程图加入 Tick 优先分支。
- 备份：`target/release/smartvpn.exe.pre-0.4.2`。
- Mac 实机仍未复核。


## 五十四、macOS v0.4.2 Agent Tick 实机验收（2026-12-01）

- Mac 分支 `feat/macos-port` fast-forward 到 `f7973e5`（0 个独有提交，落后 31 个），已推送。
- 结论：主仓共享 refactor 已把 macOS 数据面接上，本轮不需要改 macOS 代码。
- `cargo test --workspace -- --test-threads=1`：968 passed / 0 failed / 10 ignored。
- release + `package-mac.sh`：`SmartVPN-0.4.2.dmg`。
- `/api/state`：`version:0.4.2`、`tun:true`、`ipv6:true`；App 服务 `smartvpn-app` PID `80899`。
- 真机 Tick：
  - `ip`：`tick-probe.example -> 1.1.1.1`，hosts 写入 A + `::` 黑洞，trace `Agent Tick ... direct 1.1.1.1`。
  - `tunnel`：`www.google.com`，trace `Agent Tick -> 阶段三`，节点 `as=www.google.com`，curl 200。
  - GET/DELETE 正常；TTL 5 秒后 tick 和 hosts 两行一起消失。
  - `/api/runtime`：`tick_hits {direct:1,tunnel:1,total:2}` 与 `smart_hits {total:1}` 分离。
  - `/api/smart` 智能行和 pin 未被 Tick 污染。
- 0.4.2 的 macOS 实机复核缺口关闭。


## 五十五、v0.4.2 公开发布（2026-12-01）

- 仓库 `abc-lee/SmartVPN` 已转为 public。
- GitHub Release `v0.4.2` 已发布。
- 资产：
  - `SmartVPN-v0.4.2-win-x64.zip` + `.sha256`
  - `SmartVPN-v0.4.2-mac-x64.dmg` + `.sha256`
  - `latest.json` + `latest.json.sig`
- README 下载表已加入 Windows x64 和 macOS Intel 链接。
- Apple Silicon（arm64）DMG 尚未构建；公开后由 M 系列机器补入同一 Release，README 暂标“待补”。
- Windows live `0.4.2` PID `23048`；macOS Intel `0.4.2` 已验收。
