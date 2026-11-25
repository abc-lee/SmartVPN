# SmartVPN 设计

- 日期：2026-11-20
- 状态：待评审
- 目标平台：Windows 10/11 x64（首版）

## 1. 目标

1. 以快柠檬订阅（原生 Clash/Mihomo YAML，节点均为 `trojan` over TLS）作为出口池。
2. 内核级透明接管本机全部流量：TUN（WinTun）收包，用户态终结 TCP/UDP，按规则决定 `DIRECT` / `走某线路组` / `REJECT`。**不提供 SOCKS/HTTP 入站**。
3. 规则为有序 first-match 列表，条件 AND 组合：应用名/路径、源 IP/端口、目的 IP/CIDR、域名、目的端口、协议、GeoIP。
4. 主动探测节点可用性与延时，按"软/硬"两级语义自动切换。
5. 控制面是一个**按需启动**的本地网页；空闲自动关闭，释放内存。转发层以托盘形式常驻。
6. 失败即断网（kill switch）：引擎不在时，不得回落到物理网卡静默直连。

非目标：macOS/Linux；给其它设备提供代理；节点协议全集（首版仅 trojan，`Outbound` trait 预留）；图形化安装器（首版用脚本 + 计划任务）。

## 2. 已拍板的硬约束

| # | 约束 | 来源 |
|---|---|---|
| C1 | TUN 全量接管，不做 WinDivert 逐流重写 | 用户 |
| C2 | 无 SOCKS/HTTP 入站，不做"代理软件" | 用户 |
| C3 | 转发面自研 Rust，不嵌入 clash-rs / mihomo | 用户 |
| C4 | 规则 = 有序 first-match，条件 AND，不做嵌套逻辑树 | 用户 |
| C5 | 控制面按需启停；引擎托盘常驻 | 用户 |
| C6 | 引擎失效时 fail-closed | 本文 §11 |

## 3. 术语

| 术语 | 含义 |
|---|---|
| core | 转发层进程：托盘 + 引擎 + 按需控制面 |
| watchdog | 常驻 Windows 服务，持有 kill switch 过滤器，监控 core |
| plan | 编译后的不可变路由计划：规则集 + 组选择，带 `rev` |
| fake-ip | DNS 劫持返回的合成地址（`198.18.0.0/15`），流建立即知域名 |
| 归因 | 把一个流补全为 `(进程, 域名)` 的过程 |
| 软切换 | 只影响新连接，不打断已有流 |
| 硬切换 | 断开故障节点上的活跃流，并改选 |

## 4. 订阅与节点模型

订阅是标准 Clash 配置：`proxies[]`（全部 trojan：`server/port/password/sni/skip-cert-verify`）、`proxy-groups[]`（select）、`rules[]`（GEOIP / GEOSITE / IP-CIDR / DOMAIN / DOMAIN-SUFFIX / DST-PORT / PROCESS-* / MATCH）。

解析要求：

- 未知协议、未知规则类型：解析保留但标记 `unsupported`，不执行、不报错。
- **伪节点不是垃圾，是账号元数据**：该订阅把账号/套餐/流量/时间/联系方式塞成了 trojan 节点，并混进 `🚀 节点选择` 组。判据：真实节点名全部以 `| <N>x` 结尾，其余为伪节点。伪节点**不进入节点列表、不参与探测与选路**（组内引用伪节点名的成员在解析时丢弃并计数），但必须解析成 `SubscriptionMeta` 展示给用户。
- **倍率**：从真实节点名解析 `| Nx` 存为 `cost_multiplier`。`0x` 节点默认不进 Auto 组。
- 组内成员按名称引用；订阅刷新后按名称保留用户的组选择，名称消失则回退到 Auto 最优。
- 订阅规则整块作为只读"基础层"进入规则表，可整体排序、可整块禁用，不拆散。
- **组内建成员必须显式建模**：该订阅的 `proxy-groups` 里混有 `DIRECT`（13 处）与 `REJECT`（2 处）。`Member` 区分 `Node(NodeId)` / `Group(GroupId)` / `Builtin(Direct | Reject)`；Auto/Fallback 组的候选只取 `Node`，绝不把 `DIRECT` 当线路去探测或选路。

```rust
struct Node {
    id: NodeId, name: String,        // 节点身份 = name（凭据轮换不改变身份）
    server: String, port: u16,
    password: String, sni: String, skip_cert_verify: bool,
    cost_multiplier: u32,
    cred_fp: u64,                    // hash(server, port, password, sni)
    caps: NodeCaps,                  // 探测结果：tcp_ok, udp_associate_ok
}

enum Member { Node(NodeId), Group(GroupId), Builtin(Builtin) }
enum Builtin { Direct, Reject }
```

### 4.0 账号元数据（从伪节点解析）

```rust
struct SubscriptionMeta {
    account: Option<String>,          // "登录账号: user@example.com"
    plan: Option<String>,             // "豪华套餐: 剩余123天"
    expires_in_days: Option<u32>,
    traffic_total: Option<u64>,       // 字节
    traffic_left: Option<u64>,
    reset_day: Option<u32>,           // 每月 N 日
    server_time: Option<String>,
    contact: Vec<(String, String)>,   // 电报/邮箱/官网
    unparsed: Vec<String>,            // 认不出的伪节点原文，原样展示
}
```

解析规则：按行首关键词匹配（`登录账号` / `套餐` / `流量重置` / `时间` / `电报` / `邮箱` / `官网`），字段内再用正则取数值与单位（`200G`、`剩余123天`、`每月1日`）。**认不出就放进 `unparsed` 原样展示，不丢弃、不报错**——服务商随时可能改文案。

用途：总览页账号卡片（套餐、剩余天数、剩余流量、重置日、服务端时间）；剩余流量 < 10% 时卡片与托盘提示告警。这些文案随每次抓取变化（`时间` 一定变），**不参与"配置是否变化"的判定**。

### 4.0.1 订阅地址本身会变

服务商会换订阅 URL。控制面必须能改，而且改的时候不能把现有可用配置搞丢：

- 设置页：显示当前 URL（隐藏 token 只留前后各 4 字符）、粘贴新 URL、"测试并应用"。
- **测试并应用**：先抓取校验（能解析出 ≥1 个节点且规则合法）→ 成功才原子替换并写入 `subscription.url`；失败则保留旧配置并回显具体原因（HTTP 状态 / 非 YAML / 0 节点）。
- URL 变更 = 新的订阅身份：节点按 `name` 尽量继承组选择与用户规则（规则是按名字与条件写的，不依赖节点 id）。
- 保留最近 5 个历史上用过的 URL，设置页可一键回滚（服务商偶尔发错链接）。
- 判定"订阅失效"：连续 3 次抓取失败，或连续收到 401/403/404 → 总览页横幅"订阅可能失效，请更新地址"，点击直达设置页该项。

### 4.1 订阅刷新与凭据轮换

**实测事实**（2026-11-20，同一订阅 URL，本机实测）：

- **轮换是按时间窗，不是每次请求**。`hk-example-1`：13:01 为 `203.0.113.10:36001 / FAKE-node-password-1`，13:23 变为 `203.0.113.10:36004 / FAKE-node-password-2`；`hk-example-2` 的 server 从 `203.0.113.11` 换成 `203.0.113.12`。此后 3 分钟内多次抓取稳定返回同一组值。节点名稳定，`(server, port, password)` 随窗口变化。
- **旧凭据不会被吊销**。轮换后实测：旧端口 `36001` + 旧密码 → `HTTP/1.1 204`；旧端口 + 新密码、新端口 + 旧密码交叉组合**全部成功**。即服务端同时接受一批端口/密码，轮换是"增补"而非"吊销"。
- **轮换窗口内可能出现瞬时空配置**：快速连续抓取返回 **HTTP 200 + 20 字节正文 `No nodes were found!`**，约 1–2 分钟后恢复。任何不是合法 Clash YAML 的响应都按失败处理。
- 配置里带 `🏳️‍🌈 时间: <取配置时刻>`，说明文档是请求时生成、按窗口缓存的。

结论：轮换的风险**低于**最初估计（不会因过期立即全组断网），但"200 + 空正文"的瞬态足以在没有 last-known-good 时清空配置。两者都要防。

因此刷新是**主链路功能，不是收尾工作**，必须进 M0/M1：

| 规则 | 要求 |
|---|---|
| 定时刷新 | 默认 **5 min**（2–60 min 可配，±10% 抖动） |
| **测试与调试禁令** | 自动化测试、脚本、采样器**一律不得抓取真实订阅**；用本地 `subscription.lastgood.yaml` 或假夹具。人工抓取间隔 ≥30 min。2026-11-20 实测：短时间反复抓取后服务端开始返回空配置（`No nodes were found!`），继续高频访问有封号风险 |
| 最小间隔 | 任意两次抓取（含手动"立即刷新"）间隔 ≥ **120 s**。实测轮换窗口内的 `No nodes were found!` 需 1–2 min 恢复，贴脸重试只会连续失败 |
| 触发式刷新 | 某组**全部**候选在一轮探测内失败，或探测/建连收到"网关错误页而非目标响应"→ 立即刷新（受 120 s 地板约束） |
| 失败退避 | 收到空正文/非 YAML → 下一次重试（受 120 s 地板约束）；继续失败按 60/120/240/480 s 退避，**实际取 max(退避, 120 s)**，即 120/120/240/480 s；第 5 次连续失败后 1800 s 一次，并在总览页告警 |
| 落盘 | 每次成功解析后写 `subscription.lastgood.yaml`；启动时先加载它，抓取成功再替换 |
| 原子替换 | 新配置编译成新 `RoutingPlan.rev` 后整体替换；组选择按 `name` 保留；节点顺序按 `name` 稳定排序，新增节点追加 |
| 探测状态 | 探测历史与 `Fault` 状态按 `name` 绑定；`cred_fp` 变化 → 立即补测一轮，**但旧的失败计数与 `Fault` 不清零**（旧凭据仍可能有效，清零会掩盖真实故障） |
| 刷新期间的失败语义 | 刷新在飞时（最长 10 s）**不执行** `fallback_action`，保持上次选择并在 UI 显示"正在刷新订阅"。避免一次瞬态空配置就把整组判死并断网 |
| 在途连接 | 轮换时不迁移已有连接（不可能）；已有流按原凭据继续（实测仍可用），失败即结束。新连接用新 rev |

### 4.2 trojan 握手（本机已验证）

已用脚本对真实节点验证通过，M1 直接按此实现：

```
TLS 连接（SNI = 节点 sni，skip-cert-verify）
→ hex(SHA224(password)) + "\r\n"
→ 0x01(cmd=CONNECT) 0x01(ATYP=IPv4) + 4 字节 IP + 2 字节端口 + "\r\n"
→ 目标协议数据
```

实测 `1.1.1.1:80` 经节点返回 `HTTP/1.1 204`，端到端约 350ms。**认证失败的行为**：服务端不静默断开，而是由前置 nginx 返回 `HTTP/1.1 400 Bad Request`。因此探测必须"期望值比对"——期望 204，收到 400/502 等前端错误页判定为 `AuthSuspect` 并触发订阅刷新，不计入 `Fault` 计数。

## 5. 运行时拓扑与生命周期

一个产品，两个进程：

| 进程 | 启动方式 | 生命周期 | 职责 |
|---|---|---|---|
| `smartvpn.exe`（core） | 计划任务"登录时以最高权限运行" | 用户会话期 | 托盘、引擎（TUN/netstack/探测/规则/选路/流表）、按需控制面 |
| `smartvpn-watchdog.exe` | Windows 服务（SYSTEM，自动启动） | 开机到关机 | 持有 kill switch 过滤器；心跳监控 core；core 缺失时触发计划任务重启并保留过滤器；提供紧急解封 IPC |

**为什么 watchdog 必须是独立服务**：kill switch 的过滤器如果由 core 自己持有，core 崩溃时过滤器随会话一起消失，等于没有 kill switch；如果做成磁盘持久化过滤器，一个坏版本会造成"永久断网且没有 UI 可救"。让一个极小的常驻服务持有动态过滤器，既能跨 core 崩溃存活，又能被明确解除。

**为什么控制面按需启停**：控制面只在看/改策略时需要。实现为 core 内独立 OS 线程 + 自己的 `current_thread` runtime；退出时线程结束，堆内存归还系统（不是"停了 listener 但 runtime 还在"）。

三个运行时：

| 组件 | 常驻 | 说明 |
|---|---|---|
| `Engine` | 是 | 独占 TUN、netstack、探测、plan、流表环形缓冲；UI 不在也照常工作 |
| `Tray` | 是 | Win32 `Shell_NotifyIcon`；菜单：打开设置 / 当前节点与延时 / 切 profile / 暂停接管 / 退出 |
| `ControlHost` | 否 | axum + WS + 内嵌 SPA；按需创建，空闲销毁 |

## 6. 数据路径

```mermaid
flowchart TB
  subgraph kernel["Windows 内核"]
    APP["应用 socket"] -->|"路由 0.0.0.0/1 + 128.0.0.0/1"| TUN["WinTun 虚拟网卡"]
    OS["IP Helper 连接表<br/>5元组→PID"] -.-> ATTR
  end
  TUN --> NS["netstack<br/>TCP/UDP 终结"]
  NS --> ATTR["归因<br/>进程名/路径 + 域名"]
  DNS["DNS 劫持 :53"] --> RES["fake-ip 分配 + 解析器"] --> ATTR
  ATTR --> RE["plan: 有序规则 first-match"]
  RE -->|DIRECT| DIR["直连出口<br/>绑物理网卡地址 + IP_UNICAST_IF"]
  RE -->|REJECT| RST["TCP RST / ICMP unreachable"]
  RE -->|PROXY| SEL["组选路<br/>探测表 + 粘滞"]
  SEL --> TRO["Trojan over TLS"]
  DIR --> NIC["物理网卡"]
  TRO --> NIC
  RE --> FLOW["流表 + 字节计数"]
  FLOW --> API["ControlHost REST/WS"]
  PROBE["主动探测"] --> SEL
  PROBE --> API
```

依赖：`tun-rs`（wintun 后端）+ `netstack-smoltcp`（smoltcp 封装，TCP/UDP/ICMP）。M1 实测 UDP 与吞吐，不达标换 `netstack-lwip`。

**环路防护**：出口 socket 必须绕过 TUN。做法：绑物理网卡地址 + `IP_UNICAST_IF` 强制出接口；WFP 按进程放行作为兜底。M1 的验收包含"出口 socket 的字节不得重新计入 TUN 入口计数"。

**DIRECT 为什么不走 L3 重注入**：TUN 里应用侧源地址是 TUN 地址，直接重注入到物理网卡必须做 SNAT/DNAT + 端口映射表，还要处理校验和、分片、ICMP 差错；Windows raw socket 发 TCP 受限且伪造源地址会被拦。代价是一套 NAT 实现，且失去逐流字节统计与 REJECT 的 RST 语义。保留为性能逃生门：若 netstack 吞吐不达标，再只对 DIRECT 流加快路径。默认不使用。

## 7. 归因

**域名**：劫持到 TUN 的 `:53`（UDP/TCP）由内置解析器应答，默认返回 fake-ip（`198.18.0.0/15`，LRU 4096，**段可配置**）。流建立即知域名，无 TTL 竞态。TCP 额外嗅探 TLS ClientHello 的 SNI 作为兜底（DoH 场景）。展示层把 fake-ip 还原成域名。

> 实测（2026-11-20，本机）：机器上已有另一款代理在跑，TUN 地址是 `198.18.0.1`，与默认 fake-ip 段重叠。因此 M1 启动时除检测虚拟网卡/0/1 路由外，还必须检测 `198.18.0.0/15` 是否已被占用，冲突则要求用户改段或拒绝启动——否则两个客户端会互相把对方的合成地址当真实目标。

**进程**：流建立时用 `GetExtendedTcpTable` / `GetExtendedUdpTable`（`OWNER_PID`）按 5 元组反查 PID → 进程名/全路径。维护 200ms 快照缓存，未命中时直接查表。SYN_SENT 状态条目存在，UDP 在首个数据报前 socket 已绑定，均可查。

**已知缺口**（必须在 UI 暴露计数，否则用户会以为规则失效）：

- 应用自行 DoH/DoT：无 fake-ip，只有 IP → 域名条件不命中。
- QUIC：首包 SNI 需按 RFC 9001 解 Initial，首版不做，依赖 fake-ip 分配（应用通常先解析域名，因此多数情况下可归因）。
- 纯 IP 字面量访问：只能命中 IP 规则。

## 8. 规则模型

```rust
struct RuleSet { id: RuleSetId, name: String, entries: Vec<Rule> } // 有序，first-match

struct Rule {
    id: RuleId,
    enabled: bool,
    label: String,
    when: Conditions,   // 全部 AND；空字段 = 不约束
    action: Action,
}

enum Action { Direct, Proxy { group: GroupId }, Reject { mode: Reset | IcmpUnreach | Drop } }

struct Conditions {
    app:      Vec<AppMatch>,      // 进程名 / 全路径 / glob
    src_ip:   Vec<IpNet>,   src_port: Vec<PortRange>,
    dst_ip:   Vec<IpNet>,   dst_port: Vec<PortRange>,
    proto:    Proto,              // Tcp | Udp | Any
    domain:   Vec<DomainMatch>,   // exact | suffix | glob
    geoip:    Vec<Country>,
}

struct FlowCtx {
    pid: u32, exe: Arc<str>, exe_path: Arc<str>,
    src: SocketAddr, dst: SocketAddr, proto: Proto,
    domain: Option<Arc<str>>, domain_src: FakeIp | Sni | None,
}
```

编译：域名 → 后缀 trie；CIDR → radix 树；端口 → 位图；应用名 → 哈希集。目标：1 万条规则下单流决策 < 50µs。

语义（必须实现，且可被 UI 解释）：

1. **域名未知 → 域名条件不命中**，继续往后匹配 IP 规则。
2. **遮蔽检测**：某条规则之前已有全匹配规则（`MATCH` 或空条件），该条永不可达 → UI 红色标记。
3. `REJECT` 用 RST（TCP）/ ICMP port-unreachable（UDP），不静默丢包（否则应用挂 30s 超时而不是立刻报错）。
4. 规则顺序即优先级；UI 的拖拽结果直接就是求值顺序，没有隐藏的隐式优先级。

## 9. 组、Profile 与原子切换

```rust
struct Group { id, name, kind: Select | Auto | Fallback, members: Vec<Member>, auto: AutoParams }
struct Profile {
    id, name, ruleset: RuleSetId,
    selections: Map<GroupId, Selection>,
    fallback_action: Direct | Reject,   // 组内全挂时
}
struct RoutingPlan { rev: u64, rules: CompiledRuleset, groups: CompiledGroups } // 不可变
```

流创建时取 `Arc<RoutingPlan>`，整条流生命周期内不变。切换 profile / 手动选点 = 编译新 plan → 原子换 `Arc` → 新流用新 plan，旧流保持旧 plan（不打断）。UI 上"已修改未生效"的边界就是 `rev`。

`fallback_action` 默认 `Reject`：宁可断，也不静默泄漏成直连。

## 10. 探测与软/硬切换

```mermaid
stateDiagram-v2
    [*] --> Unknown
    Unknown --> Healthy: 首次探测成功
    Unknown --> Fault: 连续 3 次失败
    Healthy --> Degraded: EWMA > 组内最优 ×1.5，连续 3 次
    Degraded --> Healthy: EWMA ≤ 组内最优 ×1.2，持续 30s
    Healthy --> Fault: 连续 3 次失败
    Degraded --> Fault: 连续 3 次失败
    Fault --> Healthy: 连续 2 次成功
```

- 探测内容：经该节点 HTTPS 请求 `http://cp.cloudflare.com/generate_204`，记录 TLS 握手 RTT、TTFB、结果；`EWMA α=0.3`。测的是"经节点能否出网"，不是 ping 节点 IP。
- 失败分类必须三分：**超时/连接被拒**（链路问题，计入 `Fault` 次数）、**前端错误页**（收到 `400/502` 等而非期望的 204 → `AuthSuspect`，触发刷新、不计入 `Fault`，见 §4.2）、**目标响应异常**（正常走通但内容不符 → 计为探测失败）。混淆这三者会让一次配置轮换表现为"所有节点同时挂掉"。
- 频率：活跃组（被规则引用的组）成员 15s；其余 60s；并发上限 8，随机错峰。70 个节点全量高频探测既费流量也会触发服务商风控。
- 探测发起时取当前 plan 的节点凭据；`cred_fp` 变化 → 立即补测，但不清零既有计数（§4.1）。
- **软切换**（`Degraded`）：组选择切到当前最优，已有流不动。最小驻留 30s，30s 内最多 1 次，防抖。
- **硬切换**（`Fault`）：把该节点从候选移除，**断开该节点上的活跃流**（它们本来已不通），再选最优。节点恢复为 `Healthy` 后不抢占手动选中的位置；Auto 组按回切滞回（优于当前 20% 且持续 30s）。
- 探测附带能力测试：UDP ASSOCIATE 是否可用，写入 `NodeCaps`，供 QUIC 决策使用。

## 11. 断网保护（可选）与 bypass 默认行为

**默认行为是 bypass**：引擎正常时把要代理的流量路由进虚拟网卡；引擎崩溃后网卡消失、路由被系统删除，流量回到原路径继续上网。这是硬件防火墙的常见设计（断电时继电器短接进出口），可用性优先。

**可选的"断网保护"**（`--guard`，默认关闭）用于"绝不泄漏"的场景：额外安装一条 203.0.0.0/16 → 物理网卡子网内一个无人使用的地址（metric 30）的"死路由"。引擎死了网卡路由消失，这条路由接住流量，使其无法回落到直连。

实测（2026-11-20）：
- 保护关闭：引擎崩溃后流量回到原路（bypass）✓
- 保护打开 + 引擎被强杀（`--suicide-after` 模拟，未做任何清理）：`203.0.113.9` 超时（`000`），而 `1.1.1.1` 仍 `301` —— 不泄漏、不影响机器其它上网 ✓
- **已知缺陷**：保护打开时，引擎存活期间被接管网段也超时（`000`，应为 `204`）。已确认 203.0.113.1/24 配置正确、路由表中同时存在 `/16` 死路由与 `/24` on-link 路由，仍未恢复，原因待查。因此保护开关默认关闭；修好之前不要使用。

死路由的下一跳必须从**物理网卡**推算（排除 127./169.254./198.18./203.0.113.），不能用"当前默认路由"——本机默认路由在另一套代理的 TUN 上，会算成 198.18.0.250 并装到错误接口。换网卡（Wi-Fi↔有线）后需重算。

**失效场景**ill switch（失败即断网）

**失效场景**：core 崩溃/被结束/未启动 → WinTun 适配器消失 → 指向它的 0/1 路由被系统删除 → Windows 回落到物理默认路由 → 全部流量静默直连。这是本产品最不能接受的失败。

**语义**：

- 仅在 TUN 接管开启时生效。
- 物理网卡出站默认阻断；放行：core 进程、loopback、DHCP（67/68）、NDP/RS、TUN 内部流量。
- 过滤器由 **watchdog 持有**，core 崩溃时继续有效 → fail-closed；只有明确解除或 watchdog 判定"长时间无法恢复"才卸载。
- 恢复路径：托盘菜单"紧急恢复网络"；独立 CLI `smartvpn-unblock`；两者都通过命名管道请求 watchdog 卸载过滤器并记录日志。
- 自动解封：core 心跳缺失 10 分钟且系统中不存在 TUN 适配器时，watchdog 卸载过滤器 + Windows 通知。可在设置中改为"永不自动解封"。默认值 10 分钟是权衡：个人机器上"彻底断网且无法自救"比"泄漏一段时间"更糟。
- 卸载程序必须移除：过滤器、计划任务、服务、虚拟网卡。

**机制未定，必须 M1 原型验证（见 §17 S1）**。候选，按优先级：

| # | 机制 | 关键未知 |
|---|---|---|
| K1 | WFP 用户态过滤器（ALE 层 + IP 层），按物理接口 LUID 阻断，core 按 app-id 放行 | **用户态无法表达"只放行自己" → fail-closed 只能靠 watchdog 或内核驱动**（2026-11-20 七组实测）：① ALE 上 `IP_LOCAL_INTERFACE` 精确生效；② 我方 app-id blob 与内核一致（同 blob 的 BLOCK 拦住引擎）；③ 同子层无条件 PERMIT(10) 覆盖 BLOCK(5) 成立；④ 同子层带 app-id 的 PERMIT 覆盖不了；⑤ 独立高权重子层（0x8000）的 PERMIT 同样覆盖不了；⑥ **单条 BLOCK + `FWP_MATCH_NOT_EQUAL`（不等于自身 app-id）安装成功但行为等于"全拦"**，引擎也被拦；⑦ NT 路径被 API 拒绝、ALE `IP_LOCAL_PORT` 对出站不可用、`OUTBOUND_TRANSPORT_V4` 的 PERMIT 不终止。 |
| K2 | WFP 按"物理接口集合"在 `OUTBOUND_TRANSPORT/IP` 层阻断，core 例外用保留源端口段表达（`netsh int ipv4 set dynamicport` 让出该段） | 需要改系统动态端口范围；端口数量上限 |
| K3 | Windows 防火墙 `INetFwPolicy2` + `InterfaceTypes` 作用域规则 | **已实测否决**（2026-11-20）：按程序加 Block 规则后，该程序直连外网被拦（200→000），**经我们 TUN 的流量也被拦**（204→000）；删规则后恢复（→200）。说明防火墙在 ALE_AUTH_CONNECT（路由前）就按 app-id 判决，无法表达"物理口拦、TUN 放行"。见 `scripts/m1-wfp-spike.ps1` 与 `%TEMP%\wfp-spike.json` |
| K4 | 磁盘持久化 WFP 过滤器 | **否决**：坏版本 = 永久断网且无 UI 可救 |

K1/K2/K3 用同一组验收断言挑一个：

1. core 正常：PROXY 流的实际出口 IP = 节点 IP。
2. core 正常：DIRECT 流可用，且出口 sock 字节不回流进 TUN。
3. 强杀 core：新的外连必须失败（不是变直连）；DNS 不得外泄。
4. 强杀 core 后重启：接管自动恢复，过滤器不重复安装。
5. DHCP 续租、网络位置识别（NCSI）不导致误报"无 Internet"。
6. Wi-Fi ↔ 有线切换：两条断言仍成立（接口 LUID 变化必须重装）。
7. 紧急解封后：完全恢复直连，无残留过滤器。

## 12. 控制面

启动链路：托盘"设置" → 若未运行则创建 `ControlHost`（固定端口优先，占用则随机）→ 生成一次性 token → `ShellExecute` 打开 `http://127.0.0.1:<port>/#t=<token>`。

空闲自停：

```
已鉴权 HTTP 请求 / WS 消息 → 重置 last_activity
WS 服务端每 20s ping；页面关闭 → 连接断 → 开始计时
idle_timeout 默认 300s（60–3600 可配）→ graceful shutdown
→ drop hub/listener → runtime.shutdown_timeout(2s) → 线程 join → 内存归还
```

页面开着就是活跃（持有 WS），不会在编辑规则时被自杀。

`ControlHost` 不持有权威状态：流表与探测历史在 `Engine`，控制面启动时拉快照，随后接 WS 增量。这是它能被随时销毁的前提。

| 接口 | 说明 |
|---|---|
| `GET /api/state` | 引擎状态、当前 profile/rev、各组选择、TUN 状态、告警 |
| `GET /api/nodes`、`POST /api/nodes/probe` | 节点列表与延时历史；手动全量/单项探测 |
| `GET /api/connections`（快照）、`WS /api/events` | 流表与增量事件（1s 合并推送） |
| `GET/POST/PATCH/DELETE /api/rules`、`POST /api/rules/reorder` | 规则 CRUD 与排序 |
| `GET /api/rules/stats` | 每条规则的命中/流量/活跃流/遮蔽分析（§12.1 数据流图的数据源） |
| `POST /api/rules/compile` | 试算：输入进程/5 元组/域名 → 返回命中规则、归因来源、决策链 |
| `/api/groups`、`/api/profiles`、`POST /api/profiles/{id}/activate` | 组与 profile |
| `GET /api/subscription` | 当前 URL（掩码）、最近抓取时间/结果、`SubscriptionMeta`、失败原因、历史 URL 列表 |
| `PUT /api/subscription` | 设置新 URL 并"测试并应用"（校验失败不动现有配置） |
| `POST /api/subscription/refresh` | 立即刷新（受 120s 地板约束，返回实际是否发起） |
| `POST /api/subscription/rollback` | 回滚到历史 URL |
| `/api/settings` | 其余设置（刷新间隔、DNS、MTU、IPv6 策略、自启、日志级别） |
| `POST /api/engine/pause`、`/resume`、`/emergency-unblock` | 控制 |

安全：所有请求校验 `Authorization: Bearer <token>`（每次启动重新生成，只经 URL fragment 传给前端，前端存 `sessionStorage`）；校验 `Origin`/`Host` 仅 `127.0.0.1:<port>`（挡 DNS rebinding）；只绑 127.0.0.1。

页面：总览（含账号/套餐/剩余流量卡片与"订阅失效"横幅） / 连接 / 规则（可视化，见 §12.1）/ 组 / Profile / 设置（订阅地址、刷新间隔、DNS/MTU/IPv6、自启、日志）。

流表 = 我们终结的流（含 `plan_rev`、命中规则、节点、上下行字节、结束原因）+ IP Helper 中未被接管的连接（`captured=false`，例如被排除的进程、TUN 起来之前已存在的连接）。

### 12.1 可视化规则配置（语义先定，版式待原型）

目标：让不懂 ACL 语法的人能看懂"这台机器上的数据往哪走"，并能改。**版式与交互在原型阶段定稿，本节只锁定不可动摇的语义与数据契约。**

**铁律：只有一张有序规则表，可视化是它的视图。** 不允许出现第二套"流程图模型"——两套语义必然漂移，最后变成"图上是这样、实际走那样"。用户在图上做的任何操作都必须落回规则表的原语：上移/下移/新增/拆成两条/合并/禁用。

同一份数据提供三种视图：

| 视图 | 回答的问题 | 形态 |
|---|---|---|
| 规则列表（默认） | "我的规则是什么" | 每条规则渲染成一句自然语言：`当 [chrome.exe] 访问 [*.openai.com] 时 → 走 [🤖 OpenAI]`；编辑用选择器，不写语法 |
| 数据流图 | "数据现在往哪走" | 由规则表**自动生成**的定向图：`应用/来源 → 条件 → 目标 → 出口（组/直连/阻断）`。不是手绘图，用户不能拖节点布局决定语义 |
| 试算器 | "这条连接会怎么走" | 输入进程/5 元组/域名 → 点亮命中的那条路径，显示归因来源与决策链 |

数据流图叠加实时统计（1 s 聚合）：每条规则最近 1 小时命中流数、当前连接数与吞吐。没有命中计数的流程图只是装饰——"哪条规则从来没生效过"才是排查 ACL 最痛的点。

三类辅助信息必须直接画在规则上，而不是藏在日志里：

1. **遮蔽**：被前面的全匹配规则盖住的条目，标红并给出"上移到第 N 条之前才生效"。
2. **零命中**：最近 24h 命中 0 次的规则，灰色提示（可能是写错了，也可能是订阅规则里的冗余）。
3. **归因缺口**：命中数量与"域名未知导致未命中域名规则"的计数并列显示，让用户知道有多少流退化成 IP 匹配。

数据契约（UI 需要的引擎侧能力，非前端临时计算）：

```rust
// GET /api/rules/stats
struct RuleStat { rule_id: RuleId, hits_1h: u64, hits_24h: u64, active_flows: u32,
                  bytes_up: u64, bytes_down: u64, shadowed_by: Option<RuleId>,
                  blocked_by_domain_unknown: u64 }
```

引擎为每条规则维护计数器与 24h 分桶直方图（内存，环形，不落盘）。这是"可视化"的真实成本：不是画图，是让每条规则有可观测的命中数据。

## 13. 持久化

`%LOCALAPPDATA%\SmartVPN\`：`profiles.json`、`rules.json`、`state.json`（当前 profile/组选择）、`subscription.json`（URL、历史 URL、刷新参数、最近抓取结果）、`subscription.lastgood.yaml`、`logs\`（按天轮转，保留 7 天）。原子写：临时文件 + `rename`，保留 `.bak`。探测历史与流表不落盘（环形缓冲：最近 10000 条流 / 每节点 1 小时）。

订阅 URL 含访问令牌，等同密码：不写日志、UI 掩码、导出配置时默认剔除。**文档、提交、截图、测试夹具中一律不得出现真实订阅 URL 或节点凭据**；本地只存 `%LOCALAPPDATA%\SmartVPN\subscription.url`，示例与讨论一律用 `https://example.invalid/sub?token=REDACTED` 代替。

## 14. 失败模式与处置

| 风险 | 处置 |
|---|---|
| IPv6 泄漏 | 节点均为 IPv4。默认 IPv6 一律 REJECT 并计数；设置可改直连，改后总览页红字告警 |
| trojan 节点不支持 UDP | 探测阶段测 UDP ASSOCIATE 写入 `NodeCaps`；QUIC/UDP 443 命中不支持 UDP 的节点时按设置 `REJECT`（默认，应用回落 TCP）或 `DIRECT` |
| 引擎崩溃后断网 | §11；集成测试必须覆盖 |
| 域名归因缺口 | §7；UI 暴露比例 |
| 双网卡/网络切换 | 监听网卡与默认网关变化，重建出口绑定与过滤器（LUID 会变）；切换期间保序处理流入包 |
| 与 Clash Verge 等共存 | 启动时检测已有 TUN 适配器、0/1 拆分路由与 `198.18.0.0/15` 占用，冲突则拒绝启动并说明原因 |
| 开发期自身通路 | 当前开发机的 API 出站依赖已运行的 Clash Verge。**测试 TUN 接管/kill switch 前必须准备好旁路**：优先用另一台机器或独立测试账户；否则先实现"按域名/进程直连"白名单，确认 API 通路在白名单内。任何时候不得在同一台机器上同时让两套 kill switch 生效 |
| 性能 | 单流 ≥ 100 Mbps、1000 并发流、1 万规则决策 < 50µs；M1 实测，不达标启 DIRECT 快速路径 |
| 订阅格式漂移 | 未知协议/规则保留并标记；解析失败时保留上一版可用配置，不静默清空 |
| 凭据轮换（实测按时间窗变化） | §4.1：定时 + 触发式刷新、按 `name` 保留选择、刷新期间不执行 `fallback_action`；实测旧凭据轮换后仍可用，故不清零 `Fault` |
| 订阅返回 200 但正文无效 | 实测轮换窗口内会返回 `No nodes were found!`（20 字节）。校验必须"能解析出 ≥1 个节点"才算成功，否则按失败退避，绝不覆盖 last-known-good |
| 认证失败被误判成链路故障 | 实测错误密码由前置 nginx 返回 400 而非断开。探测用期望值比对识别 `AuthSuspect`，触发刷新且不计入 `Fault` |
| 订阅地址变更 | §4.0.1：设置页可改、"测试并应用"后才替换、保留 5 个历史可回滚、连续失败出横幅 |
| 抓取过频被限流 | 默认 5 min、120 s 地板、90 s 空响应重试一次、失败退避；手动刷新同样受地板约束 |

## 15. 里程碑

| 里程碑 | 交付 | 验收 |
|---|---|---|
| M0 | 订阅解析**与刷新（定时/触发/退避/last-known-good）**、**账号元数据解析**、**订阅地址可编辑**、探测、IP Helper 连接表、控制面 + SPA 只读 | 浏览器看到真实节点、实时延时、本机全部连接（含进程名），**不接管流量**；连续快刷 3 次（含一次返回 `No nodes were found!`）后配置仍可用；总览显示套餐/剩余流量/重置日；改错 URL 后旧配置不受影响，回滚可用 |
| M1 | WinTun + netstack + 单条"全部→某节点"静态策略 + 环路防护 + DNS fake-ip + **kill switch 原型** + **凭据热替换** | `curl ifconfig.me` 显示节点 IP；无环（计数断言）；强杀 core 后外连失败；重启恢复；轮换凭据后新连接成功且不断网 |
| M2 | 规则引擎接入流决策（应用/IP/域名/端口/协议）+ DIRECT + REJECT | 同机三进程分别走节点/直连/被 RST；试算器与实际一致 |
| M3 | 组选路 + 软/硬切换 + 内建成员语义 | 拔节点：3 次失败内硬切；注入 500ms 延时：软切且旧流不断；组含 `DIRECT` 时不被探测 |
| M4 | **可视化规则配置**（列表/数据流图/试算器，§12.1）+ profile 一键切换 + 流级改派 | 规则命中计数与遮蔽标记正确；图上调整顺序后实际选路随之改变；试算结果与实际路由一致 |
| M5 | 服务化收尾、计划任务、日志轮转、托盘完整菜单 | 重启后自动生效；组选择按名保留 |

页面版式（尤其 §12.1 的数据流图）在 M4 动工前单独做一次原型确认，本文档只锁定语义与数据契约，不预设布局。

## 16. 测试

| 层 | 手段 |
|---|---|
| 纯逻辑 | `sv-rules` 编译/匹配、状态机、订阅解析（真实订阅做 golden file，覆盖 `0x` 节点与伪节点） |
| 数据面 | 回环测试台：mock trojan 服务端 + 合成 5 元组注入决策与出口链路，**不需要 TUN、不需要管理员**，可进 CI |
| 真机集成 | 管理员脚本：启 TUN → 断言出口 IP → 杀节点断言硬切 → 断言无环 → 杀 core 断言断网 → 重启断言恢复 → 断言路由与过滤器清理 |
| 泄漏 | IPv6 与 DNS 泄漏断言（接管状态下 IPv6 连接必须被拒；DNS 不得直连外发，除非命中 DIRECT） |
| 规则可观测性 | 构造 1 万条规则 + 已知遮蔽关系，断言 `shadowed_by` 与"上移到第 N 条"提示正确；断言 `hits_1h`/`hits_24h`/`active_flows` 与实际注入的流数量一致 |
| 账号元数据 | 用真实订阅里的伪节点文案做 golden file：断言账号/套餐/剩余天数/`200G`/`每月1日`/联系方式全部解析成功；再喂 3 条改写过的文案断言进 `unparsed` 且不 panic |
| 订阅轮换 | mock 服务端每次返回不同 `port/password/server` 的 YAML：断言新连接成功、组选择按名保留、`Fault` 不被误判、无断网；注入 20 字节 `No nodes were found!` 断言不覆盖 last-known-good |
| UI | 真实浏览器：实时增量刷新；关标签页后到点服务线程退出、端口释放（`Get-NetTCPConnection` 断言） |

## 17. 开放 spike（原型验证，结论写回本文档，代码不保留）

| # | 问题 | 判据 |
|---|---|---|
| S1 | kill switch 机制选型（K1/K2/K3） | §11 的 7 条断言全过 |
| S2 | `netstack-smoltcp` + `tun-rs` 的 UDP 支持与吞吐 | 单流 ≥100 Mbps；UDP 双向可用 |
| S3 | 该服务商 trojan 节点的 UDP ASSOCIATE 实际支持率 | 抽样 10 个节点，记录成功率 |
| S4 | 网卡变化通知（LUID 重建）的可靠钩子 | 切换 Wi-Fi/有线后 5s 内恢复 |
| S5 | fake-ip 下 QUIC 归因覆盖率 | 实测 Chrome/Edge 的 QUIC 流域名命中率 |
| S6 | 首个 SYN 时进程表命中率 | 抽样 100 次，命中率 ≥99%，记录未命中的进程类型 |
| S7 | 订阅轮换周期与瞬态空配置持续时间 | 已测：窗口内多次抓取稳定、旧凭据仍可用、空配置约 1–2 min。剩余：找出轮换周期与空配置出现的规律，定稿刷新间隔与"全组失败→刷新"的冷却 |

## 18. 依赖

`tokio`、`tun-rs`、`netstack-smoltcp`、`rustls` + `tokio-rustls`、`axum`（+`tokio-tungstenite`）、`serde`/`serde_yaml`、`rust-embed`、`ipnet`、`windows-sys`（IP Helper、WFP、Shell_NotifyIcon、Task Scheduler）、`tracing`。

前端：Vite + React + TypeScript，构建产物 embed 进二进制。
