# SmartVPN

<img src="assets/icons/smartvpn-128.png" width="72" align="right" alt="SmartVPN icon">

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Current build](https://img.shields.io/badge/current%20build-Windows%2010%2F11%20%7C%20macOS%2015%2B-blue)
![Status](https://img.shields.io/badge/status-beta-orange)

- 适用场景：需要长时间保证外网访问能力，只把必要流量送入 VPN 通道，其他流量自动选择最优路线。例如，长期开启的 Agent，既能保证它的外网访问能力，又可以由它自己控制访问策略、排查故障。
- 不适用场景：不差钱的，以及临时打开 VPN 访问完即关闭的。这是基于数据流的分析，并非包转发。所以当某个域名访问失败的时候，是需要十几秒至几十秒的分析和切换时间的。

> **SmartVPN：智能 VPN。不是“连上就算成功”，而是逐条 TCP 流看传输状态：卡住、重传、假死就换路；能直连就不烧 VPN 流量，必须走隧道才用节点，节点按价格和延迟自动选。**
>
> TUN 接管整机路由，按应用、域名、目的地址和端口决定直连、走节点或拒绝。没有 SOCKS/HTTP 入站，应用不需要任何代理配置。当前转发 TCP，UDP 不转发。支持 Clash/Mihomo 订阅。

![SmartVPN 面板](docs/assets/panel.png)

## 它解决什么问题

大多数 VPN/代理只在“连上”时做一次选择：握手成功就默认健康，之后连接假死、重传堆积、应用已经没有新数据，它也发现不了；规则通常也只是静态的域名/端口分流。

SmartVPN 把**每条 TCP 业务流的传输状态**当成路由输入：

- 每流持续采样 RTT、吞吐、重传和上游应用数据；累计重传 ≥ 1024 字节且 60 秒没有新的应用数据，直接判为半死并关闭，不等 TCP 自己超时。
- 真实业务流失败会隔离它正在用的 pin 地址（15 分钟，按地址分别记录，隔离期内不参加评测）：解析出的地址全部被隔离时，只放回最早被隔离的那个（失败重新排到队尾）；勾选了隧道的行改走隧道而不是拨被隔离地址；其他地址评测成功不会清除这个地址的隔离，被隔离地址也不会写进 pin/hosts。
- 评测慢但能用的直连照常服务：完整请求时间超过该行设定的慢线（默认 800ms）只标记为「慢」，仍然承载流量；4 秒预算内跑不完才判为失败。
- 能直连就直连，直连不可用才按需升级到隧道；出口优先 IPv4/IPv6，VPN 只在必要时使用。
- 节点组默认按价格优先、同价选延迟最低；页面上的排序就是选节点的顺序：排第一的节点重传卡住或 60 秒无回包时，给它写 4 秒延时惩罚排到最后并自动选下一个（无回包同时断开受影响的老连接）。节点自动探测只有每 10 分钟一次的全量轮（含不可用池）；只有探测结果能清除惩罚或清出不可用池（Parked）：成功清惩罚并出池，失败清惩罚并进不可用池（Parked），新连接跳过它。
- 智能路由对解析出的所有地址并发跑同一套 TLS/HTTP 请求，每个地址都测完再选，完整请求时间最短的胜出。
- 评测不会停轮：只要这一行勾选了直连地址族，就按自己设定的间隔（默认 10 分钟）持续重测，哪怕它现在有健康连接在跑。结论什么时候落地，新连接什么时候开始用。
- 换路作用于新连接：新一轮评测把胜出的地址写进该行的 pin 和托管 hosts 段，新连接立刻走它；已经在跑的直连连接保持原路径，落在被淘汰路径上、沉默 ≥ 20 秒的连接会被关闭，还在传数据的继续传完。

一句话：其他软件主要在优化“怎么连”，SmartVPN 持续判断“现在这条流到底有没有在动”，并据此换到当前代价最低、可用的路径。

底层由 Wintun 从 IP 层接走整机流量；具体走直连、节点还是拒绝，由有序规则决定。

## 特性

1. 自带 Skill，可让 Agent 完全接管软件配置，并为 Agent 提供网络监测工具，分析网络质量；支持 Agent Tick：为单个域名临时开启直连或阶段三权限，最长 180 秒后自动失效；
2. 带有完整访问控制引擎，可根据应用、访问目的地、访问端口等制定访问策略；
3. 监控可用 VPN 节点的可用性以及转发速度，并根据用户对节点价格和速度的要求，动态选择节点的流量分配；
4. 没有 VPN 订阅的用户也可以只使用智能路由功能。软件可自动根据多个域名解析得到的地址，评测网络出口速度以及 IPv4 和 IPv6 的网络延时差异，智能选路，解决运营商繁忙时段国际出口内容过滤防火墙排队的问题。例如，GitHub 通过智能路由后，可完全不使用 VPN 流量，解决网络时断时续的问题。

## 快速开始

### 下载

从 Releases 下载当前版本：

| 平台 | 下载 |
| --- | --- |
| Windows 10/11 x64 | [SmartVPN-v0.4.16-win-x64.zip](https://github.com/abc-lee/SmartVPN/releases/latest/download/SmartVPN-v0.4.16-win-x64.zip) |
| macOS Intel | [SmartVPN-v0.4.16-mac-x64.dmg](https://github.com/abc-lee/SmartVPN/releases/latest/download/SmartVPN-v0.4.16-mac-x64.dmg) |
| macOS Apple Silicon | 待补：M 系列机器构建后加入同一 Release |

Windows zip 解压到固定目录；内有 `smartvpn.exe`、README、`skill/SKILL.md`、许可证和 `VERSION.json`，没有外部 `wintun.dll`，驱动已内嵌在 exe 里。

右键 `smartvpn.exe`，以管理员身份运行。首次启动会：

1. 创建 TUN 网卡并安装易失路由；
2. 在 `%ProgramData%\SmartVPN\policy.cfg` 写入内置策略；
3. 打开本地面板，地址发布在 `%LOCALAPPDATA%\SmartVPN\panel.url`。

没有订阅也可以直接使用智能路由；有 Clash/Mihomo 订阅时，把订阅链接粘贴到面板顶部的「订阅」栏。

### 订阅从哪来

SmartVPN 只支持 Clash / Mihomo 订阅格式。以快柠檬为例：在快柠檬客户端菜单中选择「第三方客户端订阅」，在 Clash 右侧点击复制链接，然后把链接粘贴到面板顶部的「订阅」栏即可。

不同订阅服务商或客户端的菜单名称可能略有差异，认准「Clash / Mihomo 订阅链接」即可；不要把普通网页地址或节点二维码当作订阅链接。

### 从源码构建

需要 Rust 1.80+、Node.js（仅面板构建）以及 Windows 10/11 x64 或 macOS 15+。

```powershell
cargo build --release -p sv-cli
.\target\release\smartvpn.exe

# 可选：构建面板产物
cd ui
node build.mjs
```

## macOS 安装与权限

从 DMG 把 `SmartVPN.app` 拖进「应用程序」，双击运行。macOS 规定：创建 utun 虚拟网卡、修改系统路由表、写 `/etc/hosts` 都必须管理员身份，所以**每次启动都会弹出系统密码框**（系统会缓存几分钟，短时间内重复启动可能不再询问）——这是系统要求，不是程序自选。

### 默认做法（推荐）

每次启动弹一次系统密码，授权后程序的采集部分以管理员身份运行；系统会在几分钟内缓存这次授权，短时间内重复启动不再询问，超过缓存时间后仍会再问。点菜单栏「退出」，引擎、路由、hosts 托管段一起清理，机器恢复原样。程序不会自启；需要开机启动，自己把 App 加入「系统设置 → 通用 → 登录项与扩展」。

### 想省掉密码（可选，有风险）

App 包里有两个文件：`Contents/MacOS/smartvpn` 是界面，`Contents/Helpers/smartvpn-engine` 是引擎。macOS 不允许 setuid 进程使用界面（会直接退出，日志里是 `running setugid(), which is not allowed`），所以**权限只能给引擎文件**：

```sh
sudo chown root:admin "/Applications/SmartVPN.app/Contents/Helpers/smartvpn-engine"
sudo chmod 4750 "/Applications/SmartVPN.app/Contents/Helpers/smartvpn-engine"
```

之后双击 App 直接运行，不再询问密码；界面本身仍是你的身份，引擎以 root 运行，退出 App 时引擎一起停。

**风险，请读完再决定：**

- setuid 的含义是"这个程序一运行就是 root"。**本机任何 admin 组成员都能以 root 权限运行这个引擎**——接管或停止流量、改写 `/etc/hosts`、启停服务；管理员本来就能用 `sudo`，所以这相当于把授权固化到程序上。
- 属组设为 `admin` 时只有管理员账号能启动它；如果属组是 `staff`（每个用户的主组），则**本机所有账号都能启动**，请不要那样设。
- 只在你自己一个人控制、且信任机器上所有管理员账号的机器上这样做。

恢复默认（改回每次询问）：

```sh
sudo chmod 0755 "/Applications/SmartVPN.app/Contents/Helpers/smartvpn-engine"
sudo chown "$(whoami):admin" "/Applications/SmartVPN.app/Contents/Helpers/smartvpn-engine"
```

## 智能路由

![智能路由](docs/assets/smart-routing.png)

### VPN 还是智能路由

这是两个不同工具，不能互相替代：

| 场景 | 选择 | 做法 |
| --- | --- | --- |
| 国内出口**根本拒绝**目标：连接重置、超时、SNI 重置、DNS 污染、HTTP 451/地区封锁。例如 Google、Hugging Face | **VPN / 隧道** | 在阶段三加 `DOMAIN-SUFFIX: google.com -> tunnel 0`，由节点组确定性转发；不要给这些域名加智能路由 |
| 直连**能通但慢/不稳**：出口网关排队、内容过滤导致抖动，但真实 TLS/HTTP 能成功。例如 GitHub、OpenDesign | **智能路由** | 加确切主机名条目，出口勾选 IPv4 + IPv6、不勾隧道，探测可用直连地址并写 hosts |

`DOMAIN-SUFFIX` 本身就是按点边界的后缀匹配，覆盖根域名和所有子域，不需要也不支持星号：写 `DOMAIN-SUFFIX: google.com`，不要写 `*.google.com`。

判定顺序：先用引擎的只读直连探测判断目标（`POST /api/smart/test {domain,method,request}`；响应头后卡住可用 `POST /api/smart/packet-test {url}`），**不要用浏览器或 curl 的结果判断直连**——TUN 开启时它们会按策略或已有智能命中转发，成功不等于直连可达。连不上/被重置/被地区拒绝 → VPN；能连上但慢 → 智能路由；时好时坏 → 按 VPN 处理。智能路由勾选隧道出口也只是交给阶段三，仍需要 `tunnel N` 规则和可拨节点，不能替代 VPN 规则。

**如果被拒绝的域名已经在智能路由里，先删除对应行（包括别名）再加 VPN 规则。** 智能命中发生在阶段三之前，残留的智能行会遮蔽新规则：没勾隧道的行让流量始终走被阻断的直连路径；勾了隧道的行只要该行当前状态是隧道就立刻进阶段三（这个状态由最近一轮评测决定，也可能就是行里保存下来的状态），否则保持直连，直到某轮评测把它切过去。两条路径都由状态/评测驱动而不是规则决定。删除对应行，新的 `tunnel N` 规则才能确定地接管所有匹配流量。检查当前激活 profile 以及可能被激活的其他 profile。

每个域名一行，可带多个别名；只评测第一个名字，别名共享评测状态、pin 和 hosts 地址。评测默认跑 TLS 握手（HTTP 行可配置 URL/模板），跑的是**完整的 TLS/HTTP 请求**，判断这条路径能不能真正完成一次请求。解析器给出的地址全部并发评测，不限数量，并且**每个唯一地址都测完才选择**：完整请求时间（TLS/HTTP 全程）最短的地址胜出，TCP 连接时间只用于并列定序和诊断；4 秒预算内跑不完的地址判为失败，不参与选择。真实业务流失败的 pin 地址会被隔离（15 分钟，按地址分别记录）：隔离期内不参加评测；解析出的地址全部被隔离时只放回最早被隔离的那个（失败重新排到队尾），勾选了隧道的行改走隧道；其他地址评测成功不会清除这个地址的隔离，被隔离地址也不会写进 pin/hosts。watchdog 还会识别「累计重传 ≥ 1024 字节 + 60 秒无新上游应用数据」的半死长连接，关闭并触发重测。v4-only 行会拒绝 IPv6 直连目标，让应用回到 IPv4；隔离时同时记录 pin 和实际 flow peer。每行还有一条「慢线」（默认 800ms）：完整请求时间不超过它标「快」，超过标「慢」，两者都承载流量；同一个数字也是这条行的直连连接的 RTT 观察线。手动「测试」也只测该行勾选的族：只勾 IPv4 就不会测 IPv6；未配置的临时域名才测双栈。手动测试只读，不改路由、不改 pin、不改 hosts。每行独立勾选三个出口（IPv4、IPv6、隧道），至少勾一个：

| 选择 | 行为 |
| --- | --- |
| IPv4 | 只评测 IPv4；可用就直连 |
| IPv4 + IPv6 | 评测双栈；任一可用就直连 |
| IPv4 + 隧道 | 评测 IPv4；可用直连，不可用才进阶段三 |
| IPv4 + IPv6 + 隧道 | 双栈都不可用才进阶段三 |
| 只选隧道 | 不评测，永远走阶段三 |
| 未选隧道 | 任何情况下都不走 VPN；失败也只直连，继续沿用已发布的 hosts 记录 |

每行的出口就是 `exits`：`families` 是勾选的直连地址族，`tunnel` 是是否允许进阶段三。保存时引擎把该行的状态与出口集合对齐——取消某个地址族会一并清掉指向它的 pin——并把这次改动排进一次立即补测。

进入阶段三的判据是：只勾了隧道，或该行当前状态是隧道且勾了隧道；其余一律直连，不评估三段流水线。状态由评测轮决定（勾选的族全部失败才变隧道），并一直生效到下一轮评测给出新结论：改出口会立即触发一次补测，没有改动的行按自己的间隔等定时轮——同一域名两次评测之间至少间隔 60 秒，繁忙时还会排队，所以一个隧道状态可能持续远超 60 秒。进入阶段三后由阶段三决定直连 / 节点组 / 拒绝；智能路由自己不拥有节点组。

切换是一次评测即生效：勾选的族全部评测失败且勾了隧道，立即进隧道；停在隧道里且有可评测族的行按 60 秒重试间隔重评勾选的族，成功一次立即回直连。未勾隧道的行评测失败仍保持直连，继续沿用已发布的 hosts 记录。评测节奏由每行的间隔（≥ 60 秒，默认 10 分钟）和真实业务流共同决定：同一域名连续两条业务流失败（5 分钟内）会立刻补一轮，单条流失败也会立刻请求重测。

换路之后：新一轮评测把胜出的地址写进该行的 pin 和托管 hosts 段，新建连接立刻走它；已经在跑的连接保持原路径。落在被淘汰路径上的直连连接由 1 秒一轮的清理器看着：沉默 ≥ 20 秒的会被关闭，让应用重开到新地址；还在传数据的继续传完。直连失败（包含解析不出地址）且勾了隧道时，立即切进隧道；隧道腿仍用该行同一套 TLS/HTTP 请求测一次用于展示和诊断，但不再作为切换前提。没有产生提交的轮次，现有连接保持当前路径，直到 TCP 或应用自己超时，下一条新连接重新跑一轮评测。新的直连选择只影响新连接，已有的隧道连接在隧道可用期间继续走隧道。

面板每行末尾显示引擎那一轮的选择诊断：这一轮的提交有没有被确认（回执：已确认 / 不确定 / 无），现在占着这个域名评测槽位的那一轮自己给出的结论（有更优 / 走隧道 / 无更优 / 不确定 / 测量中），它开轮时和确认落地时的选择版本号，它覆盖了几条连接，以及这个槽位已经存在多久。「无更优」是这一轮的正常结论：不写新地址、不改 hosts、不关任何连接，这一行继续用原来的地址服务。这些数字只描述引擎自己的评测与换路过程，属于只读的运行状态：面板不写回，保存也不带上它们。

## 工作方式

```mermaid
flowchart TD
    A["应用流量"] --> B["SmartVPN TUN"]
    B --> T{"Agent Tick 命中？"}
    T -->|"ip：直连指定地址"| D["直连"]
    T -->|"tunnel：只进阶段三"| E["阶段三 分流"]
    T -->|"未命中"| C{"智能路由命中？"}
    C -->|"命中：直连出口"| D
    C -->|"命中：隧道出口"| E
    C -->|"未命中"| P["阶段一 白名单 → 阶段二 黑名单 → 阶段三 分流"]
    P --> R["按 first-match 决定"]
    E --> R
    R -->|"direct"| D
    R -->|"tunnel N"| H["节点组"]
    R -->|"reject"| I["拒绝"]
    H --> J["互联网"]
    D --> J
```

- 没有自建 DNS：系统/应用仍走系统 DNS；智能路由靠「探测拿到的 IP + 托管 hosts 段」修复应用侧解析。
- 引擎自身解析使用配置的 `resolvers`，并行查询并测速；节点拨号前只解析一次，并确认拨号地址有 /32 豁免路由，避免把节点 SYN 打进自己的 TUN。
- 路由是易失的：`route add` 不带 `-p`，IPv6 使用 `store=active`；蓝屏/断电/重启后由系统清理。唯一持久产物是 hosts 托管段，启动或 `repair` 时清扫。
- 管道默认 `miss: direct`，不做 fail-closed；隧道决定在没有可拨节点时降级直连，而不是制造死流。

## 核心概念

| 概念 | 说明 |
| --- | --- |
| 接管 | Wintun 网卡 + 默认路由拆分（`0.0.0.0/1`、`128.0.0.0/1`、`::/1`、`8000::/1`） |
| 流水线 | 阶段一白名单 → 阶段二黑名单 → 阶段三分流；每阶段 first-match |
| 策略组 | 场景档：三段规则 + 一份智能路由 profile；只有「当前激活」组参与判定 |
| 节点组 | 一组订阅节点的集合，按计费倍率/延迟排序；空成员表示全部节点 |
| 智能路由 | 按确切主机名勾选 IPv4/IPv6/隧道出口，并用 hosts 固定评测到的直连地址 |
| Agent Tick | 临时、内存态的域名覆盖：`ip` 直接直连指定地址，`tunnel` 强制阶段三；最长 180 秒自动失效 |
| 慢线（`slow_ms`） | 每行一条延迟线：完整请求时间不超过它标「快」，超过标「慢」，两边都承载流量；同一个数字也是该行直连连接的 RTT 观察线 |

查看组 ≠ 激活组：面板点组只改变「查看中」，切换运行配置只走 `POST /api/activate`（带确认）。

## 自动更新

引擎每 24 小时检查一次签名更新：

1. 拉取 `latest.json` 和 `latest.json.sig`，先验 Ed25519 签名，再解析；
2. 比较版本，拒绝降级；
3. 下载发布 zip，校验 manifest 里的 SHA256 和大小；
4. 只解包固定白名单文件（`smartvpn.exe`、README、`skill/SKILL.md`、许可证、`VERSION.json`）到程序目录 `updates/<version>/package/`，写 `pending.json`；
5. **下次启动**在 TUN/单实例之前只替换 `smartvpn.exe`；`wintun.dll` 已内嵌，Skill 也随 exe 内嵌并在启动时同步到 Agent 目录；
6. 新进程满足「pid 正确 + 版本正确 + TUN 已接管」才交接；失败回滚旧 exe，三次失败停止重试。

更新文件只放在程序目录，不写 `%ProgramData%`。`SMARTVPN_UPDATE=0` 可关闭。

自动更新依赖的域名链是：

`github.com` → `release-assets.githubusercontent.com`（有时 `objects.githubusercontent.com`）

建议把这三个域名加入智能路由，出口勾选 IPv4 + IPv6，不勾隧道。私有仓库期间 Release 资产需要登录，自动检查会静默休眠；仓库转公开后生效。

## Agent Tick（临时访问权限）

Agent 可以为单个域名临时打开一条出口，不需要改 policy、smart 或 nodegroups，也不需要事后手工关闭。Tick 只存在内存里，默认 60 秒，最长 180 秒；到期自动删除。`ip` Tick 还会立即重建 hosts，`tunnel` Tick 不写 hosts。

```http
POST /api/tick
{"domain":"github.com","mode":"tunnel","ttl_s":120}
```

```http
POST /api/tick
{"domain":"example.com","mode":"ip","ip":"8.8.8.8","ttl_s":60}
```

- `ip`：跳过 smart、阶段一、阶段二和阶段三，直接直连指定公网地址；hosts 写 pin，macOS 同时写对端黑洞。
- `tunnel`：跳过 smart、阶段一、阶段二，强制阶段三；阶段三仍可能返回 direct、`tunnel N` 或 block。
- `GET /api/tick` 查看剩余时间；`DELETE /api/tick?domain=...` 提前撤销。
- 只按确切域名匹配；没有 SNI/Host 或已学习域名的纯 IP 流不会命中。
- **不做别名扩展**：同一 IP 上实际学习到的是别名/兄弟域名时，Tick 不会命中。
- 同一域名重复 POST 覆盖旧 Tick；TTL 从最后一次安装开始。
- 纯内存：引擎崩溃后 IP Tick 的 hosts pin 可能保留到下次启动，启动重建会清掉。

完整端点、状态码和限制见 [skill/SKILL.md](skill/SKILL.md)。

## Agent Skill

`skill/SKILL.md` 是给编码/自动化 Agent 的操作手册，包含控制面端点、诊断配方、安全约束和写操作流程。

引擎启动时会把内嵌 Skill 同步到：

```text
~/.agents/skills/smartvpn/SKILL.md
```

只在版本更新时覆盖，不生成 `.bak`；SYSTEM 登录任务不写用户目录，由用户态托盘在打开时同步。完整 Skill 见 [skill/SKILL.md](skill/SKILL.md)。

## 配置与 API

| 路径 | 作用 |
| --- | --- |
| `%ProgramData%\SmartVPN\policy.cfg` | 三段规则与当前激活组 |
| `%ProgramData%\SmartVPN\nodegroups.json` | 节点组成员、排序、门槛 |
| `%ProgramData%\SmartVPN\smart.json` | 智能路由 profile（v2，每个策略组一份） |
| `%ProgramData%\SmartVPN\sub-cache.yaml` | 最近一次成功订阅 |
| `%LOCALAPPDATA%\SmartVPN\subscription.url` | 面板保存的订阅地址 |
| `%PROGRAMDATA%\SmartVPN\engine.json` | 控制面 pid / 端口 / token / URL |
| `%ProgramData%\SmartVPN\log.cfg` | 可选日志级别：`off`（默认）/ `warn` / `info` / `debug` |

**默认不写持久日志。** 需要诊断时创建 `log.cfg` 写 `info`（`info`/`debug` 同时开启内存采样），或设置 `SMARTVPN_LOG=info`；环境变量优先。`run.log` 在运行中超过 8 MiB 会被截断，不会随着常驻时间无限增长。`off` 不创建 `run.log`，也不重定向 stderr。

控制面只监听 `127.0.0.1`，所有请求需要 `Authorization: Bearer <token>`。完整端点与错误语义见 [docs/policy-api.md](docs/policy-api.md)。

## 安全边界

- 控制面不对外监听；token 发布在 `engine.json`，同机进程可读，这是「本机可信」模型。
- 接管期间只豁免节点实际拨号地址的 /32；确认不了就换节点，绝不把节点流量灌回自己的 TUN。
- 退出时删除路由、适配器和托管 hosts 段；不做 fail-closed。
- 更新包必须通过 Ed25519 签名和 SHA256 校验；签名私钥不在仓库内。
- 自动更新只信任编译进程序的公钥，`SMARTVPN_UPDATE_FEED` 只改地址，不改信任根。

## 已知限制

- Windows x64 使用 Wintun + Win32 路由/WFP；macOS 使用 utun + PF_ROUTE，两者的接管能力各自实现；逐流 RTT/重传/在途字节采样与半死流看门狗共用同一套规则。
- 智能路由和 Agent Tick 都只匹配确切主机名，不做通配，也不枚举子域。
- 不自建 DNS；如果系统解析器本身被污染，hosts 只能修应用侧。
- 路由是易失的；进程被强杀后残留路由需重启或 `repair` 清理。
- 没有安装器；升级依赖可写的程序目录。
- 仍是 beta：异常路径有单测和真机验收，但长期弱网/漫游数据仍在积累。

## 开发

```powershell
cargo test --workspace
cargo build --release -p sv-cli

# 面板源码 → 嵌入产物
cd ui
node build.mjs
node ..\scripts\check-page.mjs ..\crates\sv-control\ui-dist\policy.html
```

发布流程见 [docs/RELEASE.md](docs/RELEASE.md)：打包 → Ed25519 签名 → 上传 zip / sha256 / `latest.json` / `latest.json.sig`。

开发历史与逐项验收见 [docs/STATUS.md](docs/STATUS.md)。

## License

[MIT](LICENSE)
