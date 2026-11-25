# SmartVPN

> 智能选择目的地的访问路线，VPN 作为最后选择。可节省 VPN 流量，并自动判断 VPN 节点的可用性，并根据不同访问需求，选择可用的最低价格节点、或速度最快的节点。
>
> 它是**路由器**，不是代理：没有 SOCKS/HTTP 入站，应用不需要任何配置。
>
> 特点：
>
> 1. 自带 Skill，可让 Agent 完全接管软件配置，并为 Agent 提供网络监测工具，分析网络质量；
>
> 2. 带有完整访问控制引擎，可根据应用、访问目的地、访问端口等制定访问策略；
>
> 3. 监控可用 VPN 节点的可用性以及转发速度，并根据用户对节点价格和速度的要求，动态选择节点的流量分配；
>
> 4. 没有 VPN 订阅的用户也可以只使用智能路由功能。软件可自动根据多个域名解析得到的地址，评测网络出口速度以及 IPv4 和 IPv6 的网络延时差异，智能选路，解决运营商繁忙时段国际出口内容过滤防火墙排队的问题。例如，GitHub 通过智能路由后，可完全不使用 VPN 流量，解决网络时断时续的问题。
>
> 注：目前只支持 Clash VPN 订阅格式。例如使用快柠檬，在菜单中选择第三方客户端订阅，选择 Clash 右侧的复制链接，将链接粘贴到订阅输入栏即可。

> 状态：个人自用项目，仍在快速迭代。下面按「流水账」记录所有已知细节，后续逐条完善。

---

## 1. 它解决什么问题

- Clash/Verge 之类是「代理 + 规则」，很多应用不认系统代理，或 UDP/QUIC 绕过代理。
- 这里直接建一块虚拟网卡，**把整机流量从 IP 层接走**，再按规则决定去向。
- 对「某些域名总是解析到很慢/被污染的地址」的情况，用**探测 + 托管 hosts** 强制走测出来最快的地址。

## 2. 核心概念


| 概念            | 含义                                                                                                                                                      |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 接管（takeover）  | 创建 Wintun 网卡、装路由，把默认流量引入本程序；IPv4 + IPv6                                                                                                                 |
| 流水线（pipeline） | 两个「闸门」+ 一个「分流」阶段；每阶段一张有序表，**第一条命中**生效                                                                                                                   |
| 规则条件          | 应用名/路径、域名后缀或精确域名、目的 IP/CIDR、端口、协议、GEOIP(CN)                                                                                                             |
| 节点组           | 一组机场节点的集合，可按计费档/延时排序；空成员 = 全部节点                                                                                                                         |
| 策略组（场景档）  | 按使用场景（如办公 / 家庭 / 出差）预先定义一整套策略：三段规则 + 一份智能路由 profile（`smart.json v2 profiles[]`）。切换场景时一次换掉整组策略与智能路由，适合不同工作属性快速切换；订阅和节点组仍是全局。面板点组只是「查看中」，只有 `POST /api/activate` 才切换「当前激活」；引擎只探测/写 hosts/判定激活组的 profile |
| 智能路由          | 每行一条记录，可带多个域名：只探测第一个，别名共享状态与 hosts 地址；自定义探测 URL 原样使用。状态 `free`/`force_v4`/`force_v6` 命中即直连；`tunnel` 命中只走阶段三，由分流决定直连 / 节点组 / 拦截——智能路由自己不拥有节点组            |
| 基线（baseline）  | 每个域名一条自适应延时基线（5 分钟桶），用于判断“现在是不是异常慢”，触发重新探测；**全局按域名共享**，跨组复用同一条曲线                                                                                        |
| 出口（outlet）    | 面板右侧的节点排序与「当前节点」，由引擎唯一计算，面板只渲染                                                                                                                          |


## 3. 功能清单（当前已实现）

- TUN 全量接管（IPv4/IPv6），启动自修复 `repair`，退出清理路由/网卡/hosts 托管段。
- 三段式规则引擎：`[gate]` × 2 + `[decide]`，first-match、条件 AND、`miss: direct` 设计。
- 应用匹配（进程名 / 完整路径 glob）、域名（SNI/Host + 学到的域名↔IP 表）、IP/CIDR、端口、GEOIP CN。
- `GEOIP: CN` 的地址表同时包含 IPv4 与 IPv6（`crates/sv-rules/data/cn-cidr.txt`，由 APNIC delegation 生成）；`install` 会刷新 `%ProgramData%\SmartVPN\cn-cidr.txt`，引擎优先读这份托管副本。
- 节点组：按计费档（`cost`）或延时（`latency`）排序；`max_ms` 是可用性门槛——**超过即与不通同待遇，排最后、不选中**；当前节点 = 排序第一个可用节点。
- 订阅：`subscription.url`；缓存文件超过 **1 小时**就在启动时拉取，运行中每小时判断；失败短重试；手动刷新 10 分钟节流。
- 智能路由：
  - **按策略组分 profile**（`smart.json` v2 `profiles[]`，组名即身份）：只有激活组的 profile 被探测、写 hosts、参与判定；未激活组只存配置，没有定时探测、命中、pin 或 hosts 记录。
  - **查看 ≠ 激活**：面板点组只改「查看中」；切换活动组只走 `POST /api/activate {group}`（面板带确认框），一次同时换策略与智能路由，旧组的托管 hosts 记录随之清除。
  - 每域名探测（TCP/TLS/HTTP；HTTP 目标支持标准 URL：scheme/端口/路径/查询）。
  - 自动判定状态 free/隧道/强制 IPv4/强制 IPv6；手动强制族单族探测，手动隧道不探测。
  - **命中即定去向，但智能路由不拥有节点组**：`free`/强制族直接直连（三个阶段都不评估）；`tunnel` 只评估阶段三（`[decide]` 条目 + `default:`，两个闸门与 `miss:` 都不参与），由分流决定直连 / 节点组 / 拦截。
  - **没有可拨节点就不隧道**：阶段三给出 `tunnel N` 时，若订阅没有节点、组不存在或该组的拨号序列为空（全部 parked），这条流降级直连——trace 记「选定的组没有可拨节点 → 直连」，计数也按直连算；智能命中与普通流水线走同一条降级路径。
  - 托管 hosts 段：只写确切主机名，带开始/结束标记；退出/修复时清除；冲突跳过并告警；**隧道态域名不写 pin**（出口由阶段三决定，钉地址没有意义）。
  - 自适应基线：每域名一条 ≤32 段的折线，初始 800ms，成功样本收敛到实测；连续 2 个 5 分钟桶超 `max(150ms, 基线×1.5)` 或出现失败 → 触发一次真实探测。基线**全局按域名共享**：同域名跨组复用同一条曲线，没有按组的基线文件。
  - **策略组是场景档**：办公、家庭、出差等不同工作场景各建一组，把该场景要用的三段规则和智能域名一起存好；需要时在面板点“激活”并确认，整组策略与智能路由一次切换。查看其他组不会改变运行中的配置。
  - 建组：`POST /api/groups {name, copy_from?}` —— 建空组或复制当前查看组；复制含三段规则（含 `default:`）与 smart 配置（`resolvers`/域名行），运行态一律重置（`state:free`、`manual:false`、无 pin、计数归零），基线不复制。删除别的组会连它的 profile 一起删；删除激活组被拒绝。
- 面板：单页（`policy.html`），组轨道区分「查看中 / 当前激活」，非激活查看组有「激活」按钮 + 确认框；建组对话框（建空组 / 复制当前查看组）；流水线编辑、节点排序、智能路由卡片（按查看组读写 `?group=`，非激活组只显示已存配置、无实时样本）、实时连接底栏（可拖动高度，按应用/目的过滤）、节点探测窗。
- 托盘常驻；单实例互斥；双击自提权；退出 1 秒内进程归零。
- 日志：默认 `%ProgramData%\SmartVPN\run.log`（`SMARTVPN_LOG_FILE` 覆盖）。

## 4. 工作原理

```
应用 → 系统路由 → SmartVPN TUN
                     │
                     ├─ 学到域名（SNI/Host）→ 查「域名→IP」表
                     ├─ 智能路由命中？
                     │    ├─ free/强制族 → 直连（三个阶段都不评估）
                     │    └─ tunnel → 只走分流（阶段三）：闸门与 miss: 不参与
                     └─ 未命中 → 完整流水线：
                          闸门1 → 闸门2 → 分流
                          每条规则 first-match：直连 / 拒绝 / 节点组
                     │
                     ├─ 直连：绑定物理网卡直接拨号
                     └─ 隧道：从节点组取当前节点，trojan 握手后转发
                          （选中的组没有可拨节点 → 降级直连）
```

DNS 没有自建解析器：系统/应用仍走系统 DNS（可能被污染）；智能路由靠「探测拿到的 IP + hosts 钉住」修复应用的解析结果。引擎自身解析使用配置的 `resolvers`（并行查询、候选测速）。

## 5. 安装与运行

```powershell
# 构建
cargo build --release -p sv-cli

# 运行（管理员；双击 exe 会自动提权）
.\target\release\smartvpn.exe

# 常用子命令
smartvpn.exe repair          # 清理残留路由/网卡/hosts 托管段（引擎没在跑也能用，且不创建 TUN）
smartvpn.exe quit            # 让正在运行的引擎退出
smartvpn.exe serve --url ... # 前台调试（默认托盘 + 控制面）
```

- 面板地址发布在 `%LOCALAPPDATA%\SmartVPN\panel.url`（含 token 的 URL fragment）。
- 自动更新：引擎每 24 小时检查签名的 `latest.json`，验签并校验 zip 哈希后暂存到程序目录的 `updates/`；**下次启动**自动替换 exe/dll 并健康检查，失败回滚旧版本。`SMARTVPN_UPDATE=0` 可关闭；私有仓库或 feed 不可达时静默休眠。
- SYSTEM 登录任务：引擎跳过用户 Skill 目录（SYSTEM 没有交互式 profile）；用户双击托盘时由用户态进程同步。升级要求 exe 目录可写，否则保留暂存包不强行替换。
- 引擎状态：`%ProgramData%\SmartVPN\engine.json`（pid/port/token/url）。
- 卸载/退出：托盘菜单，或 `POST /api/quit`。
- 被 `taskkill /F` 或断电杀掉的进程不会跑任何析构：半默认路由（`0.0.0.0/1`、`128.0.0.0/1`、
`::/1`、`8000::/1`）可能留在 TUN 上。但这些路由是易失的（`route add` 不带 `-p`，v6 地址
`store=active`），蓝屏/断电/重启后系统自己就把它们清掉了；唯一的持久产物是 hosts 托管段，
它在引擎下次启动时（或 `repair`）被清扫。`repair` 因此是手动应急工具：引擎卡死又不想重启时才需要。
进程内的看门狗只保证「自己退出时」把路由拆干净。

## 6. 配置文件


| 文件                                           | 作用                                                                                       |
| -------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `%ProgramData%\SmartVPN\policy.cfg`          | 规则流水线（可面板编辑）                                                                             |
| `%ProgramData%\SmartVPN\nodegroups.json`     | 节点组（成员/排序/阈值/起始偏好）                                                                       |
| `%ProgramData%\SmartVPN\smart.json`          | 智能路由 profile（v2：`profiles[]` 每个策略组一份——域名、探测方式、解析器、状态、pin；旧文件里的 `group_id` 会被忽略并在下次写入时删掉） |
| `%ProgramData%\SmartVPN\smart-baseline.json` | 域名延时基线曲线（**全局按域名一条**，跨组共享；引擎自动维护）                                                        |
| `%ProgramData%\SmartVPN\sub-cache.yaml`      | 最近一次成功拉取的订阅                                                                              |
| `%LOCALAPPDATA%\SmartVPN\subscription.url`   | 订阅地址（面板可改）                                                                               |


### policy.cfg 示例

```text
active: 默认
miss: direct

group: 默认
[gate]
mode: whitelist
DOMAIN-SUFFIX: google.com
PROCESS: ego.exe
[gate]
mode: blacklist
[decide] 分流
default: direct
GEOIP: CN -> direct
ANY: -> tunnel 0
```

### smart.json 示例（节选，v2）

```json
{
  "version": 2,
  "profiles": [
    {
      "group": "默认",
      "resolvers": ["114.114.114.114", "8.8.8.8"],
      "domains": [
        {
          "domain": "github.com",
          "method": "http",
          "request": "https://github.com/",
          "auto_http": true,
          "interval_s": 600,
          "state": "free",
          "manual": false
        }
      ]
    }
  ]
}
```

`profiles[].group` 必须与 `policy.cfg` 的组名一致（组名即身份，不支持改名）；`active:` 选中哪个组，就只加载、探测并托管那个组的 profile，其余 profile 原样保留。没有 slot 的组 = 该组智能路由为空。

**`group_id` 已退役**：智能路由不再拥有节点组，隧道态的去向由那个策略组的阶段三决定。旧文件里的 `group_id` 读到就忽略，下次写入时删掉；面板的智能路由对话框也没有了「节点组」选择器。

`domains[].interval_s` 是**秒**：最少 60（1 分钟），缺省 600（10 分钟）。面板「配置」里那一列填的是**分钟**（默认 10），保存时 ×60 写回这个字段。

`domains[].aliases` 是同一行的附加主机名，不单独探测；hosts 会把它们与 `domain` 写成同一个地址（`tunnel` 态整行不写 pin）。

**v1 迁移**：启动时读到 `version:1` 的旧文件，就把那份扁平配置整体写进当时 `active:` 选中的组，一次性原子写成 v2。策略文件缺失时先播种（组名 `默认`）再迁移；策略存在却读不出来（权限/坏字节）**或**读得出但解析失败时，一律不猜组名：旧文件保持不动、不隔离，智能路由关闭，直到策略修好——把用户的域名迁进一个他的策略并不认识的组，比关掉智能路由更糟。其余组从空 profile 开始。

## 7. HTTP 控制面（本机）

- 绑定 `127.0.0.1` 随机端口；每次请求需 `Authorization: Bearer <token>`，浏览器请求还需同源 `Origin`。
- Token 与端口发布在 `engine.json` / `panel.url`：仅本机可达，但**同机任意进程/用户都能读到 token**（本机可信模型）。


| 方法     | 路径                          | 说明                                                                                                                                 |
| ------ | --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| GET    | `/api/state`                | 接管状态、节点数、`nodes_rev`/`selection_rev`、探测阶段、`rx_dropped`（收包队列丢弃计数）、`syn_dropped`（进栈前被拒的新流 SYN 计数）、`tun_note`（当前节点看 `/api/selection`） |
| GET    | `/api/selection`            | 节点组的完整排序、当前节点（唯一出口视图）                                                                                                              |
| GET    | `/api/nodes`                | 节点清单与状态                                                                                                                            |
| GET    | `/api/nodegroups`           | 节点组配置                                                                                                                              |
| PUT    | `/api/nodegroups`           | 保存节点组                                                                                                                              |
| GET    | `/api/connections`          | 实时连接（进程、远端、域名、去向、字节）                                                                                                               |
| GET    | `/api/runtime`              | 计数、阶段、轨迹（200 条环形）                                                                                                                  |
| GET    | `/api/policy` / PUT         | 读取/写入策略文本（PUT 只改组内三段，提交的文本若移动 `active:` 就 400）                                                                                     |
| POST   | `/api/reload`               | 写入并重新装载策略（同样不得移动 `active:`）                                                                                                        |
| POST   | `/api/activate`             | 切换活动组 `{group}`：**唯一激活路径**，策略 + 智能路由一次换掉并重算 hosts；未知组/目标 profile 不可用 400，无策略文件 404                                                 |
| POST   | `/api/groups`               | 建组 `{name, copy_from?}`：建空组或复制（同时写 `policy.cfg` 与 `smart.json`，绝不移动 `active:`）                                                     |
| DELETE | `/api/groups?name=X`        | 删组并删它的 profile；**激活组被拒绝**（先激活别的组）                                                                                                  |
| GET    | `/api/smart` / PUT          | 激活组的智能路由 profile 与只读状态（含 baseline、`group`/`live`）                                                                                  |
| GET    | `/api/smart?group=X`        | 组 X 的 profile：X 就是激活组时 `live:true`（带实时覆盖）；未激活组 `live:false`，无探测样本/命中/hosts 覆盖                                                      |
| PUT    | `/api/smart?group=X`        | 只替换组 X 的 profile（其余 profile 原样保留），不会让它变成激活                                                                                         |
| POST   | `/api/smart/test`           | 立即双栈探测一个域名（走激活组的解析器，无 group 参数）                                                                                                    |
| POST   | `/api/smart/packet-test`    | 单包诊断 `{url, timeout_ms?}`：固定出口拨号后只等第一个响应体数据包（默认 5000ms，钳到 500..15000），超时记 `stalled`，不写任何状态                                         |
| GET    | `/api/subscription` / PUT   | 订阅状态/保存地址                                                                                                                          |
| POST   | `/api/subscription/refresh` | 手动刷新（10 分钟节流）                                                                                                                      |
| POST   | `/api/probe`                | 立即可选节点探测                                                                                                                           |
| POST   | `/api/quit`                 | 退出引擎                                                                                                                               |


## 8. 安全边界

- 控制面 **只监听 loopback**，不接受外部连接。
- 所有 API 需要 token；静态页面本身不带数据。
- 已知边界：同一台机器上的其他进程若能读到 `engine.json`，也能拿到 token；这是「本机可信」模型的代价。
- 接管期间会安装 IPv6 默认拆分路由（`::/1`、`8000::/1` 指向 TUN）；退出/`repair` 时删除，不残留。
- 接管期间 dial 节点前会**只解析一次**并确认要 dial 的那个地址有 /32 豁免路由（`route print`/`route add`，并登记以便退出时删除）；
确认不了就换下一个节点，绝不把节点的 SYN 打进自己的 TUN（那会被自家 netstack 完成握手，流死掉而节点看起来是健康的）。
豁免哪个地址就 dial 哪个地址（`sv_out::Endpoint.addr`），拨号器不再二次解析，所以多 A 记录 / TTL 轮换不会挑到一个没人豁免的地址。
- 退出时移除托管 hosts 段；不做 fail-closed。隧道决定（阶段三的 `tunnel N`，无论来自智能命中还是普通流水线）在没有可拨节点时降级为直连：空隧道是死流，不是更安全的路线。
- 不内置订阅地址，也不会在用户不知情时拉取（缓存超过 1 小时才拉；`SMARTVPN_FETCH=0` 可完全关闭）。

## 9. 面向 Agent 的用法（计划中）

目标：给编码/自动化 Agent 一个 Skill，用户装上就能用自然语言控制，不需要面板。

```text
用户：把临时变慢的域名切到隧道，并列出最忙的 5 个连接
Agent：GET /api/smart → PUT /api/smart（state=tunnel）
       GET /api/connections → 按 io 排序输出
```

初稿：`skill/SKILL.md`（判定原理、端点表、诊断配方、安全约束、写操作流程）。

安装到其他用户的 Agent（技能目录为跨运行时约定路径）：

```powershell
# macOS/Linux: ~/.agents/skills/smartvpn/SKILL.md
# Windows:
$dst = "$env:USERPROFILE\.agents\skills\smartvpn"
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item "skill\SKILL.md" "$dst\SKILL.md"
```

前置条件：引擎正在运行，且 `%ProgramData%\SmartVPN\engine.json` 可读（token/端口）。

计划提供：

- 只读诊断：连接列表、轨迹、selection、baseline。
- 可控写操作：策略、节点组、智能路由、探测、退出。
- 不提供：任意 shell、绕过规则、修改 token/端口、访问外部网络。

## 10. 已知限制

- 仅 Windows（Wintun + Win32 路由/WFP）。
- 策略组不支持改名：组名是 profile 与基线的身份，改名会孤立配置；要换名就建组（可复制）再删旧组。
- 基线按域名全局共享：一条在某个出口学到的坏曲线会被别的组复用（延时是域名/线路的属性，不是策略组的属性）。
- 子域必须单独配置（匹配是精确的；一行里的 aliases 只列明确名字，不含隐式子域）；hosts 不支持通配符；DNS 不支持列举子域（实测 NXDOMAIN / AXFR 拒绝）。
- 引擎解析依赖配置的 DNS；若解析器本身被污染，钉进 hosts 的可能是错 IP（hosts 只修复应用侧）。
- 非默认端口只影响探测，不改变应用流量端口。
- 智能路由隧道态时探测关闭（自动隧道除外）。
- 部分异常路径（写 hosts 失败退避、冲突跳过等）有单测，但缺少长期真机数据。
- 转发面的内存上限由 netstack 的每 socket 缓冲决定（收/发各 64 KiB）× 并发流上限（512）。
并发流上限有两道闸：Wintun reader 线程里的**进栈前闸门**（新流 SYN 到顶直接丢弃，`syn_dropped` 计数，已在表里的流不受影响；
120 s 无刷新或 FIN/RST 就释放槽位）和 accept 侧的信号量。前者才真正省钱，因为 socket 缓冲在 SYN 阶段就分配。
有界的 Wintun→netstack 队列（2048 包）只兜住收包这一条路径，**单独并不能防 OOM**；
真正的约束是 SYN 阶段就分配的 socket 缓冲和并发流数。
- 进程被强杀（`taskkill /F`、断电、蓝屏）不会执行任何拆除：残留的路由是易失的，重启即自动清除；
hosts 托管段在下次引擎启动时清扫。`repair` 是不想重启时的手动兜底，不需要任何开机计划任务。
正常退出、报错退出、`/api/quit` 三条路径的拆除是有界且无条件的（路由先删，adapter 尽力删），
看门狗（独立 OS 线程）兜住「relay 线程卡在内核里回不来」这一种：它 arm 在退出标记上，
判据是 relay 的**心跳**——连续 10 s 没有任何进展才算卡死（慢不等于卡），清扫只有一个主人，
serve 不会在清扫进行中先 `exit(0)`。

## 11. 开发

```
crates/
  sv-cli        引擎主程序（托盘、控制面、订阅循环、探测循环）
  sv-control    控制面 HTTP/WS、面板静态资源
  sv-net        转发面：TUN、relay、路由/主机、health、select、probe
  sv-rules      策略解析与流水线
  sv-smart      智能路由模型、hosts 托管段、基线
  sv-sub        订阅拉取/解析/缓存
  sv-model      基础模型与原子文件
  sv-out        trojan 出站
  sv-netinfo    连接表/进程归属
  sv-wfp        Windows 过滤平台辅助
ui/             单页面板（构建到 crates/sv-control/ui-dist）
```

- 测试：`cargo test --workspace`（26 个测试目标）。
- 页面守卫：`cd ui && node build.mjs && node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html`，并 `cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html`。
- 发布二进制后需重启引擎（exe 被占用）。

## 12. 功能流水账（每加一个功能记一行，最后统一整理）

- 2026-11-23 TUN 全量接管（v4/v6）+ `repair` + 退出清理。
- 2026-11-23 三段流水线规则（first-match、应用/域名/IP/端口/GEOIP）。
- 2026-11-23 节点组 cost/latency 排序、`max_ms` 可用性门槛、单一 selection 快照。
- 2026-11-23 智能路由：域名探测、托管 hosts、强制族/隧道、状态机。
- 2026-11-23 HTTP 探测改为标准 URL（scheme/端口/路径/查询）。
- 2026-11-23 订阅缓存 1 小时自动拉取；顶栏流量/重置日/到期显示。
- 2026-11-23 底栏可拖动高度，按应用/目的过滤；阶段头合并成一行。
- 2026-11-24 域名自适应基线（矢量折线、突发触发重探）。
- 2026-11-24 底栏「目的」筛选：选中主域自动含子域（仅显示，不改路由）。
- 2026-11-24 开机网络竞态：接管失败改为无限重试（30s 上限）。
- 2026-11-24 README + Agent Skill 初稿。
- 2026-11-24 断网事故修复：有界收包队列（`rx_dropped` 进 `/api/state`）、netstack socket 缓冲与并发流上限、无条件有界拆除（路由先删）、独立看门狗（心跳判据 + 单一清扫主人）、确认引擎路由全部易失（重启即消失，不设开机清扫任务）、节点 dial 前确认 /32 豁免路由、`repair` 杀进程前的真 HTTP 探活。
- 2026-11-24 追加：进栈前的新流 SYN 闸门（`FLOW_GATE_CAP=512` + 120 s TTL，`syn_dropped` 进 `/api/state`）；节点地址「解析一次、豁免哪个就 dial 哪个」（`sv_net::ensure_node_addr` + `sv_out::Endpoint.addr`），探测轮次同样先豁免再 dial。
- 2026-11-24 组 profile：`smart.json` v2（每个策略组一份 profile，v1 一次性迁移进激活组）；面板「查看中 / 当前激活」分离，激活只走 `POST /api/activate`（确认框，策略 + 智能路由 + hosts 一次换）；`GET/PUT /api/smart?group=`；建组 `POST /api/groups`（建空组 / 复制含 `default:` 与 smart 配置、运行态重置）、`DELETE /api/groups`（激活组拒删）；基线全局按域名共享、绝不按激活组裁剪；旧的按名字切换活动组的端点退役（410）。
- 2026-11-24 组 profile 收尾修正：探测落盘绑定「这一轮测的是哪个 profile + epoch」，激活不再把 A 的样本写进 B 的行（两个组列同一个域名时也一样）；策略文件 watcher 只安装**当前激活组**的 pipeline——手改 `active:` 不会把别的组的规则装到活动组的 profile 上，切换仍须 `POST /api/activate` 或重启；watcher 重载激活组后把曲线文件读回内存，编辑里**新增**的域名复用已学到的曲线，不再从 800ms 起步；`DELETE /api/groups` 可删「策略里没有组、`smart.json` 里有 slot」的孤儿 profile（两边都没有才 404）；策略解析失败不再猜种子组名（与读不出来同处理：v1 文件不动、不隔离、智能路由关闭）。
- 2026-11-25 智能隧道进阶段三：`tunnel` 状态只评估分流阶段（`[decide]` 条目 + `default:`，两个闸门与 `miss:` 都不参与），`free`/强制族命中仍直接直连；智能路由不再拥有节点组（`group_id` 从模型、API、面板退役，旧文件里的键忽略并在下次写入删掉）；阶段三的隧道决定在没有可拨节点（无订阅 / 组不存在 / 拨号序列为空）时降级直连并记「选定的组没有可拨节点 → 直连」，计数按直连算；隧道态域名不写 hosts pin；面板智能对话框删「节点组」选择器，加一行「隧道状态的域名进入阶段三」。
- 2026-11-25 无订阅首跑不再空等：引擎启动（在解析活动组 / 装启动 pipeline / 读 smart profile **之前**，紧跟 nodegroups 采纳）与 `install` 先把内置策略（`GEOIP: CN -> direct`、`ANY: -> tunnel 0`、`default: tunnel 0`）原子写进 `%ProgramData%\SmartVPN\policy.cfg`（已有文件或显式 `SMARTVPN_POLICY` 一律不动），旧的 `%LOCALAPPDATA%` 策略不再顶替全新安装；没有订阅/没有可用节点时 relay 走「仅直连」模式（`sv_net::relay::DIRECT_ONLY_SUB` 哨兵 = 信号）：适配器、半默认路由、回环自检照做，节点 canary 换成直连 canary（223.5.5.5:53），三项都过才 `mark_takeover(true)`，v6 守卫按空节点表，节点豁免为空；`tun-relay`（含空 `--sub`）/`--fake-node` 这类点名 profile 的路径读不到仍然直接报错，行为不变。

## 13. 路线图（草稿）

- [ ] 通配条目 `*.example.com`：按实际流量学到的具体主机逐个钉 hosts（不枚举）。
- [ ] Agent Skill 初版 + 只读诊断端点。
- [ ] 基线可视化（曲线而非一行文本）。
- [ ] 更完整的真机验收脚本（换网、漫游、写 hosts 失败）。
- [ ] README 补截图、架构图、FAQ。