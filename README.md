# SmartVPN

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-blue)
![Status](https://img.shields.io/badge/status-beta-orange)

> **路由器式的 Windows VPN：TUN 全量接管，按应用、域名、目的地址和端口决定直连、走节点或拒绝。**
>
> 没有 SOCKS/HTTP 入站，应用不需要任何代理配置；VPN 只在必要时使用。支持 Clash/Mihomo 订阅（例如快柠檬）。

![SmartVPN 面板](docs/assets/panel.png)

## 它解决什么问题

很多传统 VPN/代理客户端是「代理 + 规则」或全局转发：部分应用不认系统代理，UDP/QUIC 也可能绕过代理，于是出现「浏览器能开、应用连不上」的割裂。

SmartVPN 直接创建 Wintun 虚拟网卡，从 IP 层接走整机流量，再按有序规则决定去向：

- 该直连的直连，省 VPN 流量；
- 该走节点的走节点，不挑错线路；
- 该拒绝的拒绝，不把流量交给系统默认路由；
- 对解析变慢或被污染的域名，用探测结果 + 托管 hosts 钉住当前可用地址。

## 特性

- **TUN 全量接管**：IPv4 + IPv6；应用、UDP/QUIC、非代理感知程序都走同一条决策链。
- **有序 first-match 策略**：应用名/路径、域名、目的 IP/CIDR、端口、协议、`GEOIP: CN`；条件 AND 组合。
- **三段流水线**：两个闸门 + 一个分流阶段；每阶段独立有序表，第一条命中即生效。
- **策略组即场景档**：办公 / 家庭 / 出差各存一套三段规则 + 智能路由配置；确认后整组切换。订阅和节点组全局共享。
- **节点组**：按计费倍率或延迟排序，`max_ms` 是可用性门槛；当前节点只由引擎计算，面板只渲染。
- **智能路由**：每个域名可选自动 / 强制 IPv4 / 强制 IPv6 / 隧道；只匹配确切主机名，支持一行多域名和别名。
- **无订阅也能用**：没有节点时仍接管并直连，智能路由继续工作；拿到订阅后自动开始转发。
- **Agent Skill**：引擎启动时把内嵌 Skill 同步到 `~/.agents/skills/smartvpn`，Agent 可通过本机 HTTP 控制面诊断和修改配置。
- **签名自动更新**：后台检查 Ed25519 签名的 manifest，验签 + SHA256 后暂存，下次启动替换并健康检查，失败回滚。

## 快速开始

### 下载

从 [Releases](https://github.com/abc-lee/SmartVPN/releases) 下载 `SmartVPN-v<version>-win-x64.zip`，解压到固定目录。包内已带 `wintun.dll`，不需要另外安装。

右键 `smartvpn.exe`，以管理员身份运行。首次启动会：

1. 创建 TUN 网卡并安装易失路由；
2. 在 `%ProgramData%\SmartVPN\policy.cfg` 写入内置策略；
3. 打开本地面板，地址发布在 `%LOCALAPPDATA%\SmartVPN\panel.url`。

没有订阅也可以直接使用智能路由；有 Clash/Mihomo 订阅时，把订阅链接粘贴到面板顶部的「订阅」栏。

### 从源码构建

需要 Rust 1.80+、Node.js（仅面板构建）和 Windows 10/11 x64。

```powershell
cargo build --release -p sv-cli
.\target\release\smartvpn.exe

# 可选：构建面板产物
cd ui
node build.mjs
```

## 智能路由

![智能路由](docs/assets/smart-routing.png)

每个域名一行，可带多个别名；只探测第一个名字，别名共享探测状态、pin 和 hosts 地址。状态含义：

| 状态 | 行为 |
| --- | --- |
| 自动 | 从双栈探测结果中选当前可用地址，直连优先 |
| 强制 IPv4 / IPv6 | 只用指定族；另一族不参与 |
| 隧道 | 不走直连，交给该策略组的阶段三分流 |

`free` / 强制族命中后直接直连，不评估三段流水线；`tunnel` 命中只进入阶段三，由阶段三决定直连 / 节点组 / 拒绝。智能路由自己不拥有节点组。

自适应基线按域名全局共享：初始 800ms，成功样本逐步收敛；连续两个 5 分钟桶异常或出现失败才触发重新探测。基线只影响探测时机，不会自动改路由。

## 工作方式

```mermaid
flowchart LR
    App["应用流量"] --> TUN["SmartVPN TUN<br/>Wintun"]
    TUN --> Smart{"命中智能路由？"}
    Smart -->|"free / 强制 v4 / v6"| Direct["直连<br/>绑定物理网卡"]
    Smart -->|"tunnel"| S3["阶段三 分流"]
    Smart -->|"未命中"| S1["阶段一 白名单"]

    S1 -->|"未命中"| S2["阶段二 黑名单"]
    S2 -->|"未命中"| S3
    S1 -->|"命中"| Route["规则决定去向"]
    S2 -->|"命中"| Route
    S3 --> Route

    Route -->|"direct"| Direct
    Route -->|"tunnel N"| Node["节点组<br/>当前可用节点"]
    Route -->|"reject"| Reject["拒绝"]
    Node --> Net["互联网"]
    Direct --> Net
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
| 智能路由 | 按确切主机名决定直连/强制族/隧道，并用 hosts 固定探测到的地址 |
| 基线 | 每域名一条自适应延时曲线，跨策略组共享，仅用于触发重新探测 |

查看组 ≠ 激活组：面板点组只改变「查看中」，切换运行配置只走 `POST /api/activate`（带确认）。

## 自动更新

从 `v0.2.0` 起，引擎每 24 小时检查一次签名更新：

1. 拉取 `latest.json` 和 `latest.json.sig`，先验 Ed25519 签名，再解析；
2. 比较版本，拒绝降级；
3. 下载 zip，校验 manifest 里的 SHA256 和大小；
4. 只解包固定白名单文件到程序目录 `updates/<version>/`，写 `pending.json`；
5. **下次启动**在 TUN/单实例之前替换 `smartvpn.exe` / `wintun.dll`，启动新进程并健康检查；
6. 新进程满足「pid 正确 + 版本正确 + TUN 已接管」才交接；失败回滚旧 exe/dll，三次失败停止重试。

更新文件只放在程序目录，不写 `%ProgramData%`。`SMARTVPN_UPDATE=0` 可关闭。

自动更新依赖的域名链是：

`github.com` → `release-assets.githubusercontent.com`（有时 `objects.githubusercontent.com`）

建议把这三个域名加入智能路由并保持**自动**；GitHub 不需要隧道。私有仓库期间 Release 资产需要登录，自动检查会静默休眠；仓库转公开后生效。`v0.1.0` 没有更新器，升级到 `v0.2.0` 需手动覆盖。

## Agent Skill

`skill/SKILL.md` 是给编码/自动化 Agent 的操作手册，包含控制面端点、诊断配方、安全约束和写操作流程。

运行 `v0.2.0+` 时，引擎启动会把内嵌 Skill 同步到：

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
| `%ProgramData%\SmartVPN\smart-baseline.json` | 域名延时基线（全局共享） |
| `%ProgramData%\SmartVPN\sub-cache.yaml` | 最近一次成功订阅 |
| `%LOCALAPPDATA%\SmartVPN\subscription.url` | 面板保存的订阅地址 |
| `%PROGRAMDATA%\SmartVPN\engine.json` | 控制面 pid / 端口 / token / URL |

控制面只监听 `127.0.0.1`，所有请求需要 `Authorization: Bearer <token>`。完整端点与错误语义见 [docs/policy-api.md](docs/policy-api.md)。

## 安全边界

- 控制面不对外监听；token 发布在 `engine.json`，同机进程可读，这是「本机可信」模型。
- 接管期间只豁免节点实际拨号地址的 /32；确认不了就换节点，绝不把节点流量灌回自己的 TUN。
- 退出时删除路由、适配器和托管 hosts 段；不做 fail-closed。
- 更新包必须通过 Ed25519 签名和 SHA256 校验；签名私钥不在仓库内。
- 自动更新只信任编译进程序的公钥，`SMARTVPN_UPDATE_FEED` 只改地址，不改信任根。

## 已知限制

- 仅 Windows x64（Wintun + Win32 路由/WFP）；macOS 分支在计划中。
- 智能路由只匹配确切主机名，不做通配，也不枚举子域。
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

更多实现记录和逐项验收见 [docs/STATUS.md](docs/STATUS.md)。

## License

[MIT](LICENSE)
