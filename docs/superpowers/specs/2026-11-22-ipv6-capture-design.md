# IPv6 全量接管 设计

日期：2026-11-22
状态：待评审
前置：`docs/superpowers/specs/2026-11-20-smartvpn-design.md`
后续：`docs/superpowers/specs/2026-11-22-smart-routing-design.md`（在其上实现）

## 1. 为什么现在要做

现在只接管 IPv4，IPv6 走原路直连。后果有两个：

1. **看不见**：应用的 v6 连接根本不进 TUN，轨迹里没有，规则也匹配不到。
2. **控制不了**：某一族（本机常见是 v6）链路差时，应用按解析结果优先选 v6，于是"开着 VPN 还是不通"。

只要 v6 不接管，"智能路由"就无法知道应用实际选了哪一族，也没法把它导入隧道。所以本设计是智能路由的前置。

## 2. 目标

- IPv6 的 TCP 流量与 IPv4 一样进入 netstack，参与同一条规则流水线，可直连、可走节点、可拦截。
- 退出、失败、崩溃后，v6 路由与地址归零，系统 v6 恢复原状（与 v4 同等的清理保证）。
- 不改动 netstack 库：`netstack_smoltcp` 已启用 `proto-ipv6`，`TcpListener::create_interface` 会挂上 `::/0` 与默认 v6 路由并 `set_any_ip(true)`（`netstack-smoltcp-0.2.5/src/tcp.rs:414-430`），接受的流直接给出 `SocketAddr::V6`。

## 3. 非目标

- **UDP/QUIC**：仍不转发（与 v4 同）。应用会回落到 TCP。
- **v6 的 DNS 解析**：不改系统解析器，不做 AAAA 过滤（接管之后不再需要）。
- **v6 直连的接口 pin**：可选优化，首版不做（直连 v6 走系统默认路由即可）。

## 4. 设计

### 4.1 适配器地址

现有：`203.0.113.1/24`（`adapter.set_network_addresses_tuple(V4...)`）。
新增：`fd00:53::1/64` 加上同一适配器。`wintun-0.5.1` 的该函数本来就按地址族调用 `netsh interface ipv6 set address`（`adapter.rs:253-278`），因此直接再调一次即可，无需新依赖。

- 用 `fc00::/7` 私有段，避免与真实网段冲突。
- 关闭该适配器的 DAD（`netsh interface ipv6 set interface <idx> dadtransmits=0`），否则地址会在"暂定"状态停几秒。

### 4.2 路由

与 v4 的两条半默认路由对称：

| 目的 | 掩码 | 网关 | 接口 |
|---|---|---|---|
| `::` | `/1` | `::` | TUN |
| `8000::` | `/1` | `::` | TUN |

- `::1/128` 保持走回环，绝不动。
- 只加这两条**更长前缀**，不动系统默认 v6 路由；退出时按 `(dest, prefix, ifidx)` 精确删除，避免误删别的 VPN 留下的同前缀路由。
- 全部登记进现有的 `full_routes`，与 v4 共用清理逻辑。

### 4.3 流量路径

- Wintun 帧不区分地址族，照旧喂给 netstack；netstack 已能解析 v6，无需改协议栈。
- 连接的 `SocketAddr::V6` 进到现有每流任务；trace 与连接表用 `[addr]:port` 展示。
- 出口与 v4 完全一致：按域名 `CONNECT` 到节点（节点是 v4，trojan 承载任意字节）；直连时按目标地址直连。
- 规则：
  - `IP-CIDR` 增加 v6 支持（`ipnet` 已能解析 v6 前缀）。
  - `GEOIP: CN` 只有 v4 表；v6 一律视为"非 CN"，因此默认落到 `ANY` 的隧道规则。
  - `PROCESS` / `DOMAIN-*` / `DST-PORT` 与地址族无关，直接生效。

### 4.4 MTU 与探测

- netstack 的 MTU 设为 **1280**（v6 最小），避免因 ICMPv6 "packet too big" 被丢弃导致 PMTUD 卡死。
- 接管 canary 增加一条 v6 检查：直连一个已知 v6 目标（可配置，默认 `2001:4860:4860::8888:443` 或本地 v6 网关）。失败时**只回滚 v6 路由**，v4 接管保持——不能因为 v6 不可用就放弃已经工作的 v4。

### 4.5 清理与失败模式

与 v4 共用同一条收尾路径（见 `main.rs` 的 shutdown）：

```
request_stop → 有界 join(10s) → 超时强制 repair() → handle.shutdown() → process::exit(0)
```

- `repair()` 增加：删除 SmartVPN 适配器上的 `::/1`、`8000::/1`，删除适配器本身，清除暂定地址。
- 引擎启动时先 `repair()`，处理上次强杀留下的 v6 路由。
- **验收硬门槛**：任何一次运行结束后，`Get-NetRoute -AddressFamily IPv6` 中 `::/1` 与 `8000::/1` 的数量必须为 **0**；强杀后运行 `smartvpn repair` 同样为 0。上一次全局 v6 黑洞事故就是残留造成的，这一条不可妥协。

## 5. 验收标准

1. 访问一个 v6 优先的站点，轨迹里出现 `[2606:...]:443` 的行，进程名正确，去向按规则（例如 `ANY -> tunnel 0`）。
2. 同一站点在 v6 直连链路很差时，走隧道仍能打开（这是本次改造的核心收益）。
3. 退出后：进程 0、v4 两条路由 0、v6 两条路由 0、SmartVPN 适配器 0，`curl -6` 恢复原有行为（本机 v6 本来慢的话仍慢，但不能被我们劫持）。
4. 强杀（`taskkill /F`）后执行 `smartvpn repair`，上述计数同样归零。

## 6. 风险

| 风险 | 缓解 |
|---|---|
| v6 路由残留导致整机 v6 黑洞 | 验收门槛 + 启动 repair + 有界 join 后强制 repair |
| DAD 暂定导致前几秒 v6 不通 | `dadtransmits=0` |
| 大包被丢（PMTUD 无效） | MTU 1280 |
| 规则里的 `GEOIP: CN` 对 v6 误判 | 明确：v6 视为非 CN，走 `ANY` |
| 应用使用临时地址/链路本地地址 | netstack `set_any_ip(true)` 接受任意目标，无需匹配本地地址 |
| 与其它 VPN 的 v6 路由冲突 | 精确按 `(dest, prefix, ifidx)` 删除，只动自己接口上的 |
| v6 接管失败影响 v4 | canary 失败只回滚 v6 路由 |

## 7. 实施顺序

1. 适配器 v6 地址 + DAD 关闭 + 两条路由 + 登记到 `full_routes`。
2. 清理路径与 `repair` 的 v6 分支（先做，保证可回滚）。
3. netstack 帧接入验证（一条 v6 请求能出现在轨迹里）。
4. 规则：`IP-CIDR` v6、GEOIP 的 v6 语义、trace 展示。
5. canary v6 与"只回滚 v6"的分支。
6. 端到端验收（§5 四条）。

## 8. 对智能路由的影响

- 隧道态**不再需要**用 hosts 钉 IPv4：两族都已被接管，隧道承载任意族的客户端连接。
- hosts 仍然保留一个用途：**直连态**下强制走某一族（`force_v4` / `force_v6`），因为直连时那一族慢就是真的慢。
- 智能路由 spec 中「隧道态写 hosts A 记录」的条目要删除；其余不变。
