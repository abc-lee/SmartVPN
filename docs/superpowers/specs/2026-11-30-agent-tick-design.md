# Agent Tick API 设计

日期：2026-11-30
状态：设计稿，待评审
范围：临时、内存态、按域名生效的 Agent 专用转发覆盖

## 1. 目标

Agent 在任务期间临时改变某个域名的出口，任务完成后由 TTL 自动撤销，不需要用户记住关闭，也不写入长期配置。

两个真实场景：

1. `git push` 被直连路径阻断：Agent 给 `github.com` 开 120 秒阶段三，推送完成后自动失效。
2. 定时脚本需要临时取外网数据：脚本先开 Tick，执行任务，退出；Tick 到期自动消失。

非目标：

- 不做用户界面。
- 不做持久化。
- 不做新的信任边界：现有 bearer token 已等同本机管理员能力；Tick 只降低操作摩擦，不声称能防住同用户本地进程。`ip` 模式跳过 block 是明确的产品语义，不是安全隔离。
- 不改变 policy、smart 配置或 nodegroups 文件。
- 不支持通配符、别名自动扩展、应用维度。

## 2. 核心语义

Tick 表是决策层之前的临时覆盖层，优先级高于 smart、两个 gate 和阶段三。

| 模式 | 请求参数 | 行为 |
|---|---|---|
| `ip` | `domain`、`ip`、`ttl_s` | 跳过 smart/gates/阶段三，直接直连该 IP |
| `tunnel` | `domain`、`ttl_s` | 跳过 smart/gates，强制只进入阶段三 |

阶段三继续按当前 active policy 的 `[decide]` 决定 direct / tunnel N / block。`tunnel` 不保证一定走 VPN；Agent 应先读取 `/api/policy` 的阶段三。

## 3. 匹配规则

- 域名在 ingest 时 `trim` 并转小写；Tick 表、决策匹配和 hosts 记录统一使用这个规范形式，避免同一域名出现两种拼写。
- Tick 按精确域名匹配；不做子域、通配符或 aliases 扩展。
- 域名来自决策前的 TLS SNI/HTTP Host，或 relays 已学习到的 IP→域名映射；两者都算“已知域名”。
- 没有任何已知域名的纯 IP/原始 TCP 流无法命中 Tick，仍由 smart/gates/阶段三决定。
- 不做按目标 IP 反查 Tick 的 fallback：同一 IP 可能承载多个域名，反查会误伤。
- `ip` 模式的 hosts 记录仍然会让应用解析到 Tick IP，但不能保证无域名流的引擎路由也被覆盖。

## 4. 数据模型与生命周期

```text
Tick {
  domain: String,
  mode: Ip | Tunnel,
  ip: Option<IpAddr>,      // Ip mode only
  expires_at: Instant,     // monotonic deadline
  created_at: Instant,
}
```

- 按 domain 唯一；同一域名再次 POST 覆盖旧 Tick。
- TTL：`1..=180` 秒，缺省 `60` 秒。超过 180 返回 400。
- 纯内存；不写磁盘。引擎重启后清空。
- 崩溃后 IP Tick 的 hosts pin 可能保留到下一次引擎启动；启动时 hosts 由单写者重建，旧 Tick 记录被移除。这是“纯内存”的已知边界，不承诺崩溃后的 TTL 清理。
- 后台清理任务每秒检查一次；决策时也做懒检查，避免清理任务延迟。
- 到期或 DELETE 必须立即触发一次 `hosts_sync` 重建，不能等下一次探测或周期同步；否则已过期的 Tick pin/黑洞可能继续留在 hosts。
- 到期或 DELETE 后只影响新连接；已经建立的连接保持原路径。
- 重启后 hosts 由现有单写者按 smart 状态重建，旧 Tick 记录不会保留。

## 5. API

所有端点使用现有 bearer token，仅监听 loopback。

### POST `/api/tick`

```json
{"domain":"github.com","mode":"tunnel","ttl_s":120}
```

```json
{"domain":"example.com","mode":"ip","ip":"203.0.113.9","ttl_s":60}
```

状态码：

- `201 Created`：新 Tick
- `200 OK`：覆盖已有 Tick（`replaced:true`）
- `400 Bad Request`：域名、mode、IP、TTL 校验失败；`ip` 模式缺 IP 或给了 `ip` 给 tunnel
- `401 Unauthorized`：缺少/错误 bearer token
- `409 Conflict`：`ip` 模式的 hosts 写入失败；Tick 不注册
- `500 Internal Server Error`：其他内部错误

响应：

```json
{
  "domain": "example.com",
  "mode": "ip",
  "ip": "203.0.113.9",
  "ttl_s": 60,
  "expires_at_ms": 1796041234567,
  "replaced": false
}
```

校验：

- `domain` 必须是合法裸主机名，不接受 URL、端口、通配符。
- `ip` 模式必须提供单个公网单播 IPv4/IPv6；拒绝 loopback、link-local、RFC1918/ULA、unspecified、multicast、broadcast、IPv4-mapped IPv6，以及带端口/协议/多地址的输入。
- 校验放在 Tick 安装入口和 hosts 写入计划两侧；不能只校验 API，避免后续调用绕过。
- `tunnel` 模式不接受 `ip`，或忽略并报告错误。
- `ttl_s` 必须为 1–180 的整数，缺省 60。
- `ip` 模式必须在 hosts 写入成功后才返回成功；写入失败返回 `409 Conflict`，且不注册 Tick。
- `tunnel` 模式只注册内存 Tick，不写 hosts。

### GET `/api/tick`

返回 `200 OK` 和当前 Tick 列表：

```json
{"ticks":[{"domain":"github.com","mode":"tunnel","ip":null,"expires_in_s":83,"expires_at_ms":1796041234567}]}
```

### DELETE `/api/tick?domain=github.com`

`200 OK` 删除并触发 hosts 重建；`404 Not Found` 未知域名；`401 Unauthorized`。

可选：`DELETE /api/tick` 清空全部。首版可以不做，避免误清其他 Agent 的 Tick。

## 6. 决策路径

两个平台的数据路径在学到域名后、smart 命中之前插入同一个共享检查：

```text
learn domain
  -> tick::lookup(domain)
       ip      -> Action::Direct, 目标为 Tick ip
       tunnel  -> 只求值阶段三
       none    -> 现有 smart -> gates -> stage3
```

实现约束：

- `ip` 模式必须绕过 `resolve_action` 的 smart/gate 逻辑，直接生成 Direct；不能只写 hosts 后继续走原决策。
- `tunnel` 模式必须复用阶段三求值，不重跑 gate 1/2，也不走 smart hit。
- 两条平台路径共用 tick 查询与模式到 Action 的映射，避免 Windows/macOS 语义漂移。
- 两条 relay 的 `wants_domains` 必须把 `tick::active()` 算进去；已有 learned-name 快路径接受 Tick 域名。
- 命中 Tick 的 trace 增加一行 `Agent Tick: <domain> -> direct <ip>` 或 `Agent Tick: <domain> -> 阶段三`，便于 Agent 自查。
- `Trace` 增加独立的 `tick: Option<TickRoute>`；`Runtime::record` 必须据此跳过 gate/decide 计数，不把 Tick 计入 `unmatched`，也不伪造成 smart hit。

## 7. hosts 单写者

`ip` 模式产生的 hosts 记录属于托管段，必须经过 `hosts_sync` 单一写者，不能直接改 hosts 文件。

规则：

- macOS：IPv4 Tick 写 A pin + `:: <domain>` AAAA 黑洞；IPv6 Tick 写 AAAA pin + `0.0.0.0 <domain>` A 黑洞。
- Windows：沿用现有整名 hosts 覆盖，只写实际 pin，不新增对端黑洞记录；不能把 macOS 的黑洞行为强加到 Windows。
- Tick 生效期间，该域名的 smart pin 不写入；smart 探测可以继续，但结果不能覆盖 Tick。
- Tick 到期/删除时立即触发 hosts 重建，恢复该域名最新的 smart pin；没有 smart pin 则移除。不能等下一轮探测。
- 用户自定义 hosts 行不碰；继续使用现有原子写入、冲突检测和失败重试。
- `hosts.written_pins` 仍只列真实 pin；macOS 的 `hosts.blackholes` 继续单独报告。

## 8. 错误与并发

- hosts 写入失败：`POST ip` 返回 500，Tick 不生效；Agent 可以重试。
- 清理时 hosts 重建失败：Tick 已从表删除，hosts 重试沿用现有机制；记录错误，不阻塞决策。
- 两个 Agent 同时操作同一域名：后写覆盖先写；返回 `replaced:true`。
- POST 与 DELETE 竞态：以 Tick 表的锁内最终状态为准。
- TTL 到期与决策并发：决策拿到的 Tick 必须在锁内检查未过期；过期即视为不存在。
- 不支持跨重启恢复；不引入磁盘文件。

## 9. 测试

必须覆盖：

- TTL 1、60、180 秒；0、181、负数、非整数返回 400。
- `ip` 模式命中后跳过 smart/gates/阶段三，直接 Direct。
- `tunnel` 模式跳过 smart/gates，只跑阶段三；阶段三 direct/tunnel/block 都按策略结果执行。
- 域名大小写归一化；精确匹配；无 SNI/Host 的流不命中。
- IPv4 Tick 写 A + `::`；IPv6 Tick 写 AAAA + `0.0.0.0`。
- Tick 到期/删除后立即重建 hosts 并恢复 smart pin；smart 写入不能覆盖 Tick。
- Tick 流量有独立 runtime 计数，不进入 `unmatched`/stage 计数，也不增加 smart hit 计数。
- 同域名覆盖、`replaced` 标记。
- hosts 写入失败时 POST 失败且 Tick 不注册。
- 引擎重启后 Tick 清空、托管段重建。
- Windows 与 macOS 两条决策路径行为一致。
- API 鉴权、GET 列表、DELETE 404/成功。
- 已建立连接不受 TTL 影响。

## 10. Skill 文档

`skill/SKILL.md` 增加 Agent Tick 小节。**Skill 的描述/摘要（Agent 在技能列表里能看到的部分）必须包含“开启临时访问权限”或同义句，不能只在正文写**，否则 Agent 不会知道这个能力存在。

- 描述/摘要：一句话说明可以开启临时访问权限，最长 180 秒自动失效。
- 什么时候用：临时推送、定时取数、一次性外网任务。
- 两种模式与参数。
- `tunnel` 只进入阶段三，不保证 VPN；先读 `/api/policy`。
- TTL 最长 180 秒，自动失效，不需要清理。
- 没有 SNI/Host 的流不会命中。
- `ip` 模式会改全局 hosts，影响所有使用该域名的应用。
- 示例：POST 后执行任务，不调用 DELETE，等待自动过期。

## 11. 已知边界

- hosts 是全局的，`ip` 模式会影响所有解析该域名的应用。
- Tick 不持久化；引擎重启即清空。
- 域名学习依赖 SNI/Host；纯 IP 流不覆盖。
- `tunnel` 模式的最终结果由阶段三决定，可能是 direct 或 block。
- 第一版不做用户界面、不做跨重启恢复、不做按 IP 反查。
- 现有控制 token 已是管理员等价能力；Tick 不引入独立 Agent 凭据。若需要防同用户本地进程，必须另做 ACL/peer credential，不在本版本范围。

## 12. 验收标准

- Agent 调用一次 POST 后，目标任务按指定模式转发。
- 最长 180 秒后自动恢复，无需用户或 Agent 清理。
- 不修改 policy/smart/nodegroups 文件。
- 两条平台路径决策一致。
- hosts 始终由单一写者维护，到期后恢复 smart pin。
- Skill 能让 Agent 在不看源码的情况下正确使用，且技能描述本身就能让 Agent 发现“临时访问权限”能力。
