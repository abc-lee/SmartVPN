# 智能探测重设计（最小方案）

状态：**已被取代（2026-11-28）** —— 自适应基线与 TCP 接受门已删除，一次探测跑完选定
方法并按完整请求时间排序；当前契约见 `.superpowers/sdd/smartvpn-audit/selection-reset-design-v9.md`
与 `docs/STATUS.md` 第四十二节。本文件只作历史保留。日期：2026-11-25。

## 1. 问题

现在的探测是历史叠加出来的两步法：

1. `resolve::rank` 先对所有候选做 TCP connect，按 TCP 耗时排序；
2. `family_attempt` 再取第一个 TCP 可连地址做 TLS/HTTP，失败后逐个回退。

结果就是用户看到 `TCP 108ms` 却 `TLS 失败`，面板又写“未选中”，人和 Agent 都会误以为“有可用地址但引擎不用”。HTTP 的 4 秒预算还会被多个串行候选叠加。

## 2. 目标

把探测收敛成一条链：

```
DNS 候选 → 并发执行选定的 TLS/HTTP → 第一个方法成功立即按基线阈值判定 → 状态机
```

不再有独立的 TCP 探测/排名步骤，也不等全部候选返回。

非目标：

- 不改 `sv-smart` 状态机、manual 锁、60 秒隧道重探。
- 不改 pin/hosts/持久化语义。
- 不引入稳定性评分、跨轮缓存、状态枚举。
- 不做旧 `tcp` 配置兼容（项目未正式发布）。

## 3. 不变量

- 探测方法只有 `tls` / `http`；TCP 只是方法内部的建连阶段，不能单独判“可用”。
- DNS 返回的地址全部进入本轮（同一族去重），**不做 4/16 个数量截断**。一个域名的 A/AAAA 应答通常只有几个；全部并发发起，第一个方法成功即判定并取消其余。
- 同一族的候选**并发**执行方法，不先做 TCP 排名，不串行回退。
- **第一个方法成功立即判定**：一次探测同时采 `tcp_ms`（TCP 建连）和 `method_ms`（TLS/HTTP 完整方法）。用 **`tcp_ms`** 与 `accept_ms = max(150ms, 该域名直连基线 × 1.5)` 比较；`method_ms` 只判方法成功/超时，不参与基线比较。基线缺失时 800ms → 1200ms。`tcp_ms` 不超过 `accept_ms` 就选中并取消其余；超过就失败并取消其余，后续成功不再采纳。
- 只有“方法成功且不超过基线阈值”的地址能成为 `chosen`，也只有它能写 pin/hosts。
- 手动 `POST /api/smart/test` 只读，不写状态/pin/hosts/LAST_PROBES。
- 自动挡一次探测失败 → `tunnel`；成功 → `free`/对应强制族；自动隧道 60 秒重探；manual 不动。
- 每轮方法预算固定 4 秒（`SMARTVPN_DIAL_MS` 可覆盖，最小 500ms），不是 `4s × 候选数`；外层给 250ms 收尾宽限，让超时任务能带回已测到的 `tcp_ms`。

## 4. 流程

```
probe_family(domain, method, family):
  resolve A/AAAA（沿用现有解析器、缓存、错误分类）
  candidates = unique(addrs)
  if candidates.empty:
      NoAddress/NXDOMAIN -> Absent
      其他解析错误     -> Inconclusive
  start all method_once(addr, method, 4s) concurrently
  accept_ms = max(150ms, baseline_ms * 1.5)
  for each completion:
      method failure -> record method_ok=false, ok=false; continue waiting
      method success -> drain every result already ready in this batch,
                        take the minimum tcp_ms among those successes
          tcp_ms <= accept_ms -> chosen = addr; selected=true; abort remaining; success
          tcp_ms >  accept_ms -> record method_ok=true, ok=false,
                              reason="方法成功但 TCP 超过基线阈值"; abort remaining; failure
  no success before 4s deadline:
      candidates already started are tested=true, method_ok=false, ok=false,
      reason="方法超时"; abort remaining; failure (Slow)
  sample:
      chosen exists            -> Fast (基线阈值内)
      no chosen, any attempt   -> Slow
      no chosen, none tested   -> Inconclusive
```

“择优”现在定义为“第一个通过基线阈值的方法成功者”，不是“等全部后取最小耗时”。这是用户明确要求：先成功先判，超过阈值就算失败，不等后面的候选。

`method_once` 就是现有的 `probe_method`：TCP connect + TLS 握手或 HTTP 请求/响应头，含 5xx 判失败。不新增状态机。

“第一个成功”指**方法成功**，不是第一个 TCP 建连。方法失败继续等；第一个方法成功立即判定并取消其余任务。最坏情况仍有 4 秒总上限，但正常会在第一个可用候选返回时结束。

## 5. 数据形状

`POST /api/smart/test` 的 family 结果只保留最小字段：

```json
{
  "family": "v4",
  "sample": "fast",
  "chosen": "203.0.113.9",
  "method_ms": 108,
  "reason": null,
  "candidates": [
    {"addr":"203.0.113.9","source":"223.5.5.5","tested":true,"method_ok":true,"ok":true,"tcp_ms":80,"method_ms":108,"reason":null,"selected":true},
    {"addr":"203.0.113.10","source":"8.8.8.8","tested":false,"method_ok":false,"ok":false,"tcp_ms":null,"method_ms":null,"reason":"第一个成功已判定，取消","selected":false},
  ]
}
```

约束：

- `chosen != null` 当且仅当有一个 `selected && ok` 的候选。
- `method_ok` 表示 TLS/HTTP 本身是否成功；`ok` 表示它是否被接受（`tcp_ms` 通过基线阈值）。方法成功但 TCP 太慢是 `method_ok=true, ok=false`。
- `tcp_ms` 是 TCP 建连耗时，和直连基线同指标；`method_ms` 是完整 TLS/HTTP 方法耗时，只用于报告/超时，不参与基线比较。
- 第一个成功判定后取消的候选标 `tested=false`，不参与结果；4 秒 deadline 时已经启动但未完成的候选标 `tested=true, method_ok=false, ok=false, reason="方法超时"`，让全挂落成 `Slow`，不是 Inconclusive。
- 不新增 `status`/`phase` 枚举；`ok + reason` 足够。

## 6. UI

候选行：

```
<source> → <addr> → <tls|http> → <通过·选中|通过·超阈值|失败|未测/取消> → <method_ms|—>
```

映射：

- `method_ok=true, ok=true` → `通过·选中`
- `method_ok=true, ok=false` → `通过·超阈值，未选中`
- `method_ok=false, tested=true` → `失败` + reason
- `tested=false` → `未测/取消`

族头：

```
v4：通过，203.0.113.9，108ms
v6：方法通过但超过基线阈值（200ms > 193ms），未选中
```

禁止再写“TCP 可连 · 未测方法”“选中 · TLS 失败”。

## 7. 状态机（不变）

| 本轮 | 自动状态 |
|---|---|
| Fast + Fast/Absent/Inconclusive | Free |
| Fast + Slow | ForceV4 / ForceV6 |
| Slow/Slow、Slow/Absent、Absent/Slow、Absent/Absent | Tunnel |
| 自动 Tunnel 任一成功 | Free / Force |
| 自动 Tunnel 仍失败 | 保持 Tunnel，60 秒后重探 |
| Inconclusive | 不投票，保持原状态 |
| Manual | 不迁移；手动 Tunnel 不探测 |

## 8. 删除项

- 智能探测路径不再调用 `resolve::rank`。`rank`/TCP `probe` 暂时保留给只读 `packet_test`（它今天仍用它）；若同 PR 重写 packet-test，再一并删除，不能让诊断端点退化。
- `Candidate.connect_ms/ok` 的 TCP 语义，改为方法结果。
- `ProbeFamily::dial_failed/method_failed` 的双阶段判定。
- `FamilyOutcome.dialed`、`MethodAttempt` 的“试过但未选中”语义。
- 面板 `TCP 可连 · 未测方法` / `TCP 失败` 文案。
- 旧 `method:"tcp"` 配置（不迁移）。

保留：`resolve` 的 DNS/缓存/错误分类、`probe_method` 的 TLS/HTTP 实现、前置条件、pin/持久化、状态机、手动测试只读。

`resolve::rank` 与 `resolve::Candidate` 暂时保留给只读 `packet_test`（它仍按 TCP 选一个候选去读首包，不代表智能探测可用性）。智能探测改用 probe-local 结果类型；不得把 `Candidate.connect_ms/ok` 的 TCP 语义挪给智能探测。

pin：over-threshold 失败不产生 `chosen`，不刷新 pin；保持上一轮 pin，只有状态迁移到 Tunnel 时按既有语义清空。手动状态失败同样保留。

## 9. 测试

- 纯单测：4 个候选并发，第一个方法成功但 TCP 80ms / 方法 355ms（阈值 193ms）→ 选中，证明阈值只看 `tcp_ms`，不是 355ms。
- 纯单测：第一个方法成功但 TCP 200ms（阈值 193ms）→ 本轮失败并取消其余，后续 TCP 50ms 成功不采纳；方法总耗时即使 355ms 也不影响这个判定。
- 纯单测：全失败 → `Slow` + 候选 `ok=false`；无地址 → `Absent`；解析超时 → `Inconclusive`。
- 纯单测：候选超过 4 个时全部启动；第一个成功会取消其余；全失败场景下所有候选都完成，不存在“永远只测前 4 个”。
- 单测：状态机表、manual 不迁移、60s 重探不变。
- 假 HTTP/TLS 服务：5xx 失败、204 成功、EOF 完整头成功、半截头失败。
- 手动测试只读：文件字节、routing snapshot、LAST_PROBES 不变。
- 真机：接管开启，多 A/AAAA 域名；hosts 地址等于 `chosen`；没有 TCP-only 成功。

## 10. 风险

- 第一个成功即判定会错过“稍晚但更快”的候选；这是用户明确选择的低延迟语义。
- 候选全部并发，最坏仍受 4 秒总 deadline 限制。
- 一次失败即切隧道会 flapping；保留 Inconclusive 否决权和 60 秒 gap，不额外加迟滞。
- 不设候选数量上限；DNS 应答本身的规模有限，候选全部并发测。若未来出现异常大的应答，再单独评估流控，不用“固定前 N 个”解决。
- TLS 通过不代表 HTTP 内容可用；需要更强判据时由行配置 `http`，不在探测层偷偷加请求。
- TLS/HTTP 耗时不可与直连 `dial_ms` 比较，也不喂直连基线。

## 11. 实施切分

1. `crates/sv-net/src/probe.rs`：并发方法探测 + 择优；删旧 fallback；单测。
2. `crates/sv-net/src/resolve.rs`：从智能探测路径移除 rank/TCP 预检；rank 暂时保留给 `packet_test`，或同 PR 重写 packet-test 后删除。保留 DNS。
3. `ui/public/policy.html` + `ui-dist`：新候选文案。
4. 文档/Skill/STATUS 同步；不改状态机。
