# 第一项：智能路由监测域名的重传规则 — 调查与设计方案

- 基线：`b879608`（docs: publish v0.4.14 release notes）
- 日期：2026-12-16

## 1. 目标

智能路由监测的域名里，任何一条直连流只要出现重传（`bytes_retrans` 比上一次采样大）→ 判有问题 → 探测新路径 →
探到新路径切换后等 20 秒 → 重读比基线（探测前那一轮的重传数）大则立即中断，没大则不动它。没有第一个 20 秒。
没有截流/节流/时间门。隔离逻辑同步修正（15 分钟 FIFO）。节点 10 分钟探测是另一件事，不在本设计内。

## 2. 基线要点（b879608）

- `Watchdog`（watchdog.rs）：B `NoResponse` 60s、C `InFlightStall` 60s、`RetransStall`（重传≥1024 字节且 60s
  无上游应用数据）、`RttSustained` 30s。`TcpSample.bytes_retrans`（Windows `TCP_INFO_v0.BytesRetrans`，
  macOS `tcpi_txretransmitbytes`）是 socket 累计字节数，不会因恢复清零。
- 拷贝循环 `copy_with_watchdog` 1s tick；`FlowControl` / `register_flow` / `ResetIntent` / `reset_coordinator`
  （main.rs 串行消费，`run_reset_pass` 分派）。
- `probe.rs`：`begin_round`/`join_round`/`publish_round_outcome`/`await_round_outcome`/`round_commit`；
  `drain_prompts` 绕过 TriggerGate（用户配置 prompt 立即）；`request_prompt` 由 `smart::carry_hysteresis`
  （用户改配置）和 `hosts_sync` 调用；`evaluate` 在提交点调用 `pool_after_commit` → `pool_superseded`。
- `smart.rs::observe` 连续失败触发 `request_now`（被动通道 TriggerGate 60s 翻倍）；`decision::note_direct_dial_failure`
  与 `main.rs::reprobe_scope` 调 `request_prompt`。
- 隔离：`BAD_PINS: HashMap<profile|domain, Vec<(IpAddr, at_ms)>>`，`QUARANTINE_TTL_MS = 10 min`；
  `mark_address_bad` 每次刷新 `at_ms`；`select_round_candidates(resolved, bad)`：排除 bad，若全 bad 则 fallback
  （全放回）重测；`update_live_status` 中任一非隔离 pin 成功时 `clear_bad_pin(profile, domain)` 整表清；
  `chosen_pin` 命中隔离地址时保留旧 pin 并 warn。
- 隧道：`Domain::retry_interval_s()` 行在 Tunnel 时用 `TUNNEL_RETRY_S=60`；`due_domains` 定时轮按它；
  直连成功 `classify` 回 Free/ForceV4/ForceV6 优先回直连。这些不变。
- 节点探测：10 分钟定时；trouble watcher（失败→每 15s 单点探）+ cooldown 循环（5s 扫，park 到期再探）。
  这是另一件事（不允许失败触发节点重探/全量重探），不在本设计内。

## 3. 最终设计（规则一句话）

### 3.1 规则（用户原话）

“智能路由监测的某一条（连接）重传数比上一次大了，你就启动了路径探测。路径探测完有新的路径之后，等 20 秒。
然后重读这条连接的重传数值是否比探测前那一轮大了？如果大了就立即中断它，如果没大就不动它。”

### 3.2 展开（只有这几步）

1. **触发**：监测域名的直连流，每 1 秒采样 `bytes_retrans`，比上一次可读采样大（Δ>0）→ 判有问题，启动路径探测。
   整条流持续监控；不按包/按次发送建监控。`Mode::Node`、`Mode::IpDirect`、无配置行流不适用（保持原判据）。
2. **探测**：给这个域名请求探测新路径（见 §5，无时间门）。
3. **探测前地址检查**：流的 IP 不是当前选中地址且不在隧道里（`via=="direct"`）→ 立即断掉这条流，不探测；
   是当前选中地址才探测；已在隧道里的流（`via=="node"`/`Mode::Node`）不受此检查。
4. **探到新路径**：切换后记下探测前那一轮的重传数（基线），等 20 秒。
5. **20 秒后判定**：重读这条连接的重传数：比基线大 → 立即中断它；没比基线大 → 不动它，继续跑。
6. **没探到新路径**：不切换、不关流，继续跑，本回合不再重复探测；不被 300 秒 sweep 误杀。
7. **旧判据**：智能直连流不再用旧四条（InFlightStall / RetransStall / RttSustained 不触发）；保留
   `NoResponse` 60 秒无上游应用数据作为 **TCP_INFO 读不到时**的兜底（可读时不触发）；节点流、IpDirect、
   无配置行流保持原判据不变。
8. **隧道**：行状态变成 `Tunnel` 后本规则停止探测；原有「进隧道后固定每 60 秒复测直连、有可用直连优先回直连」
   不变；不修改 `request_now` 被动通道。

### 3.3 实现时不能丢的约束

- 重传计数是 socket 累计值，不会清零：触发看“比上次大”；20 秒后看“比基线大”。
- 每个可读样本结束都要更新 `prev_retrans = Some(bytes_retrans)`（包括首次样本 `bytes_retrans > 0` 触发的那一次）；
  之后持平（`== prev`）必须返回不触发（即使计数仍 > 0）；`after_switch` 窗口内持平样本不得退回 `RetransDetected`。
  样本不可读不判、保留 prev。
- 不套用旧 `established(sample)` 门槛；观察窗口 `bytes_retrans > baseline` → 立即 `RetransAfterSwitch`；
  20 秒无新增长清除。窗口内 `bytes_retrans > baseline` 立即断、20 秒到期仍 `<= baseline` 清除。
- 切换后的观察对象是仍在该域名旧直连路由上的受影响直连流（`via=="direct"`）；被观察的流不因旧 reaper/静默
  回收提前关闭（`post_switch_until` 持久态，pool/reaper/sweep 都跳过 armed 流）；没经过切换（定时/用户配置
  轮次）的提交不触发这条规则（`RoundOrigin::Normal` 不 arm）。
- arm 在提交点：`evaluate` receipt+CAS 后在提交临界区复核活行 `selection_rev==receipt.rev` 且 route==published；
  通过 + `Retrans` → 跳过 `pool_superseded` + `arm_after_switch`；`Normal` → 原 pool 不 arm；复核失败 → 两者都不做
  （后面 `StaleGeneration`，不被 arm）。预算超时后才提交的轮次也 arm。
- 触发后一次失败只发一次探测请求；探测中的再次触发合并；不形成探测风暴。
- 基础 `Trigger::RetransDetected`/`RetransAfterSwitch`（label `"retrans-loss"`），`ResetIntent::SmartRetrans`；
  `FlowControl` 持久 `post_switch_until` + 一次性 handoff，`arm_after_switch`、`cancel_if_off_selected_route`、
  `cancel_unhealthy_scope` 跳过 armed 流；`mode()` 访问器；非 Windows/macOS `no_registry` 桩。

## 4. 隔离（quarantine）行为修正（2026-12-16 用户补充）

用户原话：“当你检测到当前地址已经有丢包的时候，你再次探测的时候应该不探测这个地址，选择其他任意的地址
都可以，但绝对不能是这个地址。而且这个地址要放阻止使用的区域一段时间…… 先放 15 分钟吧。这是先进先出
的机制。当所有地址都放进隔离区以后，下次的备选地址就是从最早放进去的那个往外提呗。而且这种情况下，除非
用户没有选择隧道，一般的情况下应该就已经选到隧道去了。”

规则：
1. **隔离期 15 分钟**（`QUARANTINE_TTL_MS = 15 * 60 * 1000`；基线 10 分钟 → 改长，比默认 10 分钟探测间隔长）。
2. **隔离地址绝不进入探测候选**：`select_round_candidates` 不再“全部解析地址都隔离时 fallback 重测整个隔离集合”。
3. **全部解析地址都在隔离区时，按先进先出逐出**：从**最早放进隔离区**的地址往外提（FIFO，min `at_ms`），
   只放出最早的那一个作为重新测试候选（其他仍隔离）；测成功清它的隔离，测失败刷新时间戳回队尾。不是全放。
   - 该行勾选了隧道：全部隔离时优先走隧道（返回 `Sample::Failed` 不拨隔离地址 → `direct_failure_vote` →
     `tunnel_probe` → `classify`）；没勾隧道：按 FIFO 逐出最早隔离地址试一个。
4. **隔离地址不能成为 pin / 发布 hosts**：`update_live_status` 中 `chosen_pin` 命中隔离地址时不保留旧 pin、不写
   pin/hosts（按无可用地址处理）；隔离动作本身（`mark_address_bad`/`mark_pin_bad` 所有入口）立即清掉该行
   命中隔离的 pin（CAS 清 `pin`、`selection_rev += 1`、持久化、hosts sync）；`hosts_sync::plan`/`persisted_pin`
   也拒绝 `bad_pin_ips`（即便有同 rev `LastProbe.selected`）。
5. **不再整表清隔离**：`update_live_status` 中任一非隔离 pin 成功时不再 `clear_bad_pin(profile, domain)` 整表清
   （104 成功不能提前结束 172 的隔离）；改为按各自 TTL 到期 / FIFO 逐出的那个 IP 成功时移除该 IP
   （per-IP `clear_bad_address(profile, domain, ip)`）。
6. **行级 FIFO / tunnel 要解析先行**：`evaluate` 在并发 `probe_family(V4)`/`probe_family(V6)` 之前先把所选族地址
   解析出来，整行决定：任一已选族有健康地址 → 只拨健康，绝不重测隔离地址；全行隔离 + 勾隧道 → 两族返回
   `Sample::Failed`（不拨）；全行隔离 + 无隧道 → 只拨全局最早（min at_ms）一个，另一族 `Failed`。`ProbeSpec`
   加 `tunnel`；选择器接收 `(IpAddr, at_ms)` 带时间戳隔离表（不是 `Vec<IpAddr>`），返回单个 FIFO 候选索引。
7. **FIFO 重测失败刷新时间戳 / 成功只清该 IP**：`probe_family` 对 FIFO 候选真实失败（`Sample::Failed`）时
   `mark_address_bad_at`/refresh 该地址（now_ms，回队尾）；成功只 `clear_bad_address` 该 IP。
   `retain_round_successes` 只保留指定 FIFO 候选的成功，过滤其他隔离地址的意外成功。
8. **本回合隔离撤 pin vs 真正 stale-IP 的区分**：流触发重传的 peer 就是本回合被隔离地址；隔离把 pin 清成 None
   后，补探/地址检查不能把它当 stale-IP 取消（(a) pin 被本回合隔离清零/peer 命中本回合隔离 episode → 仍可探测，
   按 FIFO/tunnel 排除隔离地址；(b) 真正陈旧：pin 换成了另一个非隔离地址、或行 Tunnel/缺失/disabled → 取消）。
   触发时记下选中地址与 selection_rev 或把 peer 记入本回合隔离 episode。
9. 测试：隔离 15 分钟内地址不被选；全隔离只放最早一个（FIFO）；FIFO 顺序（早进先出，失败回队尾）；chosen_pin
   命中隔离不保留旧 pin；隔离撤 pin 真 commit 且 hosts_sync 不发隔离地址；A,B 隔离 C 成功 → A,B 仍隔离；
   V4 隔离/V6 健康 → 不重测 V4；全 V4+V6 隔离 → 全行一个候选（或 tunnel 时 Failed→tunnel）；隔离到期后
   重新进入候选。旧测试改写：`quarantined_addresses_stay_filtered_while_a_healthy_candidate_exists`、
   `a_fallback_round_keeps_its_quarantined_success...`、`a_quarantined_winner_keeps_the_previous_pin`、
   `a_quarantine_with_no_alternative_keeps_pin_and_hosts`、`a_quarantined_only_candidate_is_retested...` 等。

## 5. 最终规则（2026-12-16 用户：只按我说的做，不加任何额外逻辑）

用户原话：“现在你做的事情，不允许有任何一点逻辑是你额外加的，听懂了没有？”

删掉我自己加的全部逻辑（时间门、节流、`pending_retrans`、`GateRefused` 终止、合并轮次、已有结果检查、
`retrans_joined`、风暴守卫等）。只剩：

1. **触发即探测**：监测域名的直连流，`bytes_retrans` 比上一次采样大 → 立即去探测新路径。不设任何时间门/冷却。
2. **探测前地址检查**：流的 IP 不是当前选中地址且不在隧道 → 立即断掉这条流；是当前选中地址 → 探测。
3. **探到新路径** → 切换 → 等 20 秒 → 重读：比探测前那一轮大 → 立即中断；没大 → 不动它。
4. **没探到新路径** → 不动流。
5. **已在隧道里** → 这套停止；隧道自己的 60 秒复测直连不变。
6. **隔离**（§4）：15 分钟、隔离地址不探测、全隔离按 FIFO 从最早放进去的往外提、隔离地址不发布。

## 7. HTTP/URL 探测必须读完全量响应（2026-12-16 用户指出）

用户原话：“我非常怀疑的是，你根本就没有按照用户输入的 HTTP 的地址去进行真实的测试。…… 如果
你按照用户给的地址去拿全量的、满的数据包，它不可能快。因为用户输入的是让你读这个模型服务商的
所有模型列表。”

现状：`probe.rs::exchange`（~5320-5365）读到响应头 + 第一个 body 字节就 `return Ok(())`
（注释 “The probe stops at the first body byte”）——对 `https://amr-link.open-design.ai/v1/models`
这种返回模型列表的 URL，172 只要头 + 1 字节就算成功且快，没体现它传全量时的慢/丢包。

规则：
- 对 `Method::Http`（URL/模板）的探测，**必须读完整个响应体**才判成功并停表（`method_ms` = 读完
  完整响应体的时间）：Content-Length 读完、chunked 读到终止块、或连接关闭到 EOF；5xx 仍失败。
  读不完/超过 4 秒预算 → 该地址失败（不选）。
- `Method::Tls` 探针不变（没有 HTTP 响应体）。
- 测试：一个返回多 KB/大 body 但中途慢的候选，全量读完超过预算 → 失败；完整读完且时间在预算内 → 成功，
  method_ms 按全量时间；Content-Length 与 chunked 两种都要读完整。
- **framing**：`url_request`（probe.rs:875）带 `Connection: close`（读到 EOF 即完整）；但模板 GET 走
  `http_request`→`normalize_request`（probe.rs:886-915）不加 `Connection: close`——对 keep-alive 服务器
  光靠 EOF 会卡到 4 秒预算被误判失败。必须按 `Content-Length` 读完 / chunked 终止块 / EOF 三种判完成，
  或给模板请求也补 `Connection: close`。

## 8. 20 秒后判没问题 → 要从隔离区提出来（2026-12-16 用户补充）

用户原话：“如果你前边就把这个地址隔离了，那么当你 20 秒钟之后发现它没有新增重传，你也没有强制终止这个
连接的时候，你还得把它从隔离里面提出来……20 秒后，你最终的判决是它没有问题，那你就不能在隔离里边。”

规则：`run_retrans_pass` 在探测前先把地址隔离（`mark_address_bad(peer.ip())`）。切换后的 20 秒观察窗口
到期、判决「没有问题」（`bytes_retrans` 没有超过基线，窗口正常清除、流保留）→ **把该地址从隔离区移除**
（per-IP `clear_bad_address(profile, domain, ip)`），它重新参与候选。
- 只有窗口内又出现重传（`> baseline`）→ 立即中断该流 → 地址留在隔离区（15 分钟 FIFO / TTL）。
- 同理：如果 20 秒窗口因流正常结束/不再需要而清除且没有判失败，该地址也应移出隔离。
- 需要记录本回合隔离的地址（哪条流、哪个 peer/ip）以便窗口判没问题时精准清那一个 IP（不是整表清）。
