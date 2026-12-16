# 节点重传惩罚、页面顺序选节点、10 分钟定时探测 — 设计

- 基线：`3969a4c`（当前 master）
- 日期：2026-12-16

## 1. 目标（用户原话）

> "没有重新探测的逻辑。设定了多久探测一次，就是多久探测一次。你为什么要重新探测呢？
> 只有一种情况就是发现这个节点出问题了，你原有什么探测逻辑，你应该是有的。当它出问题
> 的时候，你继续去探测它，看看它是否真的断了。如果真的断了，就给它放到不可用池里边去，
> 直接选它下一条。选择下一条的逻辑也非常清楚，你三个组里边，用户已经排好了序，是延时
> 优先也好，还是价格优先，还有就是选择了哪些匹配项。你的选择顺序就是页面上显示的顺序，
> 不管它是什么颜色，只要是下一个，你就选它。你现在这都有 bug，它是选没了，是红色的时候
> 你就不选了，这是错误的。已经排好的顺序，你原来是第一个，现在你的第一个坏了，你马上
> 换到下一个，就这么简单的事……其他的没有任何情况允许你去重新探测，无限制的探测下去，
> 这样会被封号的。"

> "当时发现不通了，你就给它延时，放到一个 4 秒最大数，这样它不就跑最后去了吗？然后
> 下一轮探测它，根据真实的情况自己去变化吧。这样最简单。"

> "那方案就不要变，就是加个 10 分钟的自动探测就完了。取消原来的靠出问题就去探测，
> 而是定时探测。这样怎么探测，它都不可能一直重复探测。"

> "你看你原来不是已经有这个发现的逻辑了吗？就沿用旧的逻辑，60 秒内没有返回任何包，
> 就直接断它。"

规则一句话：

1. **节点侧只保留一种探测：每 10 分钟一次的定时探测**（探所有节点，含 Parked/Penalized），
   没有任何“出问题触发探测”。
2. **发现节点出问题** = 该节点的隧道流被 watchdog 看到重传（`RetransStall`）或 60 秒无回包
   （`NoResponse`）。立刻给该节点加 **4 秒延时惩罚**（排到最后）→ 新连接选页面排序里的下一个。
   不触发探测。`NoResponse` 的 60 秒还**直接断掉**受影响的老连接（不探测、不 park 才断）。
3. 下一轮 10 分钟定时探测用真实测量覆盖惩罚、按真实情况重排（成功清惩罚/清 `parked_at`
   出池；失败清惩罚并写 `parked_at` 进 `Parked` 池，由下一轮 10 分钟 `force=true` 探测再
   决定是否出池）。

## 2. 基线事实（已核对代码）

| 事实 | 位置 |
|---|---|
| 页面节点列表直接渲染后端 `ranking.rows` 数组顺序，无前端排序 | `ui/public/policy.html:1883-1920` |
| `rank()` 按 `state.class()` 分段排序：Alive(0)<Slow(1)<Unverified(2)<Dead(3)<Parked(4)，段内按组设置（Cost/Latency/Config + prefer） | `crates/sv-net/src/select.rs:250-306` |
| `selected = rows.iter().find(|r| r.usable)`，`usable()` 只认 Alive → 排第一的行不是绿色就 `None`（"选没了"） | `select.rs:52-56, 308` |
| `flow_order` 已按排序跳过 Parked 走所有行 | `select.rs:409-423` |
| `NodeState::usable()` 驱动页面红/绿点（`dot ${r.usable?"":"dead"}`）与段内排序条件 | `select.rs:54-56, 288`，`policy.html:1915` |
| 隧道流 watchdog → `ResetIntent::Node`：六种触发（`NoResponse/InFlightStall/RttSustained/RetransStall/RetransDetected/RetransAfterSwitch`）合并成同一 intent，**不带触发类型** | `crates/sv-net/src/watchdog.rs:1736-1762`，`ResetIntent` 定义 `:885-886` |
| 节点流用 `Mode::Node`；`RetransDetected`/`RetransAfterSwitch` 只在 `Mode::SmartDirect` 产生，`Mode::Node` 的重传触发是 `RetransStall`；`NoResponse` 会先检查并覆盖 trigger | `watchdog.rs:247-277, 280-282, 302-313, 2015-2018`，`relay.rs:2751-2755` |
| `run_node_pass` 探 **blamed 之外** 的候选（`node_candidates`），不测 blamed；别的候选通过才 `park(blamed)`；无候选通过只 latch 不关流 | `crates/sv-cli/src/main.rs:4405-4449`，`crates/sv-net/src/probe.rs:3847-3858` |
| `NoResponse` 触发本身不关流（只 `mark_breach` 发 intent）；关流靠 `node_reset_pass` 的 `close_after_gate` | `watchdog.rs:2078-2126`，`main.rs:4352-4398` |
| 重传不写节点健康表（`node_blames_endpoint` 只认 `Done(Ok)` 且 0 字节）；`bump_trouble_for` 只写 `TROUBLE` 计数/`TROUBLE_NODE` 单格 | `decision.rs:538-548`，`health.rs:81-84, 123-135` |
| cooldown 循环：`parked_due` 到期探 204 连通性，通过 `unpark`；失败 `probe_failed()` 重置 `parked_at`；它是唯一的 `health::unpark` 调用点 | `main.rs:5435-5480`，`health.rs:61-65, 274-300`，`main.rs:5474` |
| `apply_probe_round` 结果是 `None` 时 `Health::probe_failed()` → `parked_at = now` | `health.rs:61-65, 235-254` |
| `Health::succeed` 也被真实拨号成功 `note_ok` 使用（`relay.rs:2668`）；它不清 `parked_at` | `health.rs:43-53, 180-194` |
| `probe_targets(names, only, force)` 不论 names 还是全量都过滤 Parked 除非 `force=true` | `select.rs:700-727` |
| 面板探测窗口打开时每 1.3s `POST /api/probe` 无 body = 全量非 Parked；`setInterval` 在 2372 | `policy.html:2351-2366, 2372` |
| trouble watcher 只探 `trouble_node()` 单节点；先 `seen=now` 再查 15s 限频（丢窗口内事件）；`TROUBLE_NODE` 单格覆盖 | `main.rs:5403-5433`，`health.rs:81-84, 123-135` |
| `select.rs:336` 有 `debug_assert!(selected.is_none() || rows.first().usable)`；`next_to_try` 目前在 selected 有值时恒 None；UI 显示依赖 `next_to_try` | `select.rs:309-315, 336`，`policy.html:1860, 1914` |
| 节点侧**不存在**周期性定时探测；只有启动/刷新一次性轮（`main.rs:5495-5563`）、面板窗口、trouble watcher、cooldown、node pass | 见上 |
| `apply_probe_round` 的 `Health::succeed/probe_failed` 与已有 token 校验（`e.endpoint != 0 && e.endpoint != token` 丢弃） | `health.rs:180-206, 235-254` |

## 3. 设计

### 3.1 排序与页面

排序**不变**：`rank()` 现有顺序（颜色分段 + 段内组设置）就是页面显示的顺序，页面与 `flow_order`
共用它。不新增"按延时重排"。

新增一个排序档 `Penalized`：`Alive < Slow < Unverified < Dead < Penalized < Parked`。

- `state_of`/`evidence_state` 优先级：`parked_at.is_some()` → Parked；否则有惩罚字段 →
  Penalized；否则 `probe_ok==false || fails>0` → Dead；否则按 `max_ms` 得 Slow/Alive；无
  ewma → Unverified。`reason_of`/`as_str` 增加 `Penalized`。
- `NodeState::usable()` 与 `RankRow.usable` **保持只表示 Alive**（页面红/绿点语义不变；
  `policy.html:1915`）。段内比较器只在 `Alive` 与 `Penalized` 档用组设置（Cost: multiplier+
  显示延时；Latency: 显示延时+multiplier；Config: config_index）；Slow/Unverified/Dead/Parked
  维持当前 `Equal` + prefer/config_index/name，**现有颜色分段的相对顺序不变**。
- Penalized 档的显示延时取惩罚值 4000（独立字段，不污染真实 `ewma_ms`）。
- 页面 `stateTag` 加 `penalized` → "惩罚"；`/api/nodes` 的 `evidence_state` 同优先级。

### 3.2 选节点（修"选没了"）

- `selected` = 排序行数组中**第一个 `state != Parked` 的行**（rows 为空时 None）。
- `NodeState::usable()` 不变；`flow_order` 继续只跳过 Parked，其余按排序顺序全收（含
  Slow/Unverified/Dead/Penalized）。
- `next_to_try`：`selected` 已覆盖"第一个非 Parked"，`next_to_try` 恒为 None；删除
  `select.rs:336` 的旧 `debug_assert`、更新模块不变量注释（`select.rs:9-13, 51-53`），并调整
  UI `outletStateText`/`probenote` 文案（只区分 selected 有/无，不再依赖 next_to_try）。
- 结果：排第一的坏了 → 惩罚 → 排最后 → 下一个立刻顶上，不论下一个是红、黄还是未测。

### 3.3 发现节点出问题 → 只惩罚，不探测

**触发类型必须带到协调层**：`ResetIntent::Node`（或 `ResetScope::Node`）增加触发原因字段/
`NodeTrigger`（Retrans / NoResponse / Other），由 `watchdog` 在发 intent 时写入，`run_reset_pass`
读它分派。当前 `watchdog.rs:1745-1761` 六种触发合并、不带类型，必须改。

`via == "node"` 的流：

1. **重传类**（`Mode::Node` 实际是 `RetransStall`；`RetransDetected`/`RetransAfterSwitch` 仅
   `SmartDirect`）：只写 4 秒延时惩罚（§3.4），新连接按 §3.2 走下一个；**不发任何探测**
   （不探 blamed、不探候选、不发 round）。老连接不额外断，按下面 NoResponse 规则走。
2. **`NoResponse`（60 秒内没有返回任何包）**：写 4 秒惩罚 + **直接关闭**受影响的老连接
   （不发探测、不 park、不依赖 `close_after_gate`）；客户端重连按新顺序。
3. **`InFlightStall` / `RttSustained`**：不写惩罚、不发探测、不关流、不换节点；处理完释放
   latch 为 `Normal`（同第 5 条，避免 90 秒 sweep 误杀）。
4. **删除**所有节点失败路径上的 `run_node_pass`/`node_candidates`/`node_probe`/`park(blamed)`
   （含 `run_reset_pass` 的 Node 分支与 `run_no_response_pass` 的 Node 分支，`main.rs:4563-4571,
   4723-4726`）。
5. **流 latch 与 90 秒 sweep**：Node intent 让等待流停在 `ProbePending`；删掉 node pass 后没
   人调 `note_scope_outcome`，`sweep_latched`（`watchdog.rs:1607-1665, 780-797`）会在
   `PROBE_PENDING_MAX_MS`(90s) 后把它 cancel。因此 `run_reset_pass` 的 Node 分支处理完
   （写惩罚/关流）必须调用 `watchdog::note_scope_outcome(scope, FlowLatch::Normal, now)` 释放
   等待流；同时 watchdog 对 `via=="node"` 的 Retrans/Other 每个 breach episode **只发一次
   Node intent**（同一 breach 持续期间不每 tick 重发，触发清掉后复位），避免 Normal 释放后
   每 tick 重写惩罚/重发 intent。`InFlightStall`/`RttSustained` 同样释放 latch（Normal），
   不关流、不惩罚。

### 3.4 惩罚（4 秒人工延时）

- 给该节点写一个**人工延时惩罚值 4 秒（最大）**，排最后。**不设过期**：4 秒是延时数值，不是
  有效期；一直保持到下一次真实探测/测量结果覆盖它。
- 写独立字段（不写 `fails`/`probe_ok`/`ewma`、不改 `parked_at`）；写入走
  `apply_penalty(node, endpoint_fp, 4000)`，沿用 token 校验（`endpoint != 0 && != token` 丢弃，
  防旧端点写同名新节点）。
- `reset()` 清惩罚；endpoint 轮换丢惩罚；唯一 rename 迁移规则与现有证据一致（携带）。
- **只有探测结果应用路径**（`apply_probe_round` 的结果分支）清惩罚：
  - 成功 → 清惩罚、更新真实 `ewma_ms`、清 `parked_at`（出池）；
  - 失败 → 清惩罚、写 `probe_ok=false`/`fails`、并写 `parked_at`（确认断了 → 进不可用池
    `Parked`，新连接跳过它；由 10 分钟定时轮的 `force=true` 继续探测，成功出池）。
- `Health::succeed` / `note_ok`（真实流量成功）**不清惩罚、不清 `parked_at`**（只更新
  ewma/oks/fails；避免新连接成功在定时轮前把惩罚洗掉）。

### 3.5 节点侧唯一探测：每 10 分钟定时轮

- **新增**引擎定时任务：每 10 分钟（`NODE_PROBE_INTERVAL_S = 600`）对**所有节点**做一次
  真实探测（复用 `probe_pass`/`measure_inner`：`cp.cloudflare.com` 204，失败换
  `www.gstatic.com` 重试一次）。调用必须 **`force=true` 并显式传入全部节点名**（含
  Parked/Penalized），否则 `probe_targets` 会跳过 Parked（`select.rs:700-714`）。成功清
  `parked_at` 出池。
- 探测结果：`apply_probe_round` 的探测结果路径——成功清惩罚+清 `parked_at`、更新 ewma；
  失败清惩罚+写 `probe_ok=false`/`fails`+写 `parked_at`（进池；不靠 cooldown，靠下一轮
  10 分钟 `force=true` 再探）。
- **删除所有"出问题触发探测"的路径**：
  - trouble watcher（15s 单点探）整个删掉，连同 `bump_trouble_for` 调用点
    （`relay.rs:2805/2855`、`relay_mac.rs:3942/4111`）与 `note_flow_latency` 触探链；
  - cooldown 循环（5s 扫、204 探活、`unpark`）整个删掉；
  - `run_node_pass` 的候选验证探针路径（§3.3）。
  - 智能路由的被动触发/失败重探属于监测域名（第一项），**不在本次节点改动内**，保留不动。
- **保留的显式触发**：启动/刷新后的一次全量轮（`probe_all_req`，`main.rs:5529,5555`）、
  面板「节点探测」窗口（用户手动开时每 1.3s 一次，关即停）、`POST /api/probe` 手动调用。
  它们正常轮 `force=false`、跳过 Parked；唯一例外是 `POST /api/probe` 显式传 `names`（现有
  `sv-control/src/lib.rs:2019,2040` 为 `explicit=true` → `force=true`）：用户明确点名探的
  节点（含 Parked）会测，成功可清 `parked_at` 出池，这是用户显式动作。它们是用户/生命周期
  显式动作，不是失败触发；节点**自动**周期探测只有 10 分钟定时轮。
- `health::unpark` 不再被 cooldown 循环调用；10 分钟轮成功清 `parked_at`，因此生产路径不再
  存在其它 `unpark` 调用。

## 4. 验收

1. `select.rs` 单测：
   - 排序第一行是 Slow / Dead / Unverified 时 `selected` 仍取它（非 None）；空组/全 Parked 时为 None；
   - 惩罚节点排在所有正常节点之后、Parked 之前；结构性断言字段无过期时间、只有探测结果路径
     清惩罚（不靠等待墙钟）；
   - `flow_order` 顺序 = `rows` 顺序，且包含 Penalized；
   - `RankRow.usable` 仍只对 Alive 为真；Slow/Unverified/Dead 相对顺序不变；Alive/Penalized
     档内按组设置。
2. `health.rs`/`select.rs` 单测：
   - 写惩罚后节点为 `Penalized`；`apply_penalty` 校验 endpoint token（旧 token 丢弃）；
   - 探测成功：清惩罚、清 `parked_at`、按真实 ewma 定位；探测失败：清惩罚、写失败证据、
     **写 `parked_at`**（Parked、不在 selected/flow_order 里）；
   - `note_ok`/`Health::succeed` 不清惩罚、不清 `parked_at`。
3. `main.rs`/`watchdog.rs` 单测：
   - `ResetIntent::Node` 带触发类型；`Mode::Node` 的 `RetransStall` → 只写惩罚、不调用任何
     probe；`NoResponse` → 写惩罚 + 直接关流；`InFlightStall`/`RttSustained` → 不惩罚不探；
   - 每个 `via=="node"` breach episode 只发一次 Node intent；`run_reset_pass` 处理完
     （含 `InFlightStall`/`RttSustained`）调 `note_scope_outcome(Normal)`，等待流在 90 秒
     `PROBE_PENDING_MAX_MS` 后**不被 sweep 关流**；
   - 定时轮每 600s 触发、`force=true`、包含 Parked/Penalized 节点。
4. 存在性断言（限定节点侧）：trouble watcher、cooldown 204 循环、`bump_trouble_for` 节点调用点
   已删除；节点侧无失败路径调用 `probe_filtered`/`probe_pass`/`node_probe`/`node_candidates`/
   `run_node_pass`（豁免监测域名 `request_failure` 智能探测）。
5. 需同步更新旧行为的现有测试：
   - `select.rs:888,900,966,1032,1252,1297`（旧 selected/next_to_try/parked 断言；`900`
     `above_threshold_is_not_selectable` 改为 Slow 排第一仍 selected、`next_to_try` 恒 None）；
   - `health.rs:442,453,548`（`548 slow_flows_never_park` 调用被删的 `note_flow_latency` 触探链）；
   - `main.rs:9597 a_node_flow_with_no_group_latches_itself_instead_of_resting`（调用被删的
     `run_node_pass`，改写）；
   - `watchdog.rs` 里所有 `ResetIntent::Node(scope, identity)` 构造/模式匹配随 `NodeTrigger`
     同步改签名。
6. UI：改 `ui/public/policy.html` 后执行（AGENTS.md 规定）：
   `cd ui && node build.mjs`，再 `node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html`，
   打开实际页面确认 `penalized` 标签/文案显示。
7. 全量 `cargo test -p sv-net --lib -- --test-threads=1`、`cargo test -p sv-net --tests`、
   `cargo test -p sv-cli --bin smartvpn`、`cargo test --workspace` 绿。
