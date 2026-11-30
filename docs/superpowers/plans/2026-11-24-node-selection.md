# 节点排序与「当前节点」判定重写（2026-11-24）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把节点排序与「当前节点」收敛为**引擎内唯一一个纯函数**：排序输出一个确定序列，当前节点 = 该序列中第一个「已验证可用」的节点；面板只渲染，不再自行排序、不再猜当前节点。

**Architecture:** 新增 `sv-net::select` 作为唯一判定者（纯函数 `rank()` + 带 revision 的进程内快照）。`groups.rs` 只保留配置加载/迁移，`health.rs` 只保留证据表与版本号，`relay.rs` 按快照顺序拨号，`/api/selection` 把快照原样发布给面板。删除 `ACTIVE_NODE`、`groups::candidates()`、面板 `rowsFor()` / `liveNode()`。

**Tech Stack:** Rust workspace（sv-net / sv-cli / sv-control）+ 静态 `ui/public/policy.html`（`ui-dist` 为构建产物）。

**Spec:** 本文即规格（用户 2026-11-23 口述绑定，见 §0）。

---

## 0. 用户原话（验收基准）

1. 「重新获取订阅后，一开始它就把印度放在了第一」
2. 「但是它全部节点重新探测完之后，原来的选择的节点是台湾，它并没有跳，它仍然是用的台湾。但是你别忘了台湾现在已经不在第一位了。」
3. 「然后我关闭浏览器重新进，这个时候发现它又选择了印度，但是印度是不通的，但是它在第一，它没有刷到后边去。」
4. 「又过了几十秒之后，它把印度刷到后边去，但是仍然选择的是印度，它没有切节点」
5. 「按照我原来的逻辑去做，它不会出现这个问题。现在就是你写的程序乱套了，里面逻辑根本就不对。你把这块逻辑全删掉，让 Agent 重新给你写一个逻辑判定方案，重新改。」

用户随后对 Main 补充的绑定规格（与上面五条同等效力，冲突时以此为准）：

> 「如果我选择的是什么样的排序，那就是排序第一位的（可用的）作为现在当前命中的节点。
> - 延时优先：按延时排序，第一个做节点。
> - 计费优先：同档计费里延时最低的命中；排序永远是第一的命中。计费优先 = 计费 + 延时做排序，命中的永远是计费最低档里延时最小的那一个。
> - 不通的全扔后边去，不选。
> 就这么简单。」

由此推出的硬约束：

1. 只有一个排序函数，输出一个确定序列；「当前节点」= 该序列中第一个可用节点，不是「最后一次拨号成功」的记忆。
2. 延时优先：key = 延时升序。计费优先：key =（计费档升序，延时升序）。
3. 不可用（探测失败 / parked / 连续失败）一律沉底且不得被选。
4. 未探测/未知延时的节点：不得在存在「已验证可用」节点时被选为当前；在排序中排在已验证可用之后。
5. 排序或可用性一变化，当前节点立即随序列变化；面板只渲染引擎给出的序列+当前节点，不得自己在 JS 里再排一遍。
6. 必须明确写出「刷新后到首轮探测完成」这段时间的状态与显示（例如「探测中」），不能随便抓一个节点当当前。

---

## 1. 根因：现在有四个互不派生的判定源

| # | 判定源 | 位置 | 现状 | 处置 |
|---|---|---|---|---|
| 1 | 引擎排序 | `crates/sv-net/src/groups.rs:83-200` `candidates()` | cost/latency/成员序 + health 过滤 + `max_ms` + `start_name` 豁免，一套函数里叠了五种规则 | **重写**为 `select::rank()` 一个纯函数 |
| 2 | 引擎「当前」 | `crates/sv-net/src/lib.rs:248-286` `ACTIVE_NODE`，写入点 `relay.rs:1638` | 只在拨号成功时写的全局记忆 | **删除**，当前 = 排序第一个可用 |
| 3 | 面板排序 | `ui/public/policy.html:1657-1673` `rowsFor()` | 自建 `PROBE` + `multiplier` 排序，和引擎规则不同 | **删除**，只渲染 `/api/selection` |
| 4 | 面板「生效」 | `ui/public/policy.html:1677-1684` `liveNode()` | 信任 `ACTIVE_NODE`，否则配置起始节点，否则面板自算第一个可用 | **删除**，只读 `groups[].selected` |

面板的 `effName()`（`policy.html:1634`）是第 2/4 个判定源的粘合剂，也一并删除。

### 1.1 为什么刷新后一个不通的 0x 节点会先在第一（用户现象 1）

机械链路：

1. `groups::candidates()` 的 cost 排序是 `cost_multiplier` 升序，同档才看 EWMA；**没有测量时 EWMA 视为 `f64::MAX`，所以 0x 档永远排第一**（`groups.rs:186-198`）。
2. 开工前/刷新后的 health 过滤只把 `parked_at.is_some() || probe_ok == Some(false) || fails >= 3` 当作 failing（`groups.rs:128-133`）。一个本轮还没探测的 0x 节点三项都不满足，于是被当成「可用」，留在第一位。
3. 首轮全量探测不是刷新后立刻跑：要等节点列表连续 8 秒不变、且 TUN 已接管（`crates/sv-cli/src/main.rs:1896-1947`，`stable_since` + `since.elapsed() < 8s`）。这个窗口足够面板把印度画在第一。
4. 面板 `rowsFor()` 用同样的逻辑：`multiplier` 升序，`latOf()` 对未探测节点返回 `Infinity`（`policy.html:1654-1673`）。0x 的印度在第一。
5. 更糟的是冷却重入：10 分钟冷却到期后，`connectivity_ok()` 只做裸 TCP connect（`main.rs:585-613`），成功就 `note_probe(name, true)` + `unpark`（`main.rs:1867-1878`）。代码自己在 `measure()` 里写明裸 TCP 会被中间盒秒回、不能证明隧道可用（`main.rs:615-621`），但冷却路径又用了它。于是印度可以被重新标成 `probe_ok=true`（没有 EWMA），再次以 0x 档回到第一。

### 1.2 为什么探测完顺序变了、当前节点不跟着跳（用户现象 2）

机械链路：

1. `groups::candidates()` 每条流都会重新算（`relay.rs:1587`），所以顺序会变。
2. 但「当前」是 `ACTIVE_NODE`，只在 `sv_out::open_tunnel` 成功后写（`relay.rs:1638`）。它不认识顺序，也不认识「排序第一」。顺序说印度第一时，新流先去拨印度；印度失败后同一条流回退到台湾，台湾成功又把 `ACTIVE_NODE` 写成台湾（`relay.rs:1590-1640`，`take(6)` + `set_active_node`）。于是列表第一是印度、高亮是台湾，两个事实同时存在，谁也不等于「当前」。
3. `start_name` 又给台湾加了隐式豁免：`active_name`/`active` 指向的节点即使 EWMA 超过 `max_ms`，也会被 `Some(n.name.as_str()) == start_name || !slower_than(n)` 保留（`groups.rs:141-165`）。在组内顺序模式还会 `rotate_left` 把它转到第一（`groups.rs:167-176`）；在 cost/latency 模式又完全不参与排序。**同一个字段在三种模式下有三种语义**，这就是「台湾没跳」的机制之一。
4. 面板 `liveNode()` 第一分支无条件返回 `ACTIVE_NODE`（`policy.html:1677-1679`），所以即使 `rowsFor()` 的顺序已经变了，高亮仍是台湾。它没有「当前必须等于序列第一个可用」这条规则。

### 1.3 为什么关浏览器重进会变成印度（用户现象 3）

机械链路：

1. 面板的 `PROBE` 是纯内存对象（`policy.html:570`），关页即清空；重进后所有节点都显示「未测」，`isDeadNode()` 全为 false（`policy.html:1654`），`rowsFor()` 于是把 0x 的印度排第一。
2. `liveNode()` 的兜底链是：`ACTIVE_NODE`（若组被策略引用且名字在 members 里）→ `effName()`（`active_name`，否则 `members[active]`）→ `rowsFor().find(usable)`（`policy.html:1677-1684`）。重进后 `ACTIVE_NODE` 可能为空（印度刚被 park 时 `clear_active_node_if` 清过），`active` 索引又常常还是 0，`effName` 直接给出印度；即使 `ACTIVE_NODE` 是印度（早先成功过一次），第一分支也无条件信任它。两条路都能把印度画成「生效」。
3. 引擎此时的实际选择是 `candidates()` 里已过滤掉 parked 的台湾。面板和引擎各自读 `/api/state`、`/api/nodes`、`/api/nodegroups` 的三个不同快照（并且 `Dashboard` trait 明确说它们彼此不原子，`sv-control/src/lib.rs:31-36`），所以「面板的印度」和「引擎的台湾」可以同时成立。
4. `state_json()` 在 `self.src.try_lock()` 失败（正在拉订阅）时走另一个分支，**缺少 `nodes` / `nodes_rev` / `active_node` / `parked`**（`main.rs:833-868`）。面板靠 `nodes_rev` 决定是否重拉 `/api/nodes` 和 `/api/nodegroups`；刷新恰好持锁时，面板会继续用旧快照。

### 1.4 为什么印度沉底后仍然「当前」（用户现象 4）

机械链路：

1. 面板 `rowsFor()` 确实会把 `PROBE[name].ok === false` 的节点排到最后（`policy.html:1654-1673`），但这只改列表顺序。
2. `liveNode()` 的第一分支只检查「组被引用 + 名字在 members 里」，**不检查 `nodeUsable`、不检查是否 dead/parked、也不要求它是 `rowsFor()[0]`**（`policy.html:1677-1679`）。所以列表把印度沉底，高亮仍然可以是印度。
3. `syncOutlet()` 每 2 秒只改行的 class 和文本（`policy.html:1831-1850`），不会重新选当前节点；它信任的 `ACTIVE_NODE` 也没有被这次探测结果更新。
4. 引擎侧 `ACTIVE_NODE` 只在 park / `probe_ok=false` / `fails>=3` 时被清（`health.rs:106-126`、`161-190` 调 `clear_active_node_if`）。单次拨号失败 `fails=1` 不清除，所以「刚失败过一次」的节点仍可作为全局当前；面板的 `PROBE` 死标更是完全不影响引擎。

### 1.5 其他放大问题的实现

- **`recover_from_trouble()` 只写日志**（`main.rs:558-583`）：它确认 suspect、按 `candidates()` 找候选、`tracing::info!("trouble: switched to {switched}")`，但没有写任何当前节点状态。日志说切了，状态没切。
- **`measure()` 每轮整体覆盖 probe 缓存**（`main.rs:675-679`）：一次只测某个组的过滤轮会把其他节点的缓存整段替换掉；`nodes_json()` 再从该缓存取 `latency_ms`（`main.rs:1036-1044`），面板看到的延时/未知状态与 health 表不一致。
- **`nodes_json()` 的 `alive` 默认 true**（`main.rs:1048-1060`）：没有 health 的节点被面板当成可用；这正是重进后印度可用的数据来源。
- **`candidates()` 在成员全失效时返回任意 fallback**（`groups.rs:107`、`116`）：注释说不许扩大组，代码却把 CLI 的默认节点塞进结果。这个节点可能根本不在组里。
- **`note_ok()` 会把 `probe_ok` 置 true 并清零 `fails`**（`health.rs:89-103`）：一次成功拨号可以掩盖刚发生的失败；旧的 `rank()` 又只看 `fails>=3`，所以失败的节点还能留在第一。
- **探测结果没有订阅代次校验**：`measure()` 开始时抓一份节点列表，结束时直接写 health（`main.rs:615-680`）。若中途发生刷新，旧端点（甚至旧密码）的测量结果会记到新订阅的同名节点上。

---

## 2. 判定模型（唯一一份）

### 2.0 只有一个排序函数

新增 `crates/sv-net/src/select.rs`。唯一判定入口：

```rust
pub type HealthView = std::collections::HashMap<String, health::Health>;

pub fn rank(group: &groups::Cfg, nodes: &[Node], health: &HealthView) -> Ranking;

pub struct Ranking {
    pub group_id: String,
    pub mode: Mode,                 // Cost | Latency | Config
    pub basis: Basis,               // NoEvidence | Partial | Measured
    pub selected: Option<String>,   // 第一个 Verified 可用节点；没有就是 None
    pub next_to_try: Option<String>,// selected 为 None 时，新流第一个会试的节点
    pub rows: Vec<RankRow>,         // 确定全序，面板原样渲染
}

pub struct RankRow {
    pub name: String,
    pub state: NodeState,           // Unverified | Alive | Slow | Dead | Parked
    pub usable: bool,               // 仅 state == Alive（已验证且 ≤ max_ms）；面板直接用
    pub latency_ms: Option<f64>,
    pub multiplier: u32,
    pub config_index: usize,
    pub reason: Option<String>,
}
```

`rank()` 是纯函数：不读全局表、不排序面板数据、不做 I/O。`nodes` 是当前订阅全集（和旧 `candidates` 的输入一致），`rank` 内部按 `members`/`only` 解析候选：`members=[]` = 全部节点，`only` 对显式 members 和展开列表都过滤；`config_index` 是解析后列表里的下标。全局快照层只负责把 `nodes + health + groups` 拍成一个一致输入再调用它。

### 2.1 节点状态的唯一定义

`health::Health` 保留现有证据字段，并新增 `endpoint: u64`（订阅端点指纹）。状态按以下顺序判定，先命中先返回：

| 状态 | 判定 | 是否可用 | 排序类 |
|---|---|---|---|
| `Parked` | `parked_at.is_some()` | 否，冷却中 | 4 |
| `Dead` | `probe_ok == Some(false)` 或 `fails > 0` | 否 | 3 |
| `Slow` | `Verified` 且 `ewma_ms > max_ms` | **否**（与不通同待遇：排最后、不选中） | 1 |
| `Alive` | `Verified` 且 `ewma_ms <= max_ms` | 是 | 0 |
| `Unverified` | 以上都不成立（没有实测延时） | 否（未知） | 2 |

`Verified` = **`ewma_ms.is_some()`** 且 `fails == 0`、`probe_ok != Some(false)`、未 parked。只有「`probe_ok=true` 但没有实测延时」不算可用，仍然是 `Unverified`；这样「未知延时」不可能靠一个成功标志混进当前节点。

关键点：

- **`fails > 0` 立即是 `Dead`**。不等 3 次。原因：用户报的就是「刚失败/不通的节点还被选」。连续 3 次仍然负责 park（`fails >= 3` 设 `parked_at`），但选择层在第一次失败后就不再选它。一次成功的真实隧道拨号或探测成功会清零 `fails`；若它已被 park，还要等冷却轮真实探测成功并显式 `unpark` 才回到 `Alive`。
- `probe_ok == false` 直接 park（现有行为），所以通常表现为 `Parked`；状态表仍保留 `Dead` 给「被动失败 1–2 次、还没到 park」和「probe 失败与 park 之间的读取」。
- `Parked` 和 `Dead` 都**不参与当前节点**，只看排序类 3/4。
- `Unverified` 不是「可用」。它与 `Slow`/`Dead`/`Parked` 一起排在所有 `Alive` 之后，只作为 `next_to_try` 让新流去建立证据，**永远不能成为 `selected`**。
- **常规探测（全量/按组）跳过 `Parked` 节点**；只有 `parked_due(cooldown)` 的冷却轮才测它们，或调用方显式点名（`names` 里有它）。否则一次「全量探测」就会绕过 10 分钟冷却，把刚 park 的节点直接放回第一。`note_ok` 只更新 `ewma/probe_ok/fails`，**不碰 `parked_at`**；冷却轮真实探测成功后才由冷却循环显式 `unpark`。这样即使有人显式点名探测一个 parked 节点，它也不会自己跳回可用。

### 2.2 排序 key（按模式，只有这一份）

排序分两段，用户选的排序 key **只作用于可用节点**：

1. `usable = true` 的节点（**只有 `Alive`：已验证且 `ewma_ms <= max_ms`**）排在前面，之间只按所选模式的 key。
2. 其余全部排在后面，不应用 cost/latency key，只按 `prefer → config_index → name`；段内顺序固定为 `Slow`（可达但超过阈值）→ `Unverified` → `Dead` → `Parked`。

「超过阈值」与「不通」同一个待遇：都离开可用段、都排在最后、都不会成为当前节点。

| 模式 | 可用段内 key |
|---|---|
| `cost`（计费优先） | `(multiplier 升序, latency 升序)` |
| `latency`（延时优先） | `(latency 升序, multiplier 升序)` |
| 配置序（无 order） | `(config_index 升序)` |

最后的确定性 tie-break：`prefer`（仅当上述 key 完全相等）→ `config_index` → `name` 字节序。`latency` 为 `Option<f64>`，未知按 `u64::MAX` 处理；比较用毫秒取整后的 `u64`，避免 `NaN`/浮点比较导致顺序不确定。

因此「计费优先 = 计费最低档里延时最小的那个」只在**可用段**内成立：0x/600ms（慢）与不通同待遇，排在 1x/80ms（Alive）之后且不被选中；`latency` 模式同理。

**未探测/不可用段的特殊规则（对应硬约束 4）**：`Unverified` / `Dead` / `Parked` 不应用 cost/latency key，只按 `prefer → config_index → name`。因为「未知延时」不能拿 0 参与计算，否则 0x 的未探测节点会靠低价插到已验证节点前面，正是印度现象。

`max_ms` 解析：`0 → 500`，否则 `max(50)`；没有任何节点豁免它。`ewma_ms > max_ms` 的节点进入非可用段（与不通同待遇），不是「可选但慢」。

**慢不等于坏**：`note_flow_latency` 只记录 slow streak / 触发一次探测，**不再因为慢而 `park`**。否则全部节点都 600ms 时，三次慢流会把唯一可用的节点也关进冷却，`selected` 变成 null。可用段只有 `Alive`；`Slow` 与不通一起排到最后，不被选中。

### 2.3 「当前节点」的定义

```text
selected = rows 中第一个 state == Alive 的节点
         = 没有则 None（即使只有 Slow 节点也是 None）
```

- 它不是 `ACTIVE_NODE`，不是最后一次拨号成功，不是配置起始节点，不是面板 `rowsFor()[0]` 的猜测。
- `rows[0]` 在 `selected != None` 时**必须**就是 `selected`（因为排序类 0/1 在所有其他类之前）。`Snapshot::build` 用 `debug_assert!` 锁死这个不变量，测试里也断言；`selected` 不是单独存一份，而是从排好序的 rows 里取第一个 usable，结构上不可能与 rows 不一致。
- 当 `selected == None` 时，`next_to_try` = `rows` 中第一个非 `Parked` 节点（通常是 `Unverified`，全 dead 时是 `Dead`）。`next_to_try` 只用于让新流建立证据，API/面板必须把它标成「将先试」，**不得显示为「生效/当前」、不得高亮**。如果只剩 `Parked`，`next_to_try = None`，新流直接报「无可用节点」，不拨冷却中的节点。
- 全部节点都 `Dead`/`Parked` 时 `selected=None`；列表第一行可能仍是 `Dead`（因为没有别的类了），但面板顶部必须显示「无可用节点」，且**不得把第一行画成当前**。
- 对 `Dead` 的最后一次拨号只是恢复尝试，不是「选择」。它成功后会先变成 `Alive`，再按 key 参与当前节点竞争；失败则继续留在底部。`Parked` 连恢复尝试都不做。

### 2.4 切换规则（什么时候必须动、什么绝对不能显示）

1. 任一输入变化（节点安装、health 变化、nodegroups 变化、探测轮应用）→ 重建快照 → 重新 `rank()`。
2. 如果 `selected` 变了，`selection_rev` +1，面板下一次轮询必须重画。变化和证据在同一个快照里，不存在「顺序已变、当前没变」的中间态。
3. 当前节点死亡/被 park/失败/变慢超阈值 → 下一个 `Alive` 在同一 revision 内成为当前；没有就把 `selected` 置 `None`，**绝不保留旧名字**。
4. 探测失败/park 的节点永远不能出现在 `selected`；即使它是唯一节点，`selected` 也是 `None`。
5. 冷却到期只让节点重新进入排序，不强制把它设回当前。常规全量/按组探测不测 parked；`parked_due` 的冷却轮对它做一次真实隧道探测，成功 → `note_ok` + 显式 `unpark` → `Alive`，按 key 排；排第一才成为当前，排不到第一就不切。不存在「10 分钟到了就切回印度」的记忆。
6. 已在传输的 TCP 流不迁移（迁移会断流）。「当前」= 新连接第一个尝试的节点；面板文案写「生效（新连接）」，避免用户误以为旧连接也瞬间换路。
7. 如果当前节点在一条流里拨号失败，同一条流按序列继续尝试下一个；失败证据写入 health，下一次快照的 `selected` 立即后移。当前流可以用旧节点完成，但「当前」已经不再指向它。
8. relay 每条流最多尝试 `MAX_FLOW_NODE_ATTEMPTS = 6` 个候选（现有 `take(6)` 写成常量）。因为 `selected` 永远是序列第一个 usable，6 只限制「首选失败后的兜底次数」，不会隐藏当前节点；`Parked` 不计入、也不会被拨。
9. 排序/可用性没变时 `selection_rev` 不变，面板不重画（避免每 2 秒闪）。

### 2.5 刷新后到首轮探测完成之间发生什么

安装订阅（`set_live_nodes`）时按端点指纹逐节点处理，不做「全表清空」：

| 节点情况 | 证据处理 | 排序表现 |
|---|---|---|
| 名字和端点指纹都没变 | 保留 `ewma/probe_ok/fails/parked_at` | 继续按旧证据参与排序；当前节点不因刷新而跳 |
| 同名但 server/port/sni/password/skip_verify 变了 | 清空该节点全部证据，`Unverified` | 排在所有已验证可用之后 |
| 新节点 | `Unverified` | 同上 |
| 改名但端点指纹相同（唯一匹配） | **沿用旧 `Health`**，证据与 `parked_at` 原样搬到新名字 | 当前节点不因改名而变；这是 `nodes_rev` 注释里「改名不改数量」的情况 |
| 从订阅消失的节点 | 从 health 表移除 | 不再出现 |

**刷新本身不清 `parked_at` / `fails`**：同名同端点的节点即使重新获取订阅也保留「parked/dead」证据。只有端点指纹变化（provider 真的换了入口）或冷却轮真实探测成功 + 显式 `unpark` 才改变它。这样「刷新 → 印度又回到第一」在数据层就不可能发生。

因此：

- **有旧证据可用时**：刷新后当前节点仍是排序第一个可用。新的便宜节点即使是 0x，也先在 `Unverified` 类，不会抢当前；等它被真实探测为 `Alive`，才按 cost/latency 正常参与排序，可能成为当前。这正好实现「排序变了当前立即跟着变」，又不会「没测就抓去用」。
- **全部节点都是 `Unverified` 时（首次启动 / 端点全变）**：`selected = null`，`basis = NoEvidence`，API `phase = "probing"`，`rows` 按配置序（不是 cost 序）。面板显示「探测中 · 首轮完成前不选定节点」，不画任何「生效」高亮、不显示行序号（首行只是配置序，不是「第一 = 当前」）。relay 仍可用 `next_to_try` 拨第一个未验证节点来建立证据；一旦真实拨号成功，`note_ok` 写入 → 下一次快照该节点变 `Alive` → 成为当前。面板显示的是引擎结果，不存在「先随便抓一个当当前」。
- **探测轮是证据的原子单位**：一轮探测开始时记录 `nodes_rev` + 每个节点的 endpoint 指纹；结果写 health 前若 `nodes_rev`/指纹已变，整轮丢弃（`stale: true`），不写入旧端点的结果。面板在整轮结束前看到的仍是上一份一致快照。
- **真实流也带证据代次**：relay 在流开始时从快照拿到 `nodes_rev`/endpoint 指纹，成功或失败时调用 `note_ok/note_fail/note_flow_latency` 都带这个 token；health 表里的 `endpoint` 不匹配就丢弃。否则一条刷新前开始的流会把成功记到刷新后的新端点上，重新制造「刷新后印度活了」。
- `state_json()` 不再因为拉订阅持锁而丢字段：`nodes` / `nodes_rev` / `selection_rev` / `probing` 从选择器快照读，`try_lock` 只影响 `last_error` / `next_refresh_s`。

### 2.6 旧字段在新模型里的语义（明确、无隐式规则）

- `order = ["cost"]`：可用段内 `(multiplier, latency)` 升序。**计费优先 = 计费最低档里延时最小**；`Slow`（超阈值）的 0x 节点排在一个 `Alive` 的 1x 节点之后且不被选中。
- `order = ["latency"]`：可用段内 `(latency, multiplier)` 升序。`multiplier` 只在延时完全相等时作为 tie-break。
- `order = []`：状态类内按配置成员顺序（空 `members` 时按订阅节点顺序 + `only` 过滤）。
- `active_name` / `active`：只作为 `prefer` 迁移来源。`prefer` 只在上述 key **完全相等**时打破平局（以及 `Unverified` 类内决定 `next_to_try` 顺序），**不改变当前节点的选择，不豁免 `max_ms`**。cost/latency 模式下它不再有「起始节点」含义。
- `on_fail`：保留字段，当前只有 `next` 有实现；`direct/fast/reject` 在加载时规范为 `next` 并在 `/api/nodegroups` 的 `warnings` 里报告。它**不参与排序**，也不决定当前节点。
- `max_ms`：`0 → 500`、下限 50；超过它即离开可用段（与不通同待遇），对所有节点一视同仁。

---

## 3. API 形状（面板零排序）

### 3.1 新增 `GET /api/selection`（唯一出口视图）

返回一份**原子快照**。面板的出口栏只允许读这个接口。

```json
{
  "revision": 42,
  "nodes_rev": 7,
  "health_rev": 19,
  "groups_rev": 3,
  "phase": "ready",
  "groups": [
    {
      "id": "A",
      "index": 0,
      "order": ["cost"],
      "max_ms": 500,
      "basis": "partial",
      "selected": "tw-example-2 | ...",
      "next_to_try": null,
      "rows": [
        {"name":"tw-example-2 | ...","state":"alive","usable":true,"latency_ms":78.4,"multiplier":1,"rank":0,"reason":null},
        {"name":"jp-example-4","state":"unverified","usable":false,"latency_ms":null,"multiplier":2,"rank":1,"reason":"本轮未探测"},
        {"name":"in-example-3 | ...","state":"parked","usable":false,"latency_ms":null,"multiplier":0,"rank":2,"reason":"探测失败：无响应"}
      ]
    }
  ]
}
```

规则：

- `rows` 已经是引擎最终顺序，`rank` 就是下标；面板不得再 `sort()`。
- `selected` 必须等于 `rows` 中第一个 `state == alive`；没有则为 `null`。服务端测试断言此不变量。
- `next_to_try` 只在 `selected == null` 时有值；它可能是一个 `unverified` 或 `dead` 节点，面板必须显示「将先试」，不能显示「生效」。
- `phase`：`"empty"`（无节点）| `"probing"`（首轮/刷新后探测未完成，或当前有探测轮在跑）| `"ready"`。
- `basis`：`"none"`（全未验证）| `"partial"`（部分有证据）| `"measured"`（全部有证据）。
- `revision` 的「material」定义固定为 **(rows 的 name 顺序, state, usable, selected, phase)** 五项；只有这五项变化才 +1。`latency_ms`、EWMA 等只更新 `health_rev`，不 bump `revision`；面板在 `health_rev` 变化时只更新延时文本，不重建列表/不高亮。这样既不会每 2 秒重建 DOM，也不会让延时永久陈旧。`nodes_rev/health_rev/groups_rev` 是输入代次，便于诊断。
- 一次 handler 只读一个 `Arc<Snapshot>`，不分别读 health/nodes，避免 `/api/state` 与 `/api/nodes` 那种非原子组合。
- 接线：`sv-control/src/lib.rs` 加 `.route("/api/selection", get(selection))`；`Dashboard` 增加 `fn selection_json(&self) -> Value { Value::Null }`；handler 只做 `Json(ctx.dash.selection_json())`。
- `POST /api/probe` 的 handler 解析 `group`（数字或组 id），通过 selector 的 `resolved_members` 取名单；`names`/`only` 保留为兼容路径。

### 3.2 `GET /api/nodes`（清单 + 单节点状态，不含排序）

```json
[
  {
    "name": "in-example-3 | ...",
    "server": "...",
    "port": 443,
    "multiplier": 0,
    "state": "parked",
    "latency_ms": null,
    "groups": [
      {"id": "A", "state": "parked", "usable": false},
      {"id": "B", "state": "parked", "usable": false}
    ]
  }
]
```

- `state` 是证据级状态：`unverified | alive | dead | parked`；`slow` 依赖组的 `max_ms`，只出现在 `groups[]` 和 `/api/selection.rows` 里。这样 `/api/nodes` 不需要知道组阈值，也不会出现「同一节点在两个组里状态不同却只报一个」。
- `groups[]` 来自同一个 selection 快照，不再单独读 `health::get()` + probe 缓存。
- 删除 `alive` / `parked` 两个面板可误用的布尔字段；需要判断可用性就读 `state`/`groups[].usable`。
- 探测窗口仍可用它列节点/server；不得用它排序出口。
- 快照内部因此保存两部分：`all_nodes`（订阅全集，含证据级状态）和 `groups`（每组 `Ranking`）。两者在同一次 `snapshot()` 里由同一份 health map 生成。

### 3.3 `GET /api/nodegroups`（只发配置，不发判定）

```json
{
  "version": 2,
  "groups": [
    {
      "id": "A",
      "members": [],
      "all": true,
      "resolved_members": ["...当前订阅里匹配 only 的节点..."],
      "only": [],
      "order": ["cost"],
      "max_ms": 500,
      "on_fail": "next",
      "prefer": null,
      "warnings": []
    }
  ]
}
```

- `members` 永远是磁盘上的原始值：空数组 = 全部节点。`resolved_members` 只是本次展开结果（当前订阅中、匹配 `only` 的名字），**PUT 不得把展开结果写回 `members`**，否则刷新后新节点永远进不来。
- `resolved_members` 只含还能找到的节点；`warnings` 列出已消失的 member 名字，组内候选为 0 时 `selected=null` 并有明确原因。
- `active` / `active_name` 在 GET 时归一化为 `prefer`；PUT 接受旧字段并转成 `prefer`。面板以后只写 `prefer`。
- `order` 校验：只接受 `[]`、`["cost"]`、`["latency"]`；同时出现两个时 `cost` 优先并写 warning；未知值忽略并写 warning。
- `prefer` 校验：PUT 只接受 string 或 null，其他类型 400；空字符串按 null。
- `groups::load` 失败/空文件不得清空 selector 里已有的组；`nodegroups_put` 写后加载失败要返回错误并保留旧组。relay watcher 只在 `!fresh.is_empty()` 时 `install_groups`。

### 3.4 `GET /api/state`（删掉 `active_node`）

保留 TUN/IPv6/订阅状态。与选择相关的字段只留：

```json
{
  "nodes": 58,
  "nodes_rev": 7,
  "selection_rev": 42,
  "probing": false
}
```

- `active_node` 保留为 `selected` 的只读镜像（兼容旧脚本），语义固定为「排序第一个可用节点或 null」，不再是记忆。
- `nodes` / `nodes_rev` / `selection_rev` / `probing` 在 `try_lock` 成功和失败两个分支都必须存在；`refreshing: true` 只作为附加字段。
- 面板不再根据 `nodes`/`nodes_rev` 触发排序刷新；`selection_rev` 变化时直接拉 `/api/selection`。
- `probing` 由 CLI 维护，不塞进 `sv-net`，且**不能在无探测轮的情况下永久为真**：
  - 订阅安装时，只有 `reconcile` 真的重置/新增了证据，或 selector 当前没有任何可用/已验证节点时，才置 `probe_pending=true`；同名同端点的自动刷新不置。
  - **每条安装路径都必须同时置 `probe_all_req`**（手动刷新、600s 自动刷新、启动），否则 pending 永远等不到轮次。
  - `measure()` 进入 `probe_inflight.fetch_add(1)`，离开（成功、失败、`stale`、空名单）都 `fetch_sub(1)`，并清 `probe_pending`。
  - `probe_all_req` 是**粘性**的：只能在探测轮真正开始（通过 `takeover_up` 门槛）后清除；启动循环的指纹要包含端点指纹（`nodes_rev`），不能只看数量+名字。否则「端点轮换但名字不变 + TUN 未就绪」会让 `probe_pending` 永远为真。
  - `phase` = 无节点 `"empty"`；`probe_pending || probe_inflight>0 || 所有组 basis==none` → `"probing"`；否则 `"ready"`。只要有任一组有已验证节点，就不因为另一组未验证而全局显示 probing。

### 3.5 `POST /api/probe`（结果 + 新快照一起返回）

请求：

```json
{}
```
= 全订阅探测。

```json
{"group": 0}
```
= 只探测该组当前 `resolved_members`。

旧的 `{"names":[...],"only":[...]}` 可以保留为内部兼容，但面板不再用它计算选择。

响应：

```json
{
  "revision": 43,
  "stale": false,
  "rows": [
    {"node":"tw-example-2 | ...","latency_ms":78,"ok":true},
    {"node":"in-example-3 | ...","latency_ms":null,"ok":false}
  ],
  "selection": { "...同 GET /api/selection..." }
}
```

- 探测节点列表从 selector 快照的 `all_nodes` 取（与已安装的 `LIVE_NODES` 同一份），不再读 `EngineState.last`；组过滤按 `resolved_members`。
- 常规全量/按组探测过滤 `Parked`：`{}` / `{"group":...}` 由 handler 从 `resolved_members` 里去掉 parked 后再传 names；只有 `parked_due` 冷却轮或显式 `names` 请求可以测 parked。
- 整轮结果一次性写入 health；写前校验 `nodes_rev`，不匹配则 `stale:true`、`rows:[]`、selection 不变。
- 删除 `EngineState.probe` 缓存：`rows` 只用于本次探测窗口画 sparkline，health 表是唯一证据存储。这样过滤轮不会覆盖其他节点的延时。
- `record_probe()`（启动/刷新后统计）改为读 `response.rows`，不再把整个响应当数组。
- 面板收到响应后：只有 `r.selection.revision !== SEL_REV` 或 rows 的 name 顺序/state/usable/selected/phase 变化时才 `renderOutlet()`；否则只把 `r.rows[].latency_ms` 写进现有 DOM 的延时文本（不重建、不高亮）。探测窗口的直方图仍可用 `rows` 和本地 `PROBE_HIST`。

### 3.6 面板数据流（零 JS 排序）

```text
boot / 每 2s:
  GET /api/state      -> tun, selection_rev, probing
  GET /api/selection  -> 完整 rows/selected（唯一出口数据）
  GET /api/nodegroups -> 只在用户编辑/需要配置时读，不参与出口顺序

POST /api/probe       -> rows（只画探测窗口）+ selection（仅在 material 变化时重画出口）
```

出口栏禁止出现：`rowsFor`、`liveNode`、`effName`、`latOf`、`isDeadNode`、`nodeUsable`、`ACTIVE_NODE`、`DEADSIG`、`syncNodeLatency`、`syncLat`、任何对节点行的 `.sort()`。

保留现有 `typingInOutlet()` 行为：用户在出口栏输入 `max_ms`/筛选时，遇到 revision 变化先挂起重画，输入结束再按最新 selection 重画；不能用「重画」把用户正在输入的值冲掉。

---

## 4. 迁移：删什么、留什么、旧组怎么办

### 4.1 删除

| 删除项 | 位置 | 原因 |
|---|---|---|
| `groups::candidates()` 整个函数 | `crates/sv-net/src/groups.rs:83-200` | 被 `select::rank()` 取代 |
| `groups.rs` 的四个测试模块：`tests`、`health_order_tests`、`probe_park_tests`、`empty_members_tests` | `groups.rs:202-446` | 测试的是旧规则；新测试放 `select.rs` |
| `health::rank()` 及其测试 `failures_push_a_node_to_the_back`、`latency_beats_cost` | `crates/sv-net/src/health.rs:193-249` | 排序 key 只有一个，不能第二份 |
| `ACTIVE_NODE` / `set_active_node` / `clear_active_node_if` / `retain_active_node` / `active_node` | `crates/sv-net/src/lib.rs:248-286` | 当前节点改为纯派生 |
| `set_live_nodes` 里的 `retain_active_node(&names)` | `lib.rs:112` | 同上 |
| `active_node_visibility` 里两个 ACTIVE_NODE 用例 | `lib.rs:781-796` | 测的是被删掉的记忆；同模块的 `installing_a_subscription_bumps_the_revision_even_with_the_same_count`（`lib.rs:773-779`）保留，移到 `nodes_rev` 的测试里 |
| relay 的 `set_active_node(&chosen.name)` | `crates/sv-net/src/relay.rs:1638` | 成功拨号只写 health 证据，不写当前 |
| relay 的 `let picks = crate::groups::candidates(...)` | `relay.rs:1587` | 改读 `select::flow_order(group)` |
| `recover_from_trouble()` / `probe_ok()` helper 及其调用 | `crates/sv-cli/src/main.rs:558-583`、`607-613` | 只写日志、不更新状态；改为只对 suspect 发一轮真实探测 |
| `connectivity_ok()` | `main.rs:585-613` | 裸 TCP 不能证明隧道；冷却改用 `measure()` 真实 204 探测 |
| `EngineState.probe` 缓存字段、`cache.push`、整段覆盖 | `main.rs:675-679`、`1036-1044` | 两套证据存储；只保留 health 表 |
| `state_json()` 的 `active_node` 和缺字段的 `Err` 分支 | `main.rs:833-868` | 一个 owner；两分支同字段 |
| `nodes_json()` 的 `alive`/`parked` 布尔 | `main.rs:1031-1070` | 面板据此误判；改发 `state` |
| 面板 `rowsFor` / `liveNode` / `effName` / `isDeadNode` / `latOf` / `nodeUsable` / `syncNodeLatency` / `syncLat` / `syncOutlet` / `ACTIVE_NODE` / `DEADSIG` | `policy.html:1634-1684`、`1822-1850`、`2495-2505`、`2520-2552` | 面板不得再判定；`syncOutlet` 改为按 `revision` 整体重画，不再局部改 class |
| 面板 `probeNow()` 里的 `firstOk` / `ng.active` / `ng.activeName` / `commitGroups("已按实测延时排序")` | `policy.html:2015-2029`、`2232-2246` | 探测只更新引擎证据，不重写起始索引 |
| 面板 `seteff` 按钮和 handler（`active` 索引 + `activeName`） | `policy.html:1723`、`2408-2417` | 当前不再由「起始节点」覆盖排序；旧字段只作 `prefer` 平局 |
| 面板 `max_ms` 输入与「节点延时超过 X ms 自动切换」文案、`title` | `policy.html:1698-1701`（`.fb`） | 文案改为「超过该值视为不可用：排到最后，不选中」，`title` 同步「与不通同待遇」；保留字段/输入/保存路径 |
| `commitGroups()` 里的 `active` / `active_name` 写回 | `policy.html:708-714` | 改写成 `prefer`，不再写索引 |

### 4.2 保留 / 重写

| 模块 | 保留 | 重写 |
|---|---|---|
| `groups.rs` | `Cfg` / `File` / `load` / `lookup` / `country_matches` | `Cfg` 增加 `#[serde(default)] prefer` 和 `#[serde(skip)] warnings: Vec<String>`；`active`/`active_name` 仅反序列化兼容；`load` 时归一化 `order/on_fail/max_ms` 并填 warnings；`country_matches` 改 `pub(crate)` 供 `select` 复用 |
| `health.rs` | `Health` 表、`note_ok`、`park`、`parked_due`、`unpark`、`note_flow_latency`、`snapshot` | 增加 `HEALTH_REV`、`endpoint` 指纹、`retain/reconcile_subscription`、`reset(name)`（同时清该名字的 slow streak/trouble 标记）；`note_fail` 让 `fails>0` 立即成为 `Dead` 并清 `ewma`（失败后的旧延时不算证据）；`note_ok(name, token, ms)` 是唯一「成功」入口（写 ewma/probe_ok/fails），token 里的 endpoint 与当前绑定不符则丢弃；`note_probe` 收缩为 `note_probe_failed(name)`（设置 probe_ok=false + park + 清 ewma），成功不再调它；`probe_ok=true` 只能由 `note_ok(ms)` 写入，保证「成功标志」和「实测延时」同时存在；`note_flow_latency` 只记 slow streak/触发探测，不 park；`note_ok` 不碰 `parked_at`，冷却循环成功后显式 `unpark`；常规探测排除 parked；删除 `rank` |
| `lib.rs` | `LIVE_NODES`、`nodes_rev`、`set_live_nodes` | `set_live_nodes` 先 `health::reconcile_subscription(&nodes)`，再写列表、bump rev（节点数不变也 bump，保留 `lib.rs:773-779` 的测试）；删除全部 ACTIVE_NODE |
| `select.rs` | 新文件 | `rank()` 纯函数、`Snapshot`、`snapshot()`、`flow_order()`、`selection_json()`、revision；安装锁保证 nodes/health/groups 一致 |
| `relay.rs` | 节点列表/端点构造/拨号循环 | 用 `select::flow_order(group)` 取候选；**`run_relay` 入口若发现 selector 还没有节点（`tun-relay`、`serve --fake-node` 等不经过 `set_live_nodes` 的路径），先用本次解析出的订阅列表 seed selector**；selector 为空时允许用 relay 自己的列表喂 `flow_order`，不能让这些入口变成「无节点可拨」；第一个候选就是 `selected`（若有），成功只 `note_ok(name, token, ms)` + `note_flow_latency(name, token, ms, max_ms)`；失败 `note_fail(name, token)`；token 来自本轮快照的 `nodes_rev`/endpoint，不匹配则 health 丢弃；不写当前记忆；原 `node_groups` Arc/watcher（约 `relay.rs:1058-1100`）改为 `select::install_groups(fresh)`，组配置只有 selector 一份 |
| `sv-control` | 现有路由 | 新增 `GET /api/selection`；`Dashboard` 增加 `selection_json()`（默认 `Null`）和 `nodegroups_changed()`（默认 no-op）；`probe_now` 返回 `{rows, selection, revision}`；`nodegroups_get` 改发 `resolved_members`/`prefer`/`warnings`；`nodegroups_put` 写盘成功后调 `ctx.dash.nodegroups_changed()`，由 CLI 立即 `select::install_groups(groups::load(path))`，不等 2 秒文件 watcher；mock Dashboard 默认 no-op，测试不污染全局 selector |
| `main.rs` | 订阅安装、探测并发、state/runtime | `state_json`/`nodes_json`/`probe_filtered` 的节点列表都从 selector 快照（`all_nodes`）取，不读 `self.last`；**`probe_filtered`/`measure` 自己过滤 `Parked`（全量、按组、`only` 路径都跳过），只有显式 `names`（冷却轮/trouble 单点）允许测 parked；全量轮不能刷新 parked 的 `parked_at`，否则冷却永远不到期**；`measure` 走 epoch 校验并批量写 health；冷却用 `measure`；删除 probe 缓存与 recover；trouble watcher 只对 suspect 发一轮真实探测（`probe_filtered(&[suspect], &[])`），不计算/记录 switched |
| `policy.html` | 组编辑器、探测窗口、策略编辑 | 出口栏只渲染 `/api/selection`；`PROBE` 改名/限用为 `PROBE_HIST`（只给探测窗口画 sparkline）；fold 计数、探测窗口的组归属用 selection rows/`resolvedMembers`，不用 raw `members`（空 `members` 表示全部，长度为 0） |

### 4.3 旧组配置兼容

| 旧字段 | 处理 |
|---|---|
| `members: []` | 仍是「全部节点」；引擎按 `only` 过滤后展开为 `resolved_members`，API 不再把展开结果写回 |
| `members` 里的名字全部消失 | 组内 0 个候选，`selected=null`、`reason="members 都不在当前订阅"`；**不扩大组、不用 CLI fallback** |
| `only` | 仍在引擎侧过滤（显式 members 和展开的 all 都过滤）；面板不自己 `filter` 排序 |
| `active` 索引 | 解析成名字：`members` 非空时按原始 member 列表取，空时按 `only` 过滤后的订阅列表取（与旧代码一致）；存为 `prefer` 的内存值，之后不再按索引解析。若安装组时订阅还没到（nodes 为空），selector 在第一次拿到节点时解析一次并缓存；名字消失则忽略 |
| `active_name` | 直接作为 `prefer` 的来源（`prefer` 优先于 `active_name`）；不再有「起始节点豁免 max_ms」或「非 cost 模式 rotate 到第一」 |
| `order` 缺省/未知 | 缺省 = 配置序；未知值忽略并 warning；`["cost","latency"]` → cost 优先 + warning |
| `on_fail` | 保留；`next` 有实现，其余规范为 `next` + warning；不影响排序。面板 fallback 选择器只保留 `next`，读到旧值显示 warning |
| `max_ms` | `0→500`、下限 50；所有节点统一适用 |
| 旧文件写回 | 读取兼容；面板下一次编辑写 v2（`prefer`、无 `active` 索引）。不静默改写用户文件 |

### 4.4 文件清单

**新增**
- `crates/sv-net/src/select.rs`：唯一排序/快照/revision。
- `docs/superpowers/plans/2026-11-24-node-selection.md`：本文。

**修改**
- `crates/sv-net/src/groups.rs`：配置兼容 + 删除 `candidates`。
- `crates/sv-net/src/health.rs`：证据表、revision、端点指纹、状态语义。
- `crates/sv-net/src/lib.rs`：`set_live_nodes` 协调；删除 ACTIVE_NODE。
- `crates/sv-net/src/relay.rs`：按 `flow_order` 拨号；删 `set_active_node`。
- `crates/sv-cli/src/main.rs`：state/nodes/probe/cooldown 改造；删缓存/recover/connectivity。
- `crates/sv-control/src/lib.rs`：`/api/selection`、probe 响应、nodegroups 形状、trait。
- `ui/public/policy.html`：出口栏重写；删本地判定。
- `crates/sv-control/ui-dist/policy.html`：由构建生成，**不手改**。

### 4.5 实施顺序（每一步都可独立测试）

1. **纯函数先落地**：新建 `select.rs`，实现 `rank()` + `RankRow`/`Ranking`；用 §5.1 的表驱动测试锁死 key。此时不接线。
2. **health 证据语义**：加 `HEALTH_REV`、`endpoint`、`reconcile_subscription`、`note_fail` 立即 `Dead`、`note_ok` 不碰 park（冷却成功后显式 `unpark`）；测试状态迁移。`health::rank` 暂时保留给旧 `groups::candidates`，到第 6 步一起删。
3. **快照层**：`install_groups` / `snapshot` / `flow_order`，加安装锁与 revision；测试「输入不变 revision 不变」「selected 恒等于首个可用」。
4. **只加新接口，不改旧接口**：新增 `GET /api/selection`（纯读快照）和 `Dashboard::selection_json()`；`/api/nodes`、`/api/state`、`/api/probe` 暂时保持旧形状。在 relay 现有的 group loader 里旁路调用一次 `select::install_groups(g)` + watcher 同步（flow 仍用旧 `candidates`），`set_live_nodes` 已能提供节点。此时旧面板仍可运行，可用 curl 验证 selection 与旧数据的一致性。
5. **一次切换 relay + 面板出口（步骤 5+6 是一个原子发布单元；中间不单独构建 `ui-dist`、不跑真实机器）**：
   - relay：改 `flow_order`，删 `candidates` 调用、`node_groups` Arc/watcher、`set_active_node`；保留 6 次拨号上限并写成常量。
   - 面板：`renderOutlet` 改读 `/api/selection`，删 `rowsFor`/`liveNode`/`effName`/`syncLat`/`syncOutlet` 的判定；`fillGroups` 同时保存原始 `members` 和 `resolvedMembers`。这一步 `/api/nodegroups` 还是旧形状，`fillGroups` 兼容 `resolved_members ?? members`（旧接口的 `members` 是展开列表，`all` 仍表示磁盘上是空列表）。
   - 删除 `ACTIVE_NODE`/`set_active_node`/`clear_active_node_if`/`retain_active_node`/`health::rank`/`groups::candidates` 及旧测试；同时改 `state_json` 去掉 `active_node`，改 `health` 去掉 `clear_active_node_if` 调用。此时面板与引擎已经同源。
   - 探测窗口暂时继续用旧 `/api/probe` 数组画 hist（出口选择已经不看它）。
6. **收紧 API 与 probe**：`/api/nodes` 改发 `state/groups`（删 `alive/parked`）、`/api/state` 补 `selection_rev/probing`（`active_node` 已在上一步删除）、`/api/probe` 改返回 `{rows,selection,revision}`；面板探测窗口同步读 `r.rows`。`nodegroups_get` 改发 `resolved_members`/`prefer`/`warnings`。然后 `cd ui && npm run build` 生成 `crates/sv-control/ui-dist/policy.html`，再 `node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html` 验证内联脚本可解析。
7. **真实机器验收**：按 §5.2 复现四步，最后 `cargo test` + 面板 grep 验收；删除临时脚本/备份。

---

## 5. 测试与验收

### 5.1 单元测试（`select.rs` / `health.rs`）

所有测试使用显式 health map，不读全局表（现有测试靠唯一节点名避污染，新测试不需要）。

| 测试 | 断言 |
|---|---|
| `cost_prefers_cheapest_tier_then_lowest_latency` | 0x/90ms、0x/30ms、1x/1ms → 顺序 0x30、0x90、1x1；selected=0x30 |
| `latency_mode_ignores_cost` | 3x/10ms、1x/80ms → 3x 第一；selected=3x |
| `unverified_never_outranks_verified` | 0x 未测、1x alive/80ms → selected=1x，0x 在两个已验证类之后 |
| `all_unverified_has_no_selected` | 全未测 → `selected=None`，`basis=NoEvidence`，rows 按 config_index，`next_to_try=rows[0]` |
| `above_threshold_is_not_selectable` | cost 模式：0x/600ms（Slow）、1x/80ms（Alive）、max=500 → selected=1x/80，0x/600 在非可用段；只有 0x/600 时 selected=None；latency 模式同一输入同样 selected=1x/80 |
| `probe_failure_moves_selection_immediately` | A selected → `note_probe_failed(A)` → A 在 Dead/Parked 类，selected=B；快照层测试同一变化 rev+1（`revision_is_material_only` 覆盖） |
| `single_passive_failure_demotes` | `note_fail(A)` 一次 → A=Dead，selected=B；`note_ok(A)` 后 A 恢复并按 key 竞争 |
| `parked_is_never_selected_even_if_only_node` | 唯一节点 park → `selected=None`，`next_to_try=None` |
| `endpoint_change_resets_only_that_node` | A 端点变、B 不变 → A=Unverified，B 保留 alive 且 selected=B；A 即使 0x 也不领先 |
| `same_endpoint_refresh_keeps_selection` | A alive selected → `set_live_nodes` 同端点 → nodes_rev+1，selected 不变，selection_rev 不变 |
| `cooldown_probe_rejoins_only_by_rank` | A parked、B/C alive；A 真实探测 100ms/0x → A 若 key 第一才 selected；A 探测失败 → 仍 parked，selected 不变 |
| `empty_members_expand_only` | `members=[]`、only=某国 → 只含匹配节点；`members=["gone"]` → 0 候选，不 fallback |
| `stale_probe_round_is_discarded` | 轮开始 rev=7，写回时 rev=8 → 不写 health，返回 stale |
| `revision_is_material_only` | 仅 `latency_ms` 变化 → rev 不变、health_rev+1；state/usable/顺序/selected/phase 变化 → rev+1 |
| `snapshot_revision_changes_when_selected_changes` | A selected rev=N → `note_probe_failed(A)` → 下一次快照 rev>N 且 selected=B；同一输入重复 snapshot rev 不变 |
| `selected_equals_first_usable_row` | 随机排列 100 组输入 → `selected == rows.iter().find(usable)`；`selected=null` 时没有任何 usable |
| `total_order_deterministic` | 同 cost/latency 的多节点按 prefer→config_index→name 稳定 |

关键测试代码形状：

```rust
#[test]
fn unverified_never_outranks_verified() {
    let nodes = vec![node("india-0x", 0), node("taiwan-1x", 1)];
    let health = map([
        ("india-0x", Health::default()),                 // Unverified
        ("taiwan-1x", Health::ok(80.0)),                 // Alive
    ]);
    let cfg = Cfg { order: vec!["cost".into()], max_ms: 500, ..Default::default() };
    let r = rank(&cfg, &nodes, &health);
    assert_eq!(r.selected.as_deref(), Some("taiwan-1x"));
    assert_eq!(r.rows[0].name, "taiwan-1x");
    assert_eq!(r.rows[1].state, NodeState::Unverified);
}

#[test]
fn probe_failure_moves_selection_immediately() {
    let mut h = map([("A", Health::ok(80.0)), ("B", Health::ok(120.0))]);
    let cfg = Cfg { order: vec!["cost".into()], ..Default::default() };
    let before = rank(&cfg, &nodes(), &h);
    assert_eq!(before.selected.as_deref(), Some("A"));
    h.get_mut("A").unwrap().probe_failed();
    let after = rank(&cfg, &nodes(), &h);
    assert_eq!(after.selected.as_deref(), Some("B"));
    assert_eq!(after.rows.last().unwrap().name, "A");
}
```

`health.rs` 额外测试：

- `probe_failure_parks_and_state_is_parked`（`note_probe_failed`）
- `note_ok_clears_fails_but_keeps_park`
- `note_fail_once_is_dead_three_parks`
- `reconcile_carries_evidence_across_a_unique_rename`（改名但端点相同：`selected` 不变）
- `probe_skips_parked_unless_named`（全量探测不重置 parked 的冷却；显式名字可以测）
- `selector_is_seeded_by_run_relay_when_unset`（`tun-relay` 路径仍能拨号）
- `reconcile_keeps_same_endpoint_evidence`
- `reconcile_resets_changed_endpoint`
- `reconcile_drops_removed_names`
- `health_revision_bumps_on_every_evidence_change`
- `parked_node_never_becomes_selectable_without_unpark_after_real_probe`（park 后只有冷却轮真实探测成功 + 显式 `unpark` 才能恢复；`note_ok` 单独不清 park）

### 5.2 真实机器场景（不重启引擎）

前置：从托盘/命令行拿到控制面 URL（含 `t=token`），记为 `$BASE`；不要打印 token。先备份 `nodegroups.json`，用组 C 做实验（`members=[]`、`only=[]`、`order=["cost"]`、`max_ms=500`），结束后恢复文件并等 relay 热加载。

轮询脚本（PowerShell，200ms 一次，记录每次快照）：

```powershell
# 先把 $env:SMARTVPN_BASE 设成托盘里的完整 URL（含 t=token）
$base = $env:SMARTVPN_BASE
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
Remove-Item "$env:TEMP\sel.jsonl" -ErrorAction SilentlyContinue
1..150 | ForEach-Object {
  $s = curl.exe -s "$base/api/selection" | ConvertFrom-Json
  $g = $s.groups | Where-Object { $_.id -eq "C" }
  [pscustomobject]@{
    t    = (Get-Date).ToString("HH:mm:ss.fff")
    rev  = $s.revision
    phase= $s.phase
    sel  = $g.selected
    first= $g.rows[0].name
    india_state = ($g.rows | Where-Object { $_.name -like "*印度*" }).state
  } | ConvertTo-Json -Compress | Add-Content "$env:TEMP\sel.jsonl"
  Start-Sleep -Milliseconds 200
}
```

步骤与断言：

1. **刷新后（现象 1）**：`POST /api/subscription/refresh`，立即开始上面的轮询。
   - 任何一条样本都不得出现：`sel` 指向 `india_state ∈ {unverified, dead, parked}`。
   - 若 `phase="probing"` 且所有节点 `unverified`：必须 `sel = null`，`first` 按配置序，不是 cost 序。列表第一行可能是印度，但它必须是「未测」且**没有 `.eff` 高亮、没有「生效」字样**；这里的第一只是配置序，不是被选中。
   - 若仍有旧证据：`sel` 必须是某个 `alive`/`slow` 节点；0x 的未验证印度必须排在所有已验证可用之后。
   - 不允许出现「rows[0] 是印度且 selected 是台湾」这种反序（旧模型的典型状态）。

2. **探测完成（现象 2）**：等 `phase` 变 `ready` 或探测轮返回。
   - 用响应自身的 `multiplier/state/latency_ms` 按 §2.2 独立算一遍期望顺序；断言 `rows` 与期望一致，`selected = 第一个 alive`；没有 alive 时必须为 null。
   - 如果台湾是 cost 模式下第一个 alive，断言 `selected=台湾` 且 `rows[0]=台湾`；如果另一个更便宜的同档 alive 延时更低，断言它才是 selected。**当前节点必须等于第一，不是最后一次拨号成功。**
   - 印度探测失败：断言 `state ∈ {parked,dead}`、位于 rows 末尾、`selected != 印度`。

3. **关浏览器重进（现象 3）**：开一个新的无痕窗口/新 context 打开面板（清空页面内存），不做任何操作。
   - 在控制台执行：
     ```js
     [...document.querySelectorAll('#outlet .ng[data-ng]')].map(c => ({
       ng: c.dataset.ng,
       highlighted: c.querySelector('.nrow.eff')?.dataset.n || null,
       badge: c.querySelector('span.eff')?.textContent || ''
     }))
     ```
   - 断言：每个组的 `highlighted` 严格等于同一时刻 `GET /api/selection` 的 `groups[i].selected`（或 `null`）；`badge` 与 `selected`/`state` 一致；不是印度（除非引擎在该时刻真的把印度选为 alive，这要求印度刚通过真实探测）。
   - 刷新页面两次，DOM 结果与 `selected` 不变（引擎快照不变时）。

4. **沉底后不切（现象 4）**：保持页面打开，让印度进入 `parked/dead`（真实探测失败）。
   - 轮询中一旦 `india_state` 变为 `parked/dead`，同一 `revision` 的 `selected` 不得是印度；下一条样本 `selected` 必须是下一个 alive（没有则 null）。
   - 面板 `.nrow.eff` 必须在这次 `revision` 后跟着移动；列表底部的印度不得保持 `.eff`。
   - 再等 60 秒（或再触发一轮探测）：若印度仍 dead，`selected` 不得回到印度；只有它重新通过**真实隧道探测**变为 alive 并按 key 排第一，才允许回到当前。

5. **模式断言**：
   - `order=["latency"]`：rows 中所有 alive 按 `latency_ms` 升序；`selected=rows[0]`（若存在 alive）。
   - `order=["cost"]`：rows 中所有 alive 按 `(multiplier, latency_ms)` 升序；`selected=rows[0]`。
   - `max_ms=500`：超过阈值的节点（含 0x/900ms）与不通同待遇——排在可用段之后、不被选中；cost 模式下 selected 是 1x/100ms（若有）；只有超阈值节点时 selected=null。`prefer`/旧 `active_name` 不改变顺序。
   - 全部 `unverified`：`selected=null`，面板显示「探测中」，不得显示任何「生效 X」。
   - 出口栏读不到「自动切换」字样：`max_ms` 输入旁写「超过该值视为不可用：排到最后，不选中」；把某组阈值调到 1 时，原本 selected 的节点必须离开可用段，selected 改为下一个不超阈值的 Alive 或 null。

6. **一致性/竞态**：
   - 在刷新持锁期间连续 `GET /api/state`：两个分支都必须有 `nodes/nodes_rev/selection_rev`，不得缺字段。
   - 刷新中途触发一次探测：旧轮返回 `stale:true`，不得把旧端点结果写进新订阅。
   - 过滤组 C 的探测不得清掉组 A/B 节点的延时（`/api/selection` 中其他组 delay 不变）。

### 5.3 验收映射（四个现象 → 不可能复现的构造性理由）

| 用户现象 | 构造性保证 | 验收 |
|---|---|---|
| 1 刷新后印度第一 | 未验证类不应用 cost key、且排在已验证可用之后；全部未验证时 `selected=null` 并显示探测中；0x 只有真实探测 alive 后才能参与 cost 排序 | §5.2 步骤 1；`all_unverified_has_no_selected`、`unverified_never_outranks_verified` |
| 2 顺序变了台湾不跳 | 当前 = 排序第一个 alive，不是 `ACTIVE_NODE`；`prefer` 无豁免；每次证据变化同一快照重算并 bump revision | §5.2 步骤 2；`probe_failure_moves_selection_immediately`、`above_threshold_is_not_selectable` |
| 3 重进变印度 | 面板不再有本地 `PROBE` 判定/`rowsFor`/`liveNode`；重进只读 `/api/selection`，引擎快照与刷新前一致 | §5.2 步骤 3；DOM 高亮必须等于 API selected |
| 4 沉底仍当前 | `selected` 只能来自 rows 第一个 alive；slow/dead/parked 永不被选；面板高亮只认 `selected`，不认记忆 | §5.2 步骤 4；`parked_is_never_selected_even_if_only_node`、`selected_equals_first_usable_row` |

面板零排序的静态验收：

```text
grep -n "rowsFor\|liveNode\|effName\|isDeadNode\|latOf\|nodeUsable\|ACTIVE_NODE\|syncNodeLatency\|syncLat" \
  ui/public/policy.html crates/sv-control/ui-dist/policy.html
→ 0 命中
grep -n "\.sort(" ui/public/policy.html crates/sv-control/ui-dist/policy.html
→ 只允许出现在统计/国家标签/探测窗口直方图等非出口代码；出口 renderOutlet 路径 0 命中
```

---

## 6. 风险与已否决方案

### 6.1 风险

- **证据时序**：health 写入与快照读取必须一致。用 `HEALTH_REV` + 读前后双检重试 + 订阅安装写锁；探测轮和真实流都带 `nodes_rev`/endpoint token，旧端点结果一律丢弃。没有这层，仍可能出现「一次快照里 A 已 dead、B 仍是旧 alive」的混合，但不会出现「selected 指向 dead」。
- **刷新后全未验证的空窗**：`selected=null` 会让面板短暂显示「探测中」。这是规格要求（不能随便抓一个当当前）；启动探测应尽快跑（现有 8 秒稳定期可保留，但面板必须如实显示）。relay 仍用 `next_to_try` 建立证据，不会完全断流。
- **当前节点变化与已建连接不一致**：旧 TCP 不迁移。面板文案必须写「新连接」，否则用户会以为所有流量瞬间切走。验收只断言新流/新快照，不断言已有 socket。
- **单次被动失败即 Dead**：可能因客户端侧原因误伤一个健康节点。缓解：真实拨号/探测成功立即恢复；park 仍要连续 3 次；只把 `probe_ok` 置 true 不清 park（必须冷却轮真实探测成功 + 显式 `unpark`）。这是为了满足「刚失败的节点不得继续当当前」而做的取舍。
- **慢节点不再 park，但也不可选**：超过 `max_ms` 的节点与不通同待遇，排在最后且 `selected` 永远不指向它；全部超阈值时 `selected=null`，面板显示「无可用节点（全部超过阈值）」。这会让「所有节点都慢」的用户没有隧道——这是用户明确要的语义，写进风险而不是偷偷回退。
- **冷却探测成本**：一次真实 204 探测比裸 TCP 慢。冷却到期节点应合并成一轮 `measure()`（并发），不要逐个串行；否则 58 个节点冷却会拖很久。
- **`prefer` 的残留语义**：它只在 key 完全相等/未验证类内生效。用户可能以为「设为首选」还能强制当前；面板已删除该按钮，旧字段只做兼容。若保留任何 UI 提示，必须写「仅平局」。
- **API 破坏性变化**：`/api/state.active_node` 删除、probe 响应从数组变对象。面板与二进制同包发布；`ui-dist` 必须随构建更新，并确认静态资源不被浏览器缓存旧页（必要时 `Cache-Control: no-store` 或带版本查询）。
- **64 节点探测上限**：`probe_filtered` 目前 `.take(64)`（`main.rs:1013`），`probe_json()` 同样 `.take(64)`（`main.rs:1024`）。超过 64 的节点永远 `Unverified`，会一直排在已验证之后。若订阅常见 >64，需提高上限或去掉并在 API 报 `probe_skipped`；本方案不依赖 64，但要在实现时明确。

### 6.2 已否决方案

| 方案 | 否决理由 |
|---|---|
| 保留 `ACTIVE_NODE`，只在 park 时多清几次 | 仍是「最后一次成功」的记忆，不是排序第一；顺序变化时不会跟着动，现象 2/4 必然复发 |
| 面板继续用 `/api/nodes.alive` 自己排，只把规则抄一致 | 两份实现必然漂移；重进后 `PROBE` 为空又会用不同输入；违反「面板零排序」 |
| 让当前节点粘住，直到它失败才切 | 直接违反用户「排序第一就是当前」；台湾不在第一却仍是当前正是这个行为 |
| 未验证节点也按 cost 排（0x 先） | 就是印度现象 1 的根因；未知延时不能当 0 参与低价排序 |
| 全未验证时随便选第一个当当前 | 违反硬约束 6；面板应显示探测中，`selected=null` |
| 保留 `start_name`/`active_name` 的 `max_ms` 豁免或 rotate | 隐式覆盖排序，和「当前=第一」冲突；用户明确要求不要这类隐式规则 |
| 冷却继续用裸 TCP `connectivity_ok` 后 `note_probe(true)` | 中间盒会应答 SYN，不能证明隧道；会把死节点重新标成 alive 并因 0x 回到第一 |
| 探测轮继续整体覆盖 probe 缓存 | 过滤轮会抹掉其他节点延时，`/api/nodes` 与 health 两套真值；直接删缓存，health 唯一 |
| `recover_from_trouble` 保留并补写一个 `set_active_node` | 还是第二套「切换」逻辑；应只探测 suspect，让排序自然产生当前 |
| 给切换加防抖/延迟，避免频繁跳 | 用户要的是「顺序变当前立刻变」；防抖只会制造另一个不一致窗口。抖动应由证据类/park 控制，不由延迟 |
| 面板在 `selected=null` 时自己 `find(usable)` 兜底 | 又一个判定源；应显示「无可用/探测中」，把 `next_to_try` 标成「将先试」 |
| 按 active 索引持久化当前节点 | 刷新后索引漂移；只允许按名字迁移为 `prefer`，且不覆盖排序 |

---

## 验收定义（Done）

1. 全仓库只有一个节点排序实现：`sv-net/src/select.rs::rank()`；`groups::candidates`、`health::rank`、面板 `rowsFor`/`liveNode`/`effName` 均不存在。
2. `/api/selection` 的 `selected` 恒等于 `rows` 中第一个 `state == alive`；slow/dead/parked 永不成为当前；没有可用节点时为 `null`。
3. 每次排序/可用性变化，`revision` 变化且面板同一轮渲染到新顺序+新当前；顺序不变不重画。
4. 刷新后到首轮探测完成：面板显示「探测中」，全部未验证时无「生效」节点；不会把 0x 未验证节点当当前。
5. 关浏览器/新 context 重进：DOM 高亮与 `/api/selection.selected` 逐组相等，重复刷新不变。
6. 用户四个现象在 §5.2 的真实机器步骤中均不可复现，且旧组（空 members、only、active/active_name、on_fail）能加载并给出明确 warning/迁移结果。
