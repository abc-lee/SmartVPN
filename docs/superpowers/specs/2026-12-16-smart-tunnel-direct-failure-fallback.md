# 智能路由直连失败直接切隧道（方案 B）— 设计

- 基线：`9801292`
- 日期：2026-12-16

## 1. 用户原话（最高权威）

> "发现了一个 bug，现在 GitHub 一条都解析不出来，结果你就死在那了。你智能路由解析不出来地址，你就应该把它送到隧道里呀，对吗？你为什么会卡死那？"

> "你肯定是 B 呀！你原来切隧道的时候，你也没有验证过呀！你什么时候出来这么一个奇葩的逻辑？"

方案 B（用户选定）：
- 直连全挂 **包括解析不出地址** 且该行用户勾了隧道 → **直接切 `Tunnel`**，不要求隧道腿先验证通过。
- 没勾隧道的行失败时保持原行为。
- 隧道坏不坏由节点选择/节点惩罚处理。

## 2. 现状根因（已核对代码 + live 状态）

1. DNS 解析失败（超时/IO/无解析器/Rcode 等）在 `resolve_error_sample`
   （`crates/sv-net/src/probe.rs:609-624`）映射为 `Sample::Inconclusive`；
   `direct_failure_vote`（`crates/sv-smart/src/model.rs:707-718`）要求选中族全是
   `Failed`/`Absent`，出现 `Inconclusive` 返回 false → 不进入隧道投票，
   `classify` 返回 None → 状态保持 `force_v4`。
2. 即使直连 `Failed/Failed`，`classify`（`model.rs:747-775`）只在
   `TunnelSample::Validated` 时才返回 `Some(State::Tunnel)`；`Failed`/`Inconclusive`/
   `NotMeasured` 都返回 None → 状态仍停在 `force_v4`。
3. 即使 `classify` 切到 `Tunnel`，`round_publication`（`probe.rs:3883-3929`）在
   `row.state == Tunnel` 时仍只在 `TunnelVerdict::Validated` 才发布 `Outcome::Tunnel`；
   `Failed`/`Inconclusive`/`Unavailable` 发布 `Outcome::Inconclusive`，等待流被 latch 为
   `NoAlternative`（"flow keeps the route it has"），触发本轮的老直连流不会关闭/换路。
4. 另外 `smart_reset_pass` 的 `tunnel_ok`（`main.rs:4300-4306`）在 flow 是直连源
   （`identity.node == None`）时返回 false → 仍把 `Outcome::Tunnel` 当未确认，latch
   `NoAlternative`。
5. 同时隔离撤 pin 后 `pin=null`，智能命中按 `force_v4` 仍走直连，hosts 无 pin →
   流无路可走卡死。现场：`github.com` `state=force_v4`、`pin=null`、`last v4/v6 failed`、
   `round=no-alternative`；日志 `pin withdrawn by quarantine (rev 1700)`。

## 3. 设计（最小改动）

1. **解析失败算直连失败**：
   - 抽出纯函数 `resolve_family_error_sample(err: &ResolveError, tunnel: bool) -> Sample`：
     - 先取原 `resolve_error_sample(err)`；
     - 仅当 `tunnel == true` 且原结果是 `Sample::Inconclusive` 时改为 `Sample::Failed`；
     - `NoAddress` / `Rcode(3)` 仍是 `Sample::Absent`（不变）。
   - `resolve_family` 改调该函数（传入 `spec.tunnel`），不再直接用 `resolve_error_sample`。
   - 行未勾隧道时结果完全不变；`InvalidName` 等原有 `Inconclusive` 在勾了隧道时也提升为
     `Failed`（解析不出地址就是直连失败）。
   - 其他 `Inconclusive` 来源（`precondition_sample`：takeover/if_index 前置条件、无效目标）
     不归此映射，保持 `Inconclusive`。
2. **直连挂 + 勾了隧道 → 直接 Tunnel**：`classify` 的
   `if direct_failure_vote(exits, v4, v6)` 分支改为：
   - `!exits.tunnel` → `Some(State::Free)`（保持原行为）；
   - `exits.tunnel` → **`Some(State::Tunnel)`**，不再看 `TunnelSample`
     （`Validated`/`Failed`/`Inconclusive`/`NotMeasured` 都切）。
3. **等待流也按 Tunnel 处理**：`round_publication`（`probe.rs:3883-3929`）
   - `row.state == sv_smart::State::Tunnel` 且有 `CommitReceipt`（`Some(receipt)`）时，
     **一律发布 `Outcome::Tunnel { group, node, route }`**，不看 verdict 是否 Validated。
   - `group/node`：verdict 为 `Some(TunnelVerdict::Validated { group, node, .. })` 时取之；
     否则取当前 stage3 路由（`tunnel_decision(&live.pipeline, &resolve_name(&spec.domain,
     &spec.target), &crate::live_nodes(), &crate::select::installed_groups())` 的
     `(group, node.name)`）；stage3 无路由时 `group=0, node=String::new()`（`route` 仍是
     `crate::smart::route_id_for(row)`）。等待流不依赖 `group/node` 做验证。
   - `smart_reset_pass` 的 `tunnel_ok`（`main.rs:4300-4306`）：**直连源 flow
     （`identity.node.is_none()`）遇到 `Outcome::Tunnel` 返回 true**（不再要求节点顺序验证）；
     节点源 flow 保持原 `node_order_fixed` 检查（`Some(blamed)` 且 group/node 非空时）。
   - 因此直连失败的行切 `Tunnel` 后，触发本轮的老直连流走正常 `Committed` 关闭路径，
     新连接按 `state=Tunnel` 进 stage 3。
4. **隧道腿仍按原逻辑测/记录**（供诊断与既有 pass 使用），但**不再作为切隧道的前置条件**；
   `TunnelSample` 仍写入 probe 展示；`evaluate` 里 `within_cap(tunnel_probe)` 保留。
5. 不改：没勾隧道的行、其他 `Inconclusive` 来源、隔离/pin/hosts 逻辑、节点选择/惩罚。
6. 结果：GitHub 行直连解析不出/全挂 → 下一轮 `state=Tunnel`，智能命中转到 stage 3
   （`ANY -> tunnel 0`）走节点；不再卡在 `force_v4 + pin=null`，触发本轮的老流也会被处理。

## 4. 验收

1. `sv-smart` 单测：
   - `classify` 用 `Exits::new(vec![Family::V4], true)` + `(Failed, NotMeasured)` +
     `TunnelSample::{NotMeasured, Failed, Inconclusive, Validated}` → 全部
     `Some(State::Tunnel)`；
   - `classify(Exits::new(vec![Family::V4], false), Failed, NotMeasured, ...)` →
     `Some(State::Free)` 不变（必须有选中族）；
   - 选中族是 `Inconclusive`（非解析失败来源）时仍不投票。
2. `sv-net` 单测（纯函数，不依赖网络）：
   - `resolve_family_error_sample(&Timeout, true) == Sample::Failed`；
   - `resolve_family_error_sample(&Timeout, false) == Sample::Inconclusive`；
   - `resolve_family_error_sample(&NoAddress, true) == Sample::Absent`；
   - `resolve_family_error_sample(&Rcode(3), true) == Sample::Absent`。
3. `sv-net` `round_publication` 单测：
   - `row.state == Tunnel` + receipt + `verdict = None` / `Some(Failed/Inconclusive)` →
     `Outcome::Tunnel { route, .. }` 且 `rev == receipt.rev()`（不是 `Inconclusive`）；
   - 有 Validated verdict 时 group/node 取自 verdict。
4. `sv-cli`/`main.rs` 单测（如有 harness）：直连源 `identity.node=None` 的
   `Outcome::Tunnel` 通过 `tunnel_ok`（不再 latch `NoAlternative`）。
5. 更新受影响的旧测试（原先断言 `TunnelSample::Failed/Inconclusive/NotMeasured` 不切隧道、
   以及 `round_publication` 在未验证 verdict 下返回 `Inconclusive` 的测试）。
6. `cargo test --workspace` 绿。
