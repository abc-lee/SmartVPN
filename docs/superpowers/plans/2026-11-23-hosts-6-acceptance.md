# 子工程 6：真机验收与文档

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.

**Goal:** 用真实引擎与真实 hosts 证明：启动即刻重建、地址最优且刷新、解析器只返回该条、退出/删除回到基线、探测行为符合用户选择。

**Architecture:** 只读验证为主；写入由引擎完成。基线必须在**清除托管段之后**采样。

**Spec:** §8.2/§9.2

## 全局约束

见 `2026-11-23-hosts-0-overview.md`。写入测试前备份 hosts。

---

### Task 1: 干净基线 + 启动即刻重建

- [ ] **Step 1:** 停止引擎并备份 hosts：

```bash
taskkill /IM smartvpn.exe /F
cp /c/Windows/System32/drivers/etc/hosts "$TEMP/hosts-acceptance.bak"
```

- [ ] **Step 2:** 删除托管段（如果存在），得到**干净基线**并记录：

```bash
# 用 grep -n 定位标记行，删除标记之间内容（编辑器/sed 均可，需提权）
sha256sum /c/Windows/System32/drivers/etc/hosts
```

Expected: `grep -c "SmartVPN smart-routing"` 为 0；记下 sha 为 BASELINE。

- [ ] **Step 3:** 确保 `smart.json` 至少一个直连条目带 `pin`（前序子工程持久化；可在调试构建里用临时 hosts 路径先跑一轮）。

- [ ] **Step 4:** 重启引擎并**在首轮探测完成前**读取：

```bash
cargo build --release -p sv-cli
target\release\smartvpn.exe
sleep 3
sed -n '/SmartVPN smart-routing/,/<<</p' /c/Windows/System32/drivers/etc/hosts
```

Expected: 托管段已出现该域名与 pin 地址（若 3 秒内探测已完成，用日志时间戳证明第一次写入来自启动同步，而不是探测）。

---

### Task 2: 按状态断言地址

- [ ] **Step 1:** 通过 `GET /api/smart` 选择一个**已知 free** 的域名（`jq '.["domains"][] | select(.state=="free") | .domain'`），不要用 `domains[0]`。

- [ ] **Step 2:** 等一轮探测后：

```bash
p=$(jq -r .port /c/ProgramData/SmartVPN/engine.json); t=$(jq -r .token /c/ProgramData/SmartVPN/engine.json)
curl -s "http://127.0.0.1:$p/api/smart" -H "Origin: http://127.0.0.1:$p" -H "Authorization: Bearer $t" \
 | jq --arg d "$DOMAIN" '.domains[] | select(.domain==$d) | {state, probe}'
sed -n '/SmartVPN smart-routing/,/<<</p' /c/Windows/System32/drivers/etc/hosts
```

Expected: 该域名写入的是两族中 **fast 优先、ms 更小** 的地址；IPv6 无方括号。

- [ ] **Step 3: getaddrinfo 只返回该条**

```bash
powershell -NoProfile -Command "[System.Net.Dns]::GetHostAddresses('$DOMAIN') | ForEach-Object { \$_.IPAddressToString }"
```
Expected: 恰好一条，等于托管段地址；无其它 A/AAAA。

---

### Task 3: 删除、重新添加、退出

- [ ] **Step 1:** 删除该条目，等 ≤10s：sha 等于 BASELINE，托管段消失。
- [ ] **Step 2:** 重新添加，等 ≤90s：托管段回归。
- [ ] **Step 3:** 优雅退出：

```bash
curl -s -X POST "http://127.0.0.1:$p/api/quit" -H "Origin: http://127.0.0.1:$p" -H "Authorization: Bearer $t"
sleep 6
tasklist | grep -i smartvpn || echo "no process"
sha256sum /c/Windows/System32/drivers/etc/hosts
```
Expected: 进程 0；sha 等于 BASELINE。

---

### Task 4: 探测行为的真机证据（用户点名的动态性）

- [ ] **Step 1:** 手动 `force_v4`：记录 `probe.at_ms`，等一个 `interval_s`，确认 `at_ms` 前进；触发一次变慢（例如临时把该域名解析指向黑洞或用小 `interval`）确认出现提前探测（`at_ms` 间隔小于 `interval_s`）。
- [ ] **Step 2:** 手动 `tunnel`：等待 ≥2 个 `interval_s`，确认 `probe.at_ms` **不变**。
- [ ] **Step 3:** 自动 `tunnel`（由分类器推导）：确认 `at_ms` 继续前进。
- [ ] **Step 4:** 用 `/api/runtime` 或日志计数确认"每轮一次 `sync_now`"（一轮内不出现两次）。

Expected: 四项全部符合；记录实际时间戳到报告。

---

### Task 5: 文档

**Files:** Modify `docs/STATUS.md`

- [ ] **Step 1:** 写入 BASELINE sha、启动即刻托管段内容、探测后地址、`GetHostAddresses` 输出、退出后 sha、Task 4 的时间戳证据。
- [ ] **Step 2:** 提交 `docs: managed hosts acceptance record`

## 验收

- Task 1–4 的命令输出全部符合 Expected；
- 基线来自"已清除托管段"的状态，而非运行中的旧块；
- 报告里包含时间戳，而非"应该是"的描述。
