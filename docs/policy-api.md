# 策略配置 · 数据契约（界面与引擎之间）

界面只读写这一份结构；引擎只认这一份结构。任何一侧改动都要同步这里。

## 组

```json
{
  "groups": [
    {
      "id": "g1",
      "name": "全部走代理",
      "stages": {
        "gate1": { "name": "准入", "mode": "whitelist",
                   "entries": [ { "id": "e1", "app": "chrome.exe" } ] },
        "gate2": { "name": "拦截", "mode": "blacklist",
                   "entries": [ { "id": "e2", "domain": "ads.example" } ] },
        "decide": { "name": "分流",
                    "entries": [ { "id": "e3", "geo": "CN", "action": "direct" },
                                 { "id": "e4", "any": true, "action": "tunnel" } ],
                    "default": "tunnel" }
      },
      "nodes": {
        "groupName": "全部节点",
        "members": ["hk-example-1", "jp-example-4"],
        "static": "hk-example-1",
        "order": ["latency", "country", "cost"],
        "onFail": "next-by-order"
      },
      "smart": { "enabled": false }
    }
  ],
  "activeGroup": "g1"
}
```

约束：

- `mode`：`whitelist` | `blacklist`。
- 闸门的两个分支由 `mode` 唯一决定，没有可选项：
  白名单命中→继续、未命中→直连；黑名单命中→拦截、未命中→继续。
- `action`：`direct` | `tunnel`（阶段三没有拦截，拦截归前两段）。
- 条目字段互斥且可选：`app`、`domain`、`ip`、`port`、`geo`，全空表示 `any`。
- **没有源地址、源端口**：本机客户端，来源只有"哪个程序"。
- 枚举以外的值一律拒绝，不做猜测。

## 运行时（界面只读）

```json
{
  "kinds": { "tunnel": 250, "direct": 12, "block": 3 },
  "stages": [ { "in": 265, "exit": 12 }, { "in": 253, "exit": 1 }, { "in": 252, "exit": 252 } ],
  "entries": { "2:1": { "hits": 12, "packets": 340, "bytesIn": 21044, "bytesOut": 88310 } },
  "totals":   { "hits": 265, "packets": 900, "bytesIn": 1, "bytesOut": 2 },
  "unmatched":{ "hits": 3, "packets": 9, "bytesIn": 1, "bytesOut": 2 },
  "traces": [
    { "at": "21:17:05", "app": "unknown", "dst": "1.1.1.1:80",
      "refs": [[0, null], [1, null], [2, 1]],
      "steps": ["准入（黑名单）: 未命中 → 继续", "…"],
      "decision": "tunnel 0", "bytesIn": 75, "bytesOut": 824 }
  ]
}
```

- `kinds` 是三个独立计数器，不受 200 条轨迹缓冲限制。
- `stages`：每个阶段"进入/离开"的次数。
- `entries` 的键是 `阶段:条目序号`，与 `refs` 对齐，用来把计数贴到具体行。
- `unmatched`：最终不是由条目决定的流量。
- `traces[].refs`：`[阶段, 条目序号|null]`，点击轨迹行时高亮对应条目。

## 节点与探测

- `GET /api/nodes` → `[{name, server, port, multiplier, latency_ms|null, alive}]`
  `latency_ms` 取最近一次探测结果，未测过为 null。
- `POST /api/probe` → `[{node, latency_ms|null, ok}]`，每次调用即一轮实测（1.5 s 超时）。
  服务端只给快照；采样历史与 EWMA 由页面在内存里累积，关窗即停，不落盘。

## 生效方式

写接口返回成功即表示引擎已加载新配置（引擎每秒比对文件时间戳，无需重启）。
