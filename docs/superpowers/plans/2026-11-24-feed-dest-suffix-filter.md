# 底栏连接流「目的」过滤：主域名自动含子域（2026-11-24）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 底栏流量栏「目的」下拉里，凡是**已经观察到子域**的主域名（apex），选项自动标成「原名（含子域）」，选中它就能同时看到 apex 本身与它所有子域的连接；其余选项（完整子域名、IP）仍然精确匹配。

**Architecture:** 只改 `ui/public/policy.html` 的下拉构造与过滤谓词：`syncFeedFilters()` 在过滤之前算出「含子域」集合 `FEED_WILD`，`renderLiveConnections()` 用 `feedDestMatch()` 判定每一行。引擎、API、配置、hosts 一律不动。

**Tech Stack:** 静态 `ui/public/policy.html`（`crates/sv-control/ui-dist/policy.html` 为构建产物）；门禁 `node scripts/check-page.mjs`。

**Spec:** 本文即规格（用户 2026-11-24 口述 + Main 复核过的方案）。

---

## 0. 用户原话（验收基准）

1. 「你页面流量栏里边的过滤条件是域名完整匹配的，应该改成，在用户输入的只有主域名，没有主机名的时候，前面默认就是星号。」
2. 「我没让你改智能路由啊，我只让你改的底栏过滤。」

Main 复核时补的两条同等效力约束：

3. `app.example.com` 选中后必须匹配 `api.app.example.com`，但**不得**匹配 `evilapp.example.com`（标签边界，不是字符串后缀）。
4. 选中 `api.app.example.com` 时，只有在**确实观察到更深的主机**（例如 `x.api.app.example.com`）并因此把它标成「含子域」之后，才允许匹配它；否则它是精确匹配，不得匹配 `x.api.app.example.com`。

---

## 1. 现状（代码事实）

| 位置 | 现状 |
|---|---|
| `policy.html:1891` `feedDestOf(c)` | 行的小写目的：`c.name \|\| dstParts(c.remote).host`，已 `toLowerCase()` |
| `policy.html:1892-1906` `syncFeedFilters()` | 选项只来自 `LIVE_MAP` 里当前存活的行（`c.name \|\| host`，保留原大小写），`fill()` 用 `el._html` 去重后重建 `<select>`；末尾「选中值不在 `dests` 里就清空成全部目的」 |
| `policy.html:1956` | 过滤谓词 `feedDestOf(c)===FEED_DEST` —— **完整字符串相等**，这就是用户抱怨的点 |
| `policy.html:1943` | 行最后一次被看到后 35 秒从 `LIVE_MAP` 淘汰 |
| `policy.html:1954` | `syncFeedFilters()` 在过滤之前调用（同一个 `renderLiveConnections()` 调用内） |
| `policy.html:2486-2490` | `data-act="feedfilter"` 的 change 直接调 `renderLiveConnections()`，与「暂停刷新」无关 |

---

## 2. 判定模型（唯一一份）

### 2.0 范围边界

- **不新增自由文本输入框**，不加搜索框、不加「*」手输语法。
- 通配语义**只作用于下拉里已观察到的值**：一个字符串只有出现在 `LIVE_MAP` 的目的列里，才可能成为过滤条件；它是否带通配由观察数据决定，不由用户输入决定。
- 「全部应用」/「全部目的」两个空值选项、应用过滤、排序、行数上限、35 秒淘汰、`el._html` 去重全部保持原样。

### 2.1 `wild`：哪些观察值带「含子域」

`dests` = 当前 `LIVE_MAP` 里出现过的目的值（原大小写，去重排序）。

```text
v ∈ wild  ⟺  v 本身是观察到的目的  且  存在另一个观察到的目的 o，使 lower(o) 以 "." + lower(v) 结尾
```

- 判定**只在小写形式上做**；`dests` 里的值本身保留原大小写（选项文本与 `value` 都是原名）。
- 前缀必须是**点**，不是任意字符边界：`api.app.example.com` 以 `.app.example.com` 结尾 → `app.example.com` 进 wild；`evilapp.example.com` 不以 `.app.example.com` 结尾 → 不进。
- 一个值进不进 wild 只看**观察数据**，不看用户选了谁（§0 第 4 条）。
- IP 天然精确：没有任何观察到的目的会以 `.<IP 字面量>` 结尾，所以 IP 值不会进 wild。

### 2.2 选项文本

`wild` 里的选项渲染成 `原名（含子域）`，`value` 仍是原名（大小写不变）。非 wild 选项不变。

### 2.3 匹配谓词

`host` = `feedDestOf(c)`（已小写），`d` = `lower(FEED_DEST)`：

```text
匹配  ⟺  host === d   或   ( d ∈ wild  且  host 以 "." + d 结尾 )
```

IP 走第一条分支（精确）。应用过滤与目的过滤仍是 AND 叠加。

### 2.4 选中值比它自己那一行活得久

`FEED_DEST` 可能已经不在 `dests` 里（那一行被淘汰了），但仍有别的行匹配它（例如 apex 行没了、子域行还在）。此时：

- 只要 `LIVE_MAP` 里**还有任意一行**按 §2.3 匹配 `FEED_DEST`，就把它重新插回下拉并保持选中；它是当前某个观察目的的后缀时，标签同样带「（含子域）」。
  这个值自己已经不是观察目的，所以它的通配资格按「是不是当前某个观察目的的点边界后缀」现算（实现里就是把它临时补进 `FEED_WILD`，只影响这一个补回来的选项，不影响其它观察值的标记）。
- 一行都不匹配时才清成「全部目的」（现有行为）。

### 2.5 时序（为什么不需要额外刷新）

- `syncFeedFilters()` 在同一个 `renderLiveConnections()` 调用里先算 `wild` 再过滤（§1 表格第 5 行），所以**新出现的子域在同一次渲染里就被 apex 匹配**，不需要用户重新选一次。
- 「暂停刷新」下改任一过滤器都会直接调 `renderLiveConnections()`（§1 表格最后一行），`wild` 当场重算，不需要先恢复刷新。

---

## 3. 实现

### 3.1 `syncFeedFilters()` 一带（`policy.html:1890-1906`）

```js
let FEED_APP="",FEED_DEST="";
let FEED_WILD=new Set();   // 小写化的「含子域」目的值（§2.1）
function feedDestOf(c){return (c.name||dstParts(c.remote||"").host||"").toLowerCase()}
// v 是不是某个当前观察目的的真后缀（点边界），即它该不该带「含子域」
function hasSubDest(dests,v){const lv=String(v).toLowerCase();return dests.some(o=>o.toLowerCase().endsWith("."+lv))}
// 目的过滤谓词：精确名，或（被标成含子域时）点边界后缀
function feedDestMatch(host){
  if(!FEED_DEST)return true;
  const d=FEED_DEST.toLowerCase();
  return host===d||(FEED_WILD.has(d)&&host.endsWith("."+d));
}
function syncFeedFilters(){
  const apps=[...];                       // 不变
  const dests=[...].sort();               // 不变：原名
  FEED_WILD=new Set(dests.filter(v=>hasSubDest(dests,v)).map(v=>v.toLowerCase()));
  const fill=(el,first,values,current,wild)=>{
    const opts=[`<option value="">${first}</option>`].concat(
      values.map(v=>`<option value="${esc(v)}"${v===current?" selected":""}>`
        +`${esc(v)}${wild&&wild.has(v.toLowerCase())?"（含子域）":""}</option>`));
    ...
  };
  fill(document.getElementById("feedApp"),"全部应用",apps,FEED_APP,null);
  // 选中值可能比自己那一行活得久：还有行匹配就把它留在下拉里（§2.4）
  let keep=null;
  if(FEED_DEST&&!dests.includes(FEED_DEST)){
    // 它不再是观察值，但仍是当前某个观察目的的后缀 → 「含子域」标记照旧
    if(hasSubDest(dests,FEED_DEST))FEED_WILD.add(FEED_DEST.toLowerCase());
    if([...LIVE_MAP.values()].some(c=>feedDestMatch(feedDestOf(c))))keep=FEED_DEST;
  }
  fill(document.getElementById("feedDest"),"全部目的",keep?[...dests,keep].sort():dests,FEED_DEST,FEED_WILD);
  if(FEED_APP&&!apps.includes(FEED_APP)){FEED_APP="";document.getElementById("feedApp").value=""}
  if(FEED_DEST&&!dests.includes(FEED_DEST)&&!keep){FEED_DEST="";document.getElementById("feedDest").value=""}
}
```

### 3.2 过滤谓词（`policy.html:1956`）

```js
    .filter(c=>(!FEED_APP||c.proc===FEED_APP)&&feedDestMatch(feedDestOf(c)))
```

`syncFeedFilters()` 已在上一行调用，`FEED_WILD` 是本次渲染的值（§2.5）。

### 3.3 不做

不改 Rust、不改 `/api/connections`、不改 hosts/配置/引擎；不加输入框；不动 `feedApp` 语义；不动淘汰与排序。

---

## 4. 验收用例

| # | 场景 | 判据 |
|---|---|---|
| A | 观察到 `app.example.com` 与 `api.app.example.com` | apex 选项文本 `app.example.com（含子域）`，`value` 仍是 `app.example.com`；子域选项无标记 |
| B | 选中 apex | 匹配 `app.example.com` 与 `api.app.example.com`；**不**匹配 `evilapp.example.com` |
| C | 只观察到 `api.app.example.com`（无更深主机） | 无「（含子域）」标记；选中后不匹配 `x.api.app.example.com` |
| C2 | 再观察到 `x.api.app.example.com` | `api.app.example.com` 变「（含子域）」，选中后匹配 `x.api.app.example.com` |
| D | 观察到 IP `104.16.219.232` | 无标记；选中后只匹配该 IP |
| E | 先选中 apex，之后子域才出现 | 同一次渲染即匹配到子域，无需重选 |
| F | apex 行 35 秒被淘汰、子域行仍在 | 下拉里 apex 选项仍在且仍选中（带「（含子域）」），列表仍显示子域行 |
| G | 叠加应用过滤 | 应用 AND 目的，互不干扰 |
| H | 「暂停刷新」下切换过滤 | 立即按新 wild 重画，不需要恢复刷新 |

---

## 5. 命令

- [x] `node scripts/check-page.mjs ui/public/policy.html`
- [x] `cd ui && node build.mjs`
- [x] `node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html`
- [x] `cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html`
- [x] 逻辑用例：临时 harness（仓库外，跑完即删）把 `dstParts`/`esc`/§3.1 代码块与 §3.2 的 filter 表达式原样取出来，喂假 `LIVE_MAP` 跑 A–H（外加大小写混写、`name` 列驱动通配两条）：源文件与 dist 各 23 条断言全绿。
- [x] `git status` 只出现本方案文件 + 两个 UI 文件（+ 用户自己的未跟踪 `empty`），不提交。
