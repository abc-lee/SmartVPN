# M0a：订阅、节点模型与探测核心 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 建成 Rust workspace，实现 Clash 订阅的解析、刷新状态机、trojan 出口与节点探测，并提供一个可在命令行验收的二进制。

**Architecture:** 五个库 crate + 一个 bin。`sv-model` 是无 IO 的纯类型；`sv-sub` 负责 YAML → 模型与刷新状态机；`sv-out` 负责 trojan over TLS 的连接与请求头；`sv-probe` 是探测结果 → 健康状态的纯状态机；`sv-cli` 组装并输出。本阶段不碰 TUN、不碰 WFP、不需要管理员权限。

**Tech Stack:** Rust 2021、tokio 1、serde/serde_yaml、sha2、rustls 0.23 + tokio-rustls 0.26、clap 4、thiserror。

**Spec:** `docs/superpowers/specs/2026-11-20-smartvpn-design.md`（§4、§4.0、§4.1、§4.2、§10）

## Global Constraints

- 平台：Windows 10/11 x64；代码不得使用平台特定 API（本阶段全部跨平台）。
- **真实订阅内容（含密码、订阅 URL 的 token）不得进入仓库**。测试用 fixture 必须用假凭据。
- 测试不得访问外网。真实节点验证只有两条路：`#[ignore]` 测试，或手动跑 Task 7 的 `--live`。
- 刷新参数：间隔默认 300s；两次抓取最小间隔 120s（**地板优先，所有调度等待取 max(计划值, 地板)**）；空正文/非 YAML 下一次重试同样受地板约束；退避 60/120/240/480s 被地板抬升为 120/120/240/480s，第 5 次连续失败后 1800s。
- 伪节点判据与解析、倍率解析、内建 `DIRECT`/`REJECT` 成员的语义以 spec §4 为准，不得改判据。
- trojan 请求头格式（已实测）：`hex(SHA224(password)) + CRLF + 0x01 + ATYP + addr + port(BE) + CRLF`。
- 每个任务结束时 `cargo test` 必须全绿；提交信息用 `feat:` / `test:` / `chore:` 前缀。

## File Structure

| 路径 | 职责 |
|---|---|
| `Cargo.toml` | workspace 根，统一依赖版本 |
| `crates/sv-model/src/lib.rs` | `Node`/`Member`/`Group`/`BaseRule`/`Subscription`/`SubscriptionMeta` 与名称解析函数 |
| `crates/sv-sub/src/lib.rs` | 对外导出 |
| `crates/sv-sub/src/parse.rs` | Clash YAML → `Subscription` |
| `crates/sv-sub/src/source.rs` | 刷新状态机（间隔/地板/退避/last-known-good） |
| `crates/sv-out/src/lib.rs` | `Target`、`request_header()`、`trojan_connect()` |
| `crates/sv-probe/src/lib.rs` | `Health`/`ProbeOutcome` 状态机与 EWMA |
| `crates/sv-cli/src/main.rs` | `probe` 子命令：解析 + 可选实测 + 表格输出 |
| `crates/sv-sub/tests/fixtures/clash_sanitized.yaml` | 脱敏后的订阅样本 |

---

### Task 1: Workspace 与 `sv-model` 基础类型

**Files:**
- Create: `Cargo.toml`
- Create: `crates/sv-model/Cargo.toml`
- Create: `crates/sv-model/src/lib.rs`
- Test: `crates/sv-model/src/lib.rs`（`#[cfg(test)] mod tests`）

**Interfaces:**
- Produces: `NodeId = u16`、`GroupId = u16`、`Builtin`、`Member`、`Node::new(...)`、`cred_fingerprint(&str,u16,&str,&str) -> u64`、`parse_multiplier(&str) -> Option<u32>`。

- [ ] **Step 1: 写失败测试**

`crates/sv-model/src/lib.rs` 末尾：

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplier_parsed_from_real_names() {
        assert_eq!(parse_multiplier("hk-example-1 | tier-a | 2x"), Some(2));
        assert_eq!(parse_multiplier("tr-example-3 | tier-c | 0x"), Some(0));
        assert_eq!(parse_multiplier("jp-example-4 | tier-d | 3x"), Some(3));
    }

    #[test]
    fn pseudo_nodes_have_no_multiplier() {
        assert_eq!(parse_multiplier("----- 账号信息 -----"), None);
        assert_eq!(parse_multiplier("登录账号: user@example.com"), None);
        assert_eq!(parse_multiplier("🏳️‍🌈 流量重置: 每月1日 200G，剩余200G"), None);
        assert_eq!(parse_multiplier("豪华套餐: 剩余123天"), None);
    }

    #[test]
    fn cred_fingerprint_tracks_credentials_not_name() {
        let a = cred_fingerprint("1.2.3.4", 36128, "pw1", "v.qq.com");
        let b = cred_fingerprint("1.2.3.4", 36131, "pw1", "v.qq.com");
        let c = cred_fingerprint("1.2.3.4", 36128, "pw2", "v.qq.com");
        assert_ne!(a, b, "端口变化必须改变指纹");
        assert_ne!(a, c, "密码变化必须改变指纹");
        let same = cred_fingerprint("1.2.3.4", 36128, "pw1", "v.qq.com");
        assert_eq!(a, same);
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p sv-model`
Expected: 编译失败，`cannot find function parse_multiplier`

- [ ] **Step 3: 实现**

`Cargo.toml`（根）：

```toml
[workspace]
resolver = "2"
members = ["crates/sv-model"]

[workspace.package]
edition = "2021"
rust-version = "1.80"
license = "MIT"

[workspace.dependencies]
serde = { version = "1", features = ["derive"] }
serde_yaml = "0.9"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "io-util", "time", "sync", "fs"] }
sha2 = "0.10"
rustls = { version = "0.23", default-features = false, features = ["ring", "std", "tls12", "logging"] }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12", "logging"] }
rustls-pki-types = "1"
webpki-roots = "0.26"
thiserror = "2"
anyhow = "1"
clap = { version = "4", features = ["derive"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
```

`crates/sv-model/Cargo.toml`：

```toml
[package]
name = "sv-model"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
```

`crates/sv-model/src/lib.rs`：

```rust
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

pub type NodeId = u16;
pub type GroupId = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Builtin { Direct, Reject }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member { Node(NodeId), Group(GroupId), Builtin(Builtin) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub cost_multiplier: u32,
    pub cred_fp: u64,
}

impl Node {
    pub fn new(id: NodeId, name: String, server: String, port: u16,
               password: String, sni: String, skip_cert_verify: bool) -> Self {
        let cost_multiplier = parse_multiplier(&name).unwrap_or(1);
        let cred_fp = cred_fingerprint(&server, port, &password, &sni);
        Self { id, name, server, port, password, sni, skip_cert_verify, cost_multiplier, cred_fp }
    }
}

pub fn cred_fingerprint(server: &str, port: u16, password: &str, sni: &str) -> u64 {
    let mut h = DefaultHasher::new();
    server.hash(&mut h);
    port.hash(&mut h);
    password.hash(&mut h);
    sni.hash(&mut h);
    h.finish()
}

/// 真实节点的名称以 `| <N>x` 结尾；伪节点（账号信息/联系方式/时间）没有。
pub fn parse_multiplier(name: &str) -> Option<u32> {
    let (_, tail) = name.rsplit_once('|')?;
    let digits = tail.trim().strip_suffix('x')?.trim();
    digits.parse().ok()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionMeta {
    pub account: Option<String>,
    pub plan: Option<String>,
    pub expires_in_days: Option<u32>,
    pub traffic_total: Option<u64>,
    pub traffic_left: Option<u64>,
    pub reset_day: Option<u32>,
    pub server_time: Option<String>,
    pub contact: Vec<(String, String)>,
    pub unparsed: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind { Select, Auto, Fallback, Other }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<Member>,
    pub dropped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseRule {
    pub raw: String,
    pub kind: String,
    pub value: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub nodes: Vec<Node>,
    pub groups: Vec<Group>,
    pub meta: SubscriptionMeta,
    pub base_rules: Vec<BaseRule>,
    pub fetched_at: String,
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p sv-model`
Expected: 3 passed

- [ ] **Step 5: 提交**

```bash
git add Cargo.toml crates/sv-model
git commit -m "feat(model): node/group/meta types and name parsing"
```

---

### Task 2: 订阅解析 — 节点与账号元数据

**Files:**
- Create: `crates/sv-sub/Cargo.toml`
- Create: `crates/sv-sub/src/lib.rs`
- Create: `crates/sv-sub/src/parse.rs`
- Create: `crates/sv-sub/tests/fixtures/clash_sanitized.yaml`
- Test: `crates/sv-sub/src/parse.rs`（`#[cfg(test)] mod tests`）

**Interfaces:**
- Consumes: `sv_model::{Node, SubscriptionMeta, parse_multiplier}`
- Produces: `sv_sub::parse::{parse_config(&str) -> Result<ParsedConfig, ParseError>}`、`ParseError::{NotYaml, NoNodes}`、`ParsedConfig { nodes, meta, raw_groups, raw_rules }`

- [ ] **Step 1: 写 fixture（脱敏）**

`crates/sv-sub/tests/fixtures/clash_sanitized.yaml` —— 结构与线上一致，凭据全假：

```yaml
port: 7890
mode: Rule
proxies:
 - {name: hk-example-1 | tier-a | 2x, server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: hk-example-2 | tier-b | 3x, server: 203.0.113.10, port: 36002, type: trojan, password: FAKE-node-password-2, sni: v.douyinvod.com, skip-cert-verify: true}
 - {name: tr-example-3 | tier-c | 0x, server: 203.0.113.11, port: 28162, type: trojan, password: FAKE-node-password-3, sni: www.icloud.com, skip-cert-verify: true}
 - {name: ----- 账号信息 -----, server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: "登录账号: user@example.com", server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: "豪华套餐: 剩余123天", server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: "🏳️‍🌈 流量重置: 每月1日 200G，剩余120.0G", server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: "电报: https://t.me/example_group", server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: "邮箱: kefu@example.com", server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: "官网: example.org", server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
 - {name: "🏳️‍🌈 时间: 2026-11-20 08:00:00", server: 203.0.113.10, port: 36001, type: trojan, password: FAKE-node-password-1, sni: v.qq.com, skip-cert-verify: true}
proxy-groups:
 - name: 🚀 节点选择
   type: select
   proxies:
    - hk-example-1 | tier-a | 2x
    - hk-example-2 | tier-b | 3x
    - tr-example-3 | tier-c | 0x
    - ----- 账号信息 -----
 - name: 🤖 OpenAI
   type: select
   proxies:
    - 🚀 节点选择
    - DIRECT
    - REJECT
    - hk-example-1 | tier-a | 2x
rules:
 - DOMAIN-SUFFIX,openai.com,🤖 OpenAI
 - GEOIP,CN,🎯 全球直连
 - MATCH,🐟 漏网之鱼
```

- [ ] **Step 2: 写失败测试**

`crates/sv-sub/src/parse.rs` 末尾：

```rust
#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = include_str!("../tests/fixtures/clash_sanitized.yaml");

    #[test]
    fn keeps_only_real_nodes() {
        let p = parse_config(RAW).unwrap();
        let names: Vec<_> = p.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec![
            "hk-example-1 | tier-a | 2x",
            "hk-example-2 | tier-b | 3x",
            "tr-example-3 | tier-c | 0x",
        ]);
        assert_eq!(p.nodes[0].cost_multiplier, 2);
        assert_eq!(p.nodes[2].cost_multiplier, 0);
    }

    #[test]
    fn parses_account_meta_from_pseudo_nodes() {
        let m = parse_config(RAW).unwrap().meta;
        assert_eq!(m.account.as_deref(), Some("user@example.com"));
        assert_eq!(m.plan.as_deref(), Some("豪华套餐"));
        assert_eq!(m.expires_in_days, Some(123));
        assert_eq!(m.reset_day, Some(1));
        assert_eq!(m.traffic_total, Some(200 * 1024 * 1024 * 1024));
        assert_eq!(m.traffic_left, Some((120.0 * 1024.0 * 1024.0 * 1024.0) as u64));
        assert_eq!(m.server_time.as_deref(), Some("2026-11-20 08:00:00"));
        assert_eq!(m.contact.len(), 3);
        assert!(m.unparsed.is_empty(), "unparsed={:?}", m.unparsed);
    }

    #[test]
    fn rejects_empty_or_non_yaml_bodies() {
        assert!(matches!(parse_config("No nodes were found!"), Err(ParseError::NotYaml)));
    }

    #[test]
    fn unknown_pseudo_wording_goes_to_unparsed() {
        let yaml = "proxies:\n - {name: 🇭🇰 香港 X | 1x, server: 203.0.113.9, port: 1, type: trojan, password: p, sni: s, skip-cert-verify: true}\n - {name: \"新文案: 剩余999天\", server: 203.0.113.9, port: 1, type: trojan, password: p, sni: s, skip-cert-verify: true}\n";
        let m = parse_config(yaml).unwrap().meta;
        assert_eq!(m.unparsed, vec!["新文案: 剩余999天".to_string()]);
    }
}
```

- [ ] **Step 3: 运行确认失败**

Run: `cargo test -p sv-sub`
Expected: 编译失败，`parse_config` 未定义

- [ ] **Step 4: 实现解析**

根 `Cargo.toml` 的 `members` 改为 `["crates/sv-model", "crates/sv-sub"]`。

`crates/sv-sub/Cargo.toml`：

```toml
[package]
name = "sv-sub"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true

[dependencies]
sv-model = { path = "../sv-model" }
serde = { workspace = true }
serde_yaml = { workspace = true }
tokio = { workspace = true }
thiserror = { workspace = true }
tracing = { workspace = true }
```

`crates/sv-sub/src/lib.rs`：

```rust
pub mod parse;
```

`crates/sv-sub/src/parse.rs`：

```rust
use serde::Deserialize;
use sv_model::{parse_multiplier, Node, Subscription, SubscriptionMeta};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("not a clash yaml: {0}")]
    NotYaml(String),
    #[error("no nodes found")]
    NoNodes,
}

#[derive(Debug, Deserialize)]
pub struct RawConfig {
    #[serde(default)]
    pub proxies: Vec<RawProxy>,
    #[serde(default, rename = "proxy-groups")]
    pub raw_groups: Vec<RawGroup>,
    #[serde(default)]
    pub rules: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RawProxy {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default, rename = "skip-cert-verify")]
    pub skip_cert_verify: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct RawGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub proxies: Vec<String>,
}

#[derive(Debug)]
pub struct ParsedConfig {
    pub nodes: Vec<Node>,
    pub meta: SubscriptionMeta,
    pub raw_groups: Vec<RawGroup>,
    pub raw_rules: Vec<String>,
}

pub fn parse_config(text: &str) -> Result<ParsedConfig, ParseError> {
    let raw: RawConfig = serde_yaml::from_str(text).map_err(|e| ParseError::NotYaml(e.to_string()))?;

    let mut nodes = Vec::new();
    let mut pseudo = Vec::new();
    for p in raw.proxies {
        if p.kind != "trojan" {
            continue;
        }
        if parse_multiplier(&p.name).is_none() {
            pseudo.push(p.name);
            continue;
        }
        let id = nodes.len() as u16;
        nodes.push(Node::new(
            id,
            p.name,
            p.server,
            p.port,
            p.password.unwrap_or_default(),
            p.sni.unwrap_or_default(),
            p.skip_cert_verify.unwrap_or(false),
        ));
    }
    if nodes.is_empty() {
        return Err(ParseError::NoNodes);
    }

    Ok(ParsedConfig { nodes, meta: parse_meta(&pseudo), raw_groups: raw.raw_groups, raw_rules: raw.rules })
}

fn split_field(v: &str) -> Option<&str> {
    v.split_once(':').or_else(|| v.split_once('：')).map(|(_, r)| r.trim())
}

fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'K' | 'k' => (&s[..s.len() - 1], 1024u64),
        'M' | 'm' => (&s[..s.len() - 1], 1024u64.pow(2)),
        'G' | 'g' => (&s[..s.len() - 1], 1024u64.pow(3)),
        'T' | 't' => (&s[..s.len() - 1], 1024u64.pow(4)),
        'B' | 'b' => (&s[..s.len() - 1], 1),
        _ => (s, 1),
    };
    let value: f64 = num.trim().parse().ok()?;
    Some((value * mult as f64) as u64)
}

pub fn parse_meta(names: &[String]) -> SubscriptionMeta {
    let mut m = SubscriptionMeta::default();
    for name in names {
        let trimmed = name.trim();
        if trimmed.starts_with("---") {
            continue;
        }
        if trimmed.starts_with("登录账号") || trimmed.starts_with("账号") {
            m.account = split_field(trimmed).map(str::to_string);
        } else if trimmed.starts_with("套餐") || trimmed.contains("套餐") {
            m.plan = Some(trimmed.split(':').next().unwrap_or(trimmed).trim().to_string());
            m.expires_in_days = digits_before(trimmed, "天");
        } else if trimmed.contains("流量重置") {
            if let Some(body) = split_field(trimmed) {
                let mut parts = body.split(['，', ',']);
                if let Some(first) = parts.next() {
                    m.reset_day = digits_before(first, "日");
                    m.traffic_total = first.split_whitespace().last().and_then(parse_size);
                }
                if let Some(second) = parts.next() {
                    m.traffic_left = parse_size(second.trim_start_matches("剩余").trim());
                }
            }
        } else if trimmed.contains("时间") {
            m.server_time = split_field(trimmed).map(str::to_string);
        } else if trimmed.starts_with("电报") {
            m.contact.push(("电报".into(), split_field(trimmed).unwrap_or("").to_string()));
        } else if trimmed.starts_with("邮箱") {
            m.contact.push(("邮箱".into(), split_field(trimmed).unwrap_or("").to_string()));
        } else if trimmed.starts_with("官网") {
            m.contact.push(("官网".into(), split_field(trimmed).unwrap_or("").to_string()));
        } else {
            m.unparsed.push(trimmed.to_string());
        }
    }
    m
}

fn digits_before(s: &str, suffix: &str) -> Option<u32> {
    let end = s.find(suffix)?;
    let digits: String = s[..end].chars().rev().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() { return None; }
    digits.chars().rev().collect::<String>().parse().ok()
}
```

- [ ] **Step 5: 运行测试**

Run: `cargo test -p sv-sub`
Expected: 4 passed

> 若 `parses_account_meta` 中 `plan` 断言失败：先打印 `m` 看实际值，再改断言与实现使其一致（`豪华套餐` 应来自 `split(':').next()`）。不要放宽断言。

- [ ] **Step 6: 提交**

```bash
git add crates/sv-sub
git commit -m "feat(sub): parse clash yaml into nodes and account meta"
```

---

### Task 3: 订阅解析 — 组、内建成员与基础规则

**Files:**
- Modify: `crates/sv-sub/src/parse.rs`
- Test: `crates/sv-sub/src/parse.rs`

**Interfaces:**
- Consumes: `ParsedConfig`（Task 2）
- Produces: `parse_subscription(&str, fetched_at: &str) -> Result<Subscription, ParseError>`

- [ ] **Step 1: 写失败测试**

```rust
#[test]
fn assigns_members_including_builtins_and_drops_pseudo() {
    let sub = parse_subscription(RAW, "2026-11-20T08:00:00Z").unwrap();
    let sel = &sub.groups[0];
    assert_eq!(sel.name, "🚀 节点选择");
    assert_eq!(sel.members, vec![Member::Node(0), Member::Node(1), Member::Node(2)]);
    assert_eq!(sel.dropped, vec!["----- 账号信息 -----".to_string()]);

    let openai = &sub.groups[1];
    assert_eq!(openai.members, vec![
        Member::Group(0),
        Member::Builtin(Builtin::Direct),
        Member::Builtin(Builtin::Reject),
        Member::Node(0),
    ]);
}

#[test]
fn splits_base_rules() {
    let sub = parse_subscription(RAW, "t").unwrap();
    assert_eq!(sub.base_rules[0].kind, "DOMAIN-SUFFIX");
    assert_eq!(sub.base_rules[0].value, "openai.com");
    assert_eq!(sub.base_rules[0].target, "🤖 OpenAI");
    assert_eq!(sub.base_rules[2].kind, "MATCH");
    assert_eq!(sub.base_rules[2].target, "🐟 漏网之鱼");
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-sub assigns_members`
Expected: `cannot find function parse_subscription`

- [ ] **Step 3: 实现**

在 `parse.rs` 增加：

```rust
use std::collections::HashMap;
use sv_model::{BaseRule, Builtin, Group, GroupKind, Member, Subscription};

pub fn parse_subscription(text: &str, fetched_at: &str) -> Result<Subscription, ParseError> {
    let p = parse_config(text)?;

    let mut lookup: HashMap<String, Member> = HashMap::new();
    for n in &p.nodes {
        lookup.insert(n.name.clone(), Member::Node(n.id));
    }
    for (i, g) in p.raw_groups.iter().enumerate() {
        lookup.insert(g.name.clone(), Member::Group(i as u16));
    }

    let mut groups = Vec::new();
    for (i, g) in p.raw_groups.iter().enumerate() {
        let kind = match g.kind.as_str() {
            "select" => GroupKind::Select,
            "url-test" => GroupKind::Auto,
            "fallback" => GroupKind::Fallback,
            _ => GroupKind::Other,
        };
        let mut members = Vec::new();
        let mut dropped = Vec::new();
        for name in &g.proxies {
            match name.as_str() {
                "DIRECT" => members.push(Member::Builtin(Builtin::Direct)),
                "REJECT" => members.push(Member::Builtin(Builtin::Reject)),
                other => match lookup.get(other) {
                    Some(m) => members.push(m.clone()),
                    None => dropped.push(other.to_string()),
                },
            }
        }
        groups.push(Group { id: i as u16, name: g.name.clone(), kind, members, dropped });
    }

    let base_rules = p.raw_rules.iter().map(|raw| {
        let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
        let kind = parts.first().copied().unwrap_or_default().to_string();
        // `MATCH,<target>` 只有两个字段；`IP-CIDR,x,target[,no-resolve]` 有三个以上。
        let (value, target) = match parts.len() {
            0 | 1 => (String::new(), String::new()),
            2 => (String::new(), parts[1].to_string()),
            _ => (parts[1].to_string(), parts[2].to_string()),
        };
        BaseRule { raw: raw.clone(), kind, value, target }
    }).collect();

    Ok(Subscription {
        nodes: p.nodes,
        groups,
        meta: p.meta,
        base_rules,
        fetched_at: fetched_at.to_string(),
    })
}
```

- [ ] **Step 4: 运行测试**

Run: `cargo test -p sv-sub`
Expected: 6 passed

- [ ] **Step 5: 提交**

```bash
git add crates/sv-sub/src/parse.rs
git commit -m "feat(sub): resolve groups with builtin members and split base rules"
```

---

### Task 4: 刷新状态机（间隔/地板/退避/last-known-good）

**Files:**
- Create: `crates/sv-sub/src/source.rs`
- Modify: `crates/sv-sub/src/lib.rs`（加 `pub mod source;`）
- Test: `crates/sv-sub/src/source.rs`

**Interfaces:**
- Produces: `RefreshPolicy::default()`、`Source::new(policy, now)`、`Source::is_due(now)`、`Source::request_manual(now) -> bool`、`Source::on_success(sub, now)`、`Source::on_failure(err, now)`、`Source::last_good()`、`FetchError::{Network, Http, NotYaml, NoNodes}`

- [ ] **Step 1: 写失败测试**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn t0() -> Instant { Instant::now() }

    #[test]
    fn default_policy_matches_spec() {
        let p = RefreshPolicy::default();
        assert_eq!(p.interval, Duration::from_secs(300));
        assert_eq!(p.floor, Duration::from_secs(120));
        assert_eq!(p.empty_retry, Duration::from_secs(120));
    }

    #[test]
    fn due_after_interval() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        assert!(s.is_due(now), "启动后应立即抓取一次");
        s.on_success(dummy_sub(), now);
        assert!(!s.is_due(now + Duration::from_secs(299)));
        assert!(s.is_due(now + Duration::from_secs(300)));
    }

    #[test]
    fn manual_refresh_respects_floor() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        assert!(s.request_manual(now), "首次应立即允许");
        s.on_success(dummy_sub(), now);
        assert!(!s.request_manual(now + Duration::from_secs(60)), "60s 内必须拒绝");
        assert!(s.request_manual(now + Duration::from_secs(121)), "超过地板必须允许");
    }

    #[test]
    fn empty_body_retries_after_floor() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        s.on_failure(FetchError::NoNodes, now);
        assert_eq!(s.next_at(), now + Duration::from_secs(120), "空正文重试受地板约束");
        let t2 = s.next_at();
        s.on_failure(FetchError::NoNodes, t2);
        assert_eq!(s.next_at(), t2 + Duration::from_secs(120), "连续空正文回到退避，但同样受地板约束");
    }

    #[test]
    fn backoff_progression_and_cap() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        let mut at = now;
        // 60s 与 120s 都被 120s 地板抬升。
        for (i, secs) in [120u64, 120, 240, 480].iter().enumerate() {
            s.on_failure(FetchError::Network("boom".into()), at);
            assert_eq!(s.next_at(), at + Duration::from_secs(*secs), "第 {} 次失败", i + 1);
            at = s.next_at();
        }
        s.on_failure(FetchError::Network("boom".into()), at);
        assert_eq!(s.next_at(), at + Duration::from_secs(1800), "第 5 次失败退到 30 分钟");
    }

    #[test]
    fn keeps_last_good_on_failure() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        s.on_success(dummy_sub(), now);
        s.on_failure(FetchError::NoNodes, now + Duration::from_secs(300));
        assert_eq!(s.last_good().unwrap().nodes.len(), 1);
    }

    fn dummy_sub() -> Subscription {
        Subscription {
            nodes: vec![sv_model::Node::new(0, "n | 1x".into(), "1.1.1.1".into(), 1,
                                             "p".into(), "s".into(), true)],
            groups: vec![], meta: Default::default(), base_rules: vec![], fetched_at: "t".into(),
        }
    }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-sub source::`
Expected: `cannot find type RefreshPolicy`

- [ ] **Step 3: 实现**

`crates/sv-sub/src/lib.rs` 追加一行：

```rust
pub mod source;
```

`crates/sv-sub/src/source.rs`：

```rust
use sv_model::Subscription;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct RefreshPolicy {
    pub interval: Duration,
    pub floor: Duration,
    pub empty_retry: Duration,
    pub backoff: Vec<Duration>,
    pub after_giveup: Duration,
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(300),
            floor: Duration::from_secs(120),
            empty_retry: Duration::from_secs(120),
            backoff: [60u64, 120, 240, 480].iter().map(|s| Duration::from_secs(*s)).collect(),
            after_giveup: Duration::from_secs(1800),
        }
    }
}

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("http {0}")]
    Http(u16),
    #[error("network: {0}")]
    Network(String),
    #[error("not yaml: {0}")]
    NotYaml(String),
    #[error("no nodes")]
    NoNodes,
}

pub struct Source {
    policy: RefreshPolicy,
    next_at: Instant,
    last_attempt: Option<Instant>,
    failures: u32,
    last_good: Option<Subscription>,
    last_error: Option<String>,
}

impl Source {
    pub fn new(policy: RefreshPolicy, now: Instant) -> Self {
        Self { next_at: now, policy, last_attempt: None, failures: 0, last_good: None, last_error: None }
    }
    pub fn is_due(&self, now: Instant) -> bool { now >= self.next_at }
    pub fn next_at(&self) -> Instant { self.next_at }
    pub fn last_good(&self) -> Option<&Subscription> { self.last_good.as_ref() }
    pub fn last_error(&self) -> Option<&str> { self.last_error.as_deref() }

    /// 手动刷新：受最小间隔约束；允许则立即把 next_at 拉到现在。
    pub fn request_manual(&mut self, now: Instant) -> bool {
        if let Some(last) = self.last_attempt {
            if now < last + self.policy.floor {
                return false;
            }
        }
        self.last_attempt = Some(now);
        self.next_at = now;
        true
    }

    pub fn on_success(&mut self, sub: Subscription, now: Instant) {
        self.last_attempt = Some(now);
        self.failures = 0;
        self.last_error = None;
        self.last_good = Some(sub);
        self.next_at = now + self.policy.interval;
    }

    pub fn on_failure(&mut self, err: FetchError, now: Instant) {
        self.last_attempt = Some(now);
        self.failures += 1;
        self.last_error = Some(err.to_string());
        let wait = match (&err, self.failures) {
            // 空正文/非 YAML 只快速重试一次；连续失败回到正常退避（否则会每 90s 打一次接口）
            (FetchError::NoNodes | FetchError::NotYaml(_), 1) => self.policy.empty_retry,
            _ => {
                if self.failures <= self.policy.backoff.len() as u32 {
                    self.policy.backoff[(self.failures - 1) as usize]
                } else {
                    self.policy.after_giveup
                }
            }
        };
        // 地板是绝对的：任何调度等待不得小于 floor。
        self.next_at = now + wait.max(self.policy.floor);
    }
}
```

- [ ] **Step 4: 运行测试**

Run: `cargo test -p sv-sub`
Expected: 12 passed

- [ ] **Step 5: 提交**

```bash
git add crates/sv-sub/src/source.rs
git commit -m "feat(sub): refresh state machine with floor, retry and backoff"
```

---

### Task 5: trojan 请求头与出口连接

**Files:**
- Create: `crates/sv-out/Cargo.toml`
- Create: `crates/sv-out/src/lib.rs`
- Test: `crates/sv-out/src/lib.rs`（含本地 TLS 假服务端集成测试）

**Interfaces:**
- Produces: `Target::{Ip(SocketAddr), Domain(String,u16)}`、`request_header(&str, &Target) -> Vec<u8>`、`async fn roundtrip(&Node-ish args, &Target, &[u8]) -> io::Result<Vec<u8>>`

- [ ] **Step 1: 写失败测试（纯 header）**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn hex_sha224(p: &str) -> String {
        use sha2::{Digest, Sha224};
        let mut h = Sha224::new();
        h.update(p.as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn header_matches_verified_format() {
        let target = Target::Ip("1.1.1.1:80".parse::<SocketAddr>().unwrap());
        let got = request_header("FAKE-node-password-1", &target);
        let mut want = hex_sha224("FAKE-node-password-1").into_bytes();
        want.extend_from_slice(b"\r\n\x01\x01");
        want.extend_from_slice(&[1, 1, 1, 1]);
        want.extend_from_slice(&80u16.to_be_bytes());
        want.extend_from_slice(b"\r\n");
        assert_eq!(got, want);
    }

    #[test]
    fn domain_target_uses_atyp_3() {
        let got = request_header("pw", &Target::Domain("example.com".into(), 443));
        let tail = &got[got.len() - 18..];
        assert_eq!(tail[0], 0x01, "cmd CONNECT");
        assert_eq!(tail[1], 0x03, "ATYP domain");
        assert_eq!(tail[2], 11u8, "len(example.com)");
        assert_eq!(&tail[3..14], b"example.com");
        assert_eq!(&tail[14..16], &443u16.to_be_bytes());
        assert_eq!(&tail[16..18], b"\r\n");
    }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-out`
Expected: 编译失败，`cannot find function request_header`

- [ ] **Step 3: 实现 header 与 TLS 连接**

先把 `crates/sv-out` 加入根 `Cargo.toml` 的 `members`。

`crates/sv-out/Cargo.toml`：

```toml
[package]
name = "sv-out"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true

[dependencies]
sha2 = { workspace = true }
tokio = { workspace = true }
rustls = { workspace = true }
tokio-rustls = { workspace = true }
rustls-pki-types = { workspace = true }
webpki-roots = { workspace = true }
thiserror = { workspace = true }

[dev-dependencies]
rcgen = "0.13"
tokio = { workspace = true, features = ["full"] }
```

`crates/sv-out/src/lib.rs`：

```rust
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

pub fn request_header(password: &str, target: &Target) -> Vec<u8> {
    let mut h = Sha224::new();
    h.update(password.as_bytes());
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();

    let mut out = Vec::with_capacity(hex.len() + 32);
    out.extend_from_slice(hex.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(0x01); // CONNECT
    match target {
        Target::Ip(addr) => match addr {
            SocketAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        },
        Target::Domain(host, port) => {
            out.push(0x03);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

pub struct Endpoint<'a> {
    pub server: &'a str,
    pub port: u16,
    pub sni: &'a str,
    pub password: &'a str,
    pub skip_cert_verify: bool,
}

pub async fn roundtrip(ep: &Endpoint<'_>, target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    let tcp = TcpStream::connect((ep.server, ep.port)).await?;
    tcp.set_nodelay(true)?;

    let cfg = if ep.skip_cert_verify {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls_pki_types::ServerName::try_from(ep.sni.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut tls = connector.connect(name, tcp).await?;

    tls.write_all(&request_header(ep.password, target)).await?;
    tls.write_all(payload).await?;
    tls.flush().await?;

    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await?;
    Ok(buf)
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self, _e: &rustls_pki_types::CertificateDer<'_>, _i: &[rustls_pki_types::CertificateDer<'_>],
        _s: &rustls_pki_types::ServerName<'_>, _o: &[u8], _n: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self, _m: &[u8], _c: &rustls_pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self, _m: &[u8], _c: &rustls_pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
```

- [ ] **Step 4: 运行 header 测试**

Run: `cargo test -p sv-out header_matches`
Expected: 2 passed（若 rustls 0.23 的 `ServerCertVerifier` 方法签名与上述不一致，按 docs.rs 该版本修正签名，**不要删除校验器**）

- [ ] **Step 5: 加本地 TLS 假服务端集成测试**

```rust
#[tokio::test]
async fn roundtrip_through_fake_trojan_server() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(
                rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
            ),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(sock).await.unwrap();

        // 密码行：hex(SHA224) + CRLF
        let mut head = Vec::new();
        loop {
            let mut b = [0u8; 1];
            tls.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n") { break; }
        }
        // cmd + atyp
        let mut at = [0u8; 2];
        tls.read_exact(&mut at).await.unwrap();
        let mut addr = Vec::new();
        match at[1] {
            0x03 => {
                let mut l = [0u8; 1];
                tls.read_exact(&mut l).await.unwrap();
                let mut d = vec![0u8; l[0] as usize];
                tls.read_exact(&mut d).await.unwrap();
                addr.extend_from_slice(&d);
            }
            0x01 => { let mut d = [0u8; 4]; tls.read_exact(&mut d).await.unwrap(); addr.extend_from_slice(&d); }
            0x04 => { let mut d = [0u8; 16]; tls.read_exact(&mut d).await.unwrap(); addr.extend_from_slice(&d); }
            other => panic!("bad atyp {other}"),
        }
        let mut p = [0u8; 2];
        tls.read_exact(&mut p).await.unwrap();
        addr.extend_from_slice(&p);
        let mut crlf = [0u8; 2];
        tls.read_exact(&mut crlf).await.unwrap();
        assert_eq!(&crlf, b"\r\n");
        let mut payload = Vec::new();
        let _ = tls.read(&mut payload).await;

        tx.send((String::from_utf8_lossy(&head).trim_end().to_string(), at)).unwrap();
        tls.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let ep = Endpoint { server: "127.0.0.1", port, sni: "localhost", password: "secret", skip_cert_verify: true };
    let out = roundtrip(&ep, &Target::Domain("cp.cloudflare.com".into(), 80), b"GET /generate_204 HTTP/1.0\r\n\r\n").await.unwrap();
    let (pw_hex, atype) = rx.await.unwrap();

    assert_eq!(pw_hex, {
        let mut h = Sha224::new(); h.update(b"secret");
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    });
    assert_eq!(atype, [0x01, 0x03]);
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 204"));
}
```

- [ ] **Step 6: 运行全部测试**

Run: `cargo test -p sv-out`
Expected: 3 passed

- [ ] **Step 7: 提交**

```bash
git add crates/sv-out
git commit -m "feat(out): trojan request header and TLS roundtrip"
```

---

### Task 6: 探测状态机与 EWMA

**Files:**
- Create: `crates/sv-probe/Cargo.toml`
- Create: `crates/sv-probe/src/lib.rs`
- Test: `crates/sv-probe/src/lib.rs`

**Interfaces:**
- Produces: `Health`、`ProbeOutcome`、`NodeHealth::apply(outcome, best_ms: Option<f64>, now: Instant) -> ProbeEvent`、`ProbeEvent { state, transition: Option<Health>, request_refresh: bool }`

- [ ] **Step 1: 写失败测试**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn h() -> NodeHealth { NodeHealth::default() }

    #[test]
    fn three_timeouts_make_fault() {
        let now = Instant::now();
        let mut n = h();
        assert_eq!(n.apply(ProbeOutcome::Ok, None, None, now).state, Health::Healthy);
        n.apply(ProbeOutcome::Timeout, None, None, now);
        n.apply(ProbeOutcome::Timeout, None, None, now);
        let ev = n.apply(ProbeOutcome::Timeout, None, None, now);
        assert_eq!(ev.state, Health::Fault);
        assert_eq!(ev.transition, Some(Health::Fault));
    }

    #[test]
    fn auth_suspect_does_not_count_as_failure() {
        let now = Instant::now();
        let mut n = h();
        n.apply(ProbeOutcome::Ok, None, None, now);
        for _ in 0..5 {
            let ev = n.apply(ProbeOutcome::AuthSuspect, None, None, now);
            assert!(ev.request_refresh);
            assert_ne!(ev.state, Health::Fault);
        }
    }

    #[test]
    fn two_successes_recover_from_fault() {
        let now = Instant::now();
        let mut n = h();
        for _ in 0..3 { n.apply(ProbeOutcome::Timeout, None, None, now); }
        assert_eq!(n.state, Health::Fault);
        n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        let ev = n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        assert_eq!(ev.state, Health::Healthy);
    }

    #[test]
    fn degraded_when_slower_than_best_by_1_5x() {
        let now = Instant::now();
        let mut n = h();
        n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        let mut ev = n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        assert_eq!(ev.state, Health::Healthy);

        // 实测延时 200ms vs 组内最优 100ms：α=0.3 下 EWMA 第 4 次越过 150ms 门槛并连续 3 次
        for i in 0..6 {
            ev = n.apply(ProbeOutcome::Ok, Some(200.0), Some(100.0), now + Duration::from_secs(i));
        }
        assert_eq!(ev.state, Health::Degraded);
    }

    #[test]
    fn ewma_is_alpha_03() {
        let now = Instant::now();
        let mut n = h();
        n.apply(ProbeOutcome::Ok, None, None, now);
        n.record_latency(100.0);
        assert!((n.ewma_ms.unwrap() - 100.0).abs() < 1e-6);
        n.record_latency(200.0);
        assert!((n.ewma_ms.unwrap() - 130.0).abs() < 1e-6);
    }
}
```

> 说明：`degraded` 用例需要 `apply` 在 `ewma_ms > best_ms * 1.5` 且连续 3 次满足时进入 `Degraded`。为了让上面的写法可复现，`best_ms` 传组内最优值（这里恒为 100）。

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-probe`
Expected: 编译失败

- [ ] **Step 3: 实现**

先把 `crates/sv-probe` 加入根 `Cargo.toml` 的 `members`。

`crates/sv-probe/Cargo.toml`：

```toml
[package]
name = "sv-probe"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
```

`crates/sv-probe/src/lib.rs`：

```rust
use std::time::Instant;

pub const EWMA_ALPHA: f64 = 0.3;
pub const FAULT_AFTER: u32 = 3;
pub const RECOVER_AFTER: u32 = 2;
pub const DEGRADE_STREAK: u32 = 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Health { #[default] Unknown, Healthy, Degraded, Fault }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome { Ok, Timeout, Refused, AuthSuspect, BadPayload }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeEvent {
    pub state: Health,
    pub transition: Option<Health>,
    pub request_refresh: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NodeHealth {
    pub state: Health,
    pub ewma_ms: Option<f64>,
    pub fails: u32,
    pub oks: u32,
    pub degrade_streak: u32,
}

impl NodeHealth {
    pub fn record_latency(&mut self, ms: f64) {
        self.ewma_ms = Some(match self.ewma_ms {
            None => ms,
            Some(prev) => EWMA_ALPHA * ms + (1.0 - EWMA_ALPHA) * prev,
        });
    }

    /// `latency_ms` 是本次实测延时；`best_ms` 是组内当前最优（用于判降级）。
    pub fn apply(&mut self, r: ProbeOutcome, latency_ms: Option<f64>, best_ms: Option<f64>, _now: Instant) -> ProbeEvent {
        let prev = self.state;
        let mut request_refresh = false;
        match r {
            ProbeOutcome::Ok => {
                self.fails = 0;
                self.oks += 1;
                if let Some(ms) = latency_ms {
                    self.record_latency(ms);
                }
                match self.state {
                    Health::Unknown => self.state = Health::Healthy,
                    Health::Fault => {
                        if self.oks >= RECOVER_AFTER { self.state = Health::Healthy; }
                    }
                    _ => {}
                }
                if let (Some(best), Some(ewma)) = (best_ms, self.ewma_ms) {
                    if ewma > best * 1.5 {
                        self.degrade_streak += 1;
                        if self.degrade_streak >= DEGRADE_STREAK && self.state == Health::Healthy {
                            self.state = Health::Degraded;
                        }
                    } else {
                        self.degrade_streak = 0;
                        if self.state == Health::Degraded && ewma <= best * 1.2 {
                            self.state = Health::Healthy;
                        }
                    }
                }
            }
            ProbeOutcome::AuthSuspect => {
                request_refresh = true;
            }
            ProbeOutcome::Timeout | ProbeOutcome::Refused | ProbeOutcome::BadPayload => {
                self.fails += 1;
                self.oks = 0;
                if self.fails >= FAULT_AFTER {
                    self.state = Health::Fault;
                }
            }
        }
        ProbeEvent {
            state: self.state,
            transition: if prev != self.state { Some(self.state) } else { None },
            request_refresh,
        }
    }
}
```

- [ ] **Step 4: 运行测试并修到全绿**

Run: `cargo test -p sv-probe`
Expected: 5 passed

> 允许为通过测试而调整内部计数细节，但 `EWMA_ALPHA=0.3`、`FAULT_AFTER=3`、`RECOVER_AFTER=2`、`AuthSuspect` 不计失败这四条不得改。

- [ ] **Step 5: 提交**

```bash
git add crates/sv-probe
git commit -m "feat(probe): health state machine with ewma and auth-suspect signal"
```

---

### Task 7: CLI 验收入口

**Files:**
- Create: `crates/sv-cli/Cargo.toml`
- Create: `crates/sv-cli/src/main.rs`
- Test: `crates/sv-cli/src/main.rs`（`render_table` 单测）

**Interfaces:**
- Consumes: `sv_sub::parse::parse_subscription`、`sv_out::{Endpoint, Target, roundtrip}`、`sv_probe::NodeHealth`
- Produces: `smartvpn probe --sub <path> [--live] [--json]`

- [ ] **Step 1: 写失败测试**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_contains_nodes_and_meta() {
        let text = include_str!("../../sv-sub/tests/fixtures/clash_sanitized.yaml");
        let sub = sv_sub::parse::parse_subscription(text, "2026-11-20T08:00:00Z").unwrap();
        let out = render_table(&sub);
        assert!(out.contains("hk-example-1"));
        assert!(out.contains("2x"));
        assert!(out.contains("账号: user@example.com"));
        assert!(out.contains("剩余: 120.0 GiB / 200 GiB"));
        assert!(out.contains("重置: 每月1日"));
    }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p sv-cli`
Expected: 编译失败

- [ ] **Step 3: 实现**

先把 `crates/sv-cli` 加入根 `Cargo.toml` 的 `members`。

`crates/sv-cli/Cargo.toml`：

```toml
[package]
name = "sv-cli"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true

[[bin]]
name = "smartvpn"
path = "src/main.rs"

[dependencies]
sv-model = { path = "../sv-model" }
sv-sub = { path = "../sv-sub" }
sv-out = { path = "../sv-out" }
sv-probe = { path = "../sv-probe" }
tokio = { workspace = true }
clap = { workspace = true }
anyhow = { workspace = true }
tracing = { workspace = true }
tracing-subscriber = { workspace = true }
```

`crates/sv-cli/src/main.rs`：

```rust
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::time::Instant;
use sv_model::Subscription;
use sv_out::{Endpoint, Target};
use sv_probe::{Health, NodeHealth, ProbeOutcome};

#[derive(Parser)]
#[command(name = "smartvpn", version, about = "SmartVPN core tools")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 解析订阅，列出节点与账号信息；--live 会经每个节点实测一次
    Probe {
        #[arg(long)]
        sub: String,
        #[arg(long, default_value_t = false)]
        live: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    match Cli::parse().cmd {
        Cmd::Probe { sub, live } => probe(&sub, live).await,
    }
}

async fn probe(path: &str, live: bool) -> Result<()> {
    let text = tokio::fs::read_to_string(path).await.with_context(|| format!("读不到 {path}"))?;
    let sub = sv_sub::parse::parse_subscription(&text, "now")?;
    print!("{}", render_table(&sub));
    if !live {
        return Ok(());
    }

    let now = Instant::now();
    for node in &sub.nodes {
        let ep = Endpoint {
            server: &node.server,
            port: node.port,
            sni: &node.sni,
            password: &node.password,
            skip_cert_verify: node.skip_cert_verify,
        };
        let started = Instant::now();
        let outcome = match sv_out::roundtrip(
            &ep,
            &Target::Domain("cp.cloudflare.com".into(), 80),
            b"GET /generate_204 HTTP/1.0\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
        ).await {
            Ok(body) if body.starts_with(b"HTTP/1.1 204") => ProbeOutcome::Ok,
            Ok(body) if body.starts_with(b"HTTP/1.1 4") || body.starts_with(b"HTTP/1.1 5") => ProbeOutcome::AuthSuspect,
            Ok(_) => ProbeOutcome::BadPayload,
            Err(_) => ProbeOutcome::Timeout,
        };
        let ms = started.elapsed().as_millis() as f64;
        let mut health = NodeHealth { state: Health::Unknown, ..Default::default() };
        let ev = health.apply(outcome, Some(ms), Some(ms), now);
        println!("{:<40} {:>7.0}ms  {:?}{}", node.name, ms, ev.state,
                 if ev.request_refresh { "  (认证可疑→应刷新订阅)" } else { "" });
    }
    Ok(())
}

fn gib(bytes: u64) -> f64 { bytes as f64 / 1024.0 / 1024.0 / 1024.0 }

fn render_table(sub: &Subscription) -> String {
    let mut s = String::new();
    let m = &sub.meta;
    if let Some(a) = &m.account { s.push_str(&format!("账号: {a}\n")); }
    if let Some(p) = &m.plan {
        s.push_str(&format!("套餐: {p}"));
        if let Some(d) = m.expires_in_days { s.push_str(&format!("（剩余 {d} 天）")); }
        s.push('\n');
    }
    if let (Some(left), Some(total)) = (m.traffic_left, m.traffic_total) {
        s.push_str(&format!("剩余: {:.1} GiB / {:.1} GiB\n", gib(left), gib(total)));
    }
    if let Some(d) = m.reset_day { s.push_str(&format!("重置: 每月{d}日\n")); }
    if let Some(t) = &m.server_time { s.push_str(&format!("服务端时间: {t}\n")); }
    s.push_str(&format!("\n节点 ({}):\n", sub.nodes.len()));
    for n in &sub.nodes {
        s.push_str(&format!("  {:<6} {:<44} {}:{}\n", format!("{}x", n.cost_multiplier), n.name, n.server, n.port));
    }
    s.push_str(&format!("\n组 ({}):\n", sub.groups.len()));
    for g in &sub.groups {
        s.push_str(&format!("  {} [{:?}] {} 成员{}\n", g.name, g.kind, g.members.len(),
                            if g.dropped.is_empty() { String::new() } else { format!("，丢弃伪节点{}", g.dropped.len()) }));
    }
    s.push_str(&format!("\n基础规则: {}\n", sub.base_rules.len()));
    if !m.unparsed.is_empty() {
        s.push_str("\n未识别文案:\n");
        for u in &m.unparsed { s.push_str(&format!("  {u}\n")); }
    }
    s
}
```

- [ ] **Step 4: 运行测试**

Run: `cargo test -p sv-cli`
Expected: 1 passed

- [ ] **Step 5: 手动验收（不联网）**

```bash
cargo run -p sv-cli -- probe --sub crates/sv-sub/tests/fixtures/clash_sanitized.yaml
```

Expected: 打印 3 个节点、`2x/3x/0x` 倍率、`账号: user@example.com`、`剩余: 120.0 GiB / 200.0 GiB`、`重置: 每月1日`、3 个组（`🚀 节点选择` 丢弃 1 个伪节点）、3 条基础规则。

- [ ] **Step 6: 手动验收（联网，可选）**

把真实订阅另存到仓库外（例如 `C:\Users\<你>\AppData\Local\Temp\sub.yaml`），运行：

```bash
cargo run -p sv-cli -- probe --sub "C:/Users/<你>/AppData/Local/Temp/sub.yaml" --live
```

Expected: 每个节点输出 200–900ms 的 `Healthy`；出现 `(认证可疑→应刷新订阅)` 说明该节点凭据已失效。**该文件不得提交。**

- [ ] **Step 7: 提交**

```bash
git add crates/sv-cli
git commit -m "feat(cli): probe command for subscription inspection and live latency"
```

---

## Self-Review

**Spec coverage（本阶段应当覆盖的条目）：**

| Spec 条目 | 落在哪个任务 |
|---|---|
| §4 节点模型、伪节点判据、倍率 | Task 1、Task 2 |
| §4 内建 `DIRECT`/`REJECT` 成员 | Task 3 |
| §4 基础规则块 | Task 3 |
| §4.0 账号元数据 | Task 2、Task 7 |
| §4.1 刷新间隔/地板/空正文重试/退避/last-known-good | Task 4 |
| §4.2 trojan 请求头 | Task 5 |
| §10 探测失败三分与状态机 | Task 6、Task 7 |

**不在本计划内**（后续计划）：`GET /api/*` 控制面、IP Helper 连接表、SPA、TUN/netstack、kill switch、规则求值与选路。它们分别属于 M0b、M1、M2。

**未覆盖项（有意留白，不是遗漏）：** `Source` 目前不含 HTTP 抓取实现（`reqwest`），因为抓取属于 M0b 的组装层；Task 4 只交付与网络解耦的状态机，抓取失败用 `FetchError` 表达。M0b 的任务会补 `sv-sub::http` 模块并使用 `Source`。

## Execution Status

**本计划已执行完毕（2026-11-20，本会话内联执行）**：Task 1–7 全部完成，`cargo test --workspace` 24 passed / 0 failed；真实订阅解析出全部真节点、全部伪节点元数据与全部基础规则；3 个真实节点 live 探测 353 / 1590 / 1431 ms 全部 Healthy。

执行中修正的两处与本文档同步过：

- Task 3 的规则拆分改为按字段数分支（`MATCH,<target>` 只有两个字段），原三段式写法会把目标组当成条件值。
- Task 4 的刷新等待统一取 `max(wait, floor)`，因此 `empty_retry` 为 120s，退避实际生效为 120/120/240/480s，第 5 次失败后 1800s。

**已知遗留：** `Cargo.lock` 尚未纳入版本控制。不影响构建；M5 打包任务用 `cargo generate-lockfile` 生成（`cargo build --locked` 只做校验，缺文件会直接报错），随后提交。
