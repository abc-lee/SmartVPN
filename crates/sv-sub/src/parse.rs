use serde::Deserialize;
use sv_model::{parse_multiplier, Node, SubscriptionMeta};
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
    let raw: RawConfig =
        serde_yaml::from_str(text).map_err(|e| ParseError::NotYaml(e.to_string()))?;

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
            // Names end up in logs and a terminal: control characters would let
            // a provider forge log lines or inject escape sequences.
            p.name
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>(),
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

    Ok(ParsedConfig {
        nodes,
        meta: parse_meta(&pseudo),
        raw_groups: raw.raw_groups,
        raw_rules: raw.rules,
    })
}

fn split_field(v: &str) -> Option<&str> {
    v.split_once(':')
        .or_else(|| v.split_once('：'))
        .map(|(_, r)| r.trim())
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
        } else if trimmed.contains("套餐") {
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
        } else if trimmed.contains("时间:") || trimmed.contains("时间：") {
            m.server_time = split_field(trimmed).map(str::to_string);
        } else if trimmed.starts_with("电报") {
            m.contact
                .push(("电报".into(), split_field(trimmed).unwrap_or("").to_string()));
        } else if trimmed.starts_with("邮箱") {
            m.contact
                .push(("邮箱".into(), split_field(trimmed).unwrap_or("").to_string()));
        } else if trimmed.starts_with("官网") {
            m.contact
                .push(("官网".into(), split_field(trimmed).unwrap_or("").to_string()));
        } else {
            m.unparsed.push(trimmed.to_string());
        }
    }
    m
}

fn digits_before(s: &str, suffix: &str) -> Option<u32> {
    let end = s.find(suffix)?;
    let digits: String = s[..end]
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.chars().rev().collect::<String>().parse().ok()
}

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
        groups.push(Group {
            id: i as u16,
            name: g.name.clone(),
            kind,
            members,
            dropped,
        });
    }

    let base_rules = p
        .raw_rules
        .iter()
        .map(|raw| {
            let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
            let kind = parts.first().copied().unwrap_or_default().to_string();
            // `MATCH,<target>` has no value field; `IP-CIDR,x,target[,no-resolve]` does.
            let (value, target) = match parts.len() {
                0 | 1 => (String::new(), String::new()),
                2 => (String::new(), parts[1].to_string()),
                _ => (parts[1].to_string(), parts[2].to_string()),
            };
            BaseRule {
                raw: raw.clone(),
                kind,
                value,
                target,
            }
        })
        .collect();

    Ok(Subscription {
        nodes: p.nodes,
        groups,
        meta: p.meta,
        base_rules,
        fetched_at: fetched_at.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = include_str!("../tests/fixtures/clash_sanitized.yaml");

    #[test]
    fn keeps_only_real_nodes() {
        let p = parse_config(RAW).unwrap();
        let names: Vec<_> = p.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "hk-example-1 | tier-a | 2x",
                "hk-example-2 | tier-b | 3x",
                "tr-example-3 | tier-c | 0x",
            ]
        );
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
        assert_eq!(
            m.traffic_left,
            Some((120.0 * 1024.0 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(m.server_time.as_deref(), Some("2026-11-20 08:00:00"));
        assert_eq!(m.contact.len(), 3);
        assert!(m.unparsed.is_empty(), "unparsed={:?}", m.unparsed);
    }

    #[test]
    fn rejects_empty_or_non_yaml_bodies() {
        assert!(matches!(
            parse_config("No nodes were found!"),
            Err(ParseError::NotYaml(_))
        ));
    }

    #[test]
    fn unknown_pseudo_wording_goes_to_unparsed() {
        let yaml = "proxies:\n - {name: 🇭🇰 香港 X | 1x, server: 203.0.113.9, port: 1, type: trojan, password: p, sni: s, skip-cert-verify: true}\n - {name: \"新文案: 剩余999天\", server: 203.0.113.9, port: 1, type: trojan, password: p, sni: s, skip-cert-verify: true}\n";
        let m = parse_config(yaml).unwrap().meta;
        assert_eq!(m.unparsed, vec!["新文案: 剩余999天".to_string()]);
    }

    #[test]
    fn assigns_members_including_builtins_and_drops_pseudo() {
        let sub = parse_subscription(RAW, "2026-11-20T08:00:00Z").unwrap();
        let sel = &sub.groups[0];
        assert_eq!(sel.name, "🚀 节点选择");
        assert_eq!(
            sel.members,
            vec![Member::Node(0), Member::Node(1), Member::Node(2)]
        );
        assert_eq!(sel.dropped, vec!["----- 账号信息 -----".to_string()]);

        let openai = &sub.groups[1];
        assert_eq!(
            openai.members,
            vec![
                Member::Group(0),
                Member::Builtin(Builtin::Direct),
                Member::Builtin(Builtin::Reject),
                Member::Node(0),
            ]
        );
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
}
