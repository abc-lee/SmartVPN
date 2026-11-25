//! Node groups: pure configuration. Which node comes first, whether a node is
//! usable and what the "current" node is all live in `crate::select`.
//!
//! This module only loads, normalizes and migrates the file so an old
//! `nodegroups.json` (index-based `active`, unknown `order`, `on_fail`) keeps
//! working with a visible warning instead of silently changing meaning.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Cfg {
    /// Stable name. The panel API and the CLI address a group by id instead of
    /// by position, so reordering the plan must not silently move a probe or a
    /// selection onto different nodes.
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub members: Vec<String>,
    /// Legacy index. Only a migration source for `prefer`; the selector
    /// consumes it once nodes exist and never reads it again.
    #[serde(default)]
    pub active: Option<usize>,
    /// Legacy name. Only a migration source for `prefer`.
    #[serde(default)]
    pub active_name: Option<String>,
    #[serde(default)]
    pub order: Vec<String>,
    #[serde(default)]
    pub only: Vec<String>,
    #[serde(default)]
    pub on_fail: String,
    /// Usability threshold: a node with a measured latency above it is Slow —
    /// placed after every Alive node and never selected. `0` means 500, floor 50.
    #[serde(default)]
    pub max_ms: u32,
    /// Tie-break only, when the mode key is exactly equal.
    #[serde(default)]
    pub prefer: Option<String>,
    /// Load-time migration notices, reported through `/api/nodegroups`.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct File {
    #[serde(default)]
    pub groups: Vec<Cfg>,
}

pub fn load(path: &std::path::Path) -> Vec<Cfg> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| parse(&t))
        .unwrap_or_default()
}

/// Parses and normalizes a group file. `None` means the JSON itself was not a
/// group file; callers must keep whatever they had instead of clearing it.
pub fn parse(text: &str) -> Option<Vec<Cfg>> {
    let mut file: File = serde_json::from_str(text).ok()?;
    for cfg in &mut file.groups {
        normalize(cfg);
    }
    Some(file.groups)
}

/// The three fixed groups a fresh install starts with.
pub fn defaults() -> Vec<Cfg> {
    ["A", "B", "C"]
        .iter()
        .map(|id| {
            let mut cfg = Cfg {
                id: (*id).to_string(),
                order: vec!["cost".into()],
                on_fail: "next".into(),
                max_ms: 500,
                ..Default::default()
            };
            normalize(&mut cfg);
            cfg
        })
        .collect()
}

/// Validates the fields whose legacy values had different semantics.
pub fn normalize(cfg: &mut Cfg) {
    let mut warnings = Vec::new();
    let has_cost = cfg.order.iter().any(|o| o == "cost");
    let has_latency = cfg.order.iter().any(|o| o == "latency");
    let unknown: Vec<&str> = cfg
        .order
        .iter()
        .filter(|o| o.as_str() != "cost" && o.as_str() != "latency")
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        warnings.push(format!("忽略未知 order：{}", unknown.join(", ")));
    }
    if has_cost && has_latency {
        warnings.push("order 同时含 cost 与 latency：按 cost 优先".into());
    }
    cfg.order = if has_cost {
        vec!["cost".into()]
    } else if has_latency {
        vec!["latency".into()]
    } else {
        Vec::new()
    };
    if cfg.on_fail.is_empty() {
        cfg.on_fail = "next".into();
    } else if cfg.on_fail != "next" {
        warnings.push(format!("on_fail={} 未实现，已按 next 处理", cfg.on_fail));
        cfg.on_fail = "next".into();
    }
    cfg.max_ms = if cfg.max_ms == 0 {
        500
    } else {
        cfg.max_ms.max(50)
    };
    if cfg
        .prefer
        .as_deref()
        .map(|p| p.trim().is_empty())
        .unwrap_or(false)
    {
        cfg.prefer = None;
    }
    if cfg
        .active_name
        .as_deref()
        .map(|p| p.trim().is_empty())
        .unwrap_or(false)
    {
        cfg.active_name = None;
    }
    if cfg.prefer.is_none() {
        cfg.prefer = cfg.active_name.clone();
    }
    cfg.warnings = warnings;
}

/// `only` is a substring filter applied to both explicit members and the
/// expanded "all nodes" list.
pub(crate) fn country_matches(name: &str, only: &[String]) -> bool {
    only.is_empty() || only.iter().any(|c| name.contains(c.as_str()))
}
