//! The single node-ordering and "current node" authority.
//!
//! Everything that needs to know which node comes first asks this module. The
//! panel renders `selection_json()` verbatim; the relay dials `flow_order()`;
//! the probe window lists `probe_targets()`. There is deliberately no second
//! implementation: a group's order, availability and current node are one
//! pure function (`rank`) over one snapshot.
//!
//! Invariants:
//! * `selected` is the first non-`Parked` row of that same ranking, or `None`
//!   when every row is parked. It is derived, never stored separately.
//! * `Parked` nodes are never selected; `next_to_try` is unused.
//! * `revision` is a *material* counter: it changes only when the rendered
//!   order, a state, usability, the selection or the phase changes.

use crate::groups::{self, Cfg};
use crate::health::{self, Health};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, RwLock};
use sv_model::Node;

pub type HealthView = HashMap<String, Health>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Cost,
    Latency,
    Config,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    NoEvidence,
    Partial,
    Measured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    Unverified,
    Alive,
    Slow,
    Dead,
    Penalized,
    Parked,
}

impl NodeState {
    /// Usable only means "green": Alive and under the group threshold. It is a
    /// display colour, not the selection rule; `selected` is the first
    /// non-Parked row regardless of state.
    pub fn usable(self) -> bool {
        matches!(self, NodeState::Alive)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            NodeState::Unverified => "unverified",
            NodeState::Alive => "alive",
            NodeState::Slow => "slow",
            NodeState::Dead => "dead",
            NodeState::Penalized => "penalized",
            NodeState::Parked => "parked",
        }
    }

    fn class(self) -> u8 {
        match self {
            NodeState::Alive => 0,
            NodeState::Slow => 1,
            NodeState::Unverified => 2,
            NodeState::Dead => 3,
            NodeState::Penalized => 4,
            NodeState::Parked => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RankRow {
    pub name: String,
    pub state: NodeState,
    pub usable: bool,
    pub latency_ms: Option<f64>,
    pub multiplier: u32,
    pub config_index: usize,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ranking {
    pub group_id: String,
    pub mode: Mode,
    pub basis: Basis,
    pub selected: Option<String>,
    pub next_to_try: Option<String>,
    pub rows: Vec<RankRow>,
    /// Set when the group has no candidates at all; the panel shows this
    /// instead of inventing a node from another group.
    pub reason: Option<String>,
}

pub fn max_ms_of(cfg: &Cfg) -> u32 {
    if cfg.max_ms == 0 {
        500
    } else {
        cfg.max_ms.max(50)
    }
}

fn mode_of(cfg: &Cfg) -> Mode {
    if cfg.order.iter().any(|o| o == "cost") {
        Mode::Cost
    } else if cfg.order.iter().any(|o| o == "latency") {
        Mode::Latency
    } else {
        Mode::Config
    }
}

fn prefer_of(cfg: &Cfg) -> Option<&str> {
    cfg.prefer
        .as_deref()
        .or(cfg.active_name.as_deref())
        .filter(|p| !p.trim().is_empty())
}

fn reason_of(state: NodeState) -> Option<&'static str> {
    match state {
        NodeState::Parked => Some("冷却中"),
        NodeState::Dead => Some("最近失败，待复测"),
        NodeState::Unverified => Some("本轮未探测"),
        NodeState::Slow => Some("超过阈值（Slow）"),
        NodeState::Penalized => Some("惩罚：延时 4 秒"),
        NodeState::Alive => None,
    }
}

/// State within one group, where `max_ms` separates `Alive` from `Slow`.
pub fn state_of(h: Option<&Health>, max_ms: u32) -> NodeState {
    let Some(h) = h else {
        return NodeState::Unverified;
    };
    if h.parked_at.is_some() {
        return NodeState::Parked;
    }
    if h.penalty_ms.is_some() {
        return NodeState::Penalized;
    }
    if h.probe_ok == Some(false) || h.fails > 0 {
        return NodeState::Dead;
    }
    match h.ewma_ms {
        Some(ms) if ms > max_ms as f64 => NodeState::Slow,
        Some(_) => NodeState::Alive,
        None => NodeState::Unverified,
    }
}

/// Evidence-level state, independent of any group threshold. Used by
/// `/api/nodes`, where `slow` would need a group to be meaningful.
pub fn evidence_state(h: Option<&Health>) -> NodeState {
    let Some(h) = h else {
        return NodeState::Unverified;
    };
    if h.parked_at.is_some() {
        return NodeState::Parked;
    }
    if h.penalty_ms.is_some() {
        return NodeState::Penalized;
    }
    if h.probe_ok == Some(false) || h.fails > 0 {
        return NodeState::Dead;
    }
    if h.ewma_ms.is_some() {
        NodeState::Alive
    } else {
        NodeState::Unverified
    }
}

fn latency_key(row: &RankRow) -> u64 {
    row.latency_ms
        .map(|ms| ms.max(0.0).round() as u64)
        .unwrap_or(u64::MAX)
}

/// Candidate indices in configuration order: an empty `members` is the whole
/// subscription (filtered by `only`), an explicit list keeps its own order and
/// never widens when names vanish.
fn resolve_indices(cfg: &Cfg, nodes: &[Node]) -> Vec<usize> {
    let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    resolve_positions(cfg, &names)
}

fn resolve_positions(cfg: &Cfg, names: &[&str]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    if cfg.members.is_empty() {
        for (i, n) in names.iter().enumerate() {
            if groups::country_matches(n, &cfg.only) && seen.insert(n) {
                out.push(i);
            }
        }
    } else {
        for member in &cfg.members {
            if let Some(i) = names.iter().position(|n| *n == member.as_str()) {
                if groups::country_matches(names[i], &cfg.only) && seen.insert(names[i]) {
                    out.push(i);
                }
            }
        }
    }
    out
}

/// The group's candidates, in configuration order. `members=[]` expands to the
/// subscription filtered by `only`; an explicit member list is never widened.
pub fn resolve_members(cfg: &Cfg, names: &[String]) -> Vec<String> {
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    resolve_positions(cfg, &refs)
        .into_iter()
        .map(|i| names[i].clone())
        .collect()
}

/// Resolves the legacy `active` index into a name once nodes exist. The index
/// is consumed: a later subscription reorder must not move the preference.
pub fn resolve_prefer_index(cfg: &mut Cfg, names: &[String]) -> bool {
    if cfg.prefer.is_some() {
        return cfg.active.take().is_some();
    }
    let Some(index) = cfg.active else {
        return false;
    };
    if cfg.members.is_empty() {
        if names.is_empty() {
            // Keep the index until the first subscription arrives.
            return false;
        }
        let list: Vec<&String> = names
            .iter()
            .filter(|n| groups::country_matches(n, &cfg.only))
            .collect();
        cfg.active = None;
        if let Some(name) = list.get(index) {
            cfg.prefer = Some((*name).clone());
        }
        true
    } else {
        cfg.active = None;
        if let Some(name) = cfg.members.get(index) {
            cfg.prefer = Some(name.clone());
        }
        true
    }
}

/// The ONE ordering function. Pure: no globals, no I/O, no panel-side sorting.
pub fn rank(group: &Cfg, nodes: &[Node], health: &HealthView) -> Ranking {
    let max_ms = max_ms_of(group);
    let mode = mode_of(group);
    let prefer = prefer_of(group).map(str::to_string);

    let mut rows: Vec<RankRow> = resolve_indices(group, nodes)
        .iter()
        .enumerate()
        .map(|(pos, &i)| {
            let n = &nodes[i];
            let h = health.get(&n.name);
            let state = state_of(h, max_ms);
            RankRow {
                name: n.name.clone(),
                state,
                usable: state.usable(),
                latency_ms: h.and_then(|h| match h.penalty_ms {
                    Some(pen) => Some(pen as f64),
                    None => h.ewma_ms,
                }),
                multiplier: n.cost_multiplier,
                config_index: pos,
                reason: reason_of(state).map(str::to_string),
            }
        })
        .collect();

    let pref_rank = |row: &RankRow| -> u8 {
        match &prefer {
            Some(p) if p == &row.name => 0,
            _ => 1,
        }
    };
    rows.sort_by(|a, b| {
        let class = a.state.class().cmp(&b.state.class());
        if class != std::cmp::Ordering::Equal {
            return class;
        }
        let inside = if matches!(a.state, NodeState::Alive | NodeState::Penalized) {
            match mode {
                Mode::Cost => a
                    .multiplier
                    .cmp(&b.multiplier)
                    .then_with(|| latency_key(a).cmp(&latency_key(b))),
                Mode::Latency => latency_key(a)
                    .cmp(&latency_key(b))
                    .then_with(|| a.multiplier.cmp(&b.multiplier)),
                Mode::Config => a.config_index.cmp(&b.config_index),
            }
        } else {
            std::cmp::Ordering::Equal
        };
        inside
            .then_with(|| pref_rank(a).cmp(&pref_rank(b)))
            .then_with(|| a.config_index.cmp(&b.config_index))
            .then_with(|| a.name.as_bytes().cmp(b.name.as_bytes()))
    });

    let selected = rows
        .iter()
        .find(|r| r.state != NodeState::Parked)
        .map(|r| r.name.clone());
    let next_to_try = None;
    let evidence = rows
        .iter()
        .filter(|r| r.state != NodeState::Unverified)
        .count();
    let basis = if rows.is_empty() || evidence == 0 {
        Basis::NoEvidence
    } else if evidence == rows.len() {
        Basis::Measured
    } else {
        Basis::Partial
    };
    let reason = if rows.is_empty() {
        if group.members.is_empty() {
            Some("订阅里没有节点".to_string())
        } else {
            Some("members 都不在当前订阅".to_string())
        }
    } else {
        None
    };
    Ranking {
        group_id: group.id.clone(),
        mode,
        basis,
        selected,
        next_to_try,
        rows,
        reason,
    }
}

/// One installed group configuration plus its current ranking.
pub struct Snapshot {
    pub revision: u64,
    pub nodes_rev: u64,
    pub health_rev: u64,
    pub groups_rev: u64,
    pub groups: Vec<Cfg>,
    pub rankings: Vec<Ranking>,
    pub nodes: Vec<AllNode>,
    pub phase: Phase,
    health: HealthView,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Empty,
    Probing,
    Ready,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Empty => "empty",
            Phase::Probing => "probing",
            Phase::Ready => "ready",
        }
    }
}

/// Subscription-wide view of one node, with evidence-level state and the same
/// node's state inside every installed group.
pub struct AllNode {
    pub node: Node,
    pub state: NodeState,
    pub latency_ms: Option<f64>,
    pub groups: Vec<(String, NodeState, bool)>,
}

impl Snapshot {
    pub fn node_names(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.node.name.clone()).collect()
    }

    pub fn group_index(&self, key: &Value) -> Option<usize> {
        if let Some(n) = key.as_u64() {
            return usize::try_from(n).ok().filter(|i| *i < self.groups.len());
        }
        if let Some(id) = key.as_str() {
            return self.groups.iter().position(|g| g.id == id);
        }
        None
    }

    pub fn resolved_members(&self, index: usize) -> Option<Vec<String>> {
        self.groups
            .get(index)
            .map(|g| resolve_members(g, &self.node_names()))
    }

    /// The deterministic order a relay flow should try. Only parked nodes are
    /// never dialled; everything else (including penalized and unverified) is
    /// included, with the selected node first.
    pub fn flow_order(&self, group: usize, nodes: &[Node]) -> Vec<Node> {
        let cfg = self.groups.get(group).cloned().unwrap_or_default();
        let ranking = rank(&cfg, nodes, &self.health);
        let by_name: HashMap<&str, &Node> =
            nodes.iter().map(|n| (n.name.as_str(), n)).collect();
        ranking
            .rows
            .iter()
            .filter(|r| r.state != NodeState::Parked)
            .filter_map(|r| by_name.get(r.name.as_str()).map(|n| (*n).clone()))
            .collect()
    }

    pub fn nodes_json(&self) -> Value {
        Value::Array(
            self.nodes
                .iter()
                .map(|n| {
                    json!({
                        "name": n.node.name,
                        "server": n.node.server,
                        "port": n.node.port,
                        "multiplier": n.node.cost_multiplier,
                        "state": n.state.as_str(),
                        "latency_ms": n.latency_ms,
                        "groups": n.groups.iter().map(|(id, state, usable)| json!({
                            "id": id,
                            "state": state.as_str(),
                            "usable": usable,
                        })).collect::<Vec<Value>>(),
                    })
                })
                .collect(),
        )
    }

    pub fn selection_json(&self, probing: bool) -> Value {
        let phase = if self.phase == Phase::Empty {
            Phase::Empty
        } else if probing || self.phase == Phase::Probing {
            Phase::Probing
        } else {
            Phase::Ready
        };
        let groups: Vec<Value> = self
            .rankings
            .iter()
            .enumerate()
            .map(|(index, r)| {
                let cfg = self.groups.get(index);
                json!({
                    "id": r.group_id,
                    "index": index,
                    "order": cfg.map(|c| c.order.clone()).unwrap_or_default(),
                    "max_ms": cfg.map(max_ms_of).unwrap_or(500),
                    "basis": match r.basis {
                        Basis::NoEvidence => "none",
                        Basis::Partial => "partial",
                        Basis::Measured => "measured",
                    },
                    "selected": r.selected,
                    "next_to_try": r.next_to_try,
                    "reason": r.reason,
                    "rows": r.rows.iter().enumerate().map(|(rank, row)| json!({
                        "name": row.name,
                        "state": row.state.as_str(),
                        "usable": row.usable,
                        "latency_ms": row.latency_ms,
                        "multiplier": row.multiplier,
                        "rank": rank,
                        "reason": row.reason,
                    })).collect::<Vec<Value>>(),
                })
            })
            .collect();
        json!({
            "revision": self.revision,
            "nodes_rev": self.nodes_rev,
            "health_rev": self.health_rev,
            "groups_rev": self.groups_rev,
            "phase": phase.as_str(),
            "groups": groups,
        })
    }
}

static GROUPS: OnceLock<RwLock<Vec<Cfg>>> = OnceLock::new();
static GROUPS_REV: AtomicU64 = AtomicU64::new(0);
static MATERIAL: OnceLock<RwLock<(u64, String)>> = OnceLock::new();
/// Serializes a subscription install with a snapshot build, so `nodes` and
/// `health` cannot be stitched together from two different subscription
/// generations.
static INSTALL: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn install_lock() -> MutexGuard<'static, ()> {
    INSTALL.lock().unwrap_or_else(|e| e.into_inner())
}

fn groups_lock() -> &'static RwLock<Vec<Cfg>> {
    GROUPS.get_or_init(|| RwLock::new(Vec::new()))
}

pub fn groups_rev() -> u64 {
    GROUPS_REV.load(Ordering::Relaxed)
}

pub fn installed_groups() -> Vec<Cfg> {
    groups_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Installs the whole group configuration. Callers must not pass an empty list
/// after a failed load: an empty file must leave the previous groups intact.
pub fn install_groups(mut groups: Vec<Cfg>) {
    let _install = install_lock();
    let names = node_names(&crate::live_nodes());
    for cfg in &mut groups {
        resolve_prefer_index(cfg, &names);
    }
    if let Ok(mut w) = groups_lock().write() {
        *w = groups;
    }
    GROUPS_REV.fetch_add(1, Ordering::Relaxed);
}

pub fn group_max_ms(index: usize) -> u32 {
    groups_lock()
        .read()
        .ok()
        .and_then(|g| g.get(index).map(max_ms_of))
        .unwrap_or(500)
}

fn node_names(nodes: &[Node]) -> Vec<String> {
    nodes.iter().map(|n| n.name.clone()).collect()
}

fn read_inputs() -> (Vec<Node>, Vec<Cfg>, u64, u64) {
    let _install = install_lock();
    let nodes = crate::live_nodes();
    let nodes_rev = crate::nodes_rev();
    let mut groups = groups_lock().write().unwrap_or_else(|e| e.into_inner());
    let mut changed = false;
    if !nodes.is_empty() {
        let names = node_names(&nodes);
        for cfg in groups.iter_mut() {
            changed |= resolve_prefer_index(cfg, &names);
        }
    }
    let groups_out = groups.clone();
    drop(groups);
    if changed {
        GROUPS_REV.fetch_add(1, Ordering::Relaxed);
    }
    (nodes, groups_out, nodes_rev, groups_rev())
}

fn material_key(phase: &str, rankings: &[Ranking]) -> String {
    let mut out = String::with_capacity(64 + rankings.len() * 64);
    out.push_str(phase);
    for r in rankings {
        out.push('\u{1}');
        out.push_str(&r.group_id);
        out.push('\u{2}');
        out.push_str(r.selected.as_deref().unwrap_or("-"));
        for row in &r.rows {
            out.push('\u{3}');
            out.push_str(&row.name);
            out.push('\u{4}');
            out.push_str(row.state.as_str());
            out.push(if row.usable { '1' } else { '0' });
        }
    }
    out
}

fn bump_material(key: String) -> u64 {
    let cell = MATERIAL.get_or_init(|| RwLock::new((0, String::new())));
    let mut w = cell.write().unwrap_or_else(|e| e.into_inner());
    if w.1 != key {
        w.0 += 1;
        w.1 = key;
    }
    w.0
}

fn build(
    nodes: Vec<Node>,
    groups: Vec<Cfg>,
    nodes_rev: u64,
    groups_rev: u64,
    health_map: HealthView,
    health_rev: u64,
) -> Snapshot {
    let rankings: Vec<Ranking> = groups
        .iter()
        .map(|g| rank(g, &nodes, &health_map))
        .collect();
    let state_in = |name: &str| -> Vec<(String, NodeState, bool)> {
        rankings
            .iter()
            .filter_map(|r| {
                r.rows.iter().find(|row| row.name == name).map(|row| {
                    (r.group_id.clone(), row.state, row.usable)
                })
            })
            .collect()
    };
    let all_nodes: Vec<AllNode> = nodes
        .iter()
        .map(|n| {
            let h = health_map.get(&n.name);
            AllNode {
                node: n.clone(),
                state: evidence_state(h),
                latency_ms: h.and_then(|h| h.ewma_ms),
                groups: state_in(&n.name),
            }
        })
        .collect();
    let phase = if nodes.is_empty() {
        Phase::Empty
    } else if rankings.is_empty()
        || rankings.iter().all(|r| r.basis == Basis::NoEvidence)
    {
        Phase::Probing
    } else {
        Phase::Ready
    };
    let key = material_key(phase.as_str(), &rankings);
    let revision = bump_material(key);
    Snapshot {
        revision,
        nodes_rev,
        health_rev,
        groups_rev,
        groups,
        rankings,
        nodes: all_nodes,
        phase,
        health: health_map,
    }
}

/// Builds one consistent snapshot. Health can change while we read it (relay
/// flow evidence does not take the install lock), so the health revision is
/// checked before and after and the read retried.
pub fn snapshot() -> Snapshot {
    let mut last = None;
    for _ in 0..8 {
        let (nodes, groups, nodes_rev, groups_rev) = read_inputs();
        let h1 = health::health_rev();
        let health_map: HealthView = health::snapshot();
        let h2 = health::health_rev();
        let n2 = crate::nodes_rev();
        let stable = h1 == h2 && nodes_rev == n2;
        last = Some((nodes, groups, nodes_rev, groups_rev, health_map));
        if stable {
            let (nodes, groups, nodes_rev, groups_rev, health_map) =
                last.take().expect("just stored");
            return build(nodes, groups, nodes_rev, groups_rev, health_map, h2);
        }
    }
    let (nodes, groups, nodes_rev, groups_rev, health_map) =
        last.expect("the retry loop always builds once");
    let health_rev = health::health_rev();
    build(nodes, groups, nodes_rev, groups_rev, health_map, health_rev)
}

/// `GET /api/selection` body. `probing` is maintained by the engine: a pending
/// subscription install or a probe round in flight forces the probing phase.
pub fn selection_json(probing: bool) -> Value {
    snapshot().selection_json(probing)
}

pub fn nodes_json() -> Value {
    snapshot().nodes_json()
}

/// Parked nodes are skipped by routine rounds **and by group-scoped rounds**;
/// only `force` (the 10-minute timer with every name, or an explicit named
/// probe) may measure them. Without the flag a routine probe would reset
/// `parked_at` before the next timer round decides whether the node is back.
pub fn probe_targets(names: &[String], only: &[String], force: bool) -> Vec<Node> {
    let snap = snapshot();
    let mut seen = HashSet::new();
    if !names.is_empty() {
        return names
            .iter()
            .filter(|n| seen.insert((*n).clone()))
            .filter_map(|n| {
                snap.nodes
                    .iter()
                    .find(|a| &a.node.name == n)
                    .filter(|a| force || a.state != NodeState::Parked)
                    .map(|a| a.node.clone())
            })
            .collect();
    }
    snap.nodes
        .iter()
        .filter(|a| {
            if !only.is_empty() && !only.iter().any(|c| a.node.name.contains(c.as_str())) {
                return false;
            }
            a.state != NodeState::Parked
        })
        .filter(|a| seen.insert(a.node.name.clone()))
        .map(|a| a.node.clone())
        .collect()
}

/// Whether there is any node with measured evidence right now. A subscription
/// install uses this to decide whether it must schedule a first round.
pub fn has_usable() -> bool {
    snapshot()
        .nodes
        .iter()
        .any(|n| n.state == NodeState::Alive)
}

/// Captures the subscription generation a probe round is measuring. Results
/// recorded against a stale token are discarded instead of being applied to a
/// different endpoint with the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeToken {
    nodes_rev: u64,
    endpoints: Vec<(String, u64)>,
}

impl ProbeToken {
    pub fn capture(nodes: &[Node]) -> Self {
        ProbeToken {
            nodes_rev: crate::nodes_rev(),
            endpoints: nodes
                .iter()
                .map(|n| (n.name.clone(), health::endpoint_fp(n)))
                .collect(),
        }
    }

    /// Endpoint fingerprint this round measured for `name`. Tests and the
    /// apply path use it to prove a mismatched token cannot write evidence.
    pub fn endpoint(&self, name: &str) -> Option<u64> {
        self.endpoints
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, fp)| *fp)
    }

    pub fn is_stale(&self) -> bool {
        if self.nodes_rev != crate::nodes_rev() {
            return true;
        }
        let live = crate::live_nodes();
        for (name, fp) in &self.endpoints {
            match live.iter().find(|n| &n.name == name) {
                Some(n) if health::endpoint_fp(n) == *fp => {}
                _ => return true,
            }
        }
        false
    }
}

/// Standard probe response. `stale` rounds carry no rows and leave health and
/// the selection untouched.
pub fn probe_result(stale: bool) -> Value {
    let selection = selection_json(false);
    json!({
        "revision": selection.get("revision").cloned().unwrap_or(json!(0)),
        "stale": stale,
        "rows": Vec::<Value>::new(),
        "selection": selection,
    })
}

/// Convenience for the relay: dial order for one group against the live list.
pub fn flow_order(group: usize) -> Vec<Node> {
    flow_order_from(group, &crate::live_nodes())
}

/// Same, but against a list the caller already resolved (the `tun-relay` path
/// parses its own subscription and seeds the selector from it).
pub fn flow_order_from(group: usize, nodes: &[Node]) -> Vec<Node> {
    snapshot().flow_order(group, nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every test that touches the process-wide selector or health table takes
    /// this lock; the pure `rank` tests do not need it.
    fn guard() -> MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn node(name: &str, cost: u32) -> Node {
        // A unique endpoint per name: the health table is process-wide, and a
        // shared endpoint would let the rename heuristic carry an unrelated
        // test's evidence into this one.
        let mut n = Node::new(
            0,
            name.into(),
            format!("{name}.test.invalid"),
            443,
            "p".into(),
            "s".into(),
            true,
        );
        n.cost_multiplier = cost;
        n
    }

    fn nodes() -> Vec<Node> {
        vec![node("A", 1), node("B", 1)]
    }

    fn map<const N: usize>(items: [(&str, Health); N]) -> HealthView {
        items
            .into_iter()
            .map(|(n, h)| (n.to_string(), h))
            .collect()
    }

    fn cfg(order: &[&str], prefer: Option<&str>) -> Cfg {
        Cfg {
            order: order.iter().map(|s| s.to_string()).collect(),
            prefer: prefer.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn cost_prefers_cheapest_tier_then_lowest_latency() {
        let nodes = vec![node("0x-90", 0), node("0x-30", 0), node("1x-1", 1)];
        let h = map([
            ("0x-90", Health::ok(90.0)),
            ("0x-30", Health::ok(30.0)),
            ("1x-1", Health::ok(1.0)),
        ]);
        let r = rank(&cfg(&["cost"], None), &nodes, &h);
        let names: Vec<&str> = r.rows.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["0x-30", "0x-90", "1x-1"]);
        assert_eq!(r.selected.as_deref(), Some("0x-30"));
    }

    #[test]
    fn latency_mode_ignores_cost() {
        let nodes = vec![node("3x-10", 3), node("1x-80", 1)];
        let h = map([("3x-10", Health::ok(10.0)), ("1x-80", Health::ok(80.0))]);
        let r = rank(&cfg(&["latency"], None), &nodes, &h);
        assert_eq!(r.rows[0].name, "3x-10");
        assert_eq!(r.selected.as_deref(), Some("3x-10"));
    }

    #[test]
    fn unverified_never_outranks_verified() {
        let nodes = vec![node("india-0x", 0), node("taiwan-1x", 1)];
        let h = map([
            ("india-0x", Health::default()),
            ("taiwan-1x", Health::ok(80.0)),
        ]);
        let r = rank(&cfg(&["cost"], None), &nodes, &h);
        assert_eq!(r.selected.as_deref(), Some("taiwan-1x"));
        assert_eq!(r.rows[0].name, "taiwan-1x");
        assert_eq!(r.rows[1].state, NodeState::Unverified);
    }

    #[test]
    fn all_unverified_selects_first_row() {
        let nodes = vec![node("c-0x", 0), node("a-1x", 1), node("b-1x", 1)];
        let h: HealthView = HashMap::new();
        let r = rank(&cfg(&["cost"], None), &nodes, &h);
        assert_eq!(r.selected.as_deref(), Some("c-0x"));
        assert_eq!(r.basis, Basis::NoEvidence);
        let names: Vec<&str> = r.rows.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["c-0x", "a-1x", "b-1x"], "config order, not cost order");
        assert_eq!(r.next_to_try, None);
    }

    #[test]
    fn above_threshold_is_not_selectable() {
        let nodes = vec![node("0x-600", 0), node("1x-80", 1)];
        let mut c = cfg(&["cost"], None);
        c.max_ms = 500;
        let h = map([("0x-600", Health::ok(600.0)), ("1x-80", Health::ok(80.0))]);
        let cost = rank(&c, &nodes, &h);
        assert_eq!(cost.rows[0].name, "1x-80");
        assert_eq!(cost.rows[0].state, NodeState::Alive);
        assert_eq!(cost.selected.as_deref(), Some("1x-80"));
        assert_eq!(cost.rows[1].name, "0x-600");
        assert_eq!(cost.rows[1].state, NodeState::Slow);
        assert!(!cost.rows[1].usable, "above the threshold is not usable");
        assert_eq!(cost.rows[1].state.class(), 1, "Slow leads the non-usable segment");

        let mut lat = cfg(&["latency"], None);
        lat.max_ms = 500;
        let by_lat = rank(&lat, &nodes, &h);
        assert_eq!(by_lat.rows[0].name, "1x-80");
        assert_eq!(by_lat.selected.as_deref(), Some("1x-80"));

        let mut preferred = cfg(&["cost"], Some("0x-600"));
        preferred.max_ms = 500;
        let with_prefer = rank(&preferred, &nodes, &h);
        assert_eq!(
            with_prefer.selected.as_deref(),
            Some("1x-80"),
            "prefer does not rescue a node over the threshold"
        );

        // Only slow nodes exist: the first (and only) row is still selected.
        let solo = vec![node("solo-600", 0)];
        let only_slow = map([("solo-600", Health::ok(600.0))]);
        let r = rank(&c, &solo, &only_slow);
        assert_eq!(r.rows[0].state, NodeState::Slow);
        assert_eq!(r.selected.as_deref(), Some("solo-600"));
        assert_eq!(r.next_to_try, None);
    }

    #[test]
    fn selected_is_first_non_parked_even_when_slow_or_dead_or_unverified() {
        let nodes = vec![node("p-slow", 0), node("p-dead", 1), node("p-ok", 2)];
        let mut c = cfg(&["cost"], None);
        c.max_ms = 500;
        let h = map([
            ("p-slow", Health { ewma_ms: Some(900.0), probe_ok: Some(true), ..Default::default() }),
            ("p-dead", Health { fails: 1, ..Default::default() }),
        ]);
        let r = rank(&c, &nodes, &h);
        let first = r.rows[0].name.clone();
        assert_ne!(first, "p-ok", "Alive remains ahead of Slow/Dead by class");
        assert_eq!(r.selected.as_deref(), Some(first.as_str()), "first ranked row is selected regardless of colour");
        assert_eq!(r.next_to_try, None);
    }

    #[test]
    fn dead_only_rows_still_select_the_first_row() {
        let single = vec![node("dead-only", 0)];
        let h = map([("dead-only", Health { fails: 1, ..Default::default() })]);
        let one = rank(&cfg(&["cost"], None), &single, &h);
        assert_eq!(one.rows[0].state, NodeState::Dead);
        assert_eq!(one.selected.as_deref(), Some("dead-only"));
        assert_eq!(one.next_to_try, None);

        let nodes = vec![node("dead-a", 0), node("dead-b", 1), node("dead-c", 2)];
        let h = map([
            ("dead-a", Health { fails: 1, ..Default::default() }),
            ("dead-b", Health { probe_ok: Some(false), ..Default::default() }),
            ("dead-c", Health { fails: 2, ..Default::default() }),
        ]);
        let all = rank(&cfg(&["latency"], None), &nodes, &h);
        assert!(all.rows.iter().all(|row| row.state == NodeState::Dead));
        assert_eq!(all.selected.as_deref(), Some(all.rows[0].name.as_str()));
        assert_eq!(all.selected.as_deref(), Some("dead-a"));
        assert_eq!(all.next_to_try, None);
    }

    #[test]
    fn unverified_only_rows_still_select_the_first_row() {
        let nodes = vec![node("unv-a", 0), node("unv-b", 1)];
        let r = rank(&cfg(&["cost"], None), &nodes, &HealthView::new());
        assert!(r.rows.iter().all(|row| row.state == NodeState::Unverified));
        assert_eq!(r.selected.as_deref(), Some(r.rows[0].name.as_str()));
        assert_eq!(r.selected.as_deref(), Some("unv-a"));
        assert_eq!(r.next_to_try, None);
    }

    #[test]
    fn flow_order_keeps_penalized_at_the_end_and_skips_only_parked() {
        let _g = guard();
        let alive = node("fo-alive", 1);
        let penalized = node("fo-pen", 2);
        let parked = node("fo-parked", 3);
        install_groups(vec![Cfg {
            id: "fo-group".into(),
            order: vec!["cost".into()],
            ..Default::default()
        }]);
        crate::set_live_nodes(vec![alive.clone(), penalized.clone(), parked.clone()]);
        let h_alive = health::endpoint_fp(&alive);
        let h_pen = health::endpoint_fp(&penalized);
        health::note_ok("fo-alive", h_alive, 80.0);
        health::note_ok("fo-pen", h_pen, 50.0);
        health::apply_penalty("fo-pen", h_pen, 4000);
        health::park("fo-parked");

        let snap = snapshot();
        let row_names: Vec<String> =
            snap.rankings[0].rows.iter().map(|r| r.name.clone()).collect();
        assert_eq!(row_names, ["fo-alive", "fo-pen", "fo-parked"]);
        assert_eq!(snap.rankings[0].rows[1].state, NodeState::Penalized);
        let order: Vec<String> = flow_order(0).into_iter().map(|n| n.name).collect();
        assert_eq!(
            order,
            ["fo-alive", "fo-pen"],
            "flow_order keeps Penalized at the end and skips only Parked"
        );
    }

    #[test]
    fn penalized_sits_after_normal_rows_before_parked() {
        let nodes = vec![node("pen-a", 0), node("pen-b", 1), node("pen-p", 2)];
        let c = cfg(&["cost"], None);
        let h = map([
            ("pen-a", Health { ewma_ms: Some(50.0), penalty_ms: Some(4000), probe_ok: Some(true), ..Default::default() }),
            ("pen-b", Health { ewma_ms: Some(80.0), probe_ok: Some(true), ..Default::default() }),
            ("pen-p", Health { parked_at: Some(std::time::Instant::now()), ..Default::default() }),
        ]);
        let r = rank(&c, &nodes, &h);
        let names: Vec<&str> = r.rows.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["pen-b", "pen-a", "pen-p"]);
        assert_eq!(r.rows[1].state, NodeState::Penalized);
        assert!(!r.rows[1].usable, "penalised is not green");
        assert_eq!(r.selected.as_deref(), Some("pen-b"));
    }

    #[test]
    fn probe_failure_moves_selection_immediately() {
        let mut h = map([("A", Health::ok(80.0)), ("B", Health::ok(120.0))]);
        let c = Cfg {
            order: vec!["cost".into()],
            ..Default::default()
        };
        let before = rank(&c, &nodes(), &h);
        assert_eq!(before.selected.as_deref(), Some("A"));
        h.get_mut("A").unwrap().probe_failed();
        let after = rank(&c, &nodes(), &h);
        assert_eq!(after.selected.as_deref(), Some("B"));
        assert_eq!(after.rows.last().unwrap().name, "A");
    }

    #[test]
    fn single_passive_failure_demotes() {
        let mut h = map([("A", Health::ok(80.0)), ("B", Health::ok(120.0))]);
        h.get_mut("A").unwrap().fail();
        let r = rank(&cfg(&["cost"], None), &nodes(), &h);
        assert_eq!(r.rows.last().unwrap().state, NodeState::Dead);
        assert_eq!(r.selected.as_deref(), Some("B"));
        h.get_mut("A").unwrap().succeed(50.0);
        let back = rank(&cfg(&["cost"], None), &nodes(), &h);
        assert_eq!(back.selected.as_deref(), Some("A"));
    }

    #[test]
    fn parked_is_never_selected_even_if_only_node() {
        let mut h = map([("A", Health::ok(80.0))]);
        h.get_mut("A").unwrap().park();
        let only = vec![node("A", 0)];
        let r = rank(&cfg(&["cost"], None), &only, &h);
        assert_eq!(r.selected, None);
        assert_eq!(r.next_to_try, None);
        assert_eq!(r.rows[0].state, NodeState::Parked);
    }

    #[test]
    fn cooldown_probe_rejoins_only_by_rank() {
        // A parked, B and C measured. A's real probe succeeds with the cheapest
        // tier: only then does it become current.
        let nodes = vec![node("A", 0), node("B", 1), node("C", 2)];
        let h = map([
            ("A", Health::default()),
            ("B", Health::ok(120.0)),
            ("C", Health::ok(150.0)),
        ]);
        let mut parked = h.clone();
        parked.get_mut("A").unwrap().park();
        assert_eq!(
            rank(&cfg(&["cost"], None), &nodes, &parked).selected.as_deref(),
            Some("B")
        );
        let mut recovered = parked.clone();
        {
            let a = recovered.get_mut("A").unwrap();
            a.unpark_evidence();
            a.succeed(100.0);
        }
        assert_eq!(
            rank(&cfg(&["cost"], None), &nodes, &recovered).selected.as_deref(),
            Some("A")
        );
        // A probe that fails keeps it parked and does not disturb the leader.
        let mut failed = parked.clone();
        failed.get_mut("A").unwrap().probe_failed();
        assert_eq!(
            rank(&cfg(&["cost"], None), &nodes, &failed).selected.as_deref(),
            Some("B")
        );
    }

    #[test]
    fn empty_members_expand_only() {
        let nodes = vec![node("🇯🇵 东京", 1), node("🇭🇰 香港", 2)];
        let mut c = Cfg {
            only: vec!["🇯🇵".into()],
            ..Default::default()
        };
        let r = rank(&c, &nodes, &HashMap::new());
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0].name, "🇯🇵 东京");
        c.members = vec!["gone".into()];
        c.only.clear();
        let stale = rank(&c, &nodes, &HashMap::new());
        assert!(stale.rows.is_empty(), "a vanished member list never widens");
        assert_eq!(stale.selected, None);
        assert!(stale.reason.unwrap().contains("members"));
        let names: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
        assert!(resolve_members(&c, &names).is_empty());
    }

    #[test]
    fn selected_equals_first_non_parked_row() {
        let mut seed = 0x2545F4914F6CDD1Du64;
        for _ in 0..100 {
            let mut nodes = Vec::new();
            let mut health = HashMap::new();
            for i in 0..8 {
                let name = format!("n{i}");
                nodes.push(node(&name, (i % 3) as u32));
                let mut h = Health::default();
                match (i + seed as usize) % 5 {
                    0 => h = Health::ok(40.0 + (seed % 400) as f64),
                    1 => h.fail(),
                    2 => h.park(),
                    3 => h.probe_failed(),
                    _ => {}
                }
                health.insert(name, h);
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            let mode = [&[][..], &["cost"][..], &["latency"][..]][(seed % 3) as usize];
            let r = rank(&cfg(mode, None), &nodes, &health);
            let first_non_parked = r
                .rows
                .iter()
                .find(|row| row.state != NodeState::Parked)
                .map(|row| row.name.clone());
            assert_eq!(r.selected, first_non_parked);
            if let Some(name) = &r.selected {
                assert_eq!(&r.rows[0].name, name, "selected is always the top row");
            } else {
                assert!(r.rows.iter().all(|row| row.state == NodeState::Parked));
            }
            assert_eq!(r.next_to_try, None);
        }
    }

    #[test]
    fn total_order_deterministic() {
        let nodes = vec![node("C", 1), node("A", 1), node("B", 1)];
        let h = map([
            ("A", Health::ok(100.0)),
            ("B", Health::ok(100.0)),
            ("C", Health::ok(100.0)),
        ]);
        let c = cfg(&["cost"], Some("B"));
        let first = rank(&c, &nodes, &h);
        let second = rank(&c, &nodes, &h);
        assert_eq!(first, second);
        let names: Vec<&str> = first.rows.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["B", "C", "A"], "prefer, then config index");
    }

    #[test]
    fn same_endpoint_refresh_keeps_selection() {
        let _g = guard();
        let a = node("sel-same-A", 1);
        let b = node("sel-same-B", 2);
        install_groups(vec![Cfg {
            id: "A".into(),
            order: vec!["cost".into()],
            ..Default::default()
        }]);
        crate::set_live_nodes(vec![a.clone(), b.clone()]);
        let ha = health::endpoint_fp(&a);
        let hb = health::endpoint_fp(&b);
        health::note_ok("sel-same-A", ha, 80.0);
        health::note_ok("sel-same-B", hb, 120.0);
        let before = snapshot();
        assert_eq!(before.rankings[0].selected.as_deref(), Some("sel-same-A"));
        crate::set_live_nodes(vec![a, b]);
        let after = snapshot();
        assert_eq!(after.nodes_rev, before.nodes_rev + 1);
        assert_eq!(after.rankings[0].selected.as_deref(), Some("sel-same-A"));
        assert_eq!(after.revision, before.revision, "nothing material changed");
    }

    #[test]
    fn endpoint_change_resets_only_that_node() {
        let _g = guard();
        let a = node("sel-ep-A", 0);
        let b = node("sel-ep-B", 1);
        install_groups(vec![Cfg {
            id: "A".into(),
            order: vec!["cost".into()],
            ..Default::default()
        }]);
        crate::set_live_nodes(vec![a.clone(), b.clone()]);
        health::note_ok("sel-ep-A", health::endpoint_fp(&a), 50.0);
        health::note_ok("sel-ep-B", health::endpoint_fp(&b), 90.0);
        assert_eq!(health::get("sel-ep-A").unwrap().ewma_ms, Some(50.0));

        // Same name, different endpoint: only A loses its evidence.
        let mut changed = a.clone();
        changed.password = "rotated".into();
        changed.cred_fp = sv_model::cred_fingerprint(
            &changed.server,
            changed.port,
            &changed.password,
            &changed.sni,
        );
        crate::set_live_nodes(vec![changed, b]);
        assert_eq!(health::get("sel-ep-A").unwrap().ewma_ms, None);
        assert_eq!(health::get("sel-ep-B").unwrap().ewma_ms, Some(90.0));
        let snap = snapshot();
        assert_eq!(snap.rankings[0].rows[1].state, NodeState::Unverified);
        assert_eq!(snap.rankings[0].selected.as_deref(), Some("sel-ep-B"));
    }

    #[test]
    fn revision_is_material_only() {
        let _g = guard();
        let a = node("sel-rev-A", 1);
        let b = node("sel-rev-B", 2);
        install_groups(vec![Cfg {
            id: "A".into(),
            order: vec!["cost".into()],
            ..Default::default()
        }]);
        crate::set_live_nodes(vec![a.clone(), b.clone()]);
        let ha = health::endpoint_fp(&a);
        let hb = health::endpoint_fp(&b);
        health::note_ok("sel-rev-A", ha, 80.0);
        health::note_ok("sel-rev-B", hb, 120.0);
        let first = snapshot();
        let second = snapshot();
        assert_eq!(first.revision, second.revision);

        // Latency text only: health_rev moves, material revision does not.
        health::note_ok("sel-rev-A", ha, 90.0);
        let lat = snapshot();
        assert_eq!(lat.revision, first.revision);
        assert!(lat.health_rev > first.health_rev);
        let ewma = lat.rankings[0].rows[0].latency_ms.expect("still measured");
        assert!((ewma - 83.0).abs() < 0.001, "ewma blends 80 and 90");

        // Selected changes: material revision moves.
        health::note_probe_failed("sel-rev-A");
        let failed = snapshot();
        assert!(failed.revision > first.revision);
        assert_eq!(failed.rankings[0].selected.as_deref(), Some("sel-rev-B"));
        assert_eq!(snapshot().revision, failed.revision, "same input is stable");
    }

    #[test]
    fn snapshot_revision_changes_when_selected_changes() {
        let _g = guard();
        let a = node("sel-sel-A", 1);
        let b = node("sel-sel-B", 2);
        install_groups(vec![Cfg {
            id: "A".into(),
            order: vec!["cost".into()],
            ..Default::default()
        }]);
        crate::set_live_nodes(vec![a.clone(), b.clone()]);
        health::note_ok("sel-sel-A", health::endpoint_fp(&a), 80.0);
        health::note_ok("sel-sel-B", health::endpoint_fp(&b), 120.0);
        let before = snapshot();
        health::note_probe_failed("sel-sel-A");
        let after = snapshot();
        assert!(after.revision > before.revision);
        assert_eq!(after.rankings[0].selected.as_deref(), Some("sel-sel-B"));
    }

    #[test]
    fn stale_probe_round_is_discarded() {
        let _g = guard();
        let a = node("sel-stale-A", 1);
        crate::set_live_nodes(vec![a.clone()]);
        let token = ProbeToken::capture(&crate::live_nodes());
        assert!(!token.is_stale());
        // A result bound to the old endpoint must not be written: the row
        // stays unverified and the selection does not move.
        crate::health::apply_probe_round(&[(
            a.name.clone(),
            token.endpoint(&a.name).unwrap_or(1) ^ 0xff,
            Some(10.0),
        )]);
        let after = snapshot();
        assert!(
            after.nodes.iter().all(|n| n.state != NodeState::Alive),
            "a stale endpoint result must not create evidence"
        );
        assert_eq!(after.rankings[0].selected.as_deref(), Some("sel-stale-A"));
        crate::set_live_nodes(vec![node("sel-stale-B", 1)]);
        assert!(token.is_stale(), "a new subscription generation invalidates the round");

        let b = node("sel-stale-C", 1);
        crate::set_live_nodes(vec![b.clone()]);
        let token = ProbeToken::capture(&crate::live_nodes());
        let mut changed = b.clone();
        changed.port = 8443;
        crate::set_live_nodes(vec![changed]);
        assert!(token.is_stale(), "endpoint rotation invalidates the round in place");
    }

    #[test]
    fn reconcile_carries_evidence_across_a_unique_rename() {
        let _g = guard();
        let old = node("sel-old-name", 1);
        install_groups(vec![Cfg {
            id: "A".into(),
            order: vec!["cost".into()],
            ..Default::default()
        }]);
        crate::set_live_nodes(vec![old.clone(), node("sel-other", 3)]);
        health::note_ok(
            "sel-old-name",
            health::endpoint_fp(&old),
            70.0,
        );
        let before = snapshot();
        assert_eq!(before.rankings[0].selected.as_deref(), Some("sel-old-name"));

        let mut renamed = old.clone();
        renamed.name = "sel-new-name".into();
        crate::set_live_nodes(vec![renamed.clone(), node("sel-other", 3)]);
        let carried = health::get("sel-new-name").expect("evidence follows the endpoint");
        assert_eq!(carried.ewma_ms, Some(70.0));
        assert!(health::get("sel-old-name").is_none());
        let after = snapshot();
        assert_eq!(after.rankings[0].selected.as_deref(), Some("sel-new-name"));
    }

    #[test]
    fn probe_skips_parked_unless_named() {
        let _g = guard();
        let a = node("sel-probe-A", 1);
        let b = node("sel-probe-B", 2);
        crate::set_live_nodes(vec![a.clone(), b.clone()]);
        health::park("sel-probe-A");
        let routine: Vec<String> = probe_targets(&[], &[], false).into_iter().map(|n| n.name).collect();
        assert_eq!(routine, ["sel-probe-B"]);
        let named: Vec<String> = probe_targets(&["sel-probe-A".to_string()], &[], false)
            .into_iter()
            .map(|n| n.name)
            .collect();
        assert!(
            named.is_empty(),
            "a group round names members but must not reset a parked cooldown"
        );
        let forced: Vec<String> = probe_targets(&["sel-probe-A".to_string()], &[], true)
            .into_iter()
            .map(|n| n.name)
            .collect();
        assert_eq!(forced, ["sel-probe-A"], "a forced round is the only path that measures a parked node");

        let only: Vec<String> = probe_targets(&[], &["sel-probe".into()], false)
            .into_iter()
            .map(|n| n.name)
            .collect();
        assert_eq!(only, ["sel-probe-B"], "the only filter still skips parked");
    }

    #[test]
    fn timer_args_probe_includes_parked_only_with_force() {
        let _g = guard();
        let parked = node("sel-timer-parked", 1);
        let live = node("sel-timer-live", 2);
        crate::set_live_nodes(vec![parked.clone(), live.clone()]);
        health::park("sel-timer-parked");
        let names = vec![
            "sel-timer-parked".to_string(),
            "sel-timer-live".to_string(),
        ];
        let normal: Vec<String> = probe_targets(&names, &[], false)
            .into_iter()
            .map(|n| n.name)
            .collect();
        assert_eq!(normal, ["sel-timer-live"], "a normal named round excludes Parked");
        let forced: Vec<String> = probe_targets(&names, &[], true)
            .into_iter()
            .map(|n| n.name)
            .collect();
        assert_eq!(
            forced,
            ["sel-timer-parked", "sel-timer-live"],
            "the 10-minute timer's force+named args include Parked"
        );
    }

    #[test]
    fn selector_is_seeded_by_run_relay_when_unset() {
        let _g = guard();
        // The `tun-relay` entry never calls set_live_nodes before its first
        // flow; an empty selector must fall back to the list the relay parsed.
        crate::set_live_nodes(Vec::new());
        install_groups(vec![Cfg::default()]);
        let list = vec![node("relay-A", 1), node("relay-B", 2)];
        // The seeding call `run_relay` makes, not a direct helper bypass.
        crate::seed_selector_if_empty(&list);
        assert_eq!(crate::live_nodes().len(), 2, "the relay list became the selector input");
        let order: Vec<String> = flow_order(0).into_iter().map(|n| n.name).collect();
        assert_eq!(order, ["relay-A", "relay-B"]);
    }

    #[test]
    fn parked_node_never_becomes_selectable_without_probe_success() {
        let _g = guard();
        let a = node("sel-unpark-A", 1);
        crate::set_live_nodes(vec![a.clone()]);
        health::note_probe_failed("sel-unpark-A");
        assert!(health::is_parked("sel-unpark-A"));
        health::note_ok("sel-unpark-A", health::endpoint_fp(&a), 40.0);
        assert!(
            health::is_parked("sel-unpark-A"),
            "a successful handshake alone does not end the park"
        );
        let snap = snapshot();
        assert_eq!(snap.nodes[0].state, NodeState::Parked);
        health::apply_probe_round(&[(
            "sel-unpark-A".to_string(),
            health::endpoint_fp(&a),
            Some(40.0),
        )]);
        let after = snapshot();
        assert_eq!(after.nodes[0].state, NodeState::Alive);
    }

    #[test]
    fn states_of_the_same_node_differ_by_group_threshold() {
        let nodes = vec![node("A", 1)];
        let h = map([("A", Health::ok(600.0))]);
        let tight = Cfg {
            max_ms: 100,
            ..Default::default()
        };
        let loose = Cfg {
            max_ms: 1000,
            ..Default::default()
        };
        assert_eq!(rank(&tight, &nodes, &h).rows[0].state, NodeState::Slow);
        assert_eq!(rank(&loose, &nodes, &h).rows[0].state, NodeState::Alive);
        assert_eq!(evidence_state(h.get("A")), NodeState::Alive);
    }

    #[test]
    fn group_without_members_filters_only_and_keeps_config_order() {
        let nodes = vec![node("x", 1), node("y", 2)];
        let names: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
        let mut c = Cfg::default();
        assert_eq!(resolve_members(&c, &names), ["x", "y"]);
        c.only = vec!["y".into()];
        assert_eq!(resolve_members(&c, &names), ["y"]);
    }
}
