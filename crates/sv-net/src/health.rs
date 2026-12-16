//! Evidence about nodes: the one table the selector reads.
//!
//! A node carries no "current" state here. `ewma_ms` is the measured latency,
//! `fails`/`probe_ok` are failure evidence and `parked_at` is the cooldown.
//! Selection (`crate::select`) turns this evidence into an order; nothing in
//! this module decides which node is used.
//!
//! Every write is tagged with the subscription endpoint fingerprint it was
//! measured against. A flow or probe that started before a refresh can never
//! write evidence onto the new endpoint that happens to share the name.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use sv_model::Node;

#[derive(Debug, Clone, Default)]
pub struct Health {
    pub ewma_ms: Option<f64>,
    pub fails: u32,
    pub oks: u32,
    /// When the node was parked for being unusable. Only the cooldown loop's
    /// real probe success (plus an explicit `unpark`) ends it.
    pub parked_at: Option<std::time::Instant>,
    /// Latest explicit probe. `Some(true)` is written only together with a
    /// measured latency, so a bare success flag cannot fake availability.
    pub probe_ok: Option<bool>,
    /// Subscription endpoint this evidence belongs to.
    pub endpoint: u64,
    /// 4 s artificial latency penalty written by a node breach; stays until
    /// the next probe result (success or failure) clears it.
    pub penalty_ms: Option<u32>,
}

impl Health {
    /// Measured and healthy. Used by tests and by the probe round writer.
    pub fn ok(ms: f64) -> Self {
        Health {
            ewma_ms: Some(ms),
            oks: 1,
            probe_ok: Some(true),
            ..Default::default()
        }
    }

    pub fn succeed(&mut self, ms: f64) {
        self.ewma_ms = Some(match self.ewma_ms {
            None => ms,
            Some(prev) => ALPHA * ms + (1.0 - ALPHA) * prev,
        });
        self.oks += 1;
        self.fails = 0;
        self.probe_ok = Some(true);
        // Deliberately does not clear `parked_at`: a successful dial is not
        // allowed to end a cooldown. The cooldown loop unparks explicitly.
    }

    pub fn fail(&mut self) {
        self.fails += 1;
        // The old latency is no longer evidence of anything after a failure.
        self.ewma_ms = None;
    }

    pub fn probe_failed(&mut self) {
        self.probe_ok = Some(false);
        self.ewma_ms = None;
        self.parked_at = Some(std::time::Instant::now());
    }

    pub fn park(&mut self) {
        self.parked_at = Some(std::time::Instant::now());
    }

    pub fn unpark_evidence(&mut self) {
        self.parked_at = None;
    }
}

static TABLE: OnceLock<RwLock<HashMap<String, Health>>> = OnceLock::new();
static HEALTH_REV: AtomicU64 = AtomicU64::new(0);
/// Bumped whenever a real flow through a node fails. The engine watches this
/// and answers with a probe round, so passive evidence drives the measurement
/// instead of polling blindly.
static TROUBLE: AtomicU64 = AtomicU64::new(0);
/// Which node the last signal was about, so the engine can confirm that one
/// before spending probes on anyone else.
static TROUBLE_NODE: OnceLock<RwLock<Option<String>>> = OnceLock::new();
/// Consecutive flows above the threshold, per node.
static SLOW_STREAK: OnceLock<RwLock<HashMap<String, u32>>> = OnceLock::new();

const ALPHA: f64 = 0.3;
/// Three failures in a row parks the node. Selection treats the first failure
/// as `Dead` already; the counter only controls the cooldown.
const FAIL_LIMIT: u32 = 3;
/// Artificial latency a penalised node carries in the ranking.
pub const PENALTY_MS: u32 = 4000;

pub fn health_rev() -> u64 {
    HEALTH_REV.load(Ordering::Relaxed)
}

fn bump_rev() {
    HEALTH_REV.fetch_add(1, Ordering::Relaxed);
}

fn table() -> &'static RwLock<HashMap<String, Health>> {
    TABLE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn streaks() -> &'static RwLock<HashMap<String, u32>> {
    SLOW_STREAK.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Endpoint identity of a node: server, port, password, SNI and certificate
/// policy. A rotation on any of them is a different endpoint and must not
/// inherit the previous measurements.
pub fn endpoint_fp(n: &Node) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    n.server.hash(&mut h);
    n.port.hash(&mut h);
    n.password.hash(&mut h);
    n.sni.hash(&mut h);
    n.skip_cert_verify.hash(&mut h);
    h.finish()
}

pub fn bump_trouble_for(node: &str) {
    let cell = TROUBLE_NODE.get_or_init(|| RwLock::new(None));
    if let Ok(mut w) = cell.write() {
        *w = Some(node.to_string());
    }
    TROUBLE.fetch_add(1, Ordering::Relaxed);
}

pub fn trouble_node() -> Option<String> {
    TROUBLE_NODE
        .get()
        .and_then(|c| c.read().ok().and_then(|r| r.clone()))
}

pub fn bump_trouble() {
    TROUBLE.fetch_add(1, Ordering::Relaxed);
}

pub fn trouble_count() -> u64 {
    TROUBLE.load(Ordering::Relaxed)
}

/// Records a flow's dial latency against the group threshold. Three in a row
/// above it asks the engine for a real probe; slowness is NEVER a reason to
/// park, because a user whose only node is slow still needs it to work.
pub fn note_flow_latency(node: &str, token: u64, ms: u32, threshold_ms: u32) {
    if let Some(h) = get(node) {
        if h.endpoint != 0 && h.endpoint != token {
            return;
        }
    } else {
        return;
    }
    let limit = if threshold_ms == 0 {
        500
    } else {
        threshold_ms.max(50)
    };
    let mut trigger = false;
    if let Ok(mut streak) = streaks().write() {
        let e = streak.entry(node.to_string()).or_insert(0);
        if ms > limit {
            *e += 1;
            if *e >= 3 {
                *e = 0;
                trigger = true;
            }
        } else {
            *e = 0;
        }
    }
    if trigger {
        bump_trouble_for(node);
    }
}

/// A real tunnel flow succeeded. The only writer of `probe_ok = Some(true)`.
pub fn note_ok(node: &str, token: u64, ms: f64) {
    let mut applied = false;
    if let Ok(mut m) = table().write() {
        let e = m.entry(node.to_string()).or_default();
        if e.endpoint != 0 && e.endpoint != token {
            return;
        }
        e.endpoint = token;
        e.succeed(ms);
        applied = true;
    }
    if applied {
        bump_rev();
    }
}

/// A real tunnel flow failed. One failure is enough to demote the node:
/// `fails > 0` is `Dead` in the selector.
pub fn note_fail(node: &str, token: u64) {
    let mut applied = false;
    let mut parked = false;
    if let Ok(mut m) = table().write() {
        let e = m.entry(node.to_string()).or_default();
        if e.endpoint != 0 && e.endpoint != token {
            return;
        }
        e.endpoint = token;
        e.fail();
        if e.fails >= FAIL_LIMIT {
            e.parked_at = Some(std::time::Instant::now());
            parked = true;
        }
        applied = true;
    }
    if applied {
        bump_rev();
    }
    if parked {
        clear_streak(node);
    }
}

/// A real probe answered nothing: park at once. Callers validate the probe
/// round's generation first, so a stale round never reaches this function.
pub fn note_probe_failed(node: &str) {
    if let Ok(mut m) = table().write() {
        m.entry(node.to_string()).or_default().probe_failed();
    }
    clear_streak(node);
    bump_rev();
}

/// Write the 4 s ranking penalty, tagged with the endpoint it was observed on.
pub fn apply_penalty(node: &str, token: u64, ms: u32) {
    let mut applied = false;
    if let Ok(mut m) = table().write() {
        let e = m.entry(node.to_string()).or_default();
        if e.endpoint != 0 && e.endpoint != token {
            return;
        }
        e.endpoint = token;
        e.penalty_ms = Some(ms);
        applied = true;
    }
    if applied {
        bump_rev();
    }
}

/// Applies one probe round atomically. Tokens that no longer match the bound
/// endpoint are dropped individually; the caller additionally discards the
/// whole round when the subscription generation moved.
pub fn apply_probe_round(round: &[(String, u64, Option<f64>)]) {
    let mut changed = false;
    if let Ok(mut m) = table().write() {
        for (name, token, best) in round {
            let e = m.entry(name.clone()).or_default();
            if e.endpoint != 0 && e.endpoint != *token {
                continue;
            }
            e.endpoint = *token;
            match best {
                Some(ms) => {
                    e.succeed(*ms);
                    e.penalty_ms = None;
                    e.parked_at = None;
                }
                None => {
                    e.probe_failed();
                    e.penalty_ms = None;
                }
            }
            changed = true;
        }
    }
    if changed {
        bump_rev();
    }
}

/// Park a node for the cooldown window.
pub fn park(node: &str) {
    if let Ok(mut m) = table().write() {
        m.entry(node.to_string()).or_default().park();
    }
    clear_streak(node);
    bump_rev();
}

pub fn is_parked(node: &str) -> bool {
    table()
        .read()
        .ok()
        .and_then(|m| m.get(node).and_then(|h| h.parked_at))
        .is_some()
}

/// Parked long enough to be retried. Sorted so a round's order is stable.
pub fn parked_due(cooldown: std::time::Duration) -> Vec<String> {
    let Ok(m) = table().read() else {
        return Vec::new();
    };
    let mut due: Vec<String> = m
        .iter()
        .filter(|(_, h)| h.parked_at.map(|t| t.elapsed() >= cooldown).unwrap_or(false))
        .map(|(n, _)| n.clone())
        .collect();
    due.sort();
    due
}

/// Only the cooldown loop calls this, after a real probe succeeded.
pub fn unpark(node: &str) {
    let mut changed = false;
    if let Ok(mut m) = table().write() {
        if let Some(e) = m.get_mut(node) {
            if e.parked_at.take().is_some() {
                changed = true;
            }
        }
    }
    if changed {
        bump_rev();
    }
}

/// Clears every piece of evidence for a name, keeping its endpoint binding so
/// a stale writer cannot re-bind the old endpoint. Used when the provider
/// rotates a node behind the same name.
pub fn reset(node: &str) {
    if let Ok(mut m) = table().write() {
        match m.get_mut(node) {
            Some(e) => {
                let endpoint = e.endpoint;
                *e = Health {
                    endpoint,
                    ..Default::default()
                };
            }
            None => {
                m.insert(node.to_string(), Health::default());
            }
        }
    }
    clear_streak(node);
    if let Some(cell) = TROUBLE_NODE.get() {
        if let Ok(mut w) = cell.write() {
            if w.as_deref() == Some(node) {
                *w = None;
            }
        }
    }
    bump_rev();
}

fn clear_streak(node: &str) {
    if let Ok(mut s) = streaks().write() {
        s.remove(node);
    }
}

/// Reconciles the health table with a freshly installed subscription:
///
/// * same name and endpoint → keep every piece of evidence;
/// * same name, rotated endpoint → clear that node's evidence;
/// * new name whose endpoint uniquely matches a vanished name → carry the
///   evidence across the rename (a rename must not move the current node);
/// * names that disappeared → drop their evidence.
///
/// Returns true when evidence was reset or added, which is what schedules a
/// first probe round, and false for an unchanged automatic refresh.
pub fn reconcile_subscription(nodes: &[Node]) -> bool {
    let incoming: std::collections::HashSet<&str> =
        nodes.iter().map(|n| n.name.as_str()).collect();
    let mut changed = false;
    if let Ok(mut m) = table().write() {
        let old = m.clone();
        let mut next: HashMap<String, Health> = HashMap::new();
        let mut consumed: std::collections::HashSet<String> = std::collections::HashSet::new();
        for n in nodes {
            let fp = endpoint_fp(n);
            let carried = match old.get(&n.name) {
                Some(h) if h.endpoint == fp || h.endpoint == 0 => {
                    consumed.insert(n.name.clone());
                    let mut h = h.clone();
                    h.endpoint = fp;
                    Some(h)
                }
                Some(_) => {
                    consumed.insert(n.name.clone());
                    changed = true;
                    None
                }
                None => {
                    let candidates: Vec<(String, Health)> = old
                        .iter()
                        .filter(|(name, h)| {
                            h.endpoint == fp
                                && !incoming.contains(name.as_str())
                                && !consumed.contains(name.as_str())
                        })
                        .map(|(name, h)| (name.clone(), h.clone()))
                        .collect();
                    if candidates.len() == 1 {
                        consumed.insert(candidates[0].0.clone());
                        Some(candidates[0].1.clone())
                    } else {
                        changed = true;
                        None
                    }
                }
            };
            let h = carried.unwrap_or(Health {
                endpoint: fp,
                ..Default::default()
            });
            next.insert(n.name.clone(), h);
        }
        if old.keys().any(|name| !next.contains_key(name)) {
            changed = true;
        }
        *m = next;
        if let Ok(mut s) = streaks().write() {
            s.retain(|name, _| incoming.contains(name.as_str()));
        }
    }
    if changed {
        bump_rev();
    }
    changed
}

pub fn get(node: &str) -> Option<Health> {
    table().read().ok().and_then(|m| m.get(node).cloned())
}

/// One consistent copy of the whole evidence table.
pub fn snapshot() -> HashMap<String, Health> {
    table()
        .read()
        .map(|m| m.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> std::sync::MutexGuard<'static, ()> {
        crate::select::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn node(name: &str, server: &str) -> Node {
        Node::new(
            0,
            name.into(),
            server.into(),
            443,
            "p".into(),
            "s".into(),
            true,
        )
    }

    #[test]
    fn probe_failure_parks_and_state_is_parked() {
        let _g = guard();
        crate::set_live_nodes(vec![node("h-probe-fail", "2.2.2.2")]);
        note_probe_failed("h-probe-fail");
        let h = get("h-probe-fail").unwrap();
        assert_eq!(h.probe_ok, Some(false));
        assert!(h.parked_at.is_some());
        assert_eq!(h.ewma_ms, None);
    }

    #[test]
    fn note_ok_clears_fails_but_keeps_park() {
        let _g = guard();
        let n = node("h-ok-keeps-park", "3.3.3.3");
        crate::set_live_nodes(vec![n.clone()]);
        note_probe_failed("h-ok-keeps-park");
        note_ok("h-ok-keeps-park", endpoint_fp(&n), 40.0);
        let h = get("h-ok-keeps-park").unwrap();
        assert_eq!(h.fails, 0);
        assert_eq!(h.probe_ok, Some(true));
        assert_eq!(h.ewma_ms, Some(40.0));
        assert!(h.parked_at.is_some(), "a successful flow does not end a cooldown");
    }

    #[test]
    fn note_fail_once_is_dead_three_parks() {
        let _g = guard();
        let n = node("h-fail-once", "4.4.4.4");
        crate::set_live_nodes(vec![n.clone()]);
        note_ok("h-fail-once", endpoint_fp(&n), 80.0);
        note_fail("h-fail-once", endpoint_fp(&n));
        let h = get("h-fail-once").unwrap();
        assert_eq!(h.fails, 1);
        assert_eq!(h.ewma_ms, None, "failed latency is not evidence");
        assert!(h.parked_at.is_none(), "one failure demotes, three park");
        note_fail("h-fail-once", endpoint_fp(&n));
        note_fail("h-fail-once", endpoint_fp(&n));
        assert!(is_parked("h-fail-once"));
    }

    #[test]
    fn reconcile_keeps_same_endpoint_evidence() {
        let _g = guard();
        let n = node("h-keep", "5.5.5.5");
        crate::set_live_nodes(vec![n.clone()]);
        note_ok("h-keep", endpoint_fp(&n), 70.0);
        crate::set_live_nodes(vec![n.clone()]);
        assert_eq!(get("h-keep").unwrap().ewma_ms, Some(70.0));
    }

    #[test]
    fn reconcile_resets_changed_endpoint() {
        let _g = guard();
        let n = node("h-rotate", "6.6.6.6");
        crate::set_live_nodes(vec![n.clone()]);
        note_ok("h-rotate", endpoint_fp(&n), 70.0);
        let mut rotated = n.clone();
        rotated.server = "7.7.7.7".into();
        crate::set_live_nodes(vec![rotated]);
        let h = get("h-rotate").unwrap();
        assert_eq!(h.ewma_ms, None);
        assert_eq!(h.fails, 0);
        assert!(h.parked_at.is_none());
    }

    #[test]
    fn reconcile_drops_removed_names() {
        let _g = guard();
        crate::set_live_nodes(vec![node("h-drop", "8.8.8.8")]);
        note_probe_failed("h-drop");
        assert!(get("h-drop").is_some());
        crate::set_live_nodes(vec![node("h-kept", "9.9.9.9")]);
        assert!(get("h-drop").is_none());
        assert!(get("h-kept").is_some());
    }

    #[test]
    fn health_revision_bumps_on_every_evidence_change() {
        let _g = guard();
        let n = node("h-rev", "10.10.10.10");
        crate::set_live_nodes(vec![n.clone()]);
        let before = health_rev();
        note_ok("h-rev", endpoint_fp(&n), 50.0);
        let after_ok = health_rev();
        assert!(after_ok > before);
        note_fail("h-rev", endpoint_fp(&n));
        let after_fail = health_rev();
        assert!(after_fail > after_ok);
        note_probe_failed("h-rev");
        assert!(health_rev() > after_fail);
    }

    #[test]
    fn stale_token_is_dropped() {
        let _g = guard();
        let n = node("h-token", "11.11.11.11");
        crate::set_live_nodes(vec![n.clone()]);
        let mut rotated = n.clone();
        rotated.password = "new".into();
        crate::set_live_nodes(vec![rotated]);
        note_ok("h-token", endpoint_fp(&n), 10.0);
        assert_eq!(get("h-token").unwrap().ewma_ms, None, "old endpoint result dropped");
    }

    #[test]
    fn slow_flows_never_park() {
        let _g = guard();
        let n = node("h-slow", "12.12.12.12");
        crate::set_live_nodes(vec![n.clone()]);
        let before = trouble_count();
        for _ in 0..3 {
            note_flow_latency("h-slow", endpoint_fp(&n), 900, 500);
        }
        assert!(!is_parked("h-slow"), "slow is a label, not a failure");
        assert!(trouble_count() > before, "it asks for a probe instead");
    }

    #[test]
    fn penalty_persists_through_traffic_success_and_clears_only_on_probe_result() {
        let _g = guard();
        crate::health::reset("h-pen");
        crate::health::apply_penalty("h-pen", 0, crate::health::PENALTY_MS);
        assert_eq!(crate::health::get("h-pen").unwrap().penalty_ms, Some(4000));

        // A real dial success must not wash the penalty away.
        crate::health::note_ok("h-pen", 0, 50.0);
        assert_eq!(crate::health::get("h-pen").unwrap().penalty_ms, Some(4000));

        // A probe result (success) clears it.
        crate::health::apply_probe_round(&[("h-pen".to_string(), 0, Some(80.0))]);
        let h = crate::health::get("h-pen").unwrap();
        assert_eq!(h.penalty_ms, None);
        assert_eq!(h.parked_at, None);

        // A probe failure clears penalty and parks.
        crate::health::apply_penalty("h-pen", 0, crate::health::PENALTY_MS);
        crate::health::apply_probe_round(&[("h-pen".to_string(), 0, None)]);
        let h = crate::health::get("h-pen").unwrap();
        assert_eq!(h.penalty_ms, None);
        assert!(h.parked_at.is_some(), "probe failure puts the node in the pool");
    }

    #[test]
    fn apply_penalty_drops_stale_endpoint_token() {
        let _g = guard();
        crate::health::reset("h-pen-tok");
        crate::health::note_ok("h-pen-tok", 5, 60.0);
        crate::health::apply_penalty("h-pen-tok", 6, 4000);
        assert_eq!(
            crate::health::get("h-pen-tok").unwrap().penalty_ms,
            None,
            "old endpoint cannot penalise the new endpoint"
        );
    }
}
