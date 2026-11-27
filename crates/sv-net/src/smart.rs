//! The passive state of smart routing: the windows, the latency curves and the
//! hit accounting that go with the model the forwarder consults.
//!
//! The model (`sv-smart`) is pure and knows nothing about groups or sockets.
//! This module is the seam around it: it turns a matched domain into either a
//! stage-3 request or an explicit direct route, keeps the samples that feed the
//! two-vote rule, and counts what happened.
//!
//! The published model itself is one field of [`crate::routing`]'s snapshot —
//! there is no second copy here, and no second profile name. Zero domains is the
//! feature being off: [`smart_snapshot`] returns `None` for an installed model
//! with no entries, so a caller that only wants the smart half pays one snapshot
//! read and one `Vec::is_empty`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use sv_smart::{
    Baseline, BaselineView, Decision, Observation, Sample, Smart, State, Window, MAX_DOMAINS,
};

/// The passive five-minute windows, keyed by the **exact configured domain**.
/// One entry exists only after a completed flow for a name the current snapshot
/// manages; a reload drops every entry whose domain disappeared.
static WINDOWS: OnceLock<Mutex<HashMap<String, Window>>> = OnceLock::new();
/// The adaptive latency curves, keyed by the exact configured domain. Like the
/// windows, a reload drops removed names; the key inside each curve also holds
/// the physical egress fingerprint, so a network change resets the curve.
static BASELINES: OnceLock<Mutex<HashMap<String, Baseline>>> = OnceLock::new();
/// Observations accepted since process start, for the persistence cadence.
static BASELINE_SAMPLES: AtomicU64 = AtomicU64::new(0);
/// Bumped on every curve mutation. The writer skips a periodic flush when this
/// has not moved, so a quiet engine does not rewrite the file every five
/// minutes.
static BASELINE_REVISION: AtomicU64 = AtomicU64::new(0);
/// Per-relay blind-spot counter: flows that reached the peek with smart armed
/// and still produced no name. Hit accounting lives in `sv_rules::runtime`.
static NO_DOMAIN: AtomicU64 = AtomicU64::new(0);

/// Finished flows that actually landed in a window (an unknown or over-cap
/// domain is not counted). This is the only way to tell "the relay never
/// emitted" from "the window was dropped" without a debugger.
static SAMPLES: AtomicU64 = AtomicU64::new(0);

fn windows() -> &'static Mutex<HashMap<String, Window>> {
    WINDOWS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn baselines() -> &'static Mutex<HashMap<String, Baseline>> {
    BASELINES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Test-only: holds the passive window lock without touching the map, so a test
/// can pin the order in which a routing swap publishes and prunes.
#[cfg(test)]
pub(crate) fn lock_windows() -> std::sync::MutexGuard<'static, HashMap<String, Window>> {
    windows().lock().unwrap_or_else(|e| e.into_inner())
}

/// Test-only: whether a domain has a passive window right now.
#[cfg(test)]
pub(crate) fn has_window(domain: &str) -> bool {
    windows()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(domain)
}

/// Drops the passive state of domains the installed model does not manage: a
/// window or a curve for a name another profile owns must never decide this
/// profile's routing. The curve **file** keeps those entries; only memory is
/// scoped to the profile.
///
/// The window lock is taken before the curve lock — the same order [`observe`]
/// reaches them in — and the caller publishes the new snapshot **before** calling
/// this, so a flow that finished against the old model can never leave a window
/// for a domain this swap just removed: the two sides serialize on the window
/// lock, and whichever runs second sees the other's result.
pub(crate) fn prune_to(smart: &Smart) {
    let managed = |name: &str| {
        smart
            .domains
            .iter()
            .any(|entry| entry.domain.as_str() == name)
    };
    let mut windows = windows().lock().unwrap_or_else(|e| e.into_inner());
    windows.retain(|name, _| managed(name));
    let mut curves = baselines().lock().unwrap_or_else(|e| e.into_inner());
    curves.retain(|name, _| managed(name));
}

/// Carries the two-vote bookkeeping across a model swap **within one profile**.
///
/// A pin refresh makes the engine rewrite `smart.json`, and the watcher then
/// replaces the whole model. `pending`/`streak` are `#[serde(skip)]`, so without
/// this every address change would reset the two-consecutive-votes rule for
/// every domain and an automatic transition could never commit.
///
/// The carry is scoped to the profile: a pending vote is evidence about one
/// group's routing, so installing group B must not inherit group A's streak for
/// a domain both groups happen to list. A blank profile name is no identity at
/// all, so it carries nothing in either direction.
///
/// The same pass notices a changed exit set and asks for an immediate probe on
/// the prompt channel, so selecting 强制 IPv4/IPv6, re-enabling the tunnel or
/// changing families does not wait for the next interval and cannot be refused
/// by the passive trigger backoff.
pub(crate) fn carry_hysteresis(
    previous: &Smart,
    previous_profile: &str,
    profile: &str,
    smart: Arc<Smart>,
) -> Arc<Smart> {
    if previous.domains.is_empty() || profile.is_empty() || previous_profile != profile {
        return smart;
    }
    let mut next = (*smart).clone();
    let mut prompt = Vec::new();
    for entry in &mut next.domains {
        let Some(old) = previous
            .domains
            .iter()
            .find(|old| old.domain.eq_ignore_ascii_case(&entry.domain))
        else {
            entry.next_check_ms = 0;
            prompt.push(entry.domain.clone());
            continue;
        };
        let target_changed = old.domain != entry.domain
            || old.request != entry.request
            || old.method != entry.method;
        entry.carry_hysteresis_from(old);
        let mut prompted = false;
        if target_changed {
            // The cached round and the persisted pin both describe the old
            // target: drop the cache (`carry_hysteresis_from` already cleared
            // the pin) and probe the new target now.
            crate::probe::forget_last_probe(&entry.domain);
            entry.next_check_ms = 0;
            prompt.push(entry.domain.clone());
            prompted = true;
        }
        if !prompted && old.exit_set() != entry.exit_set() {
            // Selecting or deselecting an exit changes what a round measures
            // and where a pin may point, so it must not wait for the interval.
            entry.next_check_ms = 0;
            prompt.push(entry.domain.clone());
        }
    }
    for domain in prompt {
        tracing::info!("smart probe: prompt requested for {domain}");
        crate::probe::request_prompt(&domain);
    }
    Arc::new(next)
}

/// Whether the installed model has anything to route: `false` is the feature
/// being off, not "installed but quiet".
pub fn smart_active() -> bool {
    crate::routing::routing_snapshot().smart.has_entries()
}

/// The installed model, or `None` when smart routing has no entries. A caller
/// that also needs the policy half must read
/// [`crate::routing::routing_snapshot`] instead: one read, one pair. Callers
/// keep the `Arc` for the life of one flow; the `Smart` value itself is never
/// cloned.
pub fn smart_snapshot() -> Option<Arc<Smart>> {
    let snapshot = crate::routing::routing_snapshot();
    snapshot
        .smart
        .has_entries()
        .then(|| Arc::clone(&snapshot.smart))
}

/// The route one managed name is on right now: the model's state plus the
/// address the hosts block publishes for it.
///
/// A domain name alone does not identify a route, and neither does the routing
/// epoch. A pin refresh moves where a name goes while its state and its label
/// sit still; an unrelated reload bumps the epoch while nothing about the route
/// moves. A reset may only disturb the route a stalled flow was actually
/// dialling, so the recovery path names this pair and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteId {
    pub state: sv_smart::State,
    pub pin_fp: u64,
}

/// The route identity of one **exact configured** name: `None` when smart
/// routing is off or the name is not managed by the installed model. A row that
/// has not published an address yet has `pin_fp` 0 — its state is the whole of
/// its route.
pub fn route_id(domain: &str) -> Option<RouteId> {
    let smart = smart_snapshot()?;
    let entry = smart
        .domains
        .iter()
        .find(|entry| entry.domain.as_str() == domain)?;
    Some(route_id_for(entry))
}

/// The identity of a row the caller already holds. The relay decides on one
/// snapshot and registers the flow some milliseconds later; taking the identity
/// from the row it matched is what keeps a reload that lands in between from
/// moving the flow onto a route it never dialled.
pub fn route_id_for(entry: &sv_smart::Domain) -> RouteId {
    RouteId {
        state: entry.state,
        pin_fp: entry.pin.as_ref().map(pin_fp).unwrap_or(0),
    }
}

/// The address half of a route: the family and the published addresses.
/// `at_ms` is deliberately left out — a refresh that only re-stamps a pin is the
/// same route — and the address list is sorted, so republishing the same set in
/// the other order is the same route too. So is `source`: the same addresses
/// learned another way are the same places to dial. And so is `target`, the name
/// the pin happens to have been measured for — a stored pin written before that
/// field existed, and the same row re-measured with it filled in, describe one
/// route. Where a pin came from is bookkeeping; where it goes is the route.
fn pin_fp(pin: &sv_smart::Pin) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    // The discriminant is the whole of a family's identity.
    (pin.family as u8).hash(&mut h);
    let mut ips: Vec<&str> = pin.ips.iter().map(String::as_str).collect();
    ips.sort_unstable();
    for ip in ips {
        ip.hash(&mut h);
    }
    h.finish()
}

/// The window no longer decides latency: the baseline is the one latency
/// threshold. `u32::MAX` (not the dial budget) because the relay measures a
/// direct dial around a bounded helper whose outer timeout is budget + 500 ms,
/// and the budget itself is an env override — any finite value leaves a second
/// latency decider alive. What remains is the failure channel: rejected,
/// zero-byte and no-response flows.
const WINDOW_SLOW_MS: u32 = u32::MAX;

/// Records one finished flow in its domain's five-minute window and, when the
/// flow really went direct, in the domain's latency baseline.
///
/// `domain` must be the **configured** entry name, not the name learned from the
/// client: the relay passes `snapshot.domains[hit.entry].domain`, so the window
/// is keyed by the exact configured name and a flow that did not hit the
/// snapshot cannot create an entry. An observation for a name the *current*
/// snapshot does not list (for example, one that finished after a reload
/// removed it) is ignored.
///
/// `direct` is the flow's actual route: a tunnel dial is a node handshake, not
/// the domain's latency, so only source B (real direct flows) reaches the
/// baseline. `dial_ms` is a direct TCP dial there; it is never fed for
/// `via=node`.
///
/// Returns whether this observation asked [`crate::probe::request_now`] for a
/// probe (failure verdict or a baseline burst). A tunnel-only row is still
/// recorded for the read-only card but never triggers: it has no family to
/// measure.
pub fn observe(domain: &str, now_ms: u64, obs: Observation, direct: bool) -> bool {
    // Lock order: windows, then the routing snapshot. `install_routing` publishes
    // first and prunes in the same order afterwards, which is what makes a
    // reload's prune and an in-flight flow's insert mutually exclusive. The
    // baseline lock is taken only after the snapshot Arc is gone.
    let mut map = windows().lock().unwrap_or_else(|e| e.into_inner());
    let (stored, probing) = {
        let snapshot = crate::routing::routing_snapshot();
        let Some(entry) = snapshot
            .smart
            .domains
            .iter()
            .find(|entry| entry.domain.as_str() == domain)
        else {
            return false;
        };
        (
            push_window(&mut map, domain, entry.thresholds, now_ms, obs),
            crate::probe::probing_enabled(entry),
        )
    };
    drop(map);
    let Some(window_slow) = stored else {
        return false;
    };
    SAMPLES.fetch_add(1, Ordering::Relaxed);

    let burst = direct
        && feed_baseline(
            domain,
            now_ms,
            crate::local_minute(),
            obs.dial_ms as f32,
            !obs.failed(),
        );
    if (window_slow || burst) && probing {
        crate::probe::request_now(domain);
        true
    } else {
        false
    }
}

/// Store one sample in the passive ring and answer the failure verdict.
///
/// `None` means the domain is not configured (or the map is at `MAX_DOMAINS`
/// for a new key). The entry's `slow_ms` is deliberately not used: latency is
/// the baseline's job, and keeping a second 800 ms channel would make the two
/// mechanisms disagree.
fn push_window(
    map: &mut HashMap<String, Window>,
    domain: &str,
    thresholds: sv_smart::Thresholds,
    now_ms: u64,
    obs: Observation,
) -> Option<bool> {
    if !map.contains_key(domain) && map.len() >= MAX_DOMAINS {
        return None;
    }
    let window = map.entry(domain.to_string()).or_default();
    window.push(now_ms, obs);
    let failures = sv_smart::Thresholds {
        slow_ms: WINDOW_SLOW_MS,
        ..thresholds
    };
    Some(window.verdict(&failures, now_ms) == Some(Sample::Slow))
}

/// Passive samples stored since process start.
pub fn passive_samples() -> u64 {
    SAMPLES.load(Ordering::Relaxed)
}

/// The store half of [`observe`], split out so its keying, cap and probing
/// rules are testable without publishing a process-wide snapshot.
///
/// `None` means the domain is not configured (or the map is at `MAX_DOMAINS`
/// for a new key); `Some(trigger)` means the sample was stored and reports
/// whether the failure channel fired and the row has a family to probe.
#[cfg(test)]
fn record(
    map: &mut HashMap<String, Window>,
    smart: &Smart,
    domain: &str,
    now_ms: u64,
    obs: Observation,
) -> Option<bool> {
    let entry = smart
        .domains
        .iter()
        .find(|entry| entry.domain.as_str() == domain)?;
    let slow = push_window(map, domain, entry.thresholds, now_ms, obs)?;
    Some(slow && crate::probe::probing_enabled(entry))
}

/// Replaces the in-memory curves with the ones the active profile owns: a
/// curve whose domain the current snapshot does not manage belongs to another
/// group, and it stays in the file instead of in memory. At most
/// [`MAX_DOMAINS`] curves are installed. Returns how many were installed; the
/// caller uses the difference against the file to know that other profiles
/// still have curves stored (the writer merges, it never prunes them away).
pub fn install_baselines(list: Vec<Baseline>) -> usize {
    let mut curves = baselines().lock().unwrap_or_else(|e| e.into_inner());
    curves.clear();
    let snapshot = crate::routing::routing_snapshot();
    for mut curve in list {
        curve.domain = curve
            .domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if curve.domain.is_empty() {
            continue;
        }
        if !snapshot
            .smart
            .domains
            .iter()
            .any(|entry| entry.domain.eq_ignore_ascii_case(&curve.domain))
        {
            continue;
        }
        if curves.len() >= MAX_DOMAINS {
            break;
        }
        curve.normalize();
        curve.resume();
        curves.insert(curve.domain.clone(), curve);
    }
    curves.len()
}

/// A clone for the persistence writer, sorted so the file is deterministic.
pub fn baselines_snapshot() -> Vec<Baseline> {
    let curves = baselines().lock().unwrap_or_else(|e| e.into_inner());
    let mut list: Vec<Baseline> = curves.values().cloned().collect();
    list.sort_by(|a, b| a.domain.cmp(&b.domain));
    list
}

/// Serializes the curve-file writers: the periodic flush, the smart watcher and
/// an activation all do the same read-modify-write on one file. The lock is held
/// across read and rename, so a slow older write cannot land after a newer one.
static BASELINE_WRITE: Mutex<()> = Mutex::new(());

/// The one curve-file writer: read the file, fold in the curves memory holds,
/// write it back atomically.
///
/// Memory only ever holds the **active profile's** curves; the file holds one
/// curve per domain across every profile. So a save reads the file first and
/// replaces only the domains the engine is holding — rewriting it from memory
/// would erase the curves of every group that is not active.
pub fn merge_baseline_file(path: &std::path::Path) -> Result<(), String> {
    let _writer = BASELINE_WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut file = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| sv_smart::BaselineFile::parse(&text))
        .unwrap_or_default();
    file.merge(baselines_snapshot());
    let text = file.to_json().map_err(|e| e.to_string())?;
    sv_model::atomic_file::write(path, text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The curves stored on disk. Missing, corrupt or future-versioned means
/// "rebuild from the initial 800 ms line": the baseline is an optimization,
/// never a reason to fail a start or block an activation.
pub fn stored_baselines(path: &std::path::Path) -> Vec<Baseline> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return Vec::new(),
    };
    match sv_smart::BaselineFile::parse(&text) {
        Some(file) => file.domains,
        None => {
            tracing::warn!(
                "baseline: {} is invalid or from another version; rebuilding from 800ms",
                path.display()
            );
            Vec::new()
        }
    }
}

/// One read-only view per configured domain. A domain with no stored curve
/// reports the initial 800 ms line, so the card never has to guess.
pub fn baseline_views(minute: u16) -> HashMap<String, BaselineView> {
    let curves = baselines().lock().unwrap_or_else(|e| e.into_inner());
    let snapshot = crate::routing::routing_snapshot();
    let mut views = HashMap::with_capacity(snapshot.smart.domains.len());
    for entry in &snapshot.smart.domains {
        let view = match curves.get(&entry.domain) {
            Some(curve) => curve.view(minute),
            None => Baseline::new(entry.domain.clone(), 0).view(minute),
        };
        views.insert(entry.domain.clone(), view);
    }
    views
}

/// The method-latency budget for one domain: 1.5× the direct baseline, with
/// both the row's `slow_ms` and a 150 ms floor. The baseline is TCP dial time;
/// TLS/HTTP probes include handshake/request work, so the row's slow threshold
/// must participate or a normal HTTPS probe is rejected. Missing curves start
/// at the 800 ms initial line (→ 1200 ms). No routing snapshot is involved.
pub fn accept_ms_for(domain: &str, minute: u16) -> u64 {
    let curves = baselines().lock().unwrap_or_else(|e| e.into_inner());
    let value = curves
        .get(domain)
        .map(|curve| curve.view(minute).value_ms)
        .unwrap_or(800.0);
    ((value as f64) * 1.5).max(150.0) as u64
}

/// Accepted baseline observations since process start.
pub fn baseline_samples() -> u64 {
    BASELINE_SAMPLES.load(Ordering::Relaxed)
}

/// Changes to the stored curves since process start.
pub fn baseline_revision() -> u64 {
    BASELINE_REVISION.load(Ordering::Relaxed)
}

/// Source A: one successful direct probe measurement (the probe's own
/// `connect_ms`, measured through the physical NIC and never through a node).
/// Returns true when the bucket roll asked for a probe; the scheduler ignores
/// it because this sample came from a probe, but the state stays consistent.
pub fn note_probe_latency(domain: &str, at_ms: u64, minute: f32, connect_ms: u64) -> bool {
    feed_baseline(domain, at_ms, minute, connect_ms as f32, true)
}

/// Fold one source-B sample into a domain's curve.
///
/// The curve is only created for a domain the current snapshot manages. Its
/// egress fingerprint is refreshed from the live takeover; a different
/// non-zero fingerprint resets the curve to 800 ms.
fn feed_baseline(
    domain: &str,
    at_ms: u64,
    minute: f32,
    obs_ms: f32,
    ok: bool,
) -> bool {
    let mut curves = baselines().lock().unwrap_or_else(|e| e.into_inner());
    let configured = {
        let snapshot = crate::routing::routing_snapshot();
        snapshot
            .smart
            .domains
            .iter()
            .find(|entry| entry.domain.as_str() == domain)
            .map(|entry| entry.domain.clone())
    };
    let Some(name) = configured else {
        return false;
    };
    if !curves.contains_key(&name) && curves.len() >= MAX_DOMAINS {
        return false;
    }
    let fingerprint = crate::egress_fp();
    // The scheduler's real last probe time, not our own trigger bookkeeping.
    let probe_seen = crate::probe::last_probe(&name)
        .map(|probe| probe.at_ms)
        .unwrap_or(0);
    let curve = curves
        .entry(name.clone())
        .or_insert_with(|| Baseline::new(&name, fingerprint));
    curve.rebind(fingerprint);
    let update = curve.observe(at_ms, minute, obs_ms, ok, probe_seen);
    if update.ignored {
        tracing::warn!("smart baseline: non-finite sample for {name} ignored");
    } else {
        BASELINE_SAMPLES.fetch_add(1, Ordering::Relaxed);
        BASELINE_REVISION.fetch_add(1, Ordering::Relaxed);
    }
    update.burst
}

/// A flow with smart routing armed that never produced a name (an IP literal,
/// or a protocol with neither SNI nor Host). Such a flow is decided by the
/// normal pipeline; the count exists so the 60 ms peek's blind spots are
/// visible instead of silent.
pub fn note_domain_unknown() {
    NO_DOMAIN.fetch_add(1, Ordering::Relaxed);
}

pub fn domain_unknown() -> u64 {
    NO_DOMAIN.load(Ordering::Relaxed)
}

/// Where a matched domain should go. The model owns no node group: `Stage3`
/// means "the first two stages do not apply, the access list decides", and the
/// relay resolves the group — including the case where no node can be dialled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Direct,
    Stage3,
}

/// A domain the model recognized. `step` is the user-facing trace line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Index of the entry in the snapshot, so accounting can attribute hits.
    pub entry: usize,
    pub target: Target,
    pub step: String,
}

/// Resolves `domain` against a snapshot. `None` means the pipeline decides.
pub fn hit(smart: &Smart, domain: &str) -> Option<Hit> {
    let entry = smart.matches(domain)?;
    let decision = smart.decide(domain)?;
    let shown = domain.trim().trim_end_matches('.');
    let state = smart.domains[entry].state;
    let (target, step) = match decision {
        Decision::Stage3 => (
            Target::Stage3,
            format!("智能路由: 命中 {shown} → 交给阶段三"),
        ),
        // `decide` maps all three non-tunnel states to Direct; the state only
        // changes the explanation (the family choice happens in the dialer).
        Decision::Direct => (
            Target::Direct,
            match state {
                State::ForceV4 => format!("智能路由: 命中 {shown} → 直连 v4"),
                State::ForceV6 => format!("智能路由: 命中 {shown} → 直连 v6"),
                // `decide` only answers Direct for free and forced-family
                // states, so this is the free case.
                _ => format!("智能路由: 命中 {shown} → 直连"),
            },
        ),
    };
    Some(Hit {
        entry,
        target,
        step,
    })
}

/// Tests that publish the process-wide snapshot (and therefore the window and
/// baseline stores) take this lock; the pure `record` tests do not need it.
/// `probe::tests` takes it too: a probe test installs a snapshot and installs
/// curves, so it shares this state.
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use sv_smart::{Domain, Outcome, Thresholds};

    /// Publishes the snapshot and queues prompts, so it must also exclude the
    /// probe tests that publish a snapshot: they share the process-wide
    /// snapshot and prompt set. Order is always PROMPT then SMART.
    fn lock() -> (
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let prompt = crate::probe::PROMPT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let smart = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        (prompt, smart)
    }

    fn configured(names: &[&str]) -> Smart {
        let mut model = Smart::default();
        for name in names {
            model.domains.push(Domain::new(*name));
        }
        model
    }

    fn slow_entry(name: &str) -> Smart {
        let mut model = configured(&[name]);
        model.domains[0].thresholds = Thresholds {
            slow_ms: 100,
            stall_pct: 20,
            min_samples: 1,
        };
        model
    }

    fn obs(dial_ms: u32, bytes_in: u64, bytes_out: u64, outcome: Outcome) -> Observation {
        Observation {
            dial_ms,
            total_ms: dial_ms.saturating_mul(2),
            bytes_in,
            bytes_out,
            outcome,
        }
    }

    fn smart(state: State) -> Smart {
        let mut model = Smart::default();
        let mut entry = Domain::new("example.com");
        entry.state = state;
        // `Domain::new` selects both families and no tunnel; a tunnel-state
        // row needs the tunnel selected before `decide` can answer stage 3.
        entry.exits = Some(sv_smart::Exits::new(
            vec![sv_smart::Family::V4, sv_smart::Family::V6],
            true,
        ));
        model.domains.push(entry);
        model
    }

    /// Publishes a routing snapshot whose smart half is this model, and returns
    /// the new epoch. Every test that touches the process-wide state goes
    /// through here so the window/curve stores and the snapshot stay in step.
    fn install(smart: Arc<Smart>, profile: &str) -> u64 {
        crate::install_routing(crate::RoutingUpdate::Smart { profile, smart })
    }

    #[test]
    fn a_tunnel_hit_asks_for_stage_three() {
        // The model no longer names a node group: resolving one is the relay's
        // job, against the groups and nodes it has in front of it.
        let hit = hit(&smart(State::Tunnel), "example.com").unwrap();
        assert_eq!(hit.entry, 0);
        assert_eq!(hit.target, Target::Stage3);
        assert_eq!(hit.step, "智能路由: 命中 example.com → 交给阶段三");
    }

    #[test]
    fn forced_family_states_are_direct_with_their_own_label() {
        let v4 = hit(&smart(State::ForceV4), "example.com").unwrap();
        assert_eq!(v4.target, Target::Direct);
        assert!(v4.step.contains("直连 v4"), "{}", v4.step);
        let v6 = hit(&smart(State::ForceV6), "example.com").unwrap();
        assert!(v6.step.contains("直连 v6"), "{}", v6.step);
    }

    #[test]
    fn a_free_state_is_direct() {
        let free = hit(&smart(State::Free), "example.com").unwrap();
        assert_eq!(free.target, Target::Direct);
        assert!(free.step.contains("直连"), "{}", free.step);
        assert!(!free.step.contains(" v4") && !free.step.contains(" v6"), "{}", free.step);
    }

    #[test]
    fn changing_the_exit_set_prompts_a_probe() {
        let _guard = lock();
        let make = |exits| {
            let mut model = Smart::default();
            let mut row = Domain::new("exit-change.example.com");
            row.exits = Some(exits);
            row.next_check_ms = 42_000;
            model.domains.push(row);
            model
        };
        let old = make(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        let next = make(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        let prompted = carry_hysteresis(&old, "A", "A", std::sync::Arc::new(next));
        assert_eq!(prompted.domains[0].next_check_ms, 0);
    }

    #[test]
    fn an_empty_smart_model_has_no_opinion() {
        let model = Smart::default();
        assert!(hit(&model, "example.com").is_none());
    }

    #[test]
    fn a_blank_profile_name_records_no_identity() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // An unreadable policy leaves the engine without a group. Installing
        // under "" would hand every writer a profile named "", which the store
        // refuses to read back, so the identity has to stay absent.
        let _guard = lock();
        install(Arc::new(Smart::default()), "  ");
        assert_eq!(
            crate::routing::routing_snapshot().profile,
            "",
            "a blank name is not a profile identity"
        );
        install(Arc::new(Smart::default()), " A ");
        assert_eq!(
            crate::routing::routing_snapshot().profile,
            "A",
            "a real name is stored trimmed"
        );
        install(Arc::new(Smart::default()), "A");
    }

    #[test]
    fn installing_zero_domains_is_the_feature_being_off() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        let before = install(Arc::new(Smart::default()), "A");
        assert!(!smart_active());
        assert!(
            smart_snapshot().is_none(),
            "no snapshot means no extra lock"
        );
        assert!(install(Arc::new(smart(State::Tunnel)), "A") > before);
        assert!(smart_active());
        // Leave the process-wide state off: other tests must not see a hit.
        install(Arc::new(Smart::default()), "A");
    }

    // ---- R3: the route identity a reset scope names ----

    /// One managed row with a pin, the way a probe refresh writes one.
    fn pinned(name: &str, state: State, at_ms: u64, ips: &[&str]) -> Smart {
        pinned_pin(name, state, at_ms, ips, name, "tls", sv_smart::Family::V4)
    }

    /// The same row with the pin's own fields named by the test: `target` is the
    /// name the addresses were measured for (empty on a legacy pin), `source`
    /// where they came from, `family` which stack they were measured on.
    fn pinned_pin(
        name: &str,
        state: State,
        at_ms: u64,
        ips: &[&str],
        target: &str,
        source: &str,
        family: sv_smart::Family,
    ) -> Smart {
        let mut model = Smart::default();
        let mut entry = Domain::new(name);
        entry.state = state;
        entry.pin = Some(sv_smart::Pin {
            family,
            ips: ips.iter().map(|s| s.to_string()).collect(),
            source: source.into(),
            at_ms,
            target: target.into(),
        });
        model.domains.push(entry);
        model
    }

    /// Leaves the process-wide state as these tests found it. A row left
    /// installed makes the next test's first install look like a reload of a
    /// non-empty model, and a newly added row queues a prompt for itself.
    fn clear_route(name: &str) {
        install(Arc::new(Smart::default()), "A");
        crate::probe::clear_prompt(name);
    }

    #[test]
    fn a_pin_change_moves_the_route_identity() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The bug this closes: a pin refresh leaves the state alone, so a scope
        // keyed on the state saw the stalled route as still there and never
        // reset it.
        let _guard = lock();
        let name = "route-pin.example";
        install(Arc::new(pinned(name, State::Free, 1, &["1.1.1.1"])), "A");
        let before = route_id(name).expect("the row is managed");
        install(Arc::new(pinned(name, State::Free, 2, &["2.2.2.2"])), "A");
        let after = route_id(name).expect("still managed");
        assert_eq!(before.state, after.state, "the state did not move");
        assert_ne!(before, after, "a pin-only change is a different route");
        clear_route(name);
    }

    #[test]
    fn an_unrelated_install_does_not_move_the_route_identity() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A reload of the same profile bumps the epoch on every pass. Keying the
        // scope on the epoch confirmed a reset for a route that had not moved.
        let _guard = lock();
        let name = "route-epoch.example";
        let first = install(Arc::new(pinned(name, State::Free, 1, &["1.1.1.1"])), "A");
        let before = route_id(name).unwrap();
        let second = install(Arc::new(pinned(name, State::Free, 1, &["1.1.1.1"])), "A");
        assert!(second > first, "the install really bumped the epoch");
        assert_eq!(
            before,
            route_id(name).unwrap(),
            "same state, same pin: the same route"
        );
        clear_route(name);
    }

    #[test]
    fn a_restamped_pin_is_the_same_route() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A refresh that only re-stamps `at_ms` rewrote the row without changing
        // where traffic goes.
        let _guard = lock();
        let name = "route-stamp.example";
        install(Arc::new(pinned(name, State::Free, 1, &["1.1.1.1"])), "A");
        let before = route_id(name).unwrap();
        install(Arc::new(pinned(name, State::Free, 9_000, &["1.1.1.1"])), "A");
        assert_eq!(before, route_id(name).unwrap());
        clear_route(name);
    }

    #[test]
    fn the_pin_address_order_is_not_part_of_the_route() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The same address set published in the other order is the same route.
        let _guard = lock();
        let name = "route-order.example";
        install(Arc::new(pinned(name, State::Free, 1, &["1.1.1.1", "2.2.2.2"])), "A");
        let before = route_id(name).unwrap();
        install(Arc::new(pinned(name, State::Free, 1, &["2.2.2.2", "1.1.1.1"])), "A");
        assert_eq!(before, route_id(name).unwrap());
        clear_route(name);
    }

    #[test]
    fn a_legacy_pin_and_a_resolved_pin_are_the_same_route() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A pin grew a `target` (the exact name its addresses were measured
        // for); the rows written before that field exists carry an empty one.
        // The route is the addresses, so re-measuring a stored legacy row for
        // its own name must not move the route: a stalled flow registered under
        // the legacy row would otherwise name a scope nothing matches, and its
        // reset would never be confirmed.
        let _guard = lock();
        let name = "route-legacy-pin.example";
        install(Arc::new(pinned_pin(name, State::Free, 1, &["1.1.1.1"], "", "tls", sv_smart::Family::V4)), "A");
        let legacy = route_id(name).expect("the row is managed");
        install(Arc::new(pinned(name, State::Free, 1, &["1.1.1.1"])), "A");
        assert_eq!(
            legacy,
            route_id(name).unwrap(),
            "the same addresses with the target filled in are the same route"
        );
        clear_route(name);
    }

    #[test]
    fn the_pin_target_is_not_part_of_the_route() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The same addresses published for a resolution measured under another
        // name (a shared/CNAME target) still describe one place to dial.
        let _guard = lock();
        let name = "route-pin-target.example";
        install(Arc::new(pinned_pin(name, State::Free, 1, &["1.1.1.1"], name, "tls", sv_smart::Family::V4)), "A");
        let before = route_id(name).unwrap();
        install(Arc::new(pinned_pin(name, State::Free, 1, &["1.1.1.1"], "other.example", "tls", sv_smart::Family::V4)), "A");
        assert_eq!(before, route_id(name).unwrap(), "where the pin was measured is not the route");
        clear_route(name);
    }

    #[test]
    fn the_pin_source_is_not_part_of_the_route() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The same address set learned another way (tls sniff instead of system
        // resolution) is the same set of places to dial.
        let _guard = lock();
        let name = "route-pin-source.example";
        install(Arc::new(pinned_pin(name, State::Free, 1, &["1.1.1.1"], name, "tls", sv_smart::Family::V4)), "A");
        let before = route_id(name).unwrap();
        install(Arc::new(pinned_pin(name, State::Free, 1, &["1.1.1.1"], name, "system", sv_smart::Family::V4)), "A");
        assert_eq!(before, route_id(name).unwrap(), "who published the addresses is not the route");
        clear_route(name);
    }

    #[test]
    fn the_pin_family_is_part_of_the_route() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // What is left in the fingerprint is the route: family plus the address
        // set. The same digits under the other family mean a different stack is
        // dialed, so that is a different route.
        let _guard = lock();
        let name = "route-pin-family.example";
        install(Arc::new(pinned_pin(name, State::Free, 1, &["::1"], name, "tls", sv_smart::Family::V4)), "A");
        let before = route_id(name).unwrap();
        install(Arc::new(pinned_pin(name, State::Free, 1, &["::1"], name, "tls", sv_smart::Family::V6)), "A");
        assert_ne!(before, route_id(name).unwrap(), "another family is another route");
        clear_route(name);
    }

    #[test]
    fn the_state_is_part_of_the_route_identity() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        let name = "route-state.example";
        install(Arc::new(pinned(name, State::Free, 1, &["1.1.1.1"])), "A");
        let before = route_id(name).unwrap();
        install(Arc::new(pinned(name, State::Tunnel, 1, &["1.1.1.1"])), "A");
        assert_ne!(before, route_id(name).unwrap(), "a state change is a new route");
        clear_route(name);
    }

    #[test]
    fn a_row_with_no_pin_still_has_a_route_identity() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // No pin means the row has not published an address yet; the state is
        // still the whole of its route.
        let _guard = lock();
        install(Arc::new(smart(State::Free)), "A");
        let id = route_id("example.com").expect("the row is managed");
        assert_eq!(id.state, State::Free);
        assert_eq!(id.pin_fp, 0, "no pin hashes to zero");
        clear_route("example.com");
    }

    #[test]
    fn a_flow_takes_the_identity_of_the_row_it_was_decided_on() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The relay holds the row its decision came from. A reload that lands
        // before the flow registers must not retroactively move that flow onto
        // the new route: its stall would be scoped to a route it never used, and
        // the coordinator would then never confirm it.
        let _guard = lock();
        let name = "route-row.example";
        let model = Arc::new(pinned(name, State::Free, 1, &["1.1.1.1"]));
        install(Arc::clone(&model), "A");
        let row = route_id_for(&model.domains[0]);
        assert_eq!(
            route_id(name).unwrap(),
            row,
            "the live row and the held row answer with one identity"
        );
        install(Arc::new(pinned(name, State::Free, 2, &["2.2.2.2"])), "A");
        assert_ne!(row, route_id(name).unwrap(), "the live route moved");
        assert_eq!(row, route_id_for(&model.domains[0]), "the held row keeps its own identity");
        clear_route(name);
    }

    #[test]
    fn an_unmanaged_name_has_no_route_identity() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        install(Arc::new(Smart::default()), "A");
        assert!(route_id("route-gone.example").is_none(), "smart off means no route");
        install(Arc::new(smart(State::Free)), "A");
        assert!(route_id("route-gone.example").is_none(), "an unmanaged name has no route");
        clear_route("example.com");
    }

    #[test]
    fn the_window_store_is_keyed_only_by_configured_domains() {
        let model = configured(&["example.com"]);
        let mut map = HashMap::new();
        let sample = obs(10, 10, 10, Outcome::Closed);

        assert_eq!(
            record(&mut map, &model, "other.example", 1_000, sample),
            None,
            "an unmanaged name cannot create an entry"
        );
        assert_eq!(
            record(&mut map, &model, "www.example.com", 1_000, sample),
            None,
            "the exact configured name is the key, not the learned subdomain"
        );
        assert!(map.is_empty());
        assert_eq!(
            record(&mut map, &model, "example.com", 1_000, sample),
            Some(false)
        );
        assert_eq!(map.len(), 1);
        assert_eq!(map["example.com"].len(1_000), 1);
    }

    #[test]
    fn the_window_store_is_capped_at_max_domains() {
        let names: Vec<String> = (0..=MAX_DOMAINS)
            .map(|index| format!("cap-{index}.example"))
            .collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let model = configured(&refs);
        let mut map = HashMap::new();
        let sample = obs(10, 10, 10, Outcome::Closed);
        for name in &names {
            record(&mut map, &model, name, 1_000, sample);
        }
        assert_eq!(map.len(), MAX_DOMAINS, "entries beyond the cap are ignored");
        assert!(!map.contains_key(&names[MAX_DOMAINS]));
    }

    #[test]
    fn a_reload_drops_windows_for_removed_domains_and_keeps_the_rest() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        let kept = "kept-passive.example";
        let dropped = "dropped-passive.example";
        install(Arc::new(configured(&[kept, dropped])), "A");
        let sample = obs(10, 10, 10, Outcome::Closed);
        assert!(!observe(kept, 1_000, sample, false), "one sample is not enough");
        assert!(!observe(dropped, 1_000, sample, false), "one sample is not enough");
        {
            let map = windows().lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(map.len(), 2);
        }

        install(Arc::new(configured(&[kept])), "A");
        {
            let map = windows().lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                map.contains_key(kept),
                "the surviving domain keeps its ring"
            );
            assert!(!map.contains_key(dropped), "a removed domain is dropped");
        }
        install(Arc::new(Smart::default()), "A");
        assert!(
            windows()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "an empty install clears the store"
        );
    }

    #[test]
    fn a_forced_family_still_gets_a_passive_probe() {
        let name = "manual-force-passive.example";
        let mut model = slow_entry(name);
        model.domains[0].exits =
            Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        model.domains[0].state = sv_smart::State::ForceV4;
        let mut map = HashMap::new();
        let sample = obs(10, 0, 10, Outcome::ZeroByte);
        // The user selected a family, not an address: a failed flow must
        // still trigger a probe so the pinned address can be refreshed.
        assert_eq!(record(&mut map, &model, name, 1_000, sample), Some(true));
        assert_eq!(map[name].len(1_000), 1);
    }

    #[test]
    fn a_tunnel_only_row_records_samples_but_never_asks_for_a_probe() {
        let name = "manual-tunnel-passive.example";
        let mut model = slow_entry(name);
        model.domains[0].exits = Some(sv_smart::Exits::new(vec![], true));
        model.domains[0].state = sv_smart::State::Tunnel;
        let mut map = HashMap::new();
        let sample = obs(10, 0, 10, Outcome::ZeroByte);
        assert_eq!(record(&mut map, &model, name, 1_000, sample), Some(false));
        assert_eq!(map[name].len(1_000), 1);
    }

    #[test]
    fn a_slow_window_dial_no_longer_requests_a_probe_but_a_failure_does() {
        let name = "verdict-passive.example";
        // `slow_ms=100` is the old absolute latency channel. The baseline is
        // now the only latency authority, so a 900 ms dial must not trigger.
        let model = slow_entry(name);
        let mut map = HashMap::new();
        assert_eq!(
            record(
                &mut map,
                &model,
                name,
                1_000,
                obs(900, 10, 10, Outcome::Closed)
            ),
            Some(false),
            "dial latency is the baseline's job now"
        );
        let mut fast = HashMap::new();
        assert_eq!(
            record(
                &mut fast,
                &model,
                name,
                1_000,
                obs(10, 10, 10, Outcome::Closed)
            ),
            Some(false)
        );
        let mut failed = HashMap::new();
        assert_eq!(
            record(
                &mut failed,
                &model,
                name,
                1_000,
                obs(10, 0, 10, Outcome::ZeroByte)
            ),
            Some(true),
            "a zero-byte flow is a failure even on a fast dial"
        );
    }

    #[test]
    fn a_slow_window_queues_exactly_one_probe_per_domain() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        let name = "queue-passive.example";
        crate::probe::clear_pending(name);
        install(Arc::new(slow_entry(name)), "A");
        let sample = obs(10, 0, 10, Outcome::ZeroByte);
        assert!(observe(name, 1_000, sample, true));
        assert!(observe(name, 1_001, sample, true));
        assert_eq!(
            crate::probe::pending_count(name),
            1,
            "per-domain requests coalesce into one queued probe"
        );
        install(Arc::new(Smart::default()), "A");
        crate::probe::clear_pending(name);
    }

    #[test]
    fn only_direct_flows_grow_the_baseline_and_a_fresh_view_is_the_800ms_line() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        let name = "baseline-direct.example";
        install(Arc::new(configured(&[name])), "A");
        install_baselines(Vec::new());

        let view = baseline_views(360).get(name).copied().expect("configured");
        assert!(view.initial);
        assert!((view.value_ms - 800.0).abs() < 0.01);

        let before = baseline_samples();
        // A tunnel flow measures the node handshake, not the domain.
        observe(name, 1_000, obs(900, 10, 10, Outcome::Closed), false);
        assert_eq!(baseline_samples(), before, "a tunnel flow never feeds it");

        observe(name, 2_000, obs(120, 10, 10, Outcome::Closed), true);
        assert_eq!(baseline_samples(), before + 1, "a direct flow is source B");
        let view = baseline_views(360).get(name).copied().expect("configured");
        assert!(!view.initial);
        assert!(view.sample_ms.is_some(), "the card can show current latency");

        install(Arc::new(Smart::default()), "A");
        install_baselines(Vec::new());
    }

    #[test]
    fn an_exit_change_lands_on_the_prompt_channel() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        let name = "state-prompt.example";
        crate::probe::clear_prompt(name);
        crate::probe::clear_pending(name);
        install(Arc::new(configured(&[name])), "A");
        assert_eq!(
            crate::probe::prompt_count(name),
            0,
            "the first install has no previous snapshot to compare"
        );

        let mut changed = configured(&[name]);
        changed.domains[0].exits =
            Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        install(Arc::new(changed), "A");
        assert_eq!(
            crate::probe::prompt_count(name),
            1,
            "an exit-set change must be queued on the prompt channel"
        );
        assert_eq!(
            crate::probe::pending_count(name),
            0,
            "a user change is not a passive trigger"
        );
        install(Arc::new(Smart::default()), "A");
        crate::probe::clear_prompt(name);
    }

    #[test]
    fn a_target_change_drops_the_cached_round_and_prompts_once() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = lock();
        let name = "target-change.example";
        crate::probe::clear_prompt(name);
        crate::probe::clear_pending(name);

        let mut first = configured(&[name]);
        first.domains[0].method = sv_smart::Method::Http;
        first.domains[0].request = "https://target-change.example/a".into();
        first.domains[0].pin = Some(sv_smart::Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
        });
        install(Arc::new(first), "A");

        // The round the planner would otherwise reuse, keyed by the row name.
        crate::probe::record_last_probe(
            name,
            crate::probe::LastProbe {
                at_ms: 1,
                target: String::new(),
                v4: crate::probe::ProbeFamily {
                    sample: Sample::Fast,
                    addr: Some("203.0.113.9".into()),
                    ms: Some(9),
                    ok: true,
                },
                v6: crate::probe::ProbeFamily {
                    sample: Sample::NotMeasured,
                    addr: None,
                    ms: None,
                    ok: false,
                },
            },
        );
        assert!(crate::probe::last_probe(name).is_some());

        let mut changed = configured(&[name]);
        changed.domains[0].method = sv_smart::Method::Http;
        changed.domains[0].request = "https://target-change.example/b".into();
        changed.domains[0].pin = Some(sv_smart::Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
        });
        install(Arc::new(changed), "A");

        assert!(
            crate::probe::last_probe(name).is_none(),
            "the cached round belonged to the old target"
        );
        assert_eq!(
            crate::probe::prompt_count(name),
            1,
            "a new target must be probed now, exactly once"
        );
        let snap = smart_snapshot().expect("installed");
        let entry = snap
            .domains
            .iter()
            .find(|d| d.domain == name)
            .expect("the row is still installed");
        assert!(entry.pin.is_none(), "the old target's pin must not survive");
        assert_eq!(entry.next_check_ms, 0, "the new target is probed immediately");

        install(Arc::new(Smart::default()), "A");
        crate::probe::clear_prompt(name);
    }
}
