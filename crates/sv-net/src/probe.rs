//! Active probing for smart-managed domains.
//!
//! One scheduler task turns the live `Smart` snapshot into measurements: each
//! entry is resolved per family through [`crate::resolve`], the best candidate
//! is dialled through the same physical-NIC-pinned path the relay uses, and the
//! two family samples drive [`Domain::apply`]. Nothing here caches a model
//! across rounds, so a `smart.json` edit reaches the scheduler without a
//! restart.
//!
//! Only a committed transition writes the file. `watch_smart` replaces the
//! whole snapshot whenever the file changes and `pending`/`streak` are
//! `#[serde(skip)]`; persisting display-only samples would restart the
//! two-evaluation hysteresis on every probe and the state could never move.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use sv_smart::{Domain, Method, Sample, Smart, TunnelSample};

/// Addresses the live flow already proved bad, by configured domain. A probe
/// must not re-test an address the application failed on until its quarantine
/// expires or the FIFO rule evicts it.
static BAD_PINS: OnceLock<Mutex<HashMap<String, Vec<(IpAddr, u64)>>>> = OnceLock::new();

fn bad_pins() -> &'static Mutex<HashMap<String, Vec<(IpAddr, u64)>>> {
    BAD_PINS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The smart store the probe writes, installed by [`imp::spawn`] (and by tests
/// that exercise quarantine persistence). Without a path the engine owns no
/// store to persist a pin withdrawal to, so the withdrawal stays in memory.
static SMART_STORE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

fn smart_store() -> &'static Mutex<Option<PathBuf>> {
    SMART_STORE.get_or_init(|| Mutex::new(None))
}

pub(crate) fn set_store_path(path: Option<PathBuf>) {
    *smart_store().lock().unwrap_or_else(|e| e.into_inner()) = path;
}

fn smart_store_path() -> Option<PathBuf> {
    smart_store().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

const BAD_PIN_CAP: usize = 4096;

/// Drop expired addresses and then the oldest domains. `bad_pin_entries_at` only
/// prunes the domain it reads, so without this a churning set of failed domains
/// keeps every old entry forever.
fn prune_bad_pins(map: &mut HashMap<String, Vec<(IpAddr, u64)>>, now: u64, new_key: &str) {
    // Only the cap needs a global pass: per-domain expiry is pruned on read.
    // A global retain on every mark would also wipe synthetic clocks in tests.
    if map.len() < BAD_PIN_CAP {
        return;
    }
    map.retain(|_, ips| {
        ips.retain(|(_, at)| at.saturating_add(QUARANTINE_TTL_MS) > now);
        !ips.is_empty()
    });
    while map.len() >= BAD_PIN_CAP && !map.contains_key(new_key) {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, ips)| ips.iter().map(|(_, at)| *at).max())
            .map(|(k, _)| k.clone())
        else { break };
        map.remove(&oldest);
    }
}

fn pin_key(profile: &str, domain: &str) -> String {
    format!(
        "{profile}\u{0}{}",
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    )
}

/// Records one live-flow verdict inside a row's entry. An address that is
/// already quarantined gets its stamp refreshed: the TTL is measured from the
/// newest bad moment, so a second failure cannot be pruned on the first
/// verdict's schedule and re-pin an address the application just failed on.
/// The stamp is strictly monotonic so a concurrent success holding the old
/// stamp cannot mistake a fresh failure for the verdict it re-tested.
fn note_bad_address(entry: &mut Vec<(IpAddr, u64)>, addr: IpAddr, at_ms: u64) {
    match entry.iter_mut().find(|(bad, _)| *bad == addr) {
        Some((_, marked_at)) => {
            *marked_at = if at_ms > *marked_at {
                at_ms
            } else {
                marked_at.saturating_add(1)
            };
        }
        None => entry.push((addr, at_ms)),
    }
}

fn note_bad_entries_only(profile: &str, domain: &str, addrs: &[IpAddr], at_ms: u64) {
    let mut pins = bad_pins().lock().unwrap_or_else(|e| e.into_inner());
    let key = pin_key(profile, domain);
    prune_bad_pins(&mut pins, at_ms, &key);
    let entry = pins.entry(key).or_default();
    for addr in addrs {
        note_bad_address(entry, *addr, at_ms);
    }
}

/// Refreshes a quarantined address's stamp without withdrawing a pin: used by
/// the FIFO re-test when its one candidate fails, to move it to the back of the
/// queue. The address was already quarantined before this round, so any pin
/// carrying it was already withdrawn.
fn refresh_bad_address_at(profile: &str, domain: &str, addr: IpAddr, at_ms: u64) {
    note_bad_entries_only(profile, domain, &[addr], at_ms);
}

/// Inserts the quarantine verdict and, under the same routing write lock a
/// probe commit holds, withdraws any row pin that now hits an active quarantine
/// entry. Keeping the insertion inside that lock closes the race where a
/// commit reads `bad` (no entry yet), installs the pin, and a concurrent mark
/// lands between the read and the commit's success cleanup.
fn note_bad_and_withdraw_pin(profile: &str, domain: &str, addrs: &[IpAddr], at_ms: u64) {
    if addrs.is_empty() {
        return;
    }
    let store = smart_store_path();
    for _ in 0..4 {
        let current = crate::routing::routing_snapshot();
        let snapshot = Arc::clone(&current.smart);
        let mut cleared: Option<(Domain, u64)> = None;
        let result = crate::routing::update_smart_if(&snapshot, |next| {
            let active = {
                let mut pins = bad_pins().lock().unwrap_or_else(|e| e.into_inner());
                let key = pin_key(profile, domain);
                prune_bad_pins(&mut pins, at_ms, &key);
                let entry = pins.entry(key).or_default();
                for addr in addrs {
                    note_bad_address(entry, *addr, at_ms);
                }
                entry.retain(|(_, marked_at)| {
                    marked_at.saturating_add(QUARANTINE_TTL_MS) > at_ms
                });
                entry.iter().map(|(addr, _)| *addr).collect::<Vec<_>>()
            };
            if current.profile != profile || profile.trim().is_empty() || active.is_empty() {
                return (false, ());
            }
            let Some(entry) = next
                .domains
                .iter_mut()
                .find(|entry| same_name(&entry.domain, domain))
            else {
                return (false, ());
            };
            let Some(pin) = entry.pin.as_ref() else {
                return (false, ());
            };
            let hits = pin
                .ips
                .iter()
                .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
                .any(|ip| active.contains(&ip));
            if !hits {
                return (false, ());
            }
            let old_rev = entry.selection_rev;
            entry.pin = None;
            entry.selection_rev = entry.selection_rev.saturating_add(1);
            cleared = Some((entry.clone(), old_rev));
            (true, ())
        });
        if result.is_none() {
            continue;
        }
        if let Some((row, old_rev)) = cleared {
            record_quarantine_rev_alias(profile, domain, old_rev, row.selection_rev);
            if let Some(path) = store.as_deref() {
                persist_transition_at(path, &row.domain, &row, profile, current.epoch);
                let _ = crate::hosts_sync::sync_now();
            }
            tracing::info!(
                "smart probe: {} pin withdrawn by quarantine (rev {})",
                domain,
                row.selection_rev
            );
        }
        return;
    }
    // CAS contention fallback: never lose the quarantine verdict.
    note_bad_entries_only(profile, domain, addrs, at_ms);
}

/// Marks the current pin's addresses as unusable after a real flow failed.
pub fn mark_pin_bad(profile: &str, domain: &str) -> bool {
    let Some(snapshot) = crate::smart_snapshot() else {
        return false;
    };
    let Some(index) = snapshot.matches(domain) else {
        return false;
    };
    let Some(pin) = snapshot.domains[index].pin.as_ref() else {
        return false;
    };
    let ips: Vec<IpAddr> = pin.ips.iter().filter_map(|ip| ip.parse().ok()).collect();
    if ips.is_empty() {
        return false;
    }
    note_bad_and_withdraw_pin(profile, domain, &ips, now_ms());
    true
}

/// Quarantines the exact peer a live flow was using, even when it does not
/// match the persisted pin (for example a v4-only row whose app chose IPv6).
/// Quarantines the persisted pin only when it is still the route the failed
/// flow used. A pin refresh may have moved the domain while the flow lived on
/// the old address; quarantining the new address would remove a healthy exit.
pub fn mark_pin_bad_for_route(profile: &str, domain: &str, pin_fp: u64) -> bool {
    let Some(route) = crate::smart::route_id(domain) else {
        return false;
    };
    if route.pin_fp != pin_fp {
        return false;
    }
    mark_pin_bad(profile, domain)
}

pub fn mark_address_bad(profile: &str, domain: &str, addr: IpAddr) {
    mark_address_bad_at(profile, domain, addr, now_ms());
}

fn mark_address_bad_at(profile: &str, domain: &str, addr: IpAddr, at_ms: u64) {
    note_bad_and_withdraw_pin(profile, domain, &[addr], at_ms);
}

pub fn clear_bad_pin(profile: &str, domain: &str) {
    let key = pin_key(profile, domain);
    bad_pins().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
    rev_aliases().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
}

/// How long one real-flow verdict keeps an address out of the candidate set.
/// 15 minutes: longer than the default 10-minute probe interval, so a
/// quarantined address is not reconsidered by the next timed round.
pub(crate) const QUARANTINE_TTL_MS: u64 = 15 * 60 * 1000;

/// The addresses still inside their quarantine at `at_ms`, with their stamps.
/// An address whose TTL has passed is dropped from the map here, so a later
/// write carrying the old stamp cannot bring the dead verdict back.
fn bad_pin_entries_at(profile: &str, domain: &str, at_ms: u64) -> Vec<(IpAddr, u64)> {
    let mut pins = bad_pins().lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = pins.get_mut(&pin_key(profile, domain)) else {
        return Vec::new();
    };
    entry.retain(|(_, marked_at)| {
        marked_at.saturating_add(QUARANTINE_TTL_MS) > at_ms
    });
    entry.clone()
}

fn bad_pin_entries(profile: &str, domain: &str) -> Vec<(IpAddr, u64)> {
    bad_pin_entries_at(profile, domain, now_ms())
}

fn bad_pin_ips_at(profile: &str, domain: &str, at_ms: u64) -> Vec<IpAddr> {
    bad_pin_entries_at(profile, domain, at_ms)
        .into_iter()
        .map(|(addr, _)| addr)
        .collect()
}

pub(crate) fn bad_pin_ips(profile: &str, domain: &str) -> Vec<IpAddr> {
    bad_pin_ips_at(profile, domain, now_ms())
}

/// The active quarantine stamp for one address, if any.
pub(crate) fn bad_pin_entry_at(profile: &str, domain: &str, addr: IpAddr) -> Option<u64> {
    bad_pin_entries(profile, domain)
        .into_iter()
        .find(|(ip, _)| *ip == addr)
        .map(|(_, at)| at)
}

/// Refreshes the active quarantine stamp for one address (monotonic, so a
/// later clear carrying an older stamp cannot remove it). Used when a
/// post-switch window observed growth: the episode is failed and must stay
/// quarantined against other flows' no-growth clears.
pub(crate) fn refresh_quarantine(profile: &str, domain: &str, addr: IpAddr) {
    refresh_bad_address_at(profile, domain, addr, now_ms());
}

/// Whether one address is inside its quarantine at the current clock.
pub fn is_quarantined(profile: &str, domain: &str, addr: IpAddr) -> bool {
    bad_pin_entries(profile, domain).iter().any(|(ip, _)| *ip == addr)
}

/// Removes one address from quarantine when the verdict that created it is
/// still the newest one (`at <= up_to_at_ms`). Used by the FIFO re-test and the
/// post-switch no-growth verdict; a fresh quarantine recorded later is kept.
pub(crate) fn clear_bad_address(
    profile: &str,
    domain: &str,
    addr: IpAddr,
    up_to_at_ms: Option<u64>,
) {
    let key = pin_key(profile, domain);
    let mut pins = bad_pins().lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = pins.get_mut(&key) else {
        return;
    };
    entry.retain(|(bad, at)| {
        !(*bad == addr && up_to_at_ms.map_or(true, |limit| *at <= limit))
    });
    if entry.is_empty() {
        pins.remove(&key);
    }
}

/// A quarantine pin withdrawal is a real move (`selection_rev += 1`). A flow
/// already joined to the failure round carries the rev from before that
/// withdrawal; it is still the flow that asked for this round. The alias
/// records the `(old_rev, new_rev)` transition so the round opened at the new
/// live rev still covers the joiner, for the lifetime of the quarantine
/// episode (the TTL). Only flows whose id is in the slot's join set can use it.
static QUARANTINE_REV_ALIASES: OnceLock<Mutex<HashMap<String, Vec<(u64, u64, u64)>>>> =
    OnceLock::new();

fn rev_aliases() -> &'static Mutex<HashMap<String, Vec<(u64, u64, u64)>>> {
    QUARANTINE_REV_ALIASES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn record_quarantine_rev_alias(profile: &str, domain: &str, old_rev: u64, new_rev: u64) {
    if old_rev == new_rev {
        return;
    }
    let now = now_ms();
    let key = pin_key(profile, domain);
    let mut map = rev_aliases().lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= BAD_PIN_CAP && !map.contains_key(&key) {
        map.retain(|_, list| {
            list.retain(|(_, _, at)| at.saturating_add(QUARANTINE_TTL_MS) > now);
            !list.is_empty()
        });
    }
    let list = map.entry(key).or_default();
    list.retain(|(_, _, at)| at.saturating_add(QUARANTINE_TTL_MS) > now);
    if list.len() >= 16 {
        list.remove(0);
    }
    list.push((old_rev, new_rev, now));
}

/// Whether a flow at `flow_rev` joined a round opened at `slot_rev` through a
/// quarantine pin withdrawal during the active quarantine episode.
pub(crate) fn quarantine_rev_alias_covers(
    profile: &str,
    domain: &str,
    flow_rev: u64,
    slot_rev: u64,
) -> bool {
    if flow_rev == slot_rev {
        return true;
    }
    let now = now_ms();
    let key = pin_key(profile, domain);
    let mut map = rev_aliases().lock().unwrap_or_else(|e| e.into_inner());
    let Some(list) = map.get_mut(&key) else {
        return false;
    };
    list.retain(|(_, _, at)| at.saturating_add(QUARANTINE_TTL_MS) > now);
    let found = list
        .iter()
        .any(|(old, new, _)| *old == flow_rev && *new == slot_rev);
    if list.is_empty() {
        map.remove(&key);
    }
    found
}

/// One family's measurement as the planner and the panel see it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProbeFamily {
    pub sample: Sample,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// The full TLS/HTTP method time of the selected address: the number the
    /// round ranked the candidates by. `None` when no candidate finished.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method_ms: Option<u64>,
    /// TCP connect time of the same address, kept as the tie-break and the
    /// diagnostic it is: never a gate, never a verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<u64>,
    /// The TLS dial reached the address **and** the method (TLS/HTTP)
    /// succeeded — the one condition for `Fast`/`Slow`. `addr` can still be
    /// present when `ok` is false: the address answered TCP but the method
    /// failed, which does not prove it is dead.
    pub ok: bool,
}

impl ProbeFamily {
    /// A family is usable for the hosts block only when the whole measurement
    /// succeeded and produced an address.
    fn measured_addr(&self) -> Option<&str> {
        match self.sample {
            Sample::Fast | Sample::Slow if self.ok => self.addr.as_deref(),
            _ => None,
        }
    }

    /// TCP reached this address, but the method probe failed. The address is
    /// not publishable, yet it is not proven dead either.
    pub(crate) fn method_failed(&self) -> bool {
        self.sample == Sample::Failed && self.addr.is_some()
    }

    /// No candidate address completed a TCP connection: this family's address
    /// was just proven dead.
    pub(crate) fn dial_failed(&self) -> bool {
        self.sample == Sample::Failed && self.addr.is_none()
    }
}

/// The address one round **committed**, mirrored from the pin that commit
/// installed (§4). It is not a second opinion about the round: `selected` and
/// the published pin are the same decision, which is what makes pin == hosts
/// true by construction instead of by two rankings agreeing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Selected {
    pub family: sv_smart::Family,
    pub addr: String,
    /// The full method time of the chosen address (the ranking key), and its TCP
    /// time. Kept for the panel and for the stale-rejection diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<u64>,
}

/// The last **committed** round for one domain. A round is stored only after its
/// commit receipt (§7) verified, so what is cached here is exactly what the live
/// row installed: a dropped or refused round cannot reach hosts through it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LastProbe {
    pub at_ms: u64,
    /// The exact resolution name this round measured. A round whose target has
    /// since moved (a custom URL edited, the row renamed) measured a different
    /// host's addresses and must never be republished for the new one. Empty
    /// means a legacy/test round, which stays trusted.
    pub target: String,
    pub v4: ProbeFamily,
    pub v6: ProbeFamily,
    /// The direct address the commit installed, or `None` when the commit
    /// published no direct address (a tunnel commit, or a transition that left
    /// an older pin in place).
    pub selected: Option<Selected>,
    /// The row's [`sv_smart::Domain::selection_rev`] at that commit (§6). Hosts
    /// may use `selected` only while this still equals the live row's rev; a
    /// round that is not the live decision falls back to the persisted pin.
    pub selection_rev: u64,
    /// What this round learned about the tunnel exit (§3.3).
    pub tunnel: sv_smart::TunnelSample,
}

static LAST_PROBES: OnceLock<Mutex<std::collections::HashMap<String, LastProbe>>> = OnceLock::new();

fn last_probes() -> &'static Mutex<std::collections::HashMap<String, LastProbe>> {
    LAST_PROBES.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// A domain-churning workload must not turn the committed-round cache into an
/// unbounded map. The newest entries are what the planner can still use; an
/// evicted entry falls back to the persisted pin.
const LAST_PROBE_CAP: usize = 4096;

fn prune_last_probes(map: &mut std::collections::HashMap<String, LastProbe>) {
    while map.len() >= LAST_PROBE_CAP {
        let Some(oldest) = map.iter().min_by_key(|(_, p)| p.at_ms).map(|(k, _)| k.clone()) else {
            break;
        };
        map.remove(&oldest);
    }
}

/// Probe caches are diagnostic state, not routing truth. Both maps must stay
/// bounded even when the set of domains keeps moving.
pub fn cache_lens() -> (usize, usize) {
    let last = last_probes().lock().unwrap_or_else(|e| e.into_inner()).len();
    let bad = bad_pins().lock().unwrap_or_else(|e| e.into_inner()).len();
    (last, bad)
}

/// Stores the round whose commit just verified (design §4). Callers reach this
/// only from a §7 receipt: a round that was dropped by an identity check, that
/// changed nothing, or whose commit receipt failed records **nothing**, so the
/// previously stored round — the one the live row still agrees with — stays
/// available to the planner.
pub fn record_last_probe(domain: &str, probe: LastProbe) {
    let mut map = last_probes().lock().unwrap_or_else(|e| e.into_inner());
    if !map.contains_key(domain) {
        prune_last_probes(&mut map);
    }
    map.insert(domain.to_string(), probe);
}

pub fn last_probe(domain: &str) -> Option<LastProbe> {
    last_probes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(domain)
        .cloned()
}

/// Drops the cached round for `domain`. Called when a row's probe target
/// changes: the stored addresses were measured against the old target, and
/// the planner must not reuse them for the new one.
pub fn forget_last_probe(domain: &str) {
    last_probes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(domain);
}

/// The families one round must measure: exactly the exit set the user
/// selected. The derived state never widens or narrows it — a row whose only
/// selected family is v4 is measured on v4 alone, and a tunnel-only row is
/// not measured at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub v4: bool,
    pub v6: bool,
}

pub fn probe_scope(families: &[sv_smart::Family]) -> Scope {
    Scope {
        v4: families.contains(&sv_smart::Family::V4),
        v6: families.contains(&sv_smart::Family::V6),
    }
}

/// Only a row that selected at least one address family is probed. A
/// tunnel-only row has nothing to measure: its exit is stage 3.
pub fn probing_enabled(domain: &Domain) -> bool {
    !domain.exit_set().families.is_empty()
}

/// Never probe one domain more often than this, whatever `interval_s` says.
pub const MIN_GAP_MS: u64 = 60_000;
/// At most this many domain probes run at once.
pub const CONCURRENCY: usize = 4;

/// The configured interval with the model's 60 s floor applied.
pub fn interval_ms(interval_s: u64) -> u64 {
    interval_s
        .max(sv_smart::MIN_INTERVAL_S)
        .saturating_mul(1000)
}

/// The shortest gap allowed between two probes of one domain: 90% of the
/// interval, never below the 60 s floor. This is what makes a burst of early
/// `next_check_ms` values harmless.
pub fn min_gap_ms(interval_s: u64) -> u64 {
    interval_ms(interval_s)
        .saturating_mul(9)
        .saturating_div(10)
        .max(MIN_GAP_MS)
}

/// One interval plus jitter. `jitter_permille` is clamped to ±100 (±10%) and
/// the result never drops below [`MIN_GAP_MS`].
pub fn jittered_interval_ms(interval_s: u64, jitter_permille: i32) -> u64 {
    let base = interval_ms(interval_s);
    let pct = jitter_permille.clamp(-100, 100);
    let delta = (base / 1000).saturating_mul(pct.unsigned_abs() as u64);
    let out = if pct >= 0 {
        base.saturating_add(delta)
    } else {
        base.saturating_sub(delta)
    };
    out.max(MIN_GAP_MS)
}

/// A deterministic jitter in `[-100, +100]` per mille. The scheduler seeds it
/// with the domain name and the current millisecond, so two domains due in the
/// same tick do not line up forever.
pub fn jitter_permille(seed: u64) -> i32 {
    (seed % 201) as i32 - 100
}

/// Is this entry due at `now_ms`? Both gates are load-bearing: the persisted
/// `next_check_ms` survives a reload, while `last_probe_ms` is the in-process
/// floor that keeps a hot-reloaded/stale timestamp from causing a burst.
pub fn is_due(
    now_ms: u64,
    next_check_ms: u64,
    last_probe_ms: Option<u64>,
    interval_s: u64,
) -> bool {
    if next_check_ms > now_ms {
        return false;
    }
    match last_probe_ms {
        Some(last) if now_ms.saturating_sub(last) < min_gap_ms(interval_s) => false,
        _ => true,
    }
}

/// Maps a resolver error. A missing record is a fact (`Absent`); anything that
/// says the measurement itself is untrustworthy must never move a state.
pub fn resolve_error_sample(err: &crate::resolve::ResolveError) -> Sample {
    use crate::resolve::ResolveError as E;
    match err {
        // NOERROR with no records, and NXDOMAIN, both mean "no address in
        // this family".
        E::NoAddress | E::Rcode(3) => Sample::Absent,
        E::InvalidName
        | E::NoResolver
        | E::Timeout
        | E::Truncated
        | E::BadId
        | E::Rcode(_)
        | E::Malformed(_)
        | E::Io(_) => Sample::Inconclusive,
    }
}

/// [`resolve_error_sample`] for the direct-family probe: with a tunnel exit
/// allowed, a resolver failure is a direct failure (`Failed`) so the all-failed
/// arm can commit `State::Tunnel` without validating the tunnel leg first.
/// "No record in this family" stays `Absent` in both modes, and a row without a
/// tunnel keeps the old mapping unchanged.
pub(crate) fn resolve_family_error_sample(
    err: &crate::resolve::ResolveError,
    tunnel: bool,
) -> Sample {
    let base = resolve_error_sample(err);
    if tunnel && matches!(base, Sample::Inconclusive) {
        Sample::Failed
    } else {
        base
    }
}

/// The exit precondition from the spec: without a takeover and a pinned
/// physical interface a probe would measure our own netstack (or the polluted
/// default route), so the sample is inconclusive and nothing may migrate.
pub fn precondition_sample(takeover_up: bool, egress_if: u32) -> Option<Sample> {
    let unpinnable = if !takeover_up { capture_absent_blocks() } else { egress_if == 0 };
    if unpinnable {
        Some(Sample::Inconclusive)
    } else {
        None
    }
}

/// Whether "no capture is running" must stop a measurement.
///
/// On Windows the relay's routes are the reason a dial has to be pinned, and the
/// flag is also the only proof the engine is alive, so an unpinned measurement
/// is refused. On macOS without capture there is nothing to escape: a plain
/// dial leaves through the kernel exactly like any other process, so the panel's
/// 节点探测 works in the user-level, panel-only mode too.
#[cfg(target_os = "macos")]
fn capture_absent_blocks() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
fn capture_absent_blocks() -> bool {
    true
}

/// The user-facing half of [`precondition_sample`]: why a measurement could
/// not be pinned. The panel shows this instead of a bare "inconclusive".
pub fn precondition_reason(takeover_up: bool, egress_if: u32) -> Option<&'static str> {
    if !takeover_up {
        return if capture_absent_blocks() {
            Some("接管未运行（takeover_up=false），无法固定出口")
        } else {
            // macOS without capture: nothing to pin, so no index is needed.
            None
        };
    }
    if egress_if == 0 {
        Some("出口网卡未固定（egress_if=0），无法固定出口")
    } else {
        None
    }
}

/// One DNS candidate and what the TLS/HTTP method did on it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodAttempt {
    pub addr: String,
    pub source: String,
    /// Whether the TLS/HTTP method itself passed.
    pub ok: bool,
    /// This round's single selection: the candidate the round ranked first
    /// among the successes and published.
    pub chosen: bool,
    /// False when the round ended before this candidate finished or was cancelled.
    pub tested: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What one address family measured for a manual test. `chosen` is the address
/// that was actually dialled; `candidates` is the complete ranking, including
/// entries that failed to connect.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FamilyTest {
    pub family: String,
    pub sample: Sample,
    /// The address actually dialled, successful or not.
    pub chosen: Option<String>,
    /// Whether the TLS/HTTP method passed on that address.
    pub method_ok: bool,
    /// TCP connect time of the selected address (tie-break and diagnostic).
    pub tcp_ms: Option<u64>,
    /// Full TLS/HTTP method time of the selected address: the ranking key.
    pub method_ms: Option<u64>,
    pub candidates: Vec<crate::resolve::Candidate>,
    /// Every candidate whose TLS/HTTP method was attempted, in order.
    pub attempts: Vec<MethodAttempt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The answered shape of `POST /api/smart/test`. `ok` is always true on a 200;
/// validation failures use the same `{ok:false, problems:[…]}` shape as
/// `PUT /api/smart`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TestReport {
    pub ok: bool,
    pub domain: String,
    /// The name actually resolved and dialled: the URL's host for a custom
    /// URL, otherwise the row name.
    pub host: String,
    /// What the probe actually aimed at, so a "success" cannot hide a silent
    /// 443/TLS fallback: the panel shows both values.
    pub port: u16,
    pub tls: bool,
    pub kind: &'static str,
    pub v4: FamilyTest,
    pub v6: FamilyTest,
    pub elapsed_ms: u64,
}

/// Frames one family's raw measurement for [`TestReport`]. Pure so the JSON
/// the panel receives can be tested with a fake candidate table, without a
/// network or a Windows pin.
pub fn family_test(
    family: crate::resolve::Family,
    sample: Sample,
    chosen: Option<std::net::IpAddr>,
    method_ok: bool,
    tcp_ms: Option<u64>,
    candidates: Vec<crate::resolve::Candidate>,
    attempts: Vec<MethodAttempt>,
    method_ms: Option<u64>,
    reason: Option<String>,
) -> FamilyTest {
    FamilyTest {
        family: family.as_str().to_string(),
        sample,
        chosen: chosen.map(|addr| addr.to_string()),
        method_ok,
        tcp_ms,
        candidates,
        attempts,
        method_ms,
        reason,
    }
}

/// The answered shape of `POST /api/smart/packet-test`: one dialled attempt at
/// the URL, stopped at the first body-data read. `ok` is true only when one
/// read returned at least one body byte (`bytes_read` may be far below the
/// 1500-byte probe buffer); `stalled` marks the single deadline expiring before
/// any body data. `phase` names where a failed attempt stopped
/// (`resolve`/`dial`/`tls`/`head`/`body`). Read-only by construction: a
/// diagnostic never records a pin, a sample, `LAST_PROBES` or a hosts sync.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PacketReport {
    pub ok: bool,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub elapsed_ms: u64,
    pub bytes_read: usize,
    pub status: Option<u16>,
    pub stalled: bool,
    pub phase: Option<&'static str>,
    pub reason: Option<String>,
}

/// How a row's probe target is expressed. Derived from the string alone: no
/// hidden `auto_http` switch decides whether the user wrote a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Url,
    Template,
    Invalid(String),
}

/// One parsed probe target. Dial port, TLS choice, SNI, Host header and the
/// request line all read this single value, so they cannot drift apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub kind: Kind,
    pub tls: bool,
    /// Lowercase, no trailing dot, no brackets: SNI and DNS use this.
    pub host: String,
    /// IPv6 literals keep their brackets here; a non-default port is appended.
    pub host_header: String,
    pub port: u16,
    pub path_and_query: String,
}

impl Target {
    fn plain_tls(domain: &str, kind: Kind) -> Self {
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        Target {
            kind,
            tls: true,
            host_header: host.clone(),
            host,
            port: 443,
            path_and_query: "/".to_string(),
        }
    }

    fn invalid(domain: &str, why: impl Into<String>) -> Self {
        let mut target = Target::plain_tls(domain, Kind::Invalid(why.into()));
        target.port = 0;
        target
    }
}

/// The exact name resolution (and SNI) uses for this row: the target's host,
/// which is the URL's own host for a custom URL and the normalized row name
/// otherwise. Every pin records this value, so a stored pin can be checked
/// against the row that now carries it instead of guessing from the current
/// request.
pub fn resolve_name(domain: &str, target: &Target) -> String {
    let host = target.host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    } else {
        host
    }
}

/// The answer for a target whose name is already an IP literal: the resolver is
/// never asked, because a DNS query for `::1` can only come back empty. The
/// family the literal belongs to dials it; the other family gets an empty
/// answer. `None` means the name is a real domain, so the resolver has to run.
fn literal_resolved(
    name: &str,
    family: crate::resolve::Family,
) -> Option<crate::resolve::Resolved> {
    let ip = name.parse::<std::net::IpAddr>().ok()?;
    let mine = matches!(
        (family, ip),
        (
            crate::resolve::Family::V4,
            std::net::IpAddr::V4(_)
        ) | (
            crate::resolve::Family::V6,
            std::net::IpAddr::V6(_)
        )
    );
    let addrs = if mine {
        vec![crate::resolve::ResolvedAddr {
            addr: ip,
            source: "literal".to_string(),
        }]
    } else {
        Vec::new()
    };
    Some(crate::resolve::Resolved { addrs, ttl: None })
}

/// What an empty ranking report means. A literal of the other family has no
/// address in this family at all, which is `Absent`: `classify` ignores any
/// pairing containing `Inconclusive`, so such a row could never move state. A
/// real name (or a literal of this family) whose ranking produced no verdict is
/// simply untrustworthy.
fn empty_report_outcome(literal: Option<&crate::resolve::Resolved>) -> (Sample, &'static str) {
    match literal {
        Some(answer) if answer.addrs.is_empty() => {
            (Sample::Absent, "该 IP 字面量不属于这个地址族")
        }
        _ => (
            Sample::Inconclusive,
            "没有候选地址完成建连（排序超时）",
        ),
    }
}

/// Resolves a row into what will actually be dialled and sent.
///
/// Rules, in order: a non-HTTP method ignores the request; an empty HTTP
/// request is the default `https://<domain>/`; a parseable http(s) URL is used
/// verbatim; anything else must be a GET/HEAD template; the rest is invalid and
/// must not be dialled at all (never a silent 443 fallback).
pub fn target_of(domain: &str, request: &str, method: Method) -> Target {
    if method != Method::Http {
        return Target::plain_tls(domain, Kind::Template);
    }
    let text = request.trim();
    if text.is_empty() {
        return Target::plain_tls(domain, Kind::Url);
    }
    if let Ok(url) = url::Url::parse(text) {
        if matches!(url.scheme(), "http" | "https") {
            let tls = url.scheme() == "https";
            // `host_str()` keeps the brackets around an IPv6 literal; SNI and
            // the DNS call need the bare address, the Host header adds them
            // back below.
            let Some(url_host) = url.host() else {
                return Target::invalid(domain, "URL 缺少主机名");
            };
            let raw_host = match url_host {
                url::Host::Ipv6(addr) => addr.to_string(),
                other => other.to_string(),
            };
            let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                return Target::invalid(domain, "URL 缺少主机名");
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Target::invalid(domain, "URL 不能带用户名或密码");
            }
            // The user's URL is the probe target, host included; the row name
            // is only what hosts publishes.
            let default_port = if tls { 443 } else { 80 };
            let port = url.port().unwrap_or(default_port);
            if port == 0 {
                return Target::invalid(domain, "端口不能是 0");
            }
            let mut path_and_query = url.path().to_string();
            if path_and_query.is_empty() {
                path_and_query.push('/');
            }
            if let Some(query) = url.query() {
                path_and_query.push('?');
                path_and_query.push_str(query);
            }
            let shown = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            };
            let host_header = if port == default_port {
                shown
            } else {
                format!("{shown}:{port}")
            };
            return Target {
                kind: Kind::Url,
                tls,
                host,
                host_header,
                port,
                path_and_query,
            };
        }
    }
    if text.starts_with("GET ") || text.starts_with("HEAD ") {
        return Target::plain_tls(domain, Kind::Template);
    }
    Target::invalid(domain, "既不是 http(s) URL，也不是 GET/HEAD 请求")
}

pub fn kind_label(kind: &Kind) -> &'static str {
    match kind {
        Kind::Url => "url",
        Kind::Template => "template",
        Kind::Invalid(_) => "invalid",
    }
}

/// Bytes for a URL target (and for the empty-request default).
pub fn url_request(target: &Target) -> Vec<u8> {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        target.path_and_query, target.host_header
    )
    .into_bytes()
}

/// Bytes for a user-written GET/HEAD template; `{host}` is the entry domain.
/// URLs (and the empty default) never come through here — they go through
/// [`url_request`] with a parsed [`Target`].
pub fn http_request(domain: &str, template: &str) -> Vec<u8> {
    let host = domain.trim().trim_end_matches('.');
    normalize_request(&template.replace("{host}", host))
}

/// Textareas hand over LF-only line breaks, and an HTTP/1.1 request without CRLF
/// can stall until the dial budget expires — which would then be recorded as
/// `Slow` and could move a healthy domain into the tunnel. Normalise here, at
/// the single place every user template passes through, and always terminate
/// the head with a blank line.
pub fn normalize_request(request: &str) -> Vec<u8> {
    let mut out = String::with_capacity(request.len() + 4);
    let mut chars = request.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            other => out.push(other),
        }
    }
    if !out.ends_with("\r\n\r\n") {
        if !out.ends_with("\r\n") {
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
    }
    // A keep-alive server would hold an unframed response open until the
    // method budget expires; ask it to close unless the template already
    // chose its own Connection policy.
    let has_connection = out[..out.len().saturating_sub(4)]
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .any(|(name, _)| name.trim().eq_ignore_ascii_case("connection"));
    if !has_connection {
        out.truncate(out.len() - 2);
        out.push_str("Connection: close\r\n\r\n");
    }
    out.into_bytes()
}

/// Index just past the response head (`\r\n\r\n`) once the status line and all
/// headers have arrived. `None` means "keep reading".
pub fn response_head_len(buf: &[u8]) -> Option<usize> {
    if !buf.starts_with(b"HTTP/") {
        return None;
    }
    let line_end = find(buf, b"\r\n")?;
    // "HTTP/1.1 200" is the minimum useful status line.
    if line_end < 12 {
        return None;
    }
    find(&buf[line_end + 2..], b"\r\n\r\n").map(|index| line_end + 2 + index + 4)
}

/// The numeric status from a buffer that starts with a complete status line.
pub fn status_code(buf: &[u8]) -> Option<u16> {
    std::str::from_utf8(buf.get(9..12)?).ok()?.parse().ok()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Whether the (complete) response head declares an empty body.
fn content_length_zero(head: &[u8]) -> bool {
    String::from_utf8_lossy(head).lines().any(|line| {
        line.trim_end_matches('\r')
            .split_once(':')
            .is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("content-length") && value.trim() == "0"
            })
    })
}

/// How a complete response head frames its body. `UntilEof` is the
/// HTTP/1.1 default for a response with neither Content-Length nor chunked
/// coding (a `Connection: close` answer, or a body-less status handled
/// separately).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseFraming {
    Length(u64),
    Chunked,
    UntilEof,
}

fn response_framing(head: &[u8]) -> io::Result<ResponseFraming> {
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let text = String::from_utf8_lossy(head);
    for line in text.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            let last = value
                .split(',')
                .map(str::trim)
                .filter(|coding| !coding.is_empty())
                .last();
            chunked = last.is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"));
        } else if name.eq_ignore_ascii_case("content-length") {
            let raw = value.trim();
            let parsed = raw.parse::<u64>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Content-Length: {raw}"),
                )
            })?;
            match content_length {
                Some(existing) if existing != parsed => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting Content-Length headers",
                    ));
                }
                _ => content_length = Some(parsed),
            }
        }
    }
    Ok(if chunked {
        ResponseFraming::Chunked
    } else if let Some(length) = content_length {
        ResponseFraming::Length(length)
    } else {
        ResponseFraming::UntilEof
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseOutcome {
    Complete,
    Incomplete,
}

enum ChunkState {
    SizeLine,
    Data(usize),
    DataCrlf,
    Trailers,
}

/// Incremental parser for `Transfer-Encoding: chunked`. It consumes bytes from
/// a growing body buffer exactly once; `Complete` is returned only after the
/// zero-size chunk and its trailer section's terminating blank line arrived.
struct ChunkedParser {
    state: ChunkState,
    pos: usize,
    /// Bytes seen but not yet consumed by `state`; keeps the `pos` indices
    /// valid across arbitrary read slices.
    pending: std::collections::VecDeque<u8>,
}

impl ChunkedParser {
    fn new() -> Self {
        Self {
            state: ChunkState::SizeLine,
            pos: 0,
            pending: std::collections::VecDeque::new(),
        }
    }

    fn advance(&mut self, body: &[u8]) -> io::Result<ParseOutcome> {
        self.pending.extend(body.iter().copied());
        let body: Vec<u8> = self.pending.drain(..).collect();
        let outcome = self.advance_inner(&body);
        match outcome {
            Ok(ParseOutcome::Incomplete) => {
                // Keep the unconsumed tail so `pos` stays valid for the next read.
                self.pending.extend(body[self.pos..].iter().copied());
                self.pos = 0;
                Ok(ParseOutcome::Incomplete)
            }
            Ok(ParseOutcome::Complete) => Ok(ParseOutcome::Complete),
            Err(e) => Err(e),
        }
    }

    fn advance_inner(&mut self, body: &[u8]) -> io::Result<ParseOutcome> {
        loop {
            match self.state {
                ChunkState::SizeLine => {
                    let Some(relative) = find(&body[self.pos..], b"\r\n") else {
                        return Ok(ParseOutcome::Incomplete);
                    };
                    let line_end = self.pos + relative;
                    let size_part = body[self.pos..line_end]
                        .split(|&byte| byte == b';')
                        .next()
                        .unwrap_or(&[]);
                    let size_text = std::str::from_utf8(size_part)
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 chunk size")
                        })?
                        .trim();
                    if size_text.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "empty chunk size",
                        ));
                    }
                    let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid chunk size: {size_text}"),
                        )
                    })?;
                    self.pos = line_end + 2;
                    self.state = if size == 0 {
                        ChunkState::Trailers
                    } else {
                        ChunkState::Data(size)
                    };
                }
                ChunkState::Data(remaining) => {
                    if body.len() - self.pos < remaining {
                        return Ok(ParseOutcome::Incomplete);
                    }
                    self.pos += remaining;
                    self.state = ChunkState::DataCrlf;
                }
                ChunkState::DataCrlf => {
                    if body.len() - self.pos < 2 {
                        return Ok(ParseOutcome::Incomplete);
                    }
                    if &body[self.pos..self.pos + 2] != b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk data not followed by CRLF",
                        ));
                    }
                    self.pos += 2;
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::Trailers => {
                    let Some(relative) = find(&body[self.pos..], b"\r\n") else {
                        return Ok(ParseOutcome::Incomplete);
                    };
                    if relative == 0 {
                        return Ok(ParseOutcome::Complete);
                    }
                    self.pos += relative + 2;
                    // Trailer field lines continue until the blank line.
                }
            }
        }
    }
}

/// The packet test reads at most this many bytes per read: the first body read
/// is the whole measurement, and one buffer is enough to prove bytes arrive.
const BODY_PROBE_BYTES: usize = 1500;

/// What the first body read decided. `ok` means one read returned >=1 body
/// byte; the response is then deliberately left unread. A complete head with
/// no body to deliver (HEAD answer, 204, 304, `Content-Length: 0`, or EOF
/// before any body byte) is a failure with reason `no body`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BodyRead {
    ok: bool,
    status: Option<u16>,
    bytes_read: usize,
    reason: Option<String>,
}

/// Writes `request`, then reads until the response head is complete. Returns
/// the buffer and the index just past the head. EOF before a complete head is
/// an error: the diagnostic never guesses at a status it never saw.
async fn read_response_head<S>(stream: &mut S, request: &[u8]) -> io::Result<(Vec<u8>, usize)>
where
    S: tokio::io::AsyncReadExt + tokio::io::AsyncWriteExt + Unpin,
{
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; BODY_PROBE_BYTES];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return match response_head_len(&buf) {
                Some(head_end) => Ok((buf, head_end)),
                None => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before the response head",
                )),
            };
        }
        buf.extend_from_slice(&chunk[..read]);
        if let Some(head_end) = response_head_len(&buf) {
            return Ok((buf, head_end));
        }
    }
}

/// Waits for the FIRST body data after a complete head: bytes already sitting
/// past the head count, otherwise exactly one more read of at most
/// [`BODY_PROBE_BYTES`] bytes decides. >=1 byte is success; EOF or a
/// body-less answer is the `no body` failure.
async fn first_body_read<S>(
    stream: &mut S,
    buf: &[u8],
    head_end: usize,
    head_only: bool,
) -> io::Result<BodyRead>
where
    S: tokio::io::AsyncReadExt + Unpin,
{
    let status = status_code(buf);
    if buf.len() > head_end {
        return Ok(BodyRead {
            ok: true,
            status,
            bytes_read: buf.len() - head_end,
            reason: None,
        });
    }
    let code = status.unwrap_or(0);
    if head_only || code == 204 || code == 304 || content_length_zero(&buf[..head_end]) {
        return Ok(BodyRead {
            ok: false,
            status,
            bytes_read: 0,
            reason: Some("no body".to_string()),
        });
    }
    let mut chunk = [0u8; BODY_PROBE_BYTES];
    let read = stream.read(&mut chunk).await?;
    if read == 0 {
        return Ok(BodyRead {
            ok: false,
            status,
            bytes_read: 0,
            reason: Some("no body".to_string()),
        });
    }
    Ok(BodyRead {
        ok: true,
        status,
        bytes_read: read,
        reason: None,
    })
}

/// The two phases in one call — the shape the pure tests exercise.
#[cfg(test)]
async fn read_first_body<S>(stream: &mut S, request: &[u8]) -> io::Result<BodyRead>
where
    S: tokio::io::AsyncReadExt + tokio::io::AsyncWriteExt + Unpin,
{
    let head_only = request.starts_with(b"HEAD ");
    let (buf, head_end) = read_response_head(stream, request).await?;
    first_body_read(stream, &buf, head_end, head_only).await
}

/// Re-reads `smart.json`, copies only the engine-owned fields of the matching
/// domain inside the profile the round was measured against, and atomically
/// rewrites the file.
///
/// Everything the user owns is preserved byte-for-value (the merge works on a
/// `serde_json::Value`, not on a reserialized `Smart`), and every other
/// profile's slot is copied through exactly as it was read: a probe result for
/// the active group must never move another group's routing. A missing file, a
/// file this build cannot read (including a v1 file the load path has not
/// migrated yet), a missing profile, a missing/renamed domain or a non-object
/// entry is a silent no-op: the file must not be mutated by a stale probe
/// result. Returns whether a write happened.
pub(crate) fn persist_transition(
    path: &Path,
    updated: &Domain,
    profile: &str,
    epoch: u64,
) -> bool {
    persist_transition_at(path, &updated.domain, updated, profile, epoch)
}

/// The profile-scoped half of [`persist_transition`]. `domain` names the row
/// inside the round's profile, separately from `updated.domain`, so a caller can
/// persist a row under the name the file uses.
///
/// `profile`/`epoch` are the identity the round **committed** against, carried in
/// by the caller instead of being read back here. The live profile is re-read
/// inside the config lock and must still match: an activation can land in the
/// gap between the commit and this write, and a writer that asked the live
/// routing which profile it owned at that moment would file A's sample under
/// B's row — the two groups list the same domain, and the row itself cannot tell
/// them apart. A round whose identity moved is dropped, exactly as
/// [`imp::update_live`] drops it before a commit.
///
/// The read-modify-write runs inside the process-wide config lock: the control
/// plane does the same read-modify-write on the same file, and two of them
/// interleaving would leave behind a file that never existed.
pub(crate) fn persist_transition_at(
    path: &Path,
    domain: &str,
    updated: &Domain,
    profile: &str,
    epoch: u64,
) -> bool {
    if profile.trim().is_empty() {
        tracing::warn!(
            "smart probe: no profile installed; not writing {}",
            path.display()
        );
        return false;
    }
    sv_model::config_lock::with_config_lock(|| {
        let live = crate::routing::routing_snapshot();
        if live.profile != profile || live.epoch != epoch {
            tracing::info!(
                "smart probe: round measured profile {profile:?} epoch {epoch}, live routing is {:?} epoch {}; not writing {}",
                live.profile,
                live.epoch,
                path.display()
            );
            return false;
        }
        write_profile_row(path, profile, domain, updated)
    })
}

fn write_profile_row(path: &Path, profile: &str, domain: &str, updated: &Domain) -> bool {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return false,
    };
    // Validate before touching anything. A malformed file, a future schema or a
    // v1 file the engine has not migrated is the load path's business (it
    // quarantines or converts it); a probe must leave the bytes alone rather
    // than overwrite a file it cannot fully understand.
    let Ok(file) = sv_smart::SmartFile::from_json(&text) else {
        tracing::warn!(
            "smart probe: {} is not a readable v2 smart.json; not writing",
            path.display()
        );
        return false;
    };
    // A hand-edited file may pad the group name while the policy parser trims,
    // so the comparison trims too. The stored bytes keep their padding: this
    // writer only ever touches the engine-owned fields of one row.
    let same_group = |name: &str| name.trim() == profile.trim();
    let Some(slot) = file.profiles.iter().find(|slot| same_group(&slot.group)) else {
        // The active group has no stored profile: nothing in this file is ours.
        return false;
    };
    if serde_json::from_value::<sv_smart::Profile>(slot.body.clone()).is_err() {
        tracing::warn!(
            "smart probe: profile {profile:?} in {} does not parse; not writing",
            path.display()
        );
        return false;
    }
    let mut root: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let Some(entry) = root
        .get_mut("profiles")
        .and_then(serde_json::Value::as_array_mut)
        .and_then(|profiles| {
            profiles.iter_mut().find(|slot| {
                slot.get("group")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|name| same_group(name))
            })
        })
        .and_then(|slot| {
            slot.get_mut("domains")
                .and_then(serde_json::Value::as_array_mut)
        })
        .and_then(|domains| {
            domains.iter_mut().find(|entry| {
                entry
                    .get("domain")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|name| same_name(name, domain))
            })
        })
    else {
        // A domain the user removed or renamed is not an error: nothing to
        // update and nothing else may change.
        return false;
    };
    let Some(object) = entry.as_object_mut() else {
        return false;
    };
    let engine = serde_json::json!({
        "state": updated.state,
        // The exit set is written alongside the state so the legacy migration
        // survives this file: without it, a reload would recompute the set from
        // the state this very write just changed and silently pick another
        // family. `updated` comes from the installed model, where
        // `ensure_exits` has already materialized the legacy selection.
        "exits": updated.exit_set(),
        // Legacy schema: a row that predates exit sets may carry `manual:true`.
        // The in-memory model drops the lock on load, and the file must not
        // resurrect it on the next reload.
        "manual": false,
        "generation": updated.generation,
        // The identity of the committed choice (§6). Without this key the rev
        // resets to 0 on every write, and the ordering guard that refuses a
        // stale round silently degrades.
        "selection_rev": updated.selection_rev,
        "state_since_ms": updated.state_since_ms,
        "next_check_ms": updated.next_check_ms,
        "pin": &updated.pin,
        "last": updated.last,
    });
    let Some(engine) = engine.as_object() else {
        return false;
    };
    for (key, value) in engine {
        object.insert(key.clone(), value.clone());
    }
    let bytes = match serde_json::to_vec_pretty(&root) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!("smart probe: cannot serialize {}: {e}", path.display());
            return false;
        }
    };
    match sv_model::atomic_file::write(path, &bytes) {
        Ok(()) => {
            note_self_write(path);
            true
        }
        Err(e) => {
            tracing::warn!("smart probe: cannot write {}: {e}", path.display());
            false
        }
    }
}

/// Recent smart.json writes made by this process. The file watcher must not
/// treat its own probe's persistence as an external edit: doing so installs the
/// file snapshot over newer in-memory rows, bumps the global routing epoch and
/// discards every in-flight round. Keyed by path + mtime + size; a user edit
/// changes at least one of them and still reloads.
static SELF_WRITES: OnceLock<Mutex<Vec<(std::path::PathBuf, std::time::SystemTime, u64)>>> =
    OnceLock::new();

fn self_writes() -> &'static Mutex<Vec<(std::path::PathBuf, std::time::SystemTime, u64)>> {
    SELF_WRITES.get_or_init(|| Mutex::new(Vec::new()))
}

fn note_self_write(path: &Path) {
    let Ok(meta) = std::fs::metadata(path) else { return };
    let Ok(modified) = meta.modified() else { return };
    let mut writes = self_writes().lock().unwrap_or_else(|e| e.into_inner());
    writes.push((path.to_path_buf(), modified, meta.len()));
    if writes.len() > 16 {
        let excess = writes.len() - 16;
        writes.drain(..excess);
    }
}

/// Whether `path` currently matches a write this process made. The watcher
/// consumes this as "not an external edit"; it never suppresses a file whose
/// mtime or size changed after the probe wrote it.
pub fn is_self_write(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else { return false };
    let Ok(modified) = meta.modified() else { return false };
    self_writes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|(saved, at, len)| saved == path && *at == modified && *len == meta.len())
}

fn same_name(a: &str, b: &str) -> bool {
    let norm = |name: &str| name.trim().trim_end_matches('.').to_ascii_lowercase();
    norm(a) == norm(b)
}

/// First passive trigger may repeat 60 s after the previous one; each
/// consecutive trigger doubles that gap, capped at ten minutes (spec §9.2).
pub const TRIGGER_MIN_GAP_MS: u64 = 60_000;
pub const TRIGGER_MAX_GAP_MS: u64 = 600_000;

#[derive(Debug)]
struct TriggerEntry {
    last_ms: u64,
    /// Minimum wait before the *next* trigger is honored. Starts at the floor
    /// and doubles when a trigger is accepted (the first trigger has no wait).
    gap_ms: u64,
}

/// Scheduler-owned backoff for passive triggers.
///
/// The model deliberately knows nothing about this: it is not persisted, not
/// part of a reload, and cannot change a route. `allow` is the one place the
/// sequence advances; a refused request does not. A probe that ends with a
/// working exit resets the next gap to the floor.
#[derive(Debug, Default)]
pub(crate) struct TriggerGate {
    entries: std::collections::HashMap<String, TriggerEntry>,
}

impl TriggerGate {
    /// Whether a request for `domain` at `now_ms` may start a probe now.
    pub(crate) fn allow(&mut self, domain: &str, now_ms: u64) -> bool {
        use std::collections::hash_map::Entry;
        match self.entries.entry(domain.to_string()) {
            Entry::Vacant(slot) => {
                slot.insert(TriggerEntry {
                    last_ms: now_ms,
                    gap_ms: TRIGGER_MIN_GAP_MS,
                });
                true
            }
            Entry::Occupied(mut slot) => {
                let entry = slot.get_mut();
                if now_ms.saturating_sub(entry.last_ms) < entry.gap_ms {
                    return false;
                }
                entry.last_ms = now_ms;
                entry.gap_ms = entry.gap_ms.saturating_mul(2).min(TRIGGER_MAX_GAP_MS);
                true
            }
        }
    }

    /// Feed back a completed probe. Only a round that found no working exit
    /// keeps the doubled backoff; any working exit is evidence that the path
    /// works, so the next trigger is allowed after the 60 s floor.
    pub(crate) fn note_probe(&mut self, domain: &str, failed: bool) {
        if failed {
            return;
        }
        if let Some(entry) = self.entries.get_mut(domain) {
            entry.gap_ms = TRIGGER_MIN_GAP_MS;
        }
    }
}

/// Passive requests coalesce here until the scheduler drains them. A set (not
/// a queue) is deliberate: one domain can never have more than one probe
/// waiting, no matter how many slow flows finish before the next tick.
static PENDING: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
/// Prompt requests coalesce here. Kept apart from [`PENDING`] because they are
/// not passive triggers: they bypass the trigger gate and are retried when the
/// domain is already probing.
static PROMPT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn pending() -> &'static Mutex<HashSet<String>> {
    PENDING.get_or_init(|| Mutex::new(HashSet::new()))
}

fn take_pending() -> Vec<String> {
    let mut set = pending().lock().unwrap_or_else(|e| e.into_inner());
    set.drain().collect()
}

fn requeue_pending(domain: String) {
    pending()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(domain);
}

fn prompt() -> &'static Mutex<HashSet<String>> {
    PROMPT.get_or_init(|| Mutex::new(HashSet::new()))
}

fn take_prompt() -> Vec<String> {
    let mut set = prompt().lock().unwrap_or_else(|e| e.into_inner());
    set.drain().collect()
}

fn requeue_prompt(domain: String) {
    prompt()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(domain);
}

/// Failure requests coalesce here, keyed `profile\0domain`. They are kept apart
/// from [`PENDING`] and [`PROMPT`]: a flow's failure is neither a passive streak
/// nor a user config change, and it is the one channel that asks for a round
/// immediately, with no time gate. `profile` belongs in the key because the same
/// domain name can exist in two groups with different intervals and different
/// states.
static FAILURE_REQ: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

/// A failure request names one row of one profile. The separator is `\u{0}`, which
/// appears in neither a profile name nor a domain, so the split is unambiguous.
fn failure_key(profile: &str, domain: &str) -> String {
    format!("{profile}\u{0}{domain}")
}

fn failure_requests() -> &'static Mutex<HashSet<String>> {
    FAILURE_REQ.get_or_init(|| Mutex::new(HashSet::new()))
}

fn take_failures() -> Vec<String> {
    let mut set = failure_requests().lock().unwrap_or_else(|e| e.into_inner());
    set.drain().collect()
}

fn requeue_failure(key: &str) {
    failure_requests()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.to_string());
}

/// Drains failure requests for this tick. A domain already in flight is **dropped**,
/// not requeued: the running round is that failure's answer, and queueing another
/// one behind it is exactly the loop that turned every failed dial into a new
/// round. A tick with no free slot keeps the request, because that failure still
/// has no answer.
///
/// The row is revalidated here — a reload or a profile switch can move it between
/// the request and the drain.
///
/// Every round handed back is marked [`RoundOrigin::Retrans`]: that is the only
/// origin whose verified commit may arm the post-switch retrans check (spec §3.2
/// steps 4-5), so the origin is decided here, where the channel is known, and rides
/// with the round.
fn drain_failures(
    profile: &str,
    snapshot: &Smart,
    in_flight: &HashSet<String>,
    slots: &mut usize,
) -> Vec<(String, RoundOrigin)> {
    let mut ready = Vec::new();
    for key in take_failures() {
        let Some((req_profile, domain)) = key.split_once('\u{0}') else {
            continue;
        };
        if req_profile != profile {
            // The engine owns another group now: the flows that failed went away
            // with the old profile, so their request names nothing to probe.
            continue;
        }
        if in_flight.contains(domain) {
            tracing::debug!("smart probe: failure on {domain} answered by the running round");
            continue;
        }
        if *slots == 0 {
            tracing::debug!("smart probe: failure request for {domain} waits for a slot");
            requeue_failure(&key);
            continue;
        }
        let Some(entry) = snapshot.domains.iter().find(|entry| entry.domain == domain) else {
            continue;
        };
        if entry.state == sv_smart::State::Tunnel || !probing_enabled(entry) {
            continue;
        }
        *slots -= 1;
        tracing::info!("smart probe: failure -> probing {domain}");
        ready.push((domain.to_string(), RoundOrigin::Retrans));
    }
    ready
}

/// Drains prompt requests for this tick. A domain already in flight (or one
/// with no free slot) is put back for the next tick rather than dropped. The
/// prompt path never consults [`TriggerGate`]: a user change is not a passive
/// trigger and must not wait out the backoff.
fn drain_prompts(smart: &Smart, in_flight: &HashSet<String>, slots: &mut usize) -> Vec<String> {
    let mut ready = Vec::new();
    for domain in take_prompt() {
        if *slots == 0 || in_flight.contains(&domain) {
            tracing::info!("smart probe: prompt requeued for {domain}");
            requeue_prompt(domain);
            continue;
        }
        let Some(entry) = smart.domains.iter().find(|entry| entry.domain == domain) else {
            continue;
        };
        if !probing_enabled(entry) {
            continue;
        }
        *slots -= 1;
        tracing::info!("smart probe: prompt -> probing {domain}");
        ready.push(domain);
    }
    ready
}

/// The timed round's candidates for this tick: every row the snapshot manages
/// that is not already probing, that still fits the concurrency cap, and that is
/// due on both gates ([`is_due`]). Rows are taken in model order, so a busy tick
/// favours the rows listed first; the cap is spent here so the loop body only
/// sees rows it is allowed to start.
///
/// The row's own traffic is not a gate. A managed domain is measured on its
/// schedule whether or not a healthy flow is moving bytes right now: the flow
/// that answers today is the one that stalls tomorrow, and the alternative the
/// §15 pass needs has to already be measured when it is asked for. What bounds a
/// healthy row is the same thing that bounds every other row — the 60 s
/// [`MIN_GAP_MS`] floor inside [`is_due`] — and the round still closes nothing:
/// only a pass with a verified commit ([`crate::watchdog`], §15.4) may end a flow.
fn due_domains<'a>(
    snapshot: &'a Smart,
    now: u64,
    in_flight: &HashSet<String>,
    last_probe: &HashMap<String, u64>,
    slots: &mut usize,
) -> Vec<&'a Domain> {
    let mut ready = Vec::new();
    for entry in &snapshot.domains {
        if *slots == 0 {
            break;
        }
        if !probing_enabled(entry) || in_flight.contains(&entry.domain) {
            continue;
        }
        if !is_due(
            now,
            entry.next_check_ms,
            last_probe.get(&entry.domain).copied(),
            entry.retry_interval_s(),
        ) {
            continue;
        }
        *slots -= 1;
        ready.push(entry);
    }
    ready
}

/// Asks the scheduler for one passive probe of `domain`.
///
/// Called from the relay's passive failure counter on the flow's own task, so
/// this only records the request and wakes the sleeping scheduler: it never
/// resolves, dials or waits. Repeated requests before the scheduler runs are
/// coalesced, and the scheduler still refuses one that arrives inside the
/// [`TriggerGate`] backoff window. Nothing is queued for a domain the current
/// snapshot does not manage, because [`crate::smart::observe`] is the only
/// caller.
///
/// An exit-set change is not a passive trigger: use [`request_prompt`]
/// for that, which bypasses the gate and retries while the domain is in
/// flight.
pub fn request_now(domain: &str) {
    if domain.is_empty() {
        return;
    }
    let mut set = pending().lock().unwrap_or_else(|e| e.into_inner());
    if !set.insert(domain.to_string()) {
        return;
    }
    drop(set);
    imp::wake();
}

/// Asks the scheduler for one immediate probe of `domain` because its exit set
/// changed.
///
/// This is the prompt channel, separate from [`request_now`]: it is drained
/// before passive triggers, does not consult the passive [`TriggerGate`], and a
/// request for a domain that is already probing is queued for the next tick
/// instead of being dropped. Like [`request_now`] it only records and wakes.
///
/// It deliberately does **not** open a round slot: this function is reachable
/// from inside [`crate::routing::update_smart`]'s write region (the failure
/// counter at `smart.rs` prompts an alternative while the model is being
/// committed), and opening a slot needs a routing read, which would nest a read
/// inside that write on the same thread. §14.2's stamping rule — the **first
/// accepted intent** opens the slot at the live row's rev — is what sets
/// `base_rev`; a scheduled round that no flow asked about publishes one with
/// nothing joined.
pub fn request_prompt(domain: &str) {
    if domain.is_empty() {
        return;
    }
    let mut set = prompt().lock().unwrap_or_else(|e| e.into_inner());
    if !set.insert(domain.to_string()) {
        return;
    }
    drop(set);
    imp::wake();
}

/// Asks the scheduler for one probe of `domain` because the route a live flow was
/// using just failed (spec §3.2 step 2). This is the **failure channel**, and the
/// only one the failure paths may use — [`crate::decision::note_direct_dial_failure`]
/// and the reset pass's reprobe both go through it.
///
/// Every trigger is measured immediately; there is no time gate or throttle here.
/// What it refuses is a request that cannot be answered: a row the live snapshot
/// does not have under `profile` (a row of another group is not this engine's to
/// probe), a row in [`sv_smart::State::Tunnel`] — once the row is on the tunnel
/// this rule stops, and its 60 s direct re-measurement stays the timed schedule's
/// job — and a row that selected no address family ([`probing_enabled`], nothing
/// to measure).
///
/// It only records and wakes, like the other two channels: it never resolves,
/// dials or waits, and it opens no round slot.
///
/// Returns whether the request was queued.
pub fn request_failure(profile: &str, domain: &str) -> bool {
    if profile.is_empty() || domain.is_empty() {
        return false;
    }
    let routing = crate::routing_snapshot();
    if routing.profile != profile {
        return false;
    }
    let Some(row) = routing
        .smart
        .domains
        .iter()
        .find(|entry| entry.domain.as_str() == domain)
    else {
        return false;
    };
    if row.state == sv_smart::State::Tunnel || !probing_enabled(row) {
        return false;
    }
    let key = failure_key(profile, domain);
    failure_requests()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key);
    imp::wake();
    true
}

// ---- The round outcome, one slot per domain (design §14.2) ----

/// How long a published round outcome stays a usable answer. The same 90 s as
/// [`crate::watchdog::PROBE_PENDING_MAX_MS`], so an uncovered joiner ages out on
/// the same clock the outcome expires on.
pub const ROUND_OUTCOME_TTL_MS: u64 = 90_000;
/// §3.1: how long one failure pass is willing to wait for a round outcome —
/// a latency deadline, not a bound on the round. The coordinator passes it to
/// [`await_round_outcome`].
///
/// A worst-case round can legitimately run past it: the two direct families are
/// probed one after the other (each of them allowed a second strike after a dial
/// failure), and a round that votes for the tunnel then spends up to
/// [`TUNNEL_PROBE_CAP_MS`] more on that leg. So expiry says the pass stopped
/// waiting, not that the round failed: it re-arms the flows that joined its round
/// ([`crate::watchdog::rearm_waiting_flows`]) back to their pre-emit latch, and an
/// outcome published afterwards still becomes the row's answer but no longer
/// labels them — the arm that owned their next label is gone. Expiry writes
/// nothing terminal, closes nothing and charges nothing (§14.4).
pub const PROBE_PASS_BUDGET_MS: u64 = 19_250;

/// §25: the tunnel legs of a round. `NODE_DIAL_BUDGET_MS` +
/// `TUNNEL_SETUP_BUDGET_MS` + [`sv_smart::METHOD_BUDGET_MS`] is exactly
/// `TUNNEL_PROBE_CAP_MS`, and [`NODE_ADDR_CHECK_MS`] is counted **inside** that sum
/// instead of in front of it: every leg is granted only what the cap still has left
/// (see `leg_budget`), so a full 2.5 s exempt-address check still leaves the dial and
/// handshake their 9 s and the method leg the remainder. Every inner deadline stays
/// strictly inside the one above it, so a leg that expires says which part of the
/// tunnel broke instead of the whole probe overrunning its outer deadline. The
/// address check is a leg and not a preamble: it resolves the node and shells out to
/// `route.exe`, and a cap that started after it was overridable by 2.5 s at the worst
/// moment (a cold route table).
pub const NODE_ADDR_CHECK_MS: u64 = 2_500;
pub const NODE_DIAL_BUDGET_MS: u64 = 4_000;
pub const TUNNEL_SETUP_BUDGET_MS: u64 = 5_000;
/// §16: the ceiling on one tunnel measurement, the caller's outer deadline.
pub const TUNNEL_PROBE_CAP_MS: u64 = 13_000;

/// What one tunnel measurement made of the exit (§16). The detail lives here,
/// where the dial happened, so §15's pass and §17's node pass can name the node
/// they are about to blame or promote; `sv_smart::TunnelSample` is the four-value
/// shadow the pure model reads (§3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelVerdict {
    /// A dial reached a node and the target's own method answered through it, and the
    /// node is still the route the next flow would take: the head of the flow order,
    /// for the probe that measured that route (§16). A §17 candidate is measured
    /// behind the blamed head and is validated here on its own answer — the pass's
    /// post-park [`node_order_fixed`] is what has to make it the head before the
    /// switch. The only verdict that validates the tunnel leg and names the
    /// group and node; a direct failure with a tunnel exit commits stage three
    /// without waiting for it (§3.3).
    Validated {
        group: u32,
        node: String,
        endpoint_fp: u64,
        method_ms: u64,
    },
    /// The tunnel was dialled and did not deliver: `phase` names the leg
    /// (`tunnel`, `method`) so the panel can say what broke.
    Failed { phase: &'static str, reason: String },
    /// There was nothing to measure: no stage-three route for this row, no node in
    /// its group, or an address that could not be made exempt — so no socket was
    /// opened, and the round has no evidence about the tunnel either way.
    Unavailable,
    /// The measurement could not be trusted: a helper died, the measurement passed
    /// [`TUNNEL_PROBE_CAP_MS`] without answering, the cap left a leg no time to run
    /// at all, or the node that answered is not the one a flow would dial next.
    Inconclusive,
}

impl TunnelVerdict {
    /// §3.3's narrowing at the `update_live` boundary: the model only needs to
    /// know whether the tunnel was measured and whether it answered. Both
    /// "nothing to measure" and "untrustworthy" are no vote.
    pub fn sample(&self) -> TunnelSample {
        match self {
            TunnelVerdict::Validated { .. } => TunnelSample::Validated,
            TunnelVerdict::Failed { .. } => TunnelSample::Failed,
            TunnelVerdict::Unavailable | TunnelVerdict::Inconclusive => TunnelSample::Inconclusive,
        }
    }

    /// Whether this verdict licenses moving a row (or a flow) onto the tunnel.
    pub fn validated(&self) -> bool {
        matches!(self, TunnelVerdict::Validated { .. })
    }
}

/// Why one round was started. Fixed at the round's opening and never rewritten:
/// the commit point in `evaluate` decides what a verified commit may do to the
/// flows on the old route from this alone (spec §3.2), so a round that only a
/// failure asked for can never be confused with a scheduled or user-prompted one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundOrigin {
    /// A timed, passive or user-prompted round: nothing about it says the route in
    /// use just failed.
    Normal,
    /// A round asked for by [`request_failure`] — the route a live flow just failed
    /// on. Only this origin licenses the post-switch retrans check.
    Retrans,
}

/// What a round decided about one domain (§14.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A direct alternative won: the route the commit installed.
    Alternative { route: crate::smart::RouteId },
    /// The tunnel exit won (§16/§17): the group, the node and the route it
    /// installed.
    Tunnel { group: u32, node: String, route: crate::smart::RouteId },
    /// The round finished and found nothing usable.
    NoAlternative,
    /// The round finished but measured nothing trustworthy (§3.1). A fact, not a
    /// timeout guess.
    Inconclusive,
}

/// One domain's current round: what it started against, **which round owns the
/// slot**, who is waiting on it, and what it has published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundOutcome {
    /// The live row's `selection_rev` when the round started — never an
    /// intent's [`crate::watchdog::ProbeIdentity::selection_rev`] (§14.2).
    pub base_rev: u64,
    /// §14.2 (Task 13): the owner token of the round this slot belongs to. Only
    /// [`begin_round`] issues a new one, so a slot always names the round that
    /// owns it, and a publication can say whether it comes from that round or
    /// from one a newer round has already replaced.
    pub round_gen: u64,
    /// Why the round that owns this slot was started, stamped by [`begin_round`]
    /// and never rewritten: [`join_round`] joins the running round without
    /// restamping it. See [`RoundOrigin`].
    pub origin: RoundOrigin,
    /// The §7 receipt rev; `0` while nothing committed.
    pub validated_rev: u64,
    /// The flow ids that emitted an intent for this round: §14.3's coverage.
    pub join_set: std::collections::HashSet<u64>,
    /// `None` while the round is still running. Reading a running round as
    /// `NoAlternative` is exactly what §14.4 forbids.
    pub outcome: Option<Outcome>,
    /// Creation ms while running, publication ms afterwards. Compared against
    /// `ProbeIdentity::intent_at` (§15.2), so it shares that clock.
    pub at_ms: u64,
}

/// What a round carries with it so a later publication can be recognised as
/// that round's (§14.2). The generation and rev are the round's identity; the
/// origin is the reason the round exists, fixed when it opened. The opening rev
/// is the stamp the slot gets if the entry was reclaimed while the round was
/// running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundToken {
    /// The generation [`begin_round`] issued for `(profile, domain)`. Nothing
    /// else advances it: a join joins the running round, a publication answers
    /// it, and a reload only changes `base_rev`.
    pub gen: u64,
    /// The `selection_rev` that round opened against.
    pub base_rev: u64,
    /// Why that round was opened, copied from the slot it came from. It rides
    /// with the token so the round itself — not whatever channel happens to be
    /// draining when the verdict lands — says what it was for: this is what
    /// `evaluate` reads at the commit point, and what a recreated slot gets back.
    pub origin: RoundOrigin,
}

impl RoundOutcome {
    pub fn published(&self) -> bool {
        self.outcome.is_some()
    }

    pub fn running(&self) -> bool {
        self.outcome.is_none()
    }

    /// The token of the round this slot belongs to — what the scheduler carries
    /// from [`begin_round`] to [`publish_round_outcome`].
    pub fn token(&self) -> RoundToken {
        RoundToken { gen: self.round_gen, base_rev: self.base_rev, origin: self.origin }
    }
}

/// The slot map itself. `pub(crate)` so the watchdog's join-set lifetime test
/// can seed a running round directly — seeding through `join_round` would drag a
/// routing install into the unit-test binary, which the round-outcome rules
/// already keep out (`tests/round_outcomes.rs`).
pub(crate) fn round_outcomes() -> &'static Mutex<HashMap<(String, String), RoundOutcome>> {
    static ROUNDS: OnceLock<Mutex<HashMap<(String, String), RoundOutcome>>> = OnceLock::new();
    ROUNDS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The highest round token ever issued (or inherited) for each `(profile,
/// domain)`, with the instant it was stamped. The slot is not enough to hold it:
/// §14.2's reclaim pass can take the slot while its round is still measuring, and
/// the round that reopens the key — legitimately, at the live rev — has to reopen
/// it as the **same** owner, or a verdict that is already on its way would be
/// refused as a superseded round's.
///
/// Like the outcome map it is capped and aged, and an entry whose key has no slot
/// is only worth keeping for one TTL: past that nothing can still be owed to the
/// round that held it. Losing one cannot let an old verdict through, because the
/// fallback for a key with no floor is the global counter, which only ever moves
/// forward.
fn round_gen_floor() -> &'static Mutex<HashMap<(String, String), (u64, u64)>> {
    static GENS: OnceLock<Mutex<HashMap<(String, String), (u64, u64)>>> = OnceLock::new();
    GENS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The per-domain token counter: strictly increasing, so a round that started
/// later always holds a higher token than anything already in flight.
static NEXT_ROUND_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The token a key owns now: the floor entry when there is one, otherwise the
/// newest token anyone has issued. Written back so every later entry point of
/// this key sees the same owner.
fn claim_round_gen(
    floor: &mut HashMap<(String, String), (u64, u64)>,
    key: &(String, String),
    now: u64,
) -> u64 {
    let gen = floor
        .get(key)
        .map(|(gen, _)| *gen)
        .unwrap_or_else(|| {
            NEXT_ROUND_GEN
                .load(std::sync::atomic::Ordering::Relaxed)
                .saturating_sub(1)
        });
    floor.insert(key.clone(), (gen, now));
    gen
}

fn round_wake() -> &'static tokio::sync::Notify {
    static WAKE: OnceLock<tokio::sync::Notify> = OnceLock::new();
    WAKE.get_or_init(tokio::sync::Notify::new)
}

/// The `selection_rev` of the live row a round starts against. `None` when the
/// installed profile is not `profile` or the name is not configured: with no live
/// row there is no base rev, so no slot exists and nothing is awaited.
fn live_selection_rev(profile: &str, domain: &str) -> Option<u64> {
    let routing = crate::routing_snapshot();
    if routing.profile != profile {
        return None;
    }
    routing
        .smart
        .domains
        .iter()
        .find(|entry| entry.domain.as_str() == domain)
        .map(|entry| entry.selection_rev)
}

/// The TTL and capacity pass (§14.2): entries older than [`ROUND_OUTCOME_TTL_MS`]
/// are dropped and the map never exceeds `MAX_DOMAINS`, oldest evicted. Runs with
/// the map already locked.
///
/// No key is exempt, not even the one the caller is about to write: the pass runs
/// over the whole map on **every** round entry point, so a key-scoped exemption
/// would only hide a slot from its own call while any other domain's round
/// reclaimed it a moment later. What has to survive the loss of a running slot is
/// the verdict, not the slot, and that is [`publish_round_outcome`]'s `base_rev`:
/// a recreate lands on the rev the round measured, never on whatever is live now.
///
/// A round someone is **waiting on** is never dropped, by the TTL or by the cap:
/// its joiners are still owed an outcome, and a slot that vanished mid-round
/// would leave them `Waiting` with nothing to publish into. That exemption needs
/// a join set — an open slot nobody joined owes nothing to anyone, and
/// [`join_round`] does not restamp an existing slot, so an unclaimed open round
/// left in the map forever would cover a later joiner at a stale `base_rev`. An
/// unclaimed open slot therefore ages out and is capacity-evicted exactly like a
/// published answer, which is also what lets [`join_round`] reopen one at the
/// live rev instead of inheriting the stale stamp. If everything left is
/// unevictable the cap simply waits; the next round end makes room.
fn prune_rounds(map: &mut HashMap<(String, String), RoundOutcome>, now: u64) {
    let reclaimable = |slot: &RoundOutcome| slot.outcome.is_some() || slot.join_set.is_empty();
    map.retain(|_, slot| {
        !reclaimable(slot) || now.saturating_sub(slot.at_ms) < ROUND_OUTCOME_TTL_MS
    });
    while map.len() >= sv_smart::MAX_DOMAINS {
        let oldest = map
            .iter()
            .filter(|(_, slot)| reclaimable(slot))
            .min_by_key(|(_, slot)| slot.at_ms)
            .map(|(key, _)| key.clone());
        match oldest {
            Some(key) => {
                map.remove(&key);
            }
            None => break,
        }
    }
    // The token floor ages with the slots it describes: a key that has no slot and
    // has not been touched for one TTL owes nothing to anyone, and past that window
    // a publication can no longer satisfy an intent anyway (§15.2). What it is **not**
    // allowed to do is evict the entry of a key with a live slot, or evict down to the
    // slot map's own cap: the fillers of a capacity test, or a busy round-robin across
    // profiles, would then strip the floor from a round that is still measuring and
    // its verdict would be refused by its own reopen. The cap is therefore four slot
    // maps wide — enough for the profiles a switch cycles through inside one TTL — and
    // only ever takes keys with no slot, oldest stamp first.
    const FLOOR_CAP_FACTOR: usize = 4;
    let mut floor = round_gen_floor().lock().unwrap_or_else(|e| e.into_inner());
    floor.retain(|key, (_, at)| {
        map.contains_key(key) || now.saturating_sub(*at) < ROUND_OUTCOME_TTL_MS
    });
    while floor.len() >= FLOOR_CAP_FACTOR * sv_smart::MAX_DOMAINS {
        let oldest = floor
            .iter()
            .filter(|(key, _)| !map.contains_key(*key))
            .min_by_key(|(_, (_, at))| *at)
            .map(|(key, _)| key.clone());
        match oldest {
            Some(key) => {
                floor.remove(&key);
            }
            None => break,
        }
    }
}

/// The current slot for `(profile, domain)`, as one clone.
pub fn round_outcome(profile: &str, domain: &str) -> Option<RoundOutcome> {
    round_outcomes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(profile.to_string(), domain.to_string()))
        .cloned()
}

/// §14.2: a round is starting for this domain. The slot is opened, or rewritten
/// **in place** — `base_rev`, `round_gen`, `origin`, `validated_rev`, `outcome`
/// and `at_ms` all move, the join set stays, because an id whose recorded route
/// no longer matches the new `base_rev` is uncovered by §14.3's rule rather than
/// by being forgotten. This is the **only** entry point that advances the owner
/// token ([`RoundOutcome::round_gen`]) and the only one that decides
/// [`RoundOrigin`]: the channel that starts the round names it here, and every
/// later entry point keeps whatever it stamped. The token it issues is what the
/// scheduler carries to [`publish_round_outcome`] as this round's identity.
///
/// That preservation is conditional on the slot still being there: the reclaim pass
/// runs first and exempts nothing, this key included, so a slot it may take — a
/// published answer, or an open slot nobody joined, past the TTL or the oldest under
/// the capacity cap — is dropped here and re-opened with an **empty** join set.
/// Nothing is owed to the ids that lost their place: a published slot's joiners were
/// settled by the §3.1 wake the moment that verdict landed, and an open slot with an
/// empty join set has no one waiting in it. A slot that is still owed an outcome —
/// running and joined — is never reclaimed, so that join set does survive the
/// rewrite.
///
/// Callers must hold no routing lock: this reads the published snapshot to stamp
/// `base_rev` from the live row, so it cannot run inside
/// [`crate::routing::update_smart`]'s write region. Task 13's round start calls
/// it from the scheduler, outside that region.
pub fn begin_round(profile: &str, domain: &str, origin: RoundOrigin) -> Option<RoundOutcome> {
    if domain.is_empty() {
        return None;
    }
    let base_rev = live_selection_rev(profile, domain)?;
    let now = now_ms();
    let key = (profile.to_string(), domain.to_string());
    let mut map = round_outcomes().lock().unwrap_or_else(|e| e.into_inner());
    prune_rounds(&mut map, now);
    // §14.2 (Task 13): starting a round is the only thing that moves the
    // owner token, and it moves it upwards — every other entry point reads the
    // floor this writes.
    let gen = NEXT_ROUND_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    round_gen_floor()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.clone(), (gen, now));
    let slot = map
        .entry(key)
        .or_insert_with(|| RoundOutcome {
            base_rev,
            round_gen: gen,
            origin,
            validated_rev: 0,
            join_set: std::collections::HashSet::new(),
            outcome: None,
            at_ms: now,
        });
    slot.base_rev = base_rev;
    slot.round_gen = gen;
    slot.origin = origin;
    slot.validated_rev = 0;
    slot.outcome = None;
    slot.at_ms = now;
    Some(slot.clone())
}

/// §14.2: an accepted intent joins the round. The **first** one for the domain
/// opens the slot, stamping `base_rev` from the live row; later ones only add
/// their flow id. A slot already published keeps its outcome: a flow that joins
/// after publication is covered by the outcome that exists and the §3.1 wake
/// applies it immediately.
///
/// The reclaim pass runs over the whole map here, this key included and with no
/// exemption: a **stale** open slot — nobody joined it, so nothing is owed, and it
/// is either past the TTL or the oldest entry under the capacity cap — is dropped
/// by this call and reopened at the live rev by the joiner that arrives. Keeping it
/// would cover that flow at a `base_rev` no round is running, and §14.3/§15.2
/// decide coverage and entitlement by `base_rev`. A slot with a join set in it is
/// never dropped, so this cannot steal a round another flow is waiting on.
pub fn join_round(profile: &str, domain: &str, flow_id: u64) -> Option<RoundOutcome> {
    if domain.is_empty() {
        return None;
    }
    let base_rev = live_selection_rev(profile, domain)?;
    let now = now_ms();
    let key = (profile.to_string(), domain.to_string());
    let mut map = round_outcomes().lock().unwrap_or_else(|e| e.into_inner());
    prune_rounds(&mut map, now);
    // A slot this join reopens keeps the **owner** the key already had: the
    // round that opened it may still be measuring, and §14.2's reopen at the
    // live rev is about coverage, not about ownership.
    let owned = map.contains_key(&key);
    let gen = if owned {
        map[&key].round_gen
    } else {
        claim_round_gen(
            &mut round_gen_floor().lock().unwrap_or_else(|e| e.into_inner()),
            &key,
            now,
        )
    };
    let slot = map
        .entry(key)
        .or_insert_with(|| RoundOutcome {
            base_rev,
            round_gen: gen,
            // A slot a join reopens has no channel of its own to name: only
            // [`begin_round`] decides an origin, so an inherited-open slot stays
            // `Normal` until the round that owns it says otherwise.
            origin: RoundOrigin::Normal,
            validated_rev: 0,
            join_set: std::collections::HashSet::new(),
            outcome: None,
            at_ms: now,
        });
    // The join set is bounded by the flow cap; a flow can only join once, and it
    // leaves the set when it unregisters ([`leave_rounds`]) or when a failure
    // pass gives up on the round and re-arms it
    // ([`crate::watchdog::rearm_waiting_flows`] via [`leave_round`]).
    if slot.join_set.len() < crate::decision::MAX_CONCURRENT_FLOWS {
        slot.join_set.insert(flow_id);
    }
    Some(slot.clone())
}

/// §14.2: the round finished. The slot is mutated **in place** — `outcome`,
/// `validated_rev` and `at_ms` are rewritten and the join set is preserved, so
/// ids that joined before the round started stay covered. A slot that already
/// exists keeps its own `base_rev` and its own owner. Then the two wakes fire:
/// the registry walk (§3.1) and the coordinator's await.
///
/// A publication from a round that is **behind** the slot's owner token is
/// refused: nothing is written, neither wake fires, and the result is `None`.
/// Some [`begin_round`] took the key over, so the round that made this
/// measurement was superseded, and its verdict must not settle the flows the
/// newer round owes an answer to — §14.3's coverage compares `selection_rev`
/// with `base_rev`, and §14.4 forbids a round nobody is waiting on becoming a
/// verdict. The test is the token, never `base_rev`: a join may legitimately
/// reopen a reclaimed slot at the live rev (§14.2) without taking ownership, and
/// keying the refusal on the rev threw that round's verdict away and left its
/// joined flows `ProbePending` until §19.3's swept them.
///
/// `token` is what the round carries with it — the pair [`begin_round`] or
/// [`join_round`] stamped when it opened ([`RoundOutcome::token`]). A slot that
/// is gone — an unclaimed round that aged out, or one another domain's round
/// capacity-evicted while this one was still running — is recreated with the
/// token and the rev the round carried, never with whatever is live now.
/// Recreating at the live rev stamps a verdict measured against an older row as
/// the answer a joiner at the current rev is entitled to, and both §14.3's
/// coverage and §15.2's `base_rev >= from_rev` are decided by `base_rev`, so the
/// wrong stamp silently covers the wrong flow.
///
/// This function reads **no** routing snapshot — the stamp arrives with the round
/// — so the read-before-the-map-lock step and the lock rule that comes with it
/// ([`begin_round`] and [`join_round`] must be called holding no routing lock)
/// are not this one's. The owner-token floor is locked **inside** the outcome-map
/// lock, here and in every entry point that touches it; nothing takes the two in
/// the opposite order.
///
/// `None` means nothing was published: `domain` was empty, or the verdict was
/// refused as a superseded round's.
pub fn publish_round_outcome(
    profile: &str,
    domain: &str,
    outcome: Outcome,
    validated_rev: u64,
    token: RoundToken,
) -> Option<RoundOutcome> {
    if domain.is_empty() {
        return None;
    }
    let now = now_ms();
    let key = (profile.to_string(), domain.to_string());
    let published = {
        let mut map = round_outcomes().lock().unwrap_or_else(|e| e.into_inner());
        prune_rounds(&mut map, now);
        if map.get(&key).is_some_and(|slot| slot.round_gen > token.gen) {
            // The slot is a newer round's, so this verdict is a superseded
            // round's: writing it would answer the newer round's joiners with
            // a measurement none of them waited for. No write, and no wake to
            // pretend otherwise. The test is the token, never `base_rev`: a
            // round owns its key until some `begin_round` takes it over, and
            // §14.2 lets a join reopen a reclaimed slot at a newer rev without
            // taking ownership away.
            return None;
        }
        // The key may be unowned now — the slot aged out or was
        // capacity-evicted while this round measured. It comes back as *this*
        // round: its token and the rev it opened against, and the floor moves
        // up to it so a round that started before this one cannot write it
        // afterwards.
        let mut floor = round_gen_floor().lock().unwrap_or_else(|e| e.into_inner());
        let floor_entry = floor.get(&key).map(|(gen, _)| *gen).unwrap_or(0);
        if token.gen >= floor_entry {
            floor.insert(key.clone(), (token.gen, now));
        }
        drop(floor);
        let slot = map
            .entry(key)
            .or_insert_with(|| RoundOutcome {
                base_rev: token.base_rev,
                round_gen: token.gen,
                // The recreate is this round's slot, so it carries this round's
                // reason too: the verdict a late `Retrans` round publishes must
                // still be recognisable as a failure's answer.
                origin: token.origin,
                validated_rev: 0,
                join_set: std::collections::HashSet::new(),
                outcome: None,
                at_ms: now,
            });
        slot.outcome = Some(outcome);
        slot.validated_rev = validated_rev;
        slot.at_ms = now;
        slot.clone()
    };

    // Both wakes run with the map unlocked: the registry must never be walked
    // while the outcome map is held, or `unregister_flow`'s prune inverts the
    // order and deadlocks (§10.3).
    #[cfg(any(windows, target_os = "macos"))]
    crate::watchdog::publication_wake(profile, domain, &published, std::time::Instant::now());
    round_wake().notify_waiters();
    Some(published)
}

/// A flow left the registry: take it out of every join set, so a set cannot grow
/// past the live-flow cap by remembering closed flows (§14.2).
pub fn leave_rounds(flow_id: u64) -> usize {
    let mut map = round_outcomes().lock().unwrap_or_else(|e| e.into_inner());
    let mut left = 0usize;
    for slot in map.values_mut() {
        if slot.join_set.remove(&flow_id) {
            left += 1;
        }
    }
    left
}

/// §14.2: a flow left **one** round. This is the keyed counterpart of
/// [`leave_rounds`]: a flow whose failure pass ran out of budget is re-armed to
/// its pre-emit latch ([`crate::watchdog::rearm_waiting_flows`]) and stops
/// waiting on this round, so §14.3's coverage must stop naming it — otherwise a
/// publication of the still-running round applies its outcome, `NoAlternative`
/// included, to a flow that no longer owes this round an intent. The id comes
/// out of this key's join set; the round itself keeps running for its other
/// joiners, and the flow's next intent joins the live round afresh. Neither the
/// owner token nor `base_rev` moves.
///
/// Returns whether the id was in that key's join set.
pub fn leave_round(profile: &str, domain: &str, flow_id: u64) -> bool {
    if domain.is_empty() {
        return false;
    }
    let mut map = round_outcomes().lock().unwrap_or_else(|e| e.into_inner());
    map
        .get_mut(&(profile.to_string(), domain.to_string()))
        .is_some_and(|slot| slot.join_set.remove(&flow_id))
}

/// §15.2: is this slot the answer to that intent? It must be published (a
/// publication means the round finished), it must have started at the intent's
/// rev or later, and it must have been published at the intent's millisecond or
/// later: `at_ms` and `intent_at` are read from one millisecond clock, and a
/// round woken by an intent may finish inside the intent's own millisecond, so a
/// strict `>` would refuse the very round that intent triggered. What the bound
/// does reject is an entry left by an **earlier** round inside its 90 s TTL —
/// published before the intent existed — and the TTL is not extended to make one.
fn satisfying_round(
    profile: &str,
    domain: &str,
    from_rev: u64,
    intent_at: u64,
) -> Option<RoundOutcome> {
    let slot = round_outcome(profile, domain)?;
    (slot.published() && slot.base_rev >= from_rev && slot.at_ms >= intent_at).then_some(slot)
}

/// The coordinator's wait for one failure pass: the publication for
/// `(profile, domain)` that this intent is entitled to, bounded by `budget`
/// (the caller passes [`PROBE_PASS_BUDGET_MS`]).
///
/// `None` means the budget expired with the round still running. That is not a
/// verdict, and nothing here latches, closes or resets anything. It does end the
/// pass that was waiting, so the caller re-arms the flows it waited on
/// ([`crate::watchdog::rearm_waiting_flows`]): they go back to their pre-emit
/// latch and can join the round that is still running, instead of resting
/// `ProbePending` for an answer that now has no pass to act on it.
pub async fn await_round_outcome(
    profile: &str,
    domain: &str,
    from_rev: u64,
    intent_at: u64,
    budget: std::time::Duration,
) -> Option<RoundOutcome> {
    let wait = async {
        loop {
            // Register the wakeup *before* re-reading the map, so a publication
            // that lands between the check and the await cannot be lost.
            let notified = round_wake().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(slot) = satisfying_round(profile, domain, from_rev, intent_at) {
                return Some(slot);
            }
            notified.await;
        }
    };
    tokio::time::timeout(budget, wait).await.unwrap_or(None)
}

/// §15.4's confirmation: the live selection **is** the one this round validated.
///
/// Not "the route moved", which is what the shipped pass asked: a route that moved
/// to something else says nothing about the alternative this round measured. The
/// triple that has to hold is the receipt, the rev and the route —
///
/// - the round published an `Alternative`/`Tunnel` **with** a §7 receipt, and
///   `validated_rev` is that receipt's rev ([`round_publication`] refuses every
///   route-named outcome without one). A hosts write that did not apply, or whose
///   resolver flush failed, never produced a receipt, so this is where "hosts
///   receipt clean" is decided; the `0` guard is here because the pass closes on
///   the answer this returns, not on the publisher's discipline;
/// - the live row **of this profile** still carries that rev: a pin installed or
///   cleared after the round, or a reload that bumped the row, moves it;
/// - the live route identity is the one the outcome named. Another group taking the
///   name over, or a different address under the same state, fails here.
///
/// `None` is not a failure of the round: §15.4 latches the covered flows
/// `StaleGeneration` and spends nothing.
pub fn round_commit(profile: &str, domain: &str, slot: &RoundOutcome) -> Option<u64> {
    let route = match slot.outcome.as_ref()? {
        Outcome::Alternative { route } => *route,
        Outcome::Tunnel { route, .. } => *route,
        Outcome::NoAlternative | Outcome::Inconclusive => return None,
    };
    if slot.validated_rev == 0 {
        return None;
    }
    let routing = crate::routing::routing_snapshot();
    if routing.profile != profile {
        return None;
    }
    let row = routing
        .smart
        .domains
        .iter()
        .find(|entry| entry.domain.as_str() == domain)?;
    (row.selection_rev == slot.validated_rev
        && crate::smart::route_id_for(row) == route)
        .then_some(slot.validated_rev)
}

/// Milliseconds since the Unix epoch: the clock the scheduler, persistence and
/// the failure counter share.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
pub(crate) fn pending_count(domain: &str) -> usize {
    pending()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|name| name.as_str() == domain)
        .count()
}

#[cfg(test)]
pub(crate) fn clear_pending(domain: &str) {
    pending()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(domain);
}

#[cfg(test)]
pub(crate) fn prompt_count(domain: &str) -> usize {
    prompt()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|name| name.as_str() == domain)
        .count()
}

#[cfg(test)]
pub(crate) fn clear_prompt(domain: &str) {
    prompt()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(domain);
}

#[cfg(test)]
pub(crate) fn failure_count(profile: &str, domain: &str) -> usize {
    usize::from(
        failure_requests()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&failure_key(profile, domain)),
    )
}

/// Takes one row's queued failure request, so a test starts from a clean slate.
#[cfg(test)]
pub(crate) fn clear_failure(profile: &str, domain: &str) {
    failure_requests()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&failure_key(profile, domain));
}

/// Prompt-channel tests (including the ones in `smart`) share the process-wide
/// set, so they serialize on this lock: one test's drain must not steal
/// another's queued request.
#[cfg(test)]
pub(crate) static PROMPT_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Measures one domain right now for the panel's 「测试」 action.
///
/// This is the scheduler's own probe path (`resolve` → `rank` →
/// `probe_method`) with the same budgets and the same exit precondition, but
/// it deliberately stops before [`Domain::apply`]: it returns a report and
/// never touches the snapshot or `smart.json`. `slow_ms` comes from the live
/// entry when one exists, so the fast/slow label matches what the scheduler
/// would decide; an unconfigured name uses the model default.
pub async fn test(
    domain: &str,
    method: Method,
    request: &str,
    auto_http: bool,
    resolvers: &[String],
    families: &[sv_smart::Family],
) -> TestReport {
    imp::probe_test(domain, method, request, auto_http, resolvers, families).await
}

/// The one-packet diagnostic behind `POST /api/smart/packet-test`: parse the
/// URL with the same target parser the rows use, then walk the scheduler's own
/// pinned path (`resolve` → `rank` → pinned dial → TLS) and stop at the first
/// body-data read. One deadline covers DNS, the ranked dials, TLS, the request
/// write, the response head and that first read; expiring before any body byte
/// is `stalled`, never a success. Nothing is recorded: no pin, no sample, no
/// `LAST_PROBES`, no `update_live`, no hosts sync.
pub async fn packet_test(url: &str, timeout_ms: u64) -> PacketReport {
    imp::packet_test(url, timeout_ms).await
}

mod imp {
    use super::*;
    use crate::resolve::Family;
    use crate::routing::RoutingSnapshot;
    use crate::watchdog::ProbeIdentity;
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::task::JoinSet;

    /// Smart probes use the same 4 s budget as a tunnel dial.
    static SPAWNED: AtomicBool = AtomicBool::new(false);
    static SEED: AtomicU64 = AtomicU64::new(0);
    /// Consecutive failed family dials, keyed by `(domain, family, port)`.
    /// The port belongs in the key: a success on 443 must not clear strikes
    /// earned on 8443.
    /// Process-wide because the scheduler outlives any one snapshot; a success
    /// removes the key, so only currently-failing names stay in the map.
    static DIAL_STRIKES: OnceLock<Mutex<HashMap<(String, Family, u16), u8>>> = OnceLock::new();
    /// Sleeping scheduler wake-up. `request_now` only stores a permit; the
    /// pending set is the source of truth.
    static WAKE: OnceLock<tokio::sync::Notify> = OnceLock::new();

    fn dial_strikes() -> &'static Mutex<HashMap<(String, Family, u16), u8>> {
        DIAL_STRIKES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn strike_key(domain: &str) -> String {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    /// Records one family dial result. Returns `true` exactly on the second
    /// consecutive failure, when the caller must drop the cache and re-resolve
    /// once in this round. That second failure resets the pair, so a later
    /// failure starts a new two-strike cycle; a success clears it outright.
    fn note_dial(domain: &str, family: Family, port: u16, ok: bool) -> bool {
        let key = (strike_key(domain), family, port);
        let mut strikes = dial_strikes().lock().unwrap_or_else(|e| e.into_inner());
        if ok {
            strikes.remove(&key);
            return false;
        }
        let count = strikes.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        if *count >= 2 {
            *count = 0;
            true
        } else {
            false
        }
    }

    pub(super) fn wake() {
        WAKE.get_or_init(tokio::sync::Notify::new).notify_one();
    }

    async fn wait_wake() {
        WAKE.get_or_init(tokio::sync::Notify::new).notified().await;
    }

    /// Sleeps for at most `ms`, returning early when a passive request arrives.
    /// A permit stored while no one is waiting is consumed here, so a request
    /// that raced the previous iteration is still prompt.
    async fn idle(ms: u64) {
        tokio::select! {
            _ = wait_wake() => {}
            _ = tokio::time::sleep(Duration::from_millis(ms)) => {}
        }
    }

    /// Starts the scheduler once. `SMARTVPN_PROBE=off` exists for tests and
    /// live debugging; there are no other knobs.
    pub fn spawn(path: PathBuf) {
        super::set_store_path(Some(path.clone()));
        let disabled = std::env::var("SMARTVPN_PROBE")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "off" | "0" | "false"
                )
            })
            .unwrap_or(false);
        if disabled {
            tracing::info!("smart probe: disabled by SMARTVPN_PROBE");
            return;
        }
        if SPAWNED.swap(true, Ordering::SeqCst) {
            return;
        }
        tracing::info!("smart probe: scheduler started for {}", path.display());
        tokio::spawn(run(path));
    }

    /// What the panel shows as the current exit: the forced family's address,
    /// and nothing while tunneled. `Free` also returns `None`: the client's own
    /// family is dialed, so presenting an "exit" address would be misleading.
    /// `None` therefore means "no pin for this state / no measurement this
    /// round", which must not erase a previous record.
    /// The probe picks the best address regardless of family; hosts is
    /// written from this pin, so `free` must produce one too. One ordering
    /// decides: the full method time, then the TCP time, then the stable
    /// family order. Every candidate here completed the method inside the
    /// budget, so the ranking question is "which path answers the request
    /// fastest" and nothing else.
    fn free_pick<'a>(
        families: &[sv_smart::Family],
        v4: &'a ProbeFamily,
        v6: &'a ProbeFamily,
    ) -> Option<(sv_smart::Family, &'a str)> {
        let mut candidates: Vec<(u64, u64, sv_smart::Family, &str)> = Vec::new();
        for (family, probe) in [(sv_smart::Family::V4, v4), (sv_smart::Family::V6, v6)] {
            if !families.contains(&family) {
                continue;
            }
            if let Some(addr) = probe.measured_addr() {
                candidates.push((
                    probe.method_ms.unwrap_or(u64::MAX),
                    probe.tcp_ms.unwrap_or(u64::MAX),
                    family,
                    addr,
                ));
            }
        }
        candidates.sort_by_key(|(method_ms, tcp_ms, _, _)| (*method_ms, *tcp_ms));
        candidates
            .first()
            .map(|(_, _, family, addr)| (*family, *addr))
    }

    pub(crate) fn chosen_pin(
        state: sv_smart::State,
        families: &[sv_smart::Family],
        v4: &ProbeFamily,
        v6: &ProbeFamily,
        now_ms: u64,
    ) -> Option<sv_smart::Pin> {
        let pin = |family: sv_smart::Family, addr: &str| sv_smart::Pin {
            family,
            ips: vec![addr.to_string()],
            source: "probe".to_string(),
            at_ms: now_ms,
            // `update_live` stamps the measured name and the selection rev; the
            // chooser itself stays a pure function of the round.
            target: String::new(),
            rev_stamp: 0,
        };
        let allowed = |family: sv_smart::Family| families.contains(&family);
        match state {
            sv_smart::State::Tunnel => None,
            sv_smart::State::ForceV4 if allowed(sv_smart::Family::V4) => v4
                .measured_addr()
                .map(|addr| pin(sv_smart::Family::V4, addr)),
            sv_smart::State::ForceV6 if allowed(sv_smart::Family::V6) => v6
                .measured_addr()
                .map(|addr| pin(sv_smart::Family::V6, addr)),
            sv_smart::State::Free => {
                free_pick(families, v4, v6).map(|(family, addr)| pin(family, addr))
            }
            _ => None,
        }
    }

    /// Everything one family measured, before the scheduler applies it (and
    /// the only thing a manual test reports). Keeping the candidate table here
    /// means the panel's trace is the scheduler's ranking, not a second pass.
    struct FamilyOutcome {
        sample: Sample,
        /// The address the TCP dial reached, even when the method then failed.
        /// `None` means no candidate completed a connection at all.
        dialed: Option<std::net::IpAddr>,
        /// The TCP dial and the method (TLS/HTTP) both succeeded.
        ok: bool,
        /// The selected candidate's TCP connect time (tie-break/diagnostic).
        tcp_ms: Option<u64>,
        /// The selected candidate's full method time (the ranking key).
        method_ms: Option<u64>,
        candidates: Vec<crate::resolve::Candidate>,
        attempts: Vec<MethodAttempt>,
        reason: Option<String>,
    }

    impl FamilyOutcome {
        /// The family was deliberately skipped (a manual forced family probes
        /// only its own family). It must not vote and must not claim "no
        /// address".
        fn not_measured() -> Self {
            FamilyOutcome {
                sample: Sample::NotMeasured,
                dialed: None,
                ok: false,
                tcp_ms: None,
                method_ms: None,
                candidates: Vec::new(),
                attempts: Vec::new(),
                reason: None,
            }
        }
    }

    /// What one round captured from the routing snapshot. Config that can change
    /// while the probes are in flight is re-read at apply time; the identity
    /// captured here (`profile` + `epoch`) decides whether the result is still
    /// current, and the entry's own generation catches a row the user edited.
    #[derive(Clone)]
    pub(crate) struct ProbeSpec {
        pub(crate) domain: String,
        pub(crate) method: Method,
        pub(crate) request: String,
        pub(crate) auto_http: bool,
        pub(crate) target: Target,
        pub(crate) resolvers: Vec<String>,
        pub(crate) slow_ms: u32,
        pub(crate) generation: u64,
        /// The policy group whose profile this round measured, so a result can
        /// never be written into another group's slot.
        pub(crate) profile: String,
        /// The routing epoch the round started against. Any swap — a reload, an
        /// activation, a policy change — makes this round stale.
        pub(crate) epoch: u64,
        /// The exit set the row selected when this round was scheduled.
        /// `evaluate` measures exactly these families; nothing else.
        pub(crate) families: Vec<sv_smart::Family>,
        /// Whether the row may use the tunnel. When every resolved address is
        /// quarantined, a tunnel row must not dial any of them: both families
        /// return `Failed` so the tunnel vote runs.
        pub(crate) tunnel: bool,
    }

    impl ProbeSpec {
        fn from_domain(domain: &Domain, resolvers: &[String], routing: &RoutingSnapshot) -> Self {
            ProbeSpec {
                domain: domain.domain.clone(),
                method: domain.method,
                request: domain.request.clone(),
                auto_http: domain.auto_http,
                target: target_of(&domain.domain, &domain.request, domain.method),
                resolvers: resolvers.to_vec(),
                slow_ms: domain.thresholds.slow_ms,
                generation: domain.generation,
                profile: routing.profile.clone(),
                epoch: routing.epoch,
                families: domain.exit_set().families,
                tunnel: domain.exit_set().tunnel,
            }
        }
    }

    async fn run(path: PathBuf) {
        let mut last_probe: HashMap<String, u64> = HashMap::new();
        let mut in_flight: HashSet<String> = HashSet::new();
        let mut jobs: JoinSet<(String, u64, bool, bool)> = JoinSet::new();
        let mut triggers = TriggerGate::default();
        let mut round: u64 = 0;

        loop {
            if crate::stop_requested() {
                return;
            }
            while let Some(joined) = jobs.try_join_next() {
                finish(joined, &mut in_flight, &mut last_probe, &mut triggers);
            }

            // No takeover or no pinned interface: probing now would measure
            // our own netstack. Wait instead of recording worthless samples.
            if precondition_sample(crate::takeover_up(), crate::egress_if()).is_some() {
                idle(2_000).await;
                continue;
            }
            // One snapshot per round: the model, the policy group that owns it
            // and the epoch that binds the two. Every spec scheduled below
            // carries that identity, so a swap while probes are in flight makes
            // the whole round stale instead of writing into a new profile.
            let routing = crate::routing::routing_snapshot();
            if !routing.smart.has_entries() {
                idle(2_000).await;
                continue;
            }
            let snapshot = &routing.smart;

            let now = now_ms();
            let mut slots = CONCURRENCY.saturating_sub(in_flight.len());

            // Prompt requests (an exit-set change) come first and ignore
            // `next_check_ms`. They bypass `TriggerGate` on purpose: a user
            // action must not wait out a passive backoff. An in-flight domain
            // is requeued for the next tick instead of being dropped.
            for domain in drain_prompts(snapshot, &in_flight, &mut slots) {
                let Some(entry) = snapshot.domains.iter().find(|entry| entry.domain == domain)
                else {
                    continue;
                };
                round = round.wrapping_add(1);
                schedule(
                    entry,
                    snapshot,
                    &routing,
                    &path,
                    round,
                    now,
                    RoundOrigin::Normal,
                    &mut jobs,
                    &mut in_flight,
                );
            }

            // Failure requests next, and only they start `Retrans` rounds: a flow
            // just failed on this row, so this is the round whose verified commit
            // may arm the post-switch retrans check. Unlike a prompt, an in-flight
            // domain means the request is answered, not requeued — that merge is
            // what stops a dead route from probing in a loop.
            for (domain, origin) in
                drain_failures(&routing.profile, snapshot, &in_flight, &mut slots)
            {
                let Some(entry) = snapshot.domains.iter().find(|entry| entry.domain == domain)
                else {
                    continue;
                };
                round = round.wrapping_add(1);
                schedule(
                    entry,
                    snapshot,
                    &routing,
                    &path,
                    round,
                    now,
                    origin,
                    &mut jobs,
                    &mut in_flight,
                );
            }

            // Passive triggers next: they ignore `next_check_ms`, but still
            // obey the global concurrency cap and the per-domain backoff. A
            // request for a domain already probing is dropped, never queued a
            // second time.
            for domain in take_pending() {
                if slots == 0 {
                    requeue_pending(domain);
                    continue;
                }
                if in_flight.contains(&domain) {
                    // A dropped in-flight round can publish nothing; keep the
                    // edge for the next tick instead of losing it.
                    requeue_pending(domain);
                    continue;
                }
                let Some(entry) = snapshot.domains.iter().find(|entry| entry.domain == domain)
                else {
                    continue;
                };
                if !probing_enabled(entry) {
                    continue;
                }
                if !triggers.allow(&domain, now) {
                    // Keep the request: a refused trigger is not answered by a
                    // committed round, so dropping it would leave the streak
                    // disarmed with no retry. The set coalesces it to one.
                    tracing::debug!("smart probe: passive trigger {domain} requeued by backoff");
                    requeue_pending(domain);
                    continue;
                }
                tracing::info!("smart probe: passive trigger -> probing {domain}");
                round = round.wrapping_add(1);
                schedule(
                    entry,
                    snapshot,
                    &routing,
                    &path,
                    round,
                    now,
                    RoundOrigin::Normal,
                    &mut jobs,
                    &mut in_flight,
                );
                slots -= 1;
            }

            // The timed round last, and only its own gates apply to it: the
            // failure, prompt and passive paths above never consult the timed
            // scheduler's due/flow gates, and `schedule` stays gate-free so a
            // forced round still runs.
            for entry in due_domains(snapshot, now, &in_flight, &last_probe, &mut slots) {
                round = round.wrapping_add(1);
                schedule(
                    entry,
                    snapshot,
                    &routing,
                    &path,
                    round,
                    now,
                    RoundOrigin::Normal,
                    &mut jobs,
                    &mut in_flight,
                );
            }

            if jobs.is_empty() {
                // A short tick is what makes a hot-reloaded snapshot and a
                // newly added domain visible; it never probes anything early.
                idle(500).await;
            } else {
                tokio::select! {
                    Some(joined) = jobs.join_next() => {
                        finish(joined, &mut in_flight, &mut last_probe, &mut triggers);
                    }
                    _ = idle(500) => {}
                }
            }
        }
    }

    fn schedule(
        entry: &Domain,
        snapshot: &Smart,
        routing: &RoutingSnapshot,
        path: &Path,
        round: u64,
        now: u64,
        origin: RoundOrigin,
        jobs: &mut JoinSet<(String, u64, bool, bool)>,
        in_flight: &mut HashSet<String>,
    ) {
        let (spec, jitter, token) = start_round(entry, snapshot, routing, round, now, origin);
        in_flight.insert(entry.domain.clone());
        jobs.spawn(evaluate(path.to_path_buf(), spec, jitter, token));
    }

    /// Everything about opening one round except spawning the task: the spec it
    /// measures with, its jitter, and the token it carries — including the
    /// [`RoundOrigin`] this channel named, which is what `evaluate` reads at the
    /// commit point. Split out from [`schedule`] so the round a drain starts can be
    /// opened and inspected without launching a real probe.
    pub(crate) fn start_round(
        entry: &Domain,
        snapshot: &Smart,
        routing: &RoutingSnapshot,
        round: u64,
        now: u64,
        origin: RoundOrigin,
    ) -> (ProbeSpec, i32, Option<RoundToken>) {
        let seed = entry
            .domain
            .bytes()
            .fold(round ^ now, |acc, byte| {
                acc.wrapping_mul(1099511628211).wrapping_add(byte as u64)
            })
            .wrapping_add(SEED.fetch_add(1, Ordering::Relaxed));
        let jitter = jitter_permille(seed);
        let spec = ProbeSpec::from_domain(entry, &snapshot.resolvers, routing);
        // §14.2: the round owns this domain's slot from here, and carries its token
        // to the publication at the end of `evaluate`. Opened here rather than
        // inside `evaluate` so the slot exists — stamped at the live row's rev —
        // before a flow can try to join it; and outside the routing write region,
        // because `begin_round` reads the published snapshot to do its stamping.
        let round = begin_round(&spec.profile, &spec.domain, origin).map(|slot| slot.token());
        (spec, jitter, round)
    }

    fn finish(
        joined: Result<(String, u64, bool, bool), tokio::task::JoinError>,
        in_flight: &mut HashSet<String>,
        last_probe: &mut HashMap<String, u64>,
        triggers: &mut TriggerGate,
    ) {
        match joined {
            Ok((name, at, failed, dropped)) => {
                in_flight.remove(&name);
                if dropped {
                    // A sample refused by a moved row is not a probe of the
                    // current configuration: counting it would delay the next
                    // timed round and feed the trigger gate stale evidence.
                    tracing::debug!("smart probe: {name} round dropped; not counting it");
                } else {
                    last_probe.insert(name.clone(), at);
                    // A triggered probe that found a working path earns a
                    // faster retry; a round with no working exit keeps the
                    // doubled gap.
                    triggers.note_probe(&name, failed);
                }
            }
            Err(e) => {
                // A panicking probe task must not keep its slot forever. The
                // in-process gap still prevents re-probing within the window.
                tracing::warn!("smart probe: task failed: {e}");
                in_flight.clear();
            }
        }
    }

    /// Whether the round found **no working direct exit**: some family came back
    /// `Failed`, and no family completed TCP + method.
    ///
    /// The old reading ("any `Failed` family") punished a dual-stack row whose v6
    /// is permanently broken while its v4 answers: every such round kept the
    /// trigger's doubled backoff and labelled a healthy re-rank `Failure`, so a
    /// row that was fine spent its whole life behind a ten-minute gate. A round
    /// only counts against the gate when nothing served it. `Slow` is a success,
    /// and `Absent` / `Inconclusive` / `NotMeasured` are not evidence of a broken
    /// path, so a round made only of those is no verdict — and no verdict never
    /// keeps the gate closed.
    pub(crate) fn no_working_exit(v4: &ProbeFamily, v6: &ProbeFamily) -> bool {
        let working = |leg: &ProbeFamily| leg.ok || matches!(leg.sample, Sample::Fast | Sample::Slow);
        !working(v4)
            && !working(v6)
            && matches!((v4.sample, v6.sample), (Sample::Failed, _) | (_, Sample::Failed))
    }

    async fn evaluate(
        path: PathBuf,
        spec: ProbeSpec,
        jitter: i32,
        round: Option<RoundToken>,
    ) -> (String, u64, bool, bool) {
        // Why this round exists, fixed when the scheduler opened it and carried in
        // its token. A round with no slot (`None`) measured a row that is already
        // gone, so nothing it found can be one flow's answer.
        let origin = round.map_or(RoundOrigin::Normal, |token| token.origin);
        let scope = probe_scope(&spec.families);
        let (v4, v6) = probe_row(&spec, scope).await;
        let (v4_sample, v6_sample) = (v4.sample, v6.sample);
        let now = now_ms();
        let v4_probe = ProbeFamily {
            sample: v4_sample,
            addr: v4.dialed.map(|addr| addr.to_string()),
            method_ms: v4.method_ms,
            tcp_ms: v4.tcp_ms,
            ok: v4.ok,
        };
        let v6_probe = ProbeFamily {
            sample: v6_sample,
            addr: v6.dialed.map(|addr| addr.to_string()),
            method_ms: v6.method_ms,
            tcp_ms: v6.tcp_ms,
            ok: v6.ok,
        };
        // "The probe did not find a working path" is the round-level answer: it is
        // what keeps the trigger's doubled backoff, what stops a triggered retry
        // from being treated as a recovery, and what makes a state move a `Failure`
        // rather than a `Preference` (§10.2).
        let failed = no_working_exit(&v4_probe, &v6_probe);
        // §4 (M4): the round is stored **after** its commit is verified, never
        // before it. A round dropped by an identity check, or one whose hosts
        // record did not land, therefore cannot publish its addresses.
        //
        // §10.2: captured before the write, because the labelling needs the
        // address the live flows were dialling under, its quarantine state, and
        // whether the §11 streak asked for this round — all three of which
        // `update_live` and the streak rearm below erase.
        let ev = retired_evidence(&spec.profile, &spec.domain);
        // §16: the tunnel is measured in the same request as the direct families,
        // and only when they produced the all-failed vote and the row may use the
        // tunnel at all. A direct success means the question is never asked; a
        // round that has no direct verdict yet is no reason to spend the leg's
        // budget on a socket. `tunnel_route` inside the probe then asks the
        // pipeline the same question the relay would, so a row that no longer has
        // a diallable stage-three route costs nothing here.
        let exits = sv_smart::Exits::new(spec.families.clone(), spec.tunnel);
        let verdict = if sv_smart::direct_failure_vote(&exits, v4_sample, v6_sample) {
            match crate::watchdog::ProbeIdentity::live(&spec.domain) {
                Some(identity) => {
                    Some(
                        within_cap(
                            Duration::from_millis(TUNNEL_PROBE_CAP_MS),
                            &format!("{} tunnel leg", spec.domain),
                            tunnel_probe(&identity, None),
                        )
                        .await,
                    )
                }
                None => {
                    // The row is gone (or the engine owns no profile): there is no
                    // configured request left to carry through a tunnel.
                    None
                }
            }
        } else {
            None
        };
        let (updated, dropped) = update_live_status(
            &spec,
            v4_sample,
            v6_sample,
            verdict
                .as_ref()
                .map(TunnelVerdict::sample)
                .unwrap_or(TunnelSample::NotMeasured),
            (v4_probe.clone(), v6_probe.clone()),
            now,
            jitter,
        );
        let mut persisted = false;
        if let Some(updated) = updated.as_ref() {
            // A committed round is fresh evidence: the next two failures are a
            // new streak and may ask for another probe.
            crate::smart::rearm_fail_streak(&spec.domain);
            tracing::info!(
                "smart probe: {} -> {:?} (v4 {v4_sample:?}, v6 {v6_sample:?})",
                spec.domain,
                updated.state
            );
            // The identity this round measured is what the writer checks, not
            // whatever profile happens to be live when the blocking task runs:
            // an activation landing in between must drop the write, not move it
            // into the incoming group's row.
            let path = path.clone();
            let profile = spec.profile.clone();
            let epoch = spec.epoch;
            let committed = updated.clone();
            persisted = tokio::task::spawn_blocking(move || {
                persist_transition(&path, &committed, &profile, epoch)
            })
            .await
            .unwrap_or(false);
        } else {
            tracing::debug!(
                "smart probe: {} v4 {v4_sample:?} v6 {v6_sample:?}",
                spec.domain
            );
        }
        // One sync per round, after the sample and the pin are recorded. The
        // writer no-ops when the bytes already match, so this is cheap and it
        // is what makes address changes reach the hosts file immediately. The
        // value is this call's outcome (§7): a receipt read back through
        // `last_outcome()` could belong to a newer sync that raced this round.
        // The hosts writer can block on its own gate (antivirus, another
        // writer). A round must not hold the probe's in-flight slot forever:
        // after the deadline it records an unconfirmed sync and lets the round
        // finish; the detached task may still apply the file for a later round.
        let hosts = match tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(crate::hosts_sync::sync_now),
        )
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => crate::hosts_file::Outcome {
                applied: false,
                error: Some(format!("hosts sync task failed: {e}")),
                ..Default::default()
            },
            Err(_) => crate::hosts_file::Outcome {
                applied: false,
                error: Some("hosts sync timed out after 3s".to_string()),
                ..Default::default()
            },
        };
        let receipt = if let Some(updated) = updated.as_ref() {
            record_committed_round(
                &spec,
                updated,
                &(v4_probe.clone(), v6_probe.clone()),
                now,
                persisted,
                &hosts,
                verdict
                    .as_ref()
                    .map(TunnelVerdict::sample)
                    .unwrap_or(TunnelSample::NotMeasured),
            )
        } else {
            None
        };
        // §10.2 + §10.3: the verified §7 receipt is the entry ticket for marking
        // and pooling, and it is the only place either happens on this path.
        // Nothing here closes a flow: the mark records that the routing table no
        // longer uses this flow's address, and the pool's own timer decides
        // whether the socket is still owed a close. `None` — no commit, or one
        // the hosts record does not confirm — marks nothing at all.
        if let Some(updated) = updated.as_ref() {
            pool_after_commit(
                receipt.as_ref(),
                &spec.profile,
                &spec.domain,
                origin,
                &ev,
                updated,
                &(v4_probe, v6_probe),
                failed,
                Instant::now(),
            );
        }
        // §14.2 with §15.2: the round's verdict, published into the slot this
        // round owns. Last, because everything the verdict refers to has to be in
        // place first — the row, the file, the hosts record, the superseded marks —
        // and a wake that arrives before them answers a joining flow with a route
        // it could not yet use. A slot a newer round took over refuses the
        // publication, and that is the end of it: this round measured a row nobody
        // is waiting on any more.
        if let Some(token) = round {
            let measured = v4_sample != Sample::NotMeasured || v6_sample != Sample::NotMeasured;
            match round_publication(
                &spec,
                updated.as_ref(),
                receipt.as_ref(),
                verdict.as_ref(),
                measured,
                dropped,
            ) {
                Some((outcome, validated_rev)) => match publish_round_outcome(
                    &spec.profile,
                    &spec.domain,
                    outcome.clone(),
                    validated_rev,
                    token,
                ) {
                    Some(slot) => tracing::debug!(
                        "smart probe: {} round -> {outcome:?} (rev {validated_rev}, {} joined)",
                        spec.domain,
                        slot.join_set.len()
                    ),
                    None => tracing::debug!(
                        "smart probe: {} round superseded by a newer one; verdict dropped",
                        spec.domain
                    ),
                },
                None => tracing::debug!(
                    "smart probe: {} round measured a routing that is no longer live; nothing published",
                    spec.domain
                ),
            }
        }
        (spec.domain, now, failed, dropped)
    }

    /// One real [`evaluate`] round that measures nothing: an empty family set
    /// puts both families out of scope, so the round is deterministic and never
    /// touches the network. Used by the hosts-sync wiring test.
    #[cfg(test)]
    pub(crate) async fn evaluate_sync_round(domain: &str) -> (String, u64, bool, bool) {
        let routing = crate::routing::routing_snapshot();
        let spec = ProbeSpec {
            domain: domain.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(domain, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 900,
            generation: 0,
            profile: routing.profile.clone(),
            epoch: routing.epoch,
            families: Vec::new(),
            tunnel: false,
        };
        evaluate(PathBuf::from("unused-smart.json"), spec, 0, None).await
    }

    // ---- The tunnel leg of a round (design §16) ----

    /// The stage-three route this round would put the flow on, resolved from the
    /// pieces the caller supplies: the pipeline that decides, the node list the
    /// relay would dial from, and the group configs those nodes belong to. The
    /// decision is the relay's own — [`crate::decision::resolve_action`] decides
    /// whether a proxy is diallable at all (the group exists, and at least one of
    /// its nodes is unparked) — and the node is the head of the flow order that
    /// dial would walk. `None` therefore means there is no tunnel to measure: the
    /// row no longer routes to stage three, its group is gone, or nothing in it can
    /// be dialled. §16's whole leg rests on this being the answer the flow would
    /// have got: a probe that picked a group the relay would never give the flow
    /// measures the wrong thing.
    pub(crate) fn tunnel_decision(
        pipeline: &sv_rules::pipeline::Pipeline,
        name: &str,
        nodes: &[sv_model::Node],
        groups: &[crate::groups::Cfg],
    ) -> Option<(u16, sv_model::Node)> {
        if nodes.is_empty() {
            return None;
        }
        let trace = pipeline.eval_decide(&sv_rules::FlowCtx {
            app_name: None,
            app_path: None,
            src: None,
            dst: None,
            proto: sv_rules::Proto::Tcp,
            // The name the row's probe resolves and sends SNI for, which is the
            // name the flow's own ClientHello carried.
            domain: Some(name.to_string()),
        });
        let group = match crate::decision::resolve_action(&trace.decision, nodes, groups) {
            sv_rules::Action::Proxy(group) => group,
            _ => return None,
        };
        let node = crate::select::flow_order_from(group as usize, nodes)
            .into_iter()
            .next()?;
        Some((group, node))
    }

    /// [`tunnel_decision`] against the live routing snapshot, the installed groups
    /// and the live node list — the three the relay reads when it routes a flow.
    fn tunnel_route(identity: &ProbeIdentity) -> Option<(u16, sv_model::Node)> {
        tunnel_decision(
            &crate::routing::routing_snapshot().pipeline,
            &identity.target,
            &crate::live_nodes(),
            &crate::select::installed_groups(),
        )
    }

    /// §16: measure the tunnel this round could switch the row to, **on the
    /// target's own request** — the same HTTP/TLS method the direct families were
    /// measured with, not a bare connect. The verdict is what §15's pass acts on
    /// and what [`sv_smart::classify`] votes from (§3.3); a direct failure with a
    /// tunnel exit commits stage three without waiting for this measurement
    /// (§3.3).
    ///
    /// The legs, each inside the one above it (§25, §3.1): the exempt-address
    /// check off the runtime ([`NODE_ADDR_CHECK_MS`] outer, with a smaller inner
    /// budget, as the relay's node path does), then the node dial and the tunnel
    /// handshake ([`NODE_DIAL_BUDGET_MS`] + [`TUNNEL_SETUP_BUDGET_MS`]), then the
    /// method ([`sv_smart::METHOD_BUDGET_MS`]) — each granted what the cap still
    /// leaves by [`leg_budget`], never its nominal budget on top of what came
    /// before. `forced` names the candidate instead of taking the head of the
    /// flow order — §17's node pass uses it to try the candidates behind the
    /// blamed node, and §17's post-park [`node_order_fixed`] is what validates such
    /// a measurement; the head rule at the end of this function is not.
    ///
    /// Nothing here blames or closes anything: a verdict of `Failed` is evidence
    /// about this node, and only §15/§17 decide what to do with it.
    pub(crate) async fn tunnel_probe(
        identity: &ProbeIdentity,
        forced: Option<&sv_model::Node>,
    ) -> TunnelVerdict {
        // `forced` has to be read before the match consumes it: the answer below
        // has to know whether this measurement was of the route the flow already
        // dials (the head rule applies) or of a candidate the pass chose.
        let candidate = forced;
        let forced = forced.is_some();
        // The row's own target decides whether there is a request shape to
        // measure at all. `Kind::Invalid` (a URL the parser refused, a port of 0)
        // is what makes the direct families answer `Inconclusive` without ever
        // dialling (`family_attempt`); through a node it would dial port 0 and
        // send the mis-typed text as a request, then report `Failed` against a
        // healthy node — and §17's pass would spend candidates, and park nodes,
        // over a row that can never answer. Nothing to measure, so `Unavailable`
        // like the missing route below — and it is decided before any address
        // check, resolution or socket touches a node.
        let spec_target = target_of(&identity.domain, &identity.request, identity.method);
        if let Kind::Invalid(why) = &spec_target.kind {
            tracing::debug!(
                "smart probe: {} has an invalid target ({why}); tunnel leg skipped, no node dialled",
                identity.domain
            );
            return TunnelVerdict::Unavailable;
        }
        let (group, node) = match (tunnel_route(identity), candidate) {
            (Some((group, _)), Some(node)) => (group, node.clone()),
            (Some((group, node)), None) => (group, node),
            (None, _) => {
                tracing::debug!(
                    "smart probe: {} has no diallable stage-three route; tunnel leg skipped",
                    identity.domain
                );
                return TunnelVerdict::Unavailable;
            }
        };
        // Leg 1: resolve the node's address and make sure a host route for it is
        // exempt, off the runtime because the check shells out to `route.exe`.
        // `Err` means no address could be made safe, and the node is then not
        // dialled at all — dialling into our own TUN would "succeed" against our
        // netstack and tell us the tunnel is healthy. That is not evidence about
        // the tunnel, so it is `Unavailable`, and no socket is opened.
        let measured = Instant::now();
        let addr_ms = leg_budget(0, NODE_ADDR_CHECK_MS);
        let node_for_addr = node.clone();
        let checked = tokio::time::timeout(
            Duration::from_millis(addr_ms),
            tokio::task::spawn_blocking(move || {
                // The inner check keeps a 500 ms margin so this leg, not
                // `route.exe`'s own deadline, is what says the check ran out.
                crate::ensure_node_addr(
                    &node_for_addr,
                    Duration::from_millis(addr_ms.saturating_sub(500)),
                )
            }),
        )
        .await;
        let addr = match checked {
            Ok(Ok(Ok(addr))) => addr,
            Ok(Ok(Err(why))) => {
                tracing::warn!(
                    "smart probe: node {} not dialled, its address is not exempt: {why}",
                    node.name
                );
                return TunnelVerdict::Unavailable;
            }
            Ok(Err(_)) => {
                return TunnelVerdict::Inconclusive;
            }
            Err(_) => {
                tracing::warn!("smart probe: node {} exempt check timed out", node.name);
                return TunnelVerdict::Inconclusive;
            }
        };
        // Legs 2 and 3 together: `sv_out::open_tunnel` connects **and** does the
        // tunnel handshake in one call, so the two budgets of §25 (node dial,
        // tunnel TLS/auth) are spent as one deadline here; the phase name cannot
        // separate them at this layer. What the split still buys is the cap
        // arithmetic: each leg is granted only what [`TUNNEL_PROBE_CAP_MS`] still
        // has left once the legs before it have spent time, so the address check, the
        // dial, the handshake and the method leg run in sequence inside that cap —
        // which the caller enforces on the whole measurement ([`within_cap`]).
        let spent = measured.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let dial_ms = leg_budget(spent, NODE_DIAL_BUDGET_MS + TUNNEL_SETUP_BUDGET_MS);
        if dial_ms == 0 {
            // The cap is already gone — the address check ate it. Opening a socket
            // that cannot finish says nothing about the tunnel, so this stays
            // `Inconclusive` rather than a `Failed` the pass would blame the node
            // for. The method leg's zero grant follows the same rule
            // ([`method_leg_verdict`]).
            tracing::debug!(
                "smart probe: the {} ms tunnel cap was spent on the address check for {}; not dialled",
                TUNNEL_PROBE_CAP_MS,
                node.name
            );
            return TunnelVerdict::Inconclusive;
        }
        let endpoint = sv_out::Endpoint {
            server: &node.server,
            // The address the /32 host route was verified for, when there is one
            // to pin; `None` means dial the name and let the node resolve it.
            addr,
            port: node.port,
            sni: &node.sni,
            password: &node.password,
            skip_cert_verify: node.skip_cert_verify,
        };
        // Prefer the name: the node resolves it with its own (clean) DNS, so a
        // poisoned local address cannot make a healthy tunnel answer 000.
        let target = match identity.target.parse::<IpAddr>() {
            Ok(ip) => sv_out::Target::Ip(std::net::SocketAddr::new(ip, identity.port)),
            Err(_) => sv_out::Target::Domain(identity.target.clone(), identity.port),
        };
        let opened = tokio::time::timeout(
            Duration::from_millis(dial_ms),
            sv_out::open_tunnel(&endpoint, &target),
        )
        .await;
        let tunnel = match opened {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                return TunnelVerdict::Failed {
                    phase: "tunnel",
                    reason: e.to_string(),
                };
            }
            Err(_) => {
                return TunnelVerdict::Failed {
                    phase: "tunnel",
                    reason: format!(
                        "the node dial and tunnel handshake passed {} ms",
                        dial_ms
                    ),
                };
            }
        };
        // Leg 3: the configured method, over the tunnel, with the same TLS-or-plain
        // choice and the same head-only rule the direct probe uses (§3.2: a `HEAD`
        // never waits for a body, and a 5xx answer is a failure), and with only the
        // time the cap still leaves it. `spec_target` was parsed at the top of this
        // function — the same value that refused an invalid row before the dial.
        let spent = measured.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let method_budget = leg_budget(spent, method_budget_ms());
        let started = Instant::now();
        // A grant of zero means the legs above spent the whole cap, and the leg
        // does not start at all: a request that could never finish is not evidence
        // about the node. `method_leg_verdict` is what turns that into
        // `Inconclusive`, and it is the only place the rule is stated.
        let method_ok = if method_budget == 0 {
            tracing::debug!(
                "smart probe: the {} ms tunnel cap was spent by the legs before it for {}; the method leg never starts",
                TUNNEL_PROBE_CAP_MS,
                node.name
            );
            false
        } else {
            let method = tunnel_method(tunnel, identity, &spec_target);
            tokio::time::timeout(Duration::from_millis(method_budget), method)
                .await
                .is_ok_and(|result| result.is_ok())
        };
        let method_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        if let Some(verdict) =
            method_leg_verdict(method_budget, method_ok, &identity.domain, &node.name)
        {
            return verdict;
        }
        // The tunnel answered. Before this becomes a switch, §16: record the
        // success, then re-read the order and require this node at the head — a
        // node that is parked, deprioritised by cost, or missing from the refreshed
        // list is not the route the flow would take, so a switch to it would be a
        // switch to nothing. §17's forced candidate is exempt: it was deliberately
        // measured **behind** the blamed head, which is only parked after this
        // answer, so requiring the head here could never validate it. Its check is
        // the pass's post-park [`node_order_fixed`].
        let token = crate::health::endpoint_fp(&node);
        crate::health::note_ok(&node.name, token, method_ms as f64);
        let head = crate::select::flow_order_from(group as usize, &crate::live_nodes())
            .into_iter()
            .next();
        if let Some(head) = head_rule_gate(forced, &node.name, head.as_ref().map(|n| n.name.as_str())) {
            tracing::debug!(
                "smart probe: tunnel answered on {} but the flow order starts at {head}; no switch",
                node.name
            );
            return TunnelVerdict::Inconclusive;
        }
        TunnelVerdict::Validated {
            group: group as u32,
            node: node.name.clone(),
            endpoint_fp: token,
            method_ms,
        }
    }

    /// §16's head rule as one decision the tests can reach without dialling: is the
    /// node that just answered still the one the next flow would dial? `head` is the
    /// name the flow order starts at now, `None` when the node left the order
    /// entirely. `Some(head)` names the node that heads it instead, which is the
    /// reason the answer cannot become a switch.
    ///
    /// `forced` is whether §17's node pass named this candidate, which exempts it:
    /// the pass only tries nodes **behind** the blamed head, and it parks that head
    /// after the answer, so the pre-park order can never have the candidate at its
    /// head. Its authority is §17's post-park [`node_order_fixed`]; holding it to the
    /// head here would reject every measurement the pass can make.
    pub(super) fn head_rule_gate(
        forced: bool,
        measured: &str,
        head: Option<&str>,
    ) -> Option<String> {
        if forced || head == Some(measured) {
            None
        } else {
            Some(head.unwrap_or("<no node left in the order>").to_string())
        }
    }

    /// §25: what one leg of a tunnel measurement may still spend. `spent_ms` is what
    /// this measurement has already used, `nominal_ms` the §25 budget for the leg
    /// being started: the leg gets its nominal budget only while the cap still holds
    /// that much, otherwise the remainder — and a remainder of zero says the cap is
    /// gone and the leg must not start at all.
    ///
    /// This is what makes the cap mean anything: each leg's own deadline is the one
    /// this returns, so the legs run in sequence inside [`TUNNEL_PROBE_CAP_MS`]
    /// instead of each adding its nominal budget on top of the previous. The
    /// exempt-address check used to be a preamble outside the sum, so a measurement
    /// could reach 2.5 + 4 + 5 + 4 = 15.5 s against a 13 s outer deadline; counting it
    /// leaves the dial its full 9 s and gives the method leg the remainder.
    pub(super) fn leg_budget(spent_ms: u64, nominal_ms: u64) -> u64 {
        TUNNEL_PROBE_CAP_MS.saturating_sub(spent_ms).min(nominal_ms)
    }

    /// §16/§25: what the method leg's answer does to the measurement. `grant_ms`
    /// is what [`leg_budget`] left the leg, `answered` whether the configured
    /// request got through inside that grant. `None` lets the measurement stand
    /// and the head rule decides; `Some` ends the tunnel probe with that verdict.
    ///
    /// A grant of zero is its own case: the legs before it spent the whole
    /// [`TUNNEL_PROBE_CAP_MS`], so the leg never started and no request ever went
    /// through the tunnel. That is the same fact the dial leg's zero grant
    /// reports, and it gets the same answer — `Inconclusive`. A `Failed` here
    /// would hand §15 a vote against the tunnel and §17 a node to park for a
    /// measurement that never ran.
    pub(super) fn method_leg_verdict(
        grant_ms: u64,
        answered: bool,
        domain: &str,
        node: &str,
    ) -> Option<TunnelVerdict> {
        if grant_ms == 0 {
            return Some(TunnelVerdict::Inconclusive);
        }
        if answered {
            return None;
        }
        Some(TunnelVerdict::Failed {
            phase: "method",
            reason: format!("{domain} did not answer through {node} inside {grant_ms} ms"),
        })
    }

    /// Leg 3's transport: the same TLS-or-plain decision the direct probe makes
    /// ([`http_roundtrip`]), made on the same [`Target`], so an `https://` row and a
    /// plain `http://` row are measured through the tunnel exactly as they are
    /// through the direct families. The tunnel stream `sv_out::open_tunnel` hands
    /// back is already TLS to the **node**; a TLS target needs a second session
    /// inside it, and writing the request as cleartext is something the target never
    /// parses — the leg would then report a node the flow cannot use.
    pub(super) async fn tunnel_method<S>(
        tunnel: S,
        identity: &ProbeIdentity,
        spec_target: &Target,
    ) -> io::Result<()>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        match identity.method {
            Method::Tls => {
                let _tls = tls_handshake(tunnel, &spec_target.host).await?;
                Ok(())
            }
            Method::Http => {
                let request = match spec_target.kind {
                    Kind::Url => url_request(spec_target),
                    _ => http_request(&identity.domain, &identity.request),
                };
                if spec_target.tls {
                    let mut tls = tls_handshake(tunnel, &spec_target.host).await?;
                    exchange(&mut tls, &request).await
                } else {
                    let mut plain = tunnel;
                    exchange(&mut plain, &request).await
                }
            }
        }
    }

    /// §25: one tunnel measurement under the caller's outer deadline. Both entries
    /// go through here — the scheduled round's tunnel leg (§16) and §17's node pass
    /// — so the cap cannot be applied at one and forgotten at the other. An expired
    /// measurement is `Inconclusive`: the clock ran out, which is not a fact about
    /// the node and must not be recorded as one. `cap` is a parameter rather than
    /// the constant so the expiry mapping is testable without waiting 13 s.
    pub(super) async fn within_cap<F>(cap: Duration, what: &str, probe: F) -> TunnelVerdict
    where
        F: std::future::Future<Output = TunnelVerdict>,
    {
        match tokio::time::timeout(cap, probe).await {
            Ok(verdict) => verdict,
            Err(_) => {
                tracing::warn!(
                    "smart probe: {what} passed its {} ms cap; no verdict",
                    cap.as_millis()
                );
                TunnelVerdict::Inconclusive
            }
        }
    }

    /// §17's stale-order rule, against a node list the caller holds. After the
    /// park and the `note_ok`, the fix has to be **observable**: the blamed node
    /// must be gone from the order entirely (not merely not first) and the
    /// validated node must be the head. "Validated somewhere ahead" is not
    /// enough — the next flow dials the head, so any other order means that flow
    /// re-fails on the same node and this pass bought nothing.
    pub(crate) fn node_order_fixed_from(
        group: usize,
        nodes: &[sv_model::Node],
        validated: &str,
        blamed: &str,
    ) -> bool {
        let order = crate::select::flow_order_from(group, nodes);
        !order.iter().any(|n| n.name == blamed)
            && order.first().map(|n| n.name.as_str()) == Some(validated)
    }

    /// The live-list pair of [`node_order_fixed_from`], re-read **after** the park.
    pub fn node_order_fixed(group: u32, validated: &str, blamed: &str) -> bool {
        node_order_fixed_from(group as usize, &crate::live_nodes(), validated, blamed)
    }

    /// §14.2 with §15.2: what this round answers the flows waiting on it, and the
    /// selection identity that answer is valid for (`0` = none).
    ///
    /// A round may only promise what it committed and had confirmed:
    ///
    /// - a §7 [`CommitReceipt`] is the entry ticket for `Alternative`/`Tunnel`, and
    ///   `validated_rev` is the receipt's rev — the number §15.4 re-checks against
    ///   the live row and against the round stored for the planner;
    /// - a `Tunnel` row publishes `Outcome::Tunnel` on that receipt regardless of
    ///   the §16 verdict: the model commits `State::Tunnel` on a direct failure
    ///   with a tunnel exit without waiting for the tunnel leg. A validated
    ///   verdict names the group and node; otherwise they are the stage-three
    ///   route the relay would take now (the live pipeline and node list), or
    ///   `(0, "")` when there is none;
    /// - no receipt and no move is `NoAlternative`: the round measured and found
    ///   nothing better, which is an answer, and a fact;
    /// - no receipt **with** a move, or a round that measured nothing trustworthy,
    ///   is `Inconclusive`. An unconfirmed commit is not an answer: the state may
    ///   have moved while the hosts record or the file did not, and a flow told to
    ///   drop on that basis dies either way.
    ///
    /// The gate before any of that: the round must still be measuring the routing
    /// that is live. If the profile or epoch moved on — the same check
    /// [`update_live`] used to drop this round's samples — the round has nothing
    /// to say and publishes nothing (`None`, no outcome, no wake). A
    /// `NoAlternative` minted for dropped samples would latch every joiner
    /// terminally onto a routing the engine no longer owns. A genuine no-change
    /// round — same profile, same epoch, `update_live` returned `None` because
    /// nothing moved — keeps publishing as before.
    pub(crate) fn round_publication(
        spec: &ProbeSpec,
        committed: Option<&Domain>,
        receipt: Option<&CommitReceipt>,
        verdict: Option<&TunnelVerdict>,
        measured: bool,
        dropped: bool,
    ) -> Option<(Outcome, u64)> {
        if dropped {
            tracing::info!(
                "smart probe: {} sample was dropped for a moved row; nothing published",
                spec.domain
            );
            return None;
        }
        let live = crate::routing::routing_snapshot();
        if spec.profile != live.profile || spec.epoch != live.epoch {
            tracing::info!(
                "smart probe: {} round measured profile {:?} epoch {}, live routing is {:?} epoch {}; nothing published",
                spec.domain,
                spec.profile,
                spec.epoch,
                live.profile,
                live.epoch
            );
            return None;
        }
        Some(match (committed, receipt) {
            (Some(row), Some(receipt)) => {
                if row.state == sv_smart::State::Tunnel {
                    let (group, node) = match verdict {
                        Some(TunnelVerdict::Validated { group, node, .. }) => (*group, node.clone()),
                        _ => {
                            let name = resolve_name(&spec.domain, &spec.target);
                            tunnel_decision(
                                &live.pipeline,
                                &name,
                                &crate::live_nodes(),
                                &crate::select::installed_groups(),
                            )
                            .map(|(group, node)| (group as u32, node.name))
                            .unwrap_or((0, String::new()))
                        }
                    };
                    (
                        Outcome::Tunnel {
                            group,
                            node,
                            route: crate::smart::route_id_for(row),
                        },
                        receipt.rev(),
                    )
                } else {
                    (
                        Outcome::Alternative {
                            route: crate::smart::route_id_for(row),
                        },
                        receipt.rev(),
                    )
                }
            }
            (Some(_), None) => (Outcome::Inconclusive, 0),
            (None, _) if measured => (Outcome::NoAlternative, 0),
            (None, _) => (Outcome::Inconclusive, 0),
        })
    }

    /// Whether a refreshed pin is a real change. `at_ms` is stamped on every
    /// successful round, so comparing the whole value would rewrite
    /// `smart.json` (and wake the watcher for a second hosts sync) after every
    /// probe even when the address did not move.
    pub(crate) fn pin_changed(
        before: Option<&sv_smart::Pin>,
        after: Option<&sv_smart::Pin>,
    ) -> bool {
        match (before, after) {
            (None, None) => false,
            (Some(before), Some(after)) => {
                before.family != after.family
                    || before.ips != after.ips
                    || before.source != after.source
                    || before.target != after.target
            }
            _ => true,
        }
    }

    /// Applies one completed pair to the *current* routing and publishes the
    /// result (display fields included). Returns the updated domain only when
    /// a state transition committed, which is the sole reason to write the
    /// file.
    ///
    /// The round's identity is checked first: it must name the profile the
    /// engine owns **and** the epoch it was captured against. A reload of the
    /// same profile at the same epoch keeps its samples; an activation, a policy
    /// swap or any other install drops them, so a slow round for group A can
    /// never move group B's row — not even when both list the same domain at the
    /// same generation.
    ///
    /// The update is then a compare-and-swap: a concurrent sample or a user
    /// reload makes the swap fail, and the samples are re-applied to the new
    /// snapshot by name. A generation that moved on means the entry was
    /// reconfigured while the probes were in flight, so the sample is dropped.
    ///
    /// `tunnel` is §3.3's fourth vote: the round's `TunnelVerdict` (§16) narrowed
    /// to a `TunnelSample` at this boundary, travelling with the two family
    /// samples into `Domain::apply`. It no longer gates the switch: a direct
    /// failure with a tunnel exit commits `State::Tunnel` regardless of this
    /// sample, and a round that did not measure the tunnel — no tunnel exit, or
    /// the probe never ran because a direct family answered — hands
    /// `NotMeasured`.
    pub(crate) fn update_live_status(
        spec: &ProbeSpec,
        v4: Sample,
        v6: Sample,
        tunnel: TunnelSample,
        probes: (ProbeFamily, ProbeFamily),
        now_ms: u64,
        jitter: i32,
    ) -> (Option<Domain>, bool) {
        for _ in 0..4 {
            let current = crate::routing::routing_snapshot();
            if spec.profile != current.profile || spec.epoch != current.epoch {
                tracing::info!(
                    "smart probe: {} measured profile {:?} epoch {}, live routing is {:?} epoch {}; sample dropped",
                    spec.domain,
                    spec.profile,
                    spec.epoch,
                    current.profile,
                    current.epoch
                );
                return (None, true);
            }
            let snapshot = Arc::clone(&current.smart);
            let mut touched = false;
            let mut committed = None;
            let applied = crate::routing::update_smart(&snapshot, |next| {
                let Some(entry) = next
                    .domains
                    .iter_mut()
                    .find(|entry| same_name(&entry.domain, &spec.domain))
                else {
                    return;
                };
                if entry.generation != spec.generation {
                    return;
                }
                touched = true;
                // `apply` clears the pin when it commits a transition, and a
                // failed round may have no new address to publish. Keep the
                // last published pin so a transient failure of a no-tunnel
                // row does not unpublish its managed hosts record.
                let published_pin = entry.pin.clone();
                // `apply` refreshes each measured side and skips
                // `NotMeasured`, so an unselected family never erases its
                // last real sample.
                let transitioned = entry.apply(v4, v6, tunnel, now_ms).is_some();
                entry.next_check_ms =
                    now_ms.saturating_add(jittered_interval_ms(entry.retry_interval_s(), jitter));
                // A round with no measurement must not erase a previous
                // record; only a tunnel state actively clears its pin.
                let pin_before = entry.pin.clone();
                let bad = bad_pin_ips(&spec.profile, &spec.domain);
                // Whether *this* round installed the address, as opposed to
                // leaving an older one in place. Only an installed pin gets a
                // fresh stamp (§6). `adopted` marks the case where that stamp
                // was not already the live rev, which is a persisted change on
                // its own.
                let mut installed = false;
                let mut adopted = false;
                let pin_is_bad = |pin: &sv_smart::Pin| {
                    pin.ips
                        .iter()
                        .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
                        .any(|ip| bad.contains(&ip))
                };
                // A quarantined address can never stay published. A previous
                // pin is kept on an ordinary failed round only when it is not
                // quarantined itself.
                let previous = published_pin.clone().filter(|pin| {
                    entry.exit_set().family_enabled(pin.family) && !pin_is_bad(pin)
                });
                if let Some(mut pin) =
                    chosen_pin(entry.state, &entry.exit_set().families, &probes.0, &probes.1, now_ms)
                {
                    // The pin is self-describing: it records the exact name
                    // this round resolved, so a later row (or a restart) can
                    // tell whose address it actually is.
                    pin.target = resolve_name(&spec.domain, &spec.target);
                    if !pin_is_bad(&pin) {
                        entry.pin = Some(pin);
                        installed = true;
                    } else {
                        // §4: a winner the quarantine covers may never become
                        // (or keep) a pin. Treated as no available address.
                        tracing::warn!(
                            "smart probe: {} chose the quarantined {}; leaving no pin",
                            spec.domain,
                            pin.ips.join(",")
                        );
                        entry.pin = None;
                    }
                } else if entry.state == sv_smart::State::Tunnel {
                    entry.pin = None;
                } else {
                    if bad.iter().any(|ip| {
                        published_pin.as_ref().is_some_and(|pin| {
                            pin.ips.iter().any(|p| p == &ip.to_string())
                        })
                    }) {
                        tracing::warn!(
                            "smart probe: {} has quarantined address(es); withdrawing the published pin",
                            spec.domain
                        );
                    }
                    entry.pin = previous;
                }
                let changed = pin_changed(pin_before.as_ref(), entry.pin.as_ref());
                if transitioned {
                    // The committed state is a new engine-owned generation;
                    // an in-flight probe started against the old one is stale.
                    entry.generation = entry.generation.saturating_add(1);
                }
                if transitioned || changed {
                    // §6: a real move — a state transition, or a family/address
                    // change. An `at_ms`-only re-stamp reaches neither branch, so
                    // a poll that re-measures the same address does not churn the
                    // identity. The bump is taken from *this* entry, which the CAS
                    // re-read on every attempt: a retry against a fresher snapshot
                    // must never publish a duplicated or regressed rev.
                    entry.selection_rev = entry.selection_rev.saturating_add(1);
                }
                // §6: the stamp comes from the same value, in the same closure, so
                // a pin this round installed always satisfies
                // `rev_stamp == selection_rev` — the address moved or was only
                // re-measured. A pin left in place keeps its old stamp and is
                // therefore refused as a stale decision (§8 step 3).
                if installed {
                    if let Some(pin) = entry.pin.as_mut() {
                        // The comparison is against the stamp the **row** carried
                        // into this round, not the freshly built pin (which always
                        // starts unstamped): a re-measurement of a pin that already
                        // matches the rev stays a no-op. A stamp that does not
                        // match is a decision the store still describes as legacy
                        // (a row upgraded from before the rev, or one that moved
                        // while this address stayed). Adopting it is a change worth
                        // writing even though the address did not move: otherwise
                        // the file keeps `rev_stamp 0` forever and §8 step 3
                        // refuses the row's own live choice after every restart.
                        adopted = pin_before.as_ref().map(|pin| pin.rev_stamp)
                            != Some(entry.selection_rev);
                        pin.rev_stamp = entry.selection_rev;
                    }
                }
                if transitioned || changed || adopted {
                    // Persist whenever the state, the address or the adopted
                    // stamp moved: startup rebuilds the hosts block from the
                    // file, so an in-memory-only pin would leave the next start
                    // empty. The committed clone is the token the receipt and
                    // the hosts guard are checked against.
                    committed = Some(entry.clone());
                }
            });
            if applied {
                if touched {
                    return (committed, false);
                }
                tracing::info!(
                    "smart probe: {} changed while probing; sample dropped",
                    spec.domain
                );
                return (None, true);
            }
        }
        tracing::debug!(
            "smart probe: {} sample not installed (snapshot kept changing)",
            spec.domain
        );
        (None, true)
    }

    /// Option-shaped wrapper for callers that only need the committed row.
    /// Production uses [`update_live_status`] so a CAS-exhausted drop is not
    /// mistaken for a stable no-change round.
    pub(crate) fn update_live(
        spec: &ProbeSpec,
        v4: Sample,
        v6: Sample,
        tunnel: TunnelSample,
        probes: (ProbeFamily, ProbeFamily),
        now_ms: u64,
        jitter: i32,
    ) -> Option<Domain> {
        update_live_status(spec, v4, v6, tunnel, probes, now_ms, jitter).0
    }

    /// What a commit has to prove before anything downstream may act on it
    /// (design §7): a close, a reset wave, a superseded marking and a pool
    /// insert all require a receipt. `rev` is the published selection identity
    /// (§6) — the number a later decision is compared against.
    ///
    /// `hosts` is the [`Outcome`] of the sync **this** commit ran, never
    /// `last_outcome()`: a newer sync would report a record this round did not
    /// write.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum CommitReceipt {
        Direct {
            rev: u64,
            family: sv_smart::Family,
            addr: String,
            hosts: crate::hosts_file::Outcome,
        },
        Tunnel {
            rev: u64,
            hosts: crate::hosts_file::Outcome,
        },
    }

    impl CommitReceipt {
        /// The selection identity this commit published.
        pub(crate) fn rev(&self) -> u64 {
            match self {
                CommitReceipt::Direct { rev, .. } | CommitReceipt::Tunnel { rev, .. } => *rev,
            }
        }
    }

    /// Checks the five §7 conditions against the row `update_smart` installed.
    /// Condition 1 is what `updated` proves by existing: it is the clone the CAS
    /// wrote, after the epoch/generation checks, with the state, the pin and the
    /// bumped `selection_rev` it committed. Condition 2 is `persisted`; 3 and 5
    /// are the sync outcome (a failed resolver-cache flush surfaces as its
    /// `error`); 4 is the record itself.
    ///
    /// Returning `None` is not a rollback: the state and the pin stay installed
    /// so a later poll or a hosts retry can finish the commit. What is refused is
    /// the *consequence* — no close, no reset, no marking, and no round stored
    /// for the planner to read.
    pub(crate) fn commit_receipt(
        domain: &str,
        updated: &Domain,
        persisted: bool,
        hosts: &crate::hosts_file::Outcome,
    ) -> Option<CommitReceipt> {
        // 3 + 5: an unapplied write, or one whose flush failed, is not a commit.
        if !hosts.applied || hosts.error.is_some() {
            return None;
        }
        // 2: the row has to be on disk, or a restart loses the decision.
        if !persisted {
            return None;
        }
        let rev = updated.selection_rev;
        if updated.state == sv_smart::State::Tunnel {
            // 1: a tunnel commit installs the state and withdraws the pin.
            if updated.pin.is_some() {
                return None;
            }
            // 4, the difference: verified by **absence**. A record that survived
            // keeps the client resolving the dead direct address, so the
            // validated tunnel would never be reached.
            if hosts
                .written_pins
                .iter()
                .any(|pin| same_name(&pin.domain, domain))
            {
                return None;
            }
            return Some(CommitReceipt::Tunnel {
                rev,
                hosts: hosts.clone(),
            });
        }
        // 1: a direct commit installed state **and** pin.
        let addr = updated.pin.as_ref()?.ips.first()?.clone();
        let family = updated.pin.as_ref()?.family;
        // 4: the record for this row must name exactly this address.
        if !hosts
            .written_pins
            .iter()
            .any(|pin| same_name(&pin.domain, domain) && pin.ip == addr)
        {
            return None;
        }
        Some(CommitReceipt::Direct {
            rev,
            family,
            addr,
            hosts: hosts.clone(),
        })
    }

    /// The address the commit installed, mirrored from the pin it wrote (§4).
    /// `selected` and the published pin are the same decision, which is what
    /// makes "pin == hosts" true by construction instead of by two rankings
    /// happening to agree. The timings ride along only when they describe that
    /// exact address: a pin left in place never borrows this round's numbers.
    fn selected_exit(
        updated: &Domain,
        probes: &(ProbeFamily, ProbeFamily),
    ) -> Option<Selected> {
        let pin = updated.pin.as_ref()?;
        let addr = pin.ips.first()?;
        let side = match pin.family {
            sv_smart::Family::V4 => &probes.0,
            sv_smart::Family::V6 => &probes.1,
        };
        let measured = side.addr.as_deref() == Some(addr.as_str());
        Some(Selected {
            family: pin.family,
            addr: addr.clone(),
            method_ms: measured.then_some(side.method_ms).flatten(),
            tcp_ms: measured.then_some(side.tcp_ms).flatten(),
        })
    }

    /// The §4 ordering, in one place: verify the receipt, and only then publish
    /// the round to `LAST_PROBES`. A round that was dropped by an identity check,
    /// that changed nothing, or whose receipt failed records **nothing** — the
    /// previously stored round, the one the live row still agrees with, stays
    /// available, and hosts cannot pick up an address that never committed.
    ///
    /// `tunnel` is this round's §16 verdict narrowed to a `TunnelSample`: what the
    /// planner and §15.4 get to read about the tunnel, recorded with the round that
    /// measured it rather than with a later one.
    pub(crate) fn record_committed_round(
        spec: &ProbeSpec,
        updated: &Domain,
        probes: &(ProbeFamily, ProbeFamily),
        at_ms: u64,
        persisted: bool,
        hosts: &crate::hosts_file::Outcome,
        tunnel: TunnelSample,
    ) -> Option<CommitReceipt> {
        let Some(receipt) = commit_receipt(&spec.domain, updated, persisted, hosts) else {
            tracing::warn!(
                "smart probe: {} commit is not confirmed by the hosts record; the previous round stays",
                spec.domain
            );
            return None;
        };
        record_last_probe(
            &spec.domain,
            LastProbe {
                at_ms,
                target: resolve_name(&spec.domain, &spec.target),
                v4: probes.0.clone(),
                v6: probes.1.clone(),
                selected: selected_exit(updated, probes),
                selection_rev: receipt.rev(),
                tunnel,
            },
        );
        Some(receipt)
    }

    /// What the row looked like **before** this round's commit rewrote it, plus
    /// the two facts that only exist before the write: whether the address the
    /// live flows were dialling had been quarantined, and whether the §11 failure
    /// streak asked for this round. §10.2's labelling has to read them here,
    /// because `update_live` replaces the pin and `evaluate`'s tail rearms the
    /// streak.
    ///
    /// Reads the published routing snapshot, so the caller must hold no routing
    /// lock.
    pub(crate) struct RetiredEvidence {
        pub prev_addr: Option<String>,
        pub prev_state: Option<sv_smart::State>,
        pub quarantined: bool,
        pub streak_fired: bool,
    }

    fn retired_evidence(profile: &str, domain: &str) -> RetiredEvidence {
        let routing = crate::routing::routing_snapshot();
        let row = routing.smart.domains.iter().find(|e| e.domain.as_str() == domain);
        let prev_addr = row
            .and_then(|r| r.pin.as_ref())
            .and_then(|p| p.ips.first())
            .cloned();
        RetiredEvidence {
            quarantined: prev_addr.as_ref().map_or(false, |addr| {
                bad_pin_ips(profile, domain).iter().any(|ip| &ip.to_string() == addr)
            }),
            prev_addr,
            prev_state: row.map(|r| r.state),
            // §11's streak prompt is failure evidence about the route that was
            // live when the streak armed. §15's own blamed-flow prompt is not
            // wired yet (Task 13), so that prompt is not counted here.
            streak_fired: crate::smart::fail_streak(domain).is_some_and(|s| !s.armed),
        }
    }

    /// §10.2's label for a commit: `Failure` when the route the flows were
    /// dialling under had been discredited, `Preference` when a poll simply
    /// ranked another address faster.
    ///
    /// The label gates nothing: the reaper's decision never reads it (§10.3). It
    /// names the log line and orders eviction, so a flow whose address was
    /// discredited is the first to go when a scan runs out of cap.
    pub(crate) fn supersede_reason(
        ev: &RetiredEvidence,
        probes: &(ProbeFamily, ProbeFamily),
        moved_to: sv_smart::State,
        failed: bool,
    ) -> crate::watchdog::SupersedeReason {
        use crate::watchdog::SupersedeReason;
        // How this round measured the address the flows were dialling, if it
        // measured it at all.
        let measured = [&probes.0, &probes.1]
            .into_iter()
            .find(|leg| leg.addr.as_deref().is_some_and(|a| ev.prev_addr.as_deref() == Some(a)))
            .map(|leg| leg.sample);
        let dead_address = measured.is_some_and(|s| matches!(s, Sample::Failed | Sample::Absent));
        // The row's state moved, and the round's own verdict for the old route
        // was `Failed`: a route that was replaced after failing, not re-ranked.
        let state_move_failed = ev.prev_state.is_some_and(|prev| prev != moved_to) && failed;
        if ev.quarantined || dead_address || state_move_failed || ev.streak_fired {
            SupersedeReason::Failure
        } else {
            SupersedeReason::Preference
        }
    }

    /// Whether the selection this round just wrote is still the live one: the
    /// receipt's rev, the live row's `selection_rev` and the route the live row
    /// publishes, all three — the same check [`round_commit`] runs for a pass that
    /// waited on the round, run here at the commit point itself.
    ///
    /// The normal path passes it by construction: `update_live_status`'s CAS wrote
    /// the row this receipt describes. Only a newer round, or a reload, moving the
    /// row between that CAS and here can break it — and then this commit's facts
    /// are retired, and deciding anything about live flows from them would hand one
    /// flow to two commits at once.
    pub(crate) fn commit_is_live(
        profile: &str,
        domain: &str,
        rev: u64,
        published: crate::smart::RouteId,
    ) -> bool {
        let routing = crate::routing::routing_snapshot();
        if routing.profile != profile {
            return false;
        }
        routing.smart.domains.iter().any(|entry| {
            same_name(&entry.domain, domain)
                && entry.selection_rev == rev
                && crate::smart::route_id_for(entry) == published
        })
    }

    /// The §7 receipt is what admits any decision at all: a verified commit marks
    /// this domain's superseded direct flows and puts them in the pool, closing
    /// nothing (§10.2, owner rule 1). `None` — a round that committed nothing, or
    /// a commit the hosts record does not confirm — marks nothing, and those
    /// flows stay open to the application's own timeout, which is the
    /// explicitly-not-built state of design test 41.
    ///
    /// `origin` says **which** decision a verified commit makes. Only a
    /// [`RoundOrigin::Retrans`] round was asked for because a live flow retransmitted
    /// on the old route, so only its commit opens the 20 s post-switch re-read (spec
    /// §3.2 steps 4-5): the flows the move left behind are armed and taken out of the
    /// pool, and their own copy loop decides the close. A [`RoundOrigin::Normal`]
    /// commit — timed, passive or user-prompted — keeps §10.3's silence pool and opens
    /// no window, because no flow is waiting on a verdict about a route nobody
    /// complained about.
    ///
    /// Both decisions require the commit to still be the live selection
    /// ([`commit_is_live`]); a stale one makes neither.
    ///
    /// It performs no `ResetGate` operation at any entry count (§10.3 step 0).
    /// Returns the number of flows this commit pooled, or armed.
    pub(crate) fn pool_after_commit(
        receipt: Option<&CommitReceipt>,
        profile: &str,
        domain: &str,
        origin: RoundOrigin,
        ev: &RetiredEvidence,
        updated: &Domain,
        probes: &(ProbeFamily, ProbeFamily),
        failed: bool,
        now: Instant,
    ) -> usize {
        let Some(receipt) = receipt else { return 0 };
        let published = crate::smart::route_id_for(updated);
        if !commit_is_live(profile, domain, receipt.rev(), published) {
            tracing::debug!(
                "smart probe: {} rev {} is not the live selection any more; no flow marked or armed (origin {origin:?})",
                domain,
                receipt.rev(),
            );
            return 0;
        }
        if origin == RoundOrigin::Retrans {
            // §3.2 step 4: the flows this move retired go under the window, not
            // under the pool. `arm_after_switch` clears the mark an earlier commit
            // stamped, removes any pool entry that held them, and hands each one the
            // retransmit count its detection tick recorded.
            return crate::watchdog::arm_after_switch(profile, domain, receipt.rev(), published, now);
        }
        let reason = supersede_reason(ev, probes, updated.state, failed);
        let n = crate::watchdog::pool_superseded(profile, domain, receipt.rev(), published, reason, now);
        if n > 0 {
            tracing::info!(
                "smart probe: superseded {n} direct flow(s) on {domain} reason={} rev={} origin={origin:?}",
                reason.label(),
                receipt.rev(),
            );
        }
        n
    }

    /// One manual test: the same dual-stack probe the scheduler runs, with no
    /// `update_live` and no persistence. Preconditions are checked inside
    /// [`probe_family`], so an unpinned engine reports `inconclusive` with a
    /// reason instead of dialling through our own netstack.
    pub(super) async fn probe_test(
        domain: &str,
        method: Method,
        request: &str,
        auto_http: bool,
        resolvers: &[String],
        families: &[sv_smart::Family],
    ) -> TestReport {
        let started = Instant::now();
        let routing = crate::routing::routing_snapshot();
        let spec = ProbeSpec {
            domain: domain.to_string(),
            method,
            request: request.to_string(),
            auto_http,
            target: target_of(domain, request, method),
            resolvers: resolvers.to_vec(),
            slow_ms: configured_slow_ms(domain),
            generation: 0,
            profile: routing.profile.clone(),
            epoch: routing.epoch,
            families: families.to_vec(),
            tunnel: false,
        };
        let scope = probe_scope(families);
        let (v4, v6) = probe_row(&spec, scope).await;
        TestReport {
            ok: true,
            domain: domain.to_string(),
            host: resolve_name(domain, &spec.target),
            port: spec.target.port,
            tls: spec.target.tls,
            kind: kind_label(&spec.target.kind),
            v4: frame_family(Family::V4, v4),
            v6: frame_family(Family::V6, v6),
            elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        }
    }

    /// One diagnostic attempt at a URL: the scheduler's own
    /// `resolve` → `rank` → pinned dial → TLS path, then the first body read.
    /// The deadline starts before DNS and covers every phase; the phase atomic
    /// records where the attempt had reached, so a deadline firing mid-flight
    /// still names the stalled stage. Nothing is recorded on the way out: no
    /// pin, no sample, no `LAST_PROBES`, no hosts sync.
    pub(super) async fn packet_test(url: &str, timeout_ms: u64) -> PacketReport {
        let started = Instant::now();
        let timeout = Duration::from_millis(timeout_ms.max(1));
        let target = target_of("", url, Method::Http);
        let host = resolve_name("", &target);
        let base = PacketReport {
            ok: false,
            host: host.clone(),
            port: target.port,
            tls: target.tls,
            elapsed_ms: 0,
            bytes_read: 0,
            status: None,
            stalled: false,
            phase: None,
            reason: None,
        };
        let finish = |mut report: PacketReport| {
            report.elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
            report
        };
        match &target.kind {
            Kind::Invalid(why) => {
                return finish(PacketReport {
                    reason: Some(format!("URL 无效：{why}")),
                    ..base
                })
            }
            // The diagnostic only speaks URLs: a GET/HEAD template or an
            // empty URL would dial a target the caller never named.
            Kind::Template => {
                return finish(PacketReport {
                    reason: Some("url 必须是 http(s) URL".to_string()),
                    ..base
                })
            }
            Kind::Url if target.host.is_empty() => {
                return finish(PacketReport {
                    reason: Some("URL 缺少主机名".to_string()),
                    ..base
                })
            }
            Kind::Url => {}
        }
        let if_index = crate::egress_if();
        let takeover = crate::takeover_up();
        if precondition_sample(takeover, if_index).is_some() {
            return finish(PacketReport {
                reason: precondition_reason(takeover, if_index).map(str::to_string),
                ..base
            });
        }
        // 0 resolve, 1 dial (ranking dials and the pinned dial), 2 tls,
        // 3 head, 4 body. Set before each stage; read after the future is
        // dropped, which is exactly the timeout case.
        let phase = AtomicU8::new(0);
        let attempt = async {
            let resolvers = crate::routing::routing_snapshot().smart.resolvers.clone();
            // The scheduler's resolve step, both families merged into one
            // ranking — the same candidate path `probe_family` walks.
            let (v4, v6) = tokio::join!(
                crate::resolve::resolve(&host, Family::V4, &resolvers, if_index),
                crate::resolve::resolve(&host, Family::V6, &resolvers, if_index)
            );
            let mut addrs = Vec::new();
            let mut resolve_errors = Vec::new();
            for answer in [v4, v6] {
                match answer {
                    Ok(resolved) => addrs.extend(resolved.addrs),
                    Err(err) => resolve_errors.push(err.to_string()),
                }
            }
            if addrs.is_empty() {
                let reason = if resolve_errors.is_empty() {
                    "没有候选地址".to_string()
                } else {
                    resolve_errors.join("；")
                };
                return Err(io::Error::other(reason));
            }
            phase.store(1, Ordering::Relaxed);
            let ranked = crate::resolve::rank(target.port, addrs, if_index).await;
            let Some(best) = ranked.into_iter().find(|candidate| candidate.ok) else {
                return Err(io::Error::other("所有候选地址都无法建连"));
            };
            let addr = SocketAddr::new(best.addr, target.port);
            let tcp = connect_pinned(if_index, addr, timeout).await?;
            let _ = tcp.set_nodelay(true);
            let request = url_request(&target);
            let head_only = request.starts_with(b"HEAD ");
            let outcome = if target.tls {
                phase.store(2, Ordering::Relaxed);
                let mut tls = tls_handshake(tcp, &target.host).await?;
                phase.store(3, Ordering::Relaxed);
                let (buf, head_end) = read_response_head(&mut tls, &request).await?;
                phase.store(4, Ordering::Relaxed);
                first_body_read(&mut tls, &buf, head_end, head_only).await?
            } else {
                let mut plain = tcp;
                phase.store(3, Ordering::Relaxed);
                let (buf, head_end) = read_response_head(&mut plain, &request).await?;
                phase.store(4, Ordering::Relaxed);
                first_body_read(&mut plain, &buf, head_end, head_only).await?
            };
            Ok(outcome)
        };
        let phase_name = |p: u8| -> &'static str {
            match p {
                0 => "resolve",
                1 => "dial",
                2 => "tls",
                3 => "head",
                _ => "body",
            }
        };
        match tokio::time::timeout(timeout, attempt).await {
            Err(_elapsed) => {
                let phase = phase_name(phase.load(Ordering::Relaxed));
                finish(PacketReport {
                    stalled: true,
                    phase: Some(phase),
                    reason: Some(format!("超时：{phase} 阶段没有收到任何响应体数据包")),
                    ..base
                })
            }
            Ok(Err(err)) => finish(PacketReport {
                phase: Some(phase_name(phase.load(Ordering::Relaxed))),
                reason: Some(err.to_string()),
                ..base
            }),
            Ok(Ok(body)) => finish(PacketReport {
                ok: body.ok,
                bytes_read: body.bytes_read,
                status: body.status,
                phase: if body.ok { None } else { Some("body") },
                reason: body.reason,
                ..base
            }),
        }
    }

    /// The fast/slow threshold of the live entry when the tested name is
    /// configured, otherwise the model default. Read-only: `smart_snapshot`
    /// hands out an `Arc` and nothing here applies a sample.
    fn configured_slow_ms(domain: &str) -> u32 {
        crate::smart::slow_ms_for(domain) as u32
    }

    fn frame_family(family: Family, outcome: FamilyOutcome) -> FamilyTest {
        let method_ms = outcome
            .attempts
            .iter()
            .find(|attempt| attempt.chosen)
            .and_then(|attempt| attempt.method_ms)
            .or(outcome.method_ms);
        super::family_test(
            family,
            outcome.sample,
            outcome.dialed,
            outcome.ok,
            outcome.tcp_ms,
            outcome.candidates,
            outcome.attempts,
            method_ms,
            outcome.reason,
        )
    }

    /// One family attempt plus the facts the strike rule needs. A resolve
    /// error and an untrustworthy race are neither a failed dial nor a
    /// success, so they leave the counter untouched.
    struct FamilyAttempt {
        outcome: FamilyOutcome,
        /// The round failed hard enough to count against the resolved cache:
        /// nothing answered, or the method probe then failed.
        dial_failed: bool,
        /// The chosen address answered and the method succeeded; this clears
        /// the pair's strikes.
        dial_ok: bool,
    }

    /// Runs one attempt and, on the second consecutive dial failure, drops the
    /// `(domain, family)` cache entry and immediately runs the attempt once
    /// more in this same round. That failure already reset the pair's counter,
    /// so the retry cannot trigger another re-resolve.
    async fn attempt_with_two_strikes<A, Fut, I>(
        domain: &str,
        family: Family,
        port: u16,
        mut attempt: A,
        invalidate: I,
    ) -> FamilyOutcome
    where
        A: FnMut() -> Fut,
        Fut: std::future::Future<Output = FamilyAttempt>,
        I: FnOnce(),
    {
        let first = attempt().await;
        if first.dial_ok {
            note_dial(domain, family, port, true);
            return first.outcome;
        }
        if !first.dial_failed || !note_dial(domain, family, port, false) {
            return first.outcome;
        }
        invalidate();
        attempt().await.outcome
    }

    /// One round's row-level measurement: every selected family's addresses are
    /// resolved before any probe runs, and the quarantine decision is made once
    /// for the whole row.
    ///
    /// * Any selected family has a healthy address: dial only healthy addresses;
    ///   quarantined ones are never re-tested this round.
    /// * Every resolved address is quarantined and the row allows the tunnel:
    ///   both families report `Failed` without dialling, which is the direct
    ///   failure vote that runs the tunnel leg.
    /// * Every resolved address is quarantined and the row has no tunnel: dial
    ///   only the globally earliest quarantined address (min `at_ms`, FIFO); the
    ///   other family reports `Failed`.
    async fn probe_row(spec: &ProbeSpec, scope: Scope) -> (FamilyOutcome, FamilyOutcome) {
        let if_index = crate::egress_if();
        let takeover = crate::takeover_up();
        if let Some(sample) = precondition_sample(takeover, if_index) {
            let reason = precondition_reason(takeover, if_index).map(str::to_string);
            let outcome = || FamilyOutcome {
                sample,
                dialed: None,
                ok: false,
                tcp_ms: None,
                method_ms: None,
                candidates: Vec::new(),
                attempts: Vec::new(),
                reason: reason.clone(),
            };
            return (
                if scope.v4 { outcome() } else { FamilyOutcome::not_measured() },
                if scope.v6 { outcome() } else { FamilyOutcome::not_measured() },
            );
        }
        let name = resolve_name(&spec.domain, &spec.target);
        let v4_res = async {
            if scope.v4 {
                Some(resolve_family(spec, Family::V4, &name, if_index).await)
            } else {
                None
            }
        };
        let v6_res = async {
            if scope.v6 {
                Some(resolve_family(spec, Family::V6, &name, if_index).await)
            } else {
                None
            }
        };
        let (v4_res, v6_res) = tokio::join!(v4_res, v6_res);
        let bad = bad_pin_entries(&spec.profile, &spec.domain);
        let (v4_plan, v6_plan) = plan_row(v4_res.as_ref(), v6_res.as_ref(), &bad, spec.tunnel);
        let v4_fut = async {
            match (v4_res, v4_plan) {
                (Some(res), Some(plan)) => probe_family_planned(spec, res, plan, if_index).await,
                _ => FamilyOutcome::not_measured(),
            }
        };
        let v6_fut = async {
            match (v6_res, v6_plan) {
                (Some(res), Some(plan)) => probe_family_planned(spec, res, plan, if_index).await,
                _ => FamilyOutcome::not_measured(),
            }
        };
        tokio::join!(v4_fut, v6_fut)
    }

    /// One family's resolved answer, before the row-level quarantine decision.
    struct ResolvedFamily {
        name: String,
        family: Family,
        addrs: Vec<crate::resolve::ResolvedAddr>,
        /// The static outcome when no candidate could be resolved (resolve
        /// error, empty answer, malformed target).
        empty: Option<(Sample, String)>,
    }

    #[derive(Clone)]
    enum FamilyPlan {
        /// Dial these indices into the resolved address list. `fifo` carries
        /// the quarantine stamp of the single quarantined candidate a FIFO
        /// re-test is allowed to dial; `None` is a healthy round.
        Dial { indices: Vec<usize>, fifo: Option<u64> },
        /// Do not dial; report this outcome.
        Static { sample: Sample, reason: String },
    }

    fn static_family_outcome(sample: Sample, reason: Option<String>) -> FamilyOutcome {
        FamilyOutcome {
            sample,
            dialed: None,
            ok: false,
            tcp_ms: None,
            method_ms: None,
            candidates: Vec::new(),
            attempts: Vec::new(),
            reason,
        }
    }

    fn plan_from_empty(family: &ResolvedFamily) -> FamilyPlan {
        let (sample, reason) = family
            .empty
            .clone()
            .unwrap_or((Sample::Inconclusive, "没有候选地址".to_string()));
        FamilyPlan::Static { sample, reason }
    }

    fn healthy_indices(
        resolved: &[crate::resolve::ResolvedAddr],
        bad: &[(IpAddr, u64)],
    ) -> Vec<usize> {
        resolved
            .iter()
            .enumerate()
            .filter(|(_, candidate)| !bad.iter().any(|(ip, _)| *ip == candidate.addr))
            .map(|(idx, _)| idx)
            .collect()
    }

    fn plan_row(
        v4: Option<&ResolvedFamily>,
        v6: Option<&ResolvedFamily>,
        bad: &[(IpAddr, u64)],
        tunnel: bool,
    ) -> (Option<FamilyPlan>, Option<FamilyPlan>) {
        let any_resolved = [v4, v6]
            .iter()
            .flatten()
            .any(|family| !family.addrs.is_empty());
        if !any_resolved {
            return (v4.map(plan_from_empty), v6.map(plan_from_empty));
        }
        let any_healthy = [v4, v6]
            .iter()
            .flatten()
            .any(|family| !healthy_indices(&family.addrs, bad).is_empty());
        if !any_healthy {
            if tunnel {
                let reason = "所有解析地址均在隔离期，不拨号（走隧道）".to_string();
                let static_plan = |_: &ResolvedFamily| FamilyPlan::Static {
                    sample: Sample::Failed,
                    reason: reason.clone(),
                };
                return (v4.map(static_plan), v6.map(static_plan));
            }
            // FIFO across the whole row: the earliest quarantined address
            // (min `at_ms`, then family/order) is the only candidate dialled.
            let mut best: Option<(u64, u8, usize, Family)> = None;
            for (family, side, order) in [(Family::V4, v4, 0u8), (Family::V6, v6, 1u8)] {
                let Some(family_res) = side else { continue };
                for (idx, candidate) in family_res.addrs.iter().enumerate() {
                    let Some((_, at)) = bad.iter().find(|(ip, _)| *ip == candidate.addr) else {
                        continue;
                    };
                    let better = match best {
                        None => true,
                        Some((best_at, best_order, best_idx, _)) => {
                            (*at, order, idx) < (best_at, best_order, best_idx)
                        }
                    };
                    if better {
                        best = Some((*at, order, idx, family));
                    }
                }
            }
            let Some((chosen_at, _, chosen_idx, chosen_family)) = best else {
                let reason = "所有解析地址均在隔离期".to_string();
                let static_plan = |_: &ResolvedFamily| FamilyPlan::Static {
                    sample: Sample::Failed,
                    reason: reason.clone(),
                };
                return (v4.map(static_plan), v6.map(static_plan));
            };
            let plan_for = |family: Family| -> FamilyPlan {
                if family == chosen_family {
                    FamilyPlan::Dial {
                        indices: vec![chosen_idx],
                        fifo: Some(chosen_at),
                    }
                } else {
                    FamilyPlan::Static {
                        sample: Sample::Failed,
                        reason: "另一地址族正在按 FIFO 重测最早隔离地址".to_string(),
                    }
                }
            };
            return (
                v4.as_ref().map(|_| plan_for(Family::V4)),
                v6.as_ref().map(|_| plan_for(Family::V6)),
            );
        }
        let plan_for = |family: &ResolvedFamily| -> FamilyPlan {
            if family.addrs.is_empty() {
                return plan_from_empty(family);
            }
            let healthy = healthy_indices(&family.addrs, bad);
            if healthy.is_empty() {
                FamilyPlan::Static {
                    sample: Sample::Failed,
                    reason: "所有解析地址均在隔离期".to_string(),
                }
            } else {
                FamilyPlan::Dial {
                    indices: healthy,
                    fifo: None,
                }
            }
        };
        (v4.map(plan_for), v6.map(plan_for))
    }

    fn plan_family_single(
        family: &ResolvedFamily,
        bad: &[(IpAddr, u64)],
        tunnel: bool,
        allow_fifo: bool,
    ) -> FamilyPlan {
        if family.addrs.is_empty() {
            return plan_from_empty(family);
        }
        let healthy = healthy_indices(&family.addrs, bad);
        if !healthy.is_empty() {
            return FamilyPlan::Dial {
                indices: healthy,
                fifo: None,
            };
        }
        if tunnel {
            return FamilyPlan::Static {
                sample: Sample::Failed,
                reason: "所有解析地址均在隔离期，不拨号（走隧道）".to_string(),
            };
        }
        if !allow_fifo {
            return FamilyPlan::Static {
                sample: Sample::Failed,
                reason: "所有解析地址均在隔离期".to_string(),
            };
        }
        match select_fifo_candidate_stamp(&family.addrs, bad) {
            Some((idx, at_ms)) => FamilyPlan::Dial {
                indices: vec![idx],
                fifo: Some(at_ms),
            },
            None => FamilyPlan::Static {
                sample: Sample::Failed,
                reason: "所有解析地址均在隔离期".to_string(),
            },
        }
    }

    async fn resolve_family(
        spec: &ProbeSpec,
        family: Family,
        name: &str,
        if_index: u32,
    ) -> ResolvedFamily {
        if let Kind::Invalid(why) = &spec.target.kind {
            return ResolvedFamily {
                name: name.to_string(),
                family,
                addrs: Vec::new(),
                empty: Some((Sample::Inconclusive, format!("URL 无效：{why}"))),
            };
        }
        let literal = literal_resolved(name, family);
        let empty_outcome = empty_report_outcome(literal.as_ref());
        let resolved = match literal {
            Some(resolved) => resolved,
            None => match crate::resolve::resolve(name, family, &spec.resolvers, if_index).await {
                Ok(resolved) => resolved,
                Err(err) => {
                    let sample = resolve_family_error_sample(&err, spec.tunnel);
                    tracing::debug!(
                        "smart probe: {} {} resolve failed: {err} -> {sample:?}",
                        name,
                        family.as_str()
                    );
                    return ResolvedFamily {
                        name: name.to_string(),
                        family,
                        addrs: Vec::new(),
                        empty: Some((sample, err.to_string())),
                    };
                }
            },
        };
        if resolved.addrs.is_empty() {
            let (sample, reason) = empty_outcome;
            return ResolvedFamily {
                name: name.to_string(),
                family,
                addrs: Vec::new(),
                empty: Some((sample, reason.to_string())),
            };
        }
        ResolvedFamily {
            name: name.to_string(),
            family,
            addrs: resolved.addrs,
            empty: None,
        }
    }

    async fn probe_family_planned(
        spec: &ProbeSpec,
        resolved: ResolvedFamily,
        plan: FamilyPlan,
        if_index: u32,
    ) -> FamilyOutcome {
        let ResolvedFamily { name, family, addrs, .. } = resolved;
        // A FIFO re-test gets exactly one dial: it must never re-resolve and
        // release another quarantined address (only the single FIFO head is
        // allowed out). A healthy round's two-strike retry never falls back to
        // dialing a quarantined address either.
        if matches!(&plan, FamilyPlan::Dial { fifo: Some(_), .. }) {
            let first = family_attempt_prepared(spec, family, if_index, addrs, plan).await;
            if first.dial_ok {
                note_dial(&name, family, spec.target.port, true);
            } else if first.dial_failed {
                note_dial(&name, family, spec.target.port, false);
            }
            return first.outcome;
        }
        let mut first = Some((addrs, plan));
        let invalidate_name = name.clone();
        attempt_with_two_strikes(
            &name,
            family,
            spec.target.port,
            move || {
                let slot = first.take();
                async move {
                    match slot {
                        Some((addrs, plan)) => {
                            family_attempt_prepared(spec, family, if_index, addrs, plan).await
                        }
                        None => family_attempt_mode(spec, family, if_index, false).await,
                    }
                }
            },
            move || crate::resolve::invalidate(&invalidate_name, family),
        )
        .await
    }

    async fn family_attempt(spec: &ProbeSpec, family: Family, if_index: u32) -> FamilyAttempt {
        family_attempt_mode(spec, family, if_index, true).await
    }

    async fn family_attempt_mode(
        spec: &ProbeSpec,
        family: Family,
        if_index: u32,
        allow_fifo: bool,
    ) -> FamilyAttempt {
        let name = resolve_name(&spec.domain, &spec.target);
        let resolved = resolve_family(spec, family, &name, if_index).await;
        let bad = bad_pin_entries(&spec.profile, &spec.domain);
        let plan = plan_family_single(&resolved, &bad, spec.tunnel, allow_fifo);
        let addrs = resolved.addrs;
        family_attempt_prepared(spec, family, if_index, addrs, plan).await
    }

    async fn family_attempt_prepared(
        spec: &ProbeSpec,
        family: Family,
        if_index: u32,
        resolved_candidates: Vec<crate::resolve::ResolvedAddr>,
        plan: FamilyPlan,
    ) -> FamilyAttempt {
        let (indices, fifo_at) = match plan {
            FamilyPlan::Static { sample, reason } => {
                return FamilyAttempt {
                    outcome: static_family_outcome(sample, Some(reason)),
                    dial_failed: false,
                    dial_ok: false,
                };
            }
            FamilyPlan::Dial { indices, fifo } => (indices, fifo),
        };
        let candidates: Vec<_> = indices
            .iter()
            .filter_map(|idx| resolved_candidates.get(*idx).cloned())
            .collect();
        if candidates.is_empty() {
            return FamilyAttempt {
                outcome: static_family_outcome(
                    Sample::Failed,
                    Some("没有可拨的候选地址".to_string()),
                ),
                dial_failed: false,
                dial_ok: false,
            };
        }
        let fifo_addr = if fifo_at.is_some() {
            candidates.first().map(|candidate| candidate.addr)
        } else {
            None
        };
        let fifo_candidate = fifo_at.and_then(|at| fifo_addr.map(|addr| (addr, at)));
        let port = spec.target.port;

        // No TCP pre-ranking. Every DNS candidate runs the configured method
        // concurrently, each under the one method budget; all of them finish
        // before one is chosen, so a fast success cannot hide a better address
        // or an address the live flow already proved bad.
        let mut attempts: Vec<MethodAttempt> = candidates
            .iter()
            .map(|candidate| MethodAttempt {
                addr: candidate.addr.to_string(),
                source: candidate.source.clone(),
                ok: false,
                chosen: false,
                tested: false,
                tcp_ms: None,
                method_ms: None,
                reason: None,
            })
            .collect();
        let shared = std::sync::Arc::new(spec.clone());
        let mut set = tokio::task::JoinSet::new();
        for (idx, candidate) in candidates.iter().cloned().enumerate() {
            let spec = std::sync::Arc::clone(&shared);
            set.spawn(async move {
                let addr = SocketAddr::new(candidate.addr, port);
                let (ok, tcp_ms, method_ms) = probe_method(&spec, addr, if_index).await;
                (idx, ok, tcp_ms, method_ms)
            });
        }
        // One candidate gets the method budget; the round gets that plus
        // [`ROUND_GRACE_MS`] so a candidate that ran out of budget can still
        // report the TCP time it already measured instead of being aborted
        // with both timings lost.
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(method_budget_ms() + ROUND_GRACE_MS);
        let mut successes: Vec<(usize, u64, u64)> = Vec::new();
        let mut timed_out = false;
        while !set.is_empty() {
            let joined = match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(joined)) => joined,
                Ok(None) => break,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            };
            let Ok((idx, ok, tcp_ms, method_ms)) = joined else {
                continue;
            };
            let Some(attempt) = attempts.get_mut(idx) else {
                continue;
            };
            attempt.tested = true;
            attempt.ok = ok;
            attempt.tcp_ms = tcp_ms;
            attempt.method_ms = Some(method_ms);
            if ok {
                successes.push((idx, tcp_ms.unwrap_or(u64::MAX), method_ms));
            } else {
                attempt.reason = Some(if tcp_ms.is_none() {
                    "TCP 建连失败".to_string()
                } else {
                    "TLS/HTTP 方法失败".to_string()
                });
            }
        }

        set.abort_all();
        while set.join_next().await.is_some() {}
        mark_unfinished(&mut attempts, timed_out);
        // A quarantine may have landed while this round was in flight. A
        // synthetic success on that address must not win after the real flow
        // failed on it — except in a fallback round, which re-tested the
        // quarantined addresses precisely because nothing else was left.
        let bad_after = bad_pin_entries(&spec.profile, &spec.domain);
        let (kept, retained) =
            retain_round_successes(&successes, &candidates, &bad_after, fifo_candidate);
        successes = kept;
        if retained != 0 {
            tracing::debug!(
                "smart probe: {} {} dropped {retained} success(es) quarantined mid-round",
                spec.domain,
                family.as_str()
            );
        }

        // One selection per family: the success whose **method** completed
        // fastest, `tcp_ms` only breaking a tie. There is no latency gate: a
        // method that finished inside the budget is eligible whatever it
        // cost, because the alternative to a slow answer is no answer.
        let mut selected: Option<(std::net::IpAddr, u64, u64)> = None;
        if let Some((best_idx, best_tcp, best_method)) = choose_success(&successes) {
            attempts[best_idx].chosen = true;
            selected = Some((candidates[best_idx].addr, best_tcp, best_method));
        }

        if crate::egress_if() != if_index
            || precondition_sample(crate::takeover_up(), if_index).is_some()
        {
            return FamilyAttempt {
                outcome: FamilyOutcome {
                    sample: Sample::Inconclusive,
                    dialed: None,
                    ok: false,
                    tcp_ms: None,
                    method_ms: None,
                    candidates: Vec::new(),
                    attempts,
                    reason: Some("探测途中接管或出口网卡变化，结果不可信".to_string()),
                },
                dial_failed: false,
                dial_ok: false,
            };
        }
        if let Some((addr, tcp_ms, method_ms)) = selected {
            // Only a FIFO re-test clears its own quarantined address, and only
            // when the stamp it re-tested is still the newest one: a fresh
            // real-flow verdict recorded meanwhile stays.
            if let Some((fifo_addr, fifo_at)) = fifo_candidate {
                if addr == fifo_addr {
                    clear_bad_address(&spec.profile, &spec.domain, addr, Some(fifo_at));
                }
            }
            // `slow_ms` is the user's latency line, not a routing gate: above
            // it the sample is `Slow`, and `Slow` is still a success that
            // keeps the row direct with this address published.
            let sample = if method_ms <= spec.slow_ms as u64 {
                Sample::Fast
            } else {
                Sample::Slow
            };
            return FamilyAttempt {
                outcome: FamilyOutcome {
                    sample,
                    dialed: Some(addr),
                    ok: true,
                    tcp_ms: Some(tcp_ms),
                    method_ms: Some(method_ms),
                    candidates: Vec::new(),
                    attempts,
                    reason: None,
                },
                dial_failed: false,
                dial_ok: true,
            };
        }
        // A FIFO re-test that failed moves its address to the back of the
        // quarantine queue: the stamp is refreshed to now, and the TTL restarts.
        if let Some(addr) = fifo_addr {
            refresh_bad_address_at(&spec.profile, &spec.domain, addr, now_ms());
        }
        // Candidates existed and none of them completed the method inside the
        // budget: the failure vote. The address is reported when TCP answered,
        // which separates "the method broke" from "nothing is there" for the
        // hosts plan and the panel. `attempts` and `candidates` share an index.
        let answered = candidates
            .iter()
            .zip(attempts.iter())
            .find(|(_, attempt)| attempt.tcp_ms.is_some())
            .map(|(candidate, attempt)| (candidate.addr, attempt.tcp_ms.unwrap_or(0)));
        let dial_failed = answered.is_none();
        FamilyAttempt {
            outcome: FamilyOutcome {
                sample: Sample::Failed,
                dialed: answered.map(|(addr, _)| addr),
                ok: false,
                tcp_ms: answered.map(|(_, ms)| ms),
                method_ms: None,
                candidates: Vec::new(),
                attempts,
                reason: Some(format!(
                    "没有候选在 {}ms 预算内完成 TLS/HTTP",
                    method_budget_ms()
                )),
            },
            dial_failed,
            dial_ok: false,
        }
    }

    /// The one budget a direct candidate gets, shared by the connect, the TLS
    /// handshake and the request/response head. `SMARTVPN_DIAL_MS` overrides it
    /// for a diagnostic run; the floor keeps an env typo from turning every
    /// probe into a failure.
    pub(super) fn method_budget_ms() -> u64 {
        std::env::var("SMARTVPN_DIAL_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(sv_smart::METHOD_BUDGET_MS)
            .max(500)
    }

    /// How long a candidate task may overrun the budget before the round stops
    /// waiting for it. Small on purpose: the overrun still reports its TCP time,
    /// and the round's own caller bounds the whole pass.
    const ROUND_GRACE_MS: u64 = 250;

    /// The round's single selection among the successes: fastest full method
    /// time, `tcp_ms` as the tie-break, candidate order after that. All
    /// candidates have already finished by the time this runs, so the first
    /// success can no longer hide a better address or one the live flow proved
    /// stale.
    pub(super) fn choose_success(successes: &[(usize, u64, u64)]) -> Option<(usize, u64, u64)> {
        successes
            .iter()
            .copied()
            .min_by_key(|(_, tcp_ms, method_ms)| (*method_ms, *tcp_ms))
    }

    pub(super) fn mark_unfinished(attempts: &mut [MethodAttempt], timed_out: bool) {
        for attempt in attempts {
            if attempt.tested {
                continue;
            }
            attempt.tcp_ms = None;
            attempt.method_ms = None;
            if timed_out {
                attempt.tested = true;
                attempt.reason = Some("方法超时".to_string());
            } else {
                attempt.tested = false;
                attempt.reason = Some("探测未完成".to_string());
            }
        }
    }

    /// The quarantined address to re-test when the whole row is quarantined:
    /// the earliest one in the FIFO queue (min `at_ms`, then candidate order),
    /// together with the quarantine stamp it carried.
    pub(super) fn select_fifo_candidate_stamp(
        resolved: &[crate::resolve::ResolvedAddr],
        bad: &[(IpAddr, u64)],
    ) -> Option<(usize, u64)> {
        resolved
            .iter()
            .enumerate()
            .filter_map(|(idx, candidate)| {
                bad.iter()
                    .find(|(ip, _)| *ip == candidate.addr)
                    .map(|(_, at)| (idx, *at))
            })
            .min_by_key(|(idx, at)| (*at, *idx))
    }

    pub(super) fn select_fifo_candidate(
        resolved: &[crate::resolve::ResolvedAddr],
        bad: &[(IpAddr, u64)],
    ) -> Option<usize> {
        select_fifo_candidate_stamp(resolved, bad).map(|(idx, _)| idx)
    }

    /// Which resolved addresses this round dials. Quarantined addresses never
    /// enter the candidate set; when the quarantine covers the whole answer,
    /// only the single FIFO-earliest address is released for a re-test (the
    /// boolean is true), never the whole quarantined set.
    pub(super) fn select_round_candidates(
        resolved: &[crate::resolve::ResolvedAddr],
        bad: &[(IpAddr, u64)],
    ) -> (Vec<usize>, bool) {
        let healthy: Vec<usize> = resolved
            .iter()
            .enumerate()
            .filter(|(_, candidate)| !bad.iter().any(|(ip, _)| *ip == candidate.addr))
            .map(|(idx, _)| idx)
            .collect();
        if !healthy.is_empty() || resolved.is_empty() {
            return (healthy, false);
        }
        match select_fifo_candidate(resolved, bad) {
            Some(idx) => (vec![idx], true),
            None => (Vec::new(), false),
        }
    }

    /// Drops successes on addresses the live flow proved bad while the round
    /// was in flight. The one designated FIFO candidate is the exception: its
    /// success survives only while the stamp it re-tested is still the newest
    /// one (`at <= fifo_at`); every other quarantined address's success — and a
    /// fresh quarantine recorded mid-round — is filtered out.
    pub(super) fn retain_round_successes(
        successes: &[(usize, u64, u64)],
        candidates: &[crate::resolve::ResolvedAddr],
        bad_after: &[(IpAddr, u64)],
        fifo_candidate: Option<(IpAddr, u64)>,
    ) -> (Vec<(usize, u64, u64)>, usize) {
        let before = successes.len();
        let kept: Vec<(usize, u64, u64)> = successes
            .iter()
            .copied()
            .filter(|(idx, _, _)| {
                let addr = candidates[*idx].addr;
                match bad_after.iter().find(|(ip, _)| *ip == addr) {
                    None => true,
                    Some((_, at)) => fifo_candidate
                        .is_some_and(|(fifo_addr, fifo_at)| {
                            fifo_addr == addr && *at <= fifo_at
                        }),
                }
            })
            .collect();
        let retained = before - kept.len();
        (kept, retained)
    }

    /// One candidate under one deadline: the TCP connect, the TLS handshake and
    /// the request plus its complete response all share [`method_budget_ms`]. It answers
    /// whether the method completed, the TCP connect time (`None` when the
    /// connect itself failed, which is the "nothing is there" case), and the
    /// elapsed time of the whole attempt — the number the round ranks by.
    async fn probe_method(
        spec: &ProbeSpec,
        addr: SocketAddr,
        if_index: u32,
    ) -> (bool, Option<u64>, u64) {
        let budget = Duration::from_millis(method_budget_ms());
        let started = Instant::now();
        let elapsed = |started: Instant| started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let tcp = match connect_pinned(if_index, addr, budget).await {
            Ok(tcp) => tcp,
            Err(_) => return (false, None, elapsed(started)),
        };
        let tcp_ms = elapsed(started);
        let _ = tcp.set_nodelay(true);
        let left = budget.saturating_sub(Duration::from_millis(tcp_ms));
        if left.is_zero() {
            // The connect alone spent the budget: there is no time left for the
            // method, and an over-budget candidate is a failure, not a slow one.
            return (false, Some(tcp_ms), elapsed(started));
        }
        let attempt = async {
            match spec.method {
                Method::Tls => {
                    let _tls = tls_handshake(tcp, &spec.target.host).await?;
                    Ok::<(), io::Error>(())
                }
                Method::Http => {
                    http_roundtrip(tcp, spec).await?;
                    Ok::<(), io::Error>(())
                }
            }
        };
        let ok = tokio::time::timeout(left, attempt)
            .await
            .is_ok_and(|result| result.is_ok());
        (ok, Some(tcp_ms), elapsed(started))
    }

    /// One dial pinned to the physical interface, through the same platform
    /// seam the relay dials with: `relay` on Windows, `os` on macOS.
    fn connect_via_if(if_index: u32, addr: SocketAddr, budget: Duration) -> io::Result<std::net::TcpStream> {
        #[cfg(windows)]
        {
            crate::relay::connect_via_if(if_index, addr, budget)
        }
        #[cfg(target_os = "macos")]
        {
            // Without a capture there is no interface to pin to; a plain dial
            // leaves through the kernel like any other process. With a capture
            // the index is always set (the precondition requires it).
            if if_index == 0 {
                return std::net::TcpStream::connect_timeout(&addr, budget);
            }
            crate::os::connect_via_if(if_index, addr, budget)
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = (if_index, addr, budget);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a pinned dial is not available on this platform",
            ))
        }
    }

    async fn connect_pinned(
        if_index: u32,
        addr: SocketAddr,
        budget: Duration,
    ) -> io::Result<tokio::net::TcpStream> {
        let stream = tokio::task::spawn_blocking(move || connect_via_if(if_index, addr, budget))
            .await
            .map_err(|e| io::Error::other(e.to_string()))??;
        stream.set_nonblocking(true)?;
        tokio::net::TcpStream::from_std(stream)
    }

    fn tls_connector() -> Arc<tokio_rustls::TlsConnector> {
        static CONFIG: OnceLock<Arc<tokio_rustls::TlsConnector>> = OnceLock::new();
        CONFIG
            .get_or_init(|| {
                let _ = rustls::crypto::ring::default_provider().install_default();
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let config = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Arc::new(tokio_rustls::TlsConnector::from(Arc::new(config)))
            })
            .clone()
    }

    async fn tls_handshake<S>(
        tcp: S,
        domain: &str,
    ) -> io::Result<tokio_rustls::client::TlsStream<S>>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        let name = rustls_pki_types::ServerName::try_from(domain.trim_end_matches('.').to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        tls_connector().connect(name, tcp).await
    }

    async fn http_roundtrip(tcp: tokio::net::TcpStream, spec: &ProbeSpec) -> io::Result<()> {
        let request = match spec.target.kind {
            Kind::Url => url_request(&spec.target),
            _ => http_request(&spec.domain, &spec.request),
        };
        if spec.target.tls {
            let mut tls = tls_handshake(tcp, &spec.target.host).await?;
            exchange(&mut tls, &request).await
        } else {
            let mut plain = tcp;
            exchange(&mut plain, &request).await
        }
    }

    /// Reads the complete HTTP response for a method probe: the response head
    /// and then the whole body according to its framing (Content-Length,
    /// chunked, or EOF for a close-delimited body). Shared by the TLS and the
    /// plaintext paths so the two cannot drift. A 5xx is the service failing,
    /// not a working path. The caller's timing around this call is the full
    /// request time.
    pub(super) async fn exchange<S>(stream: &mut S, request: &[u8]) -> io::Result<()>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        let head_only = request.starts_with(b"HEAD ");
        stream.write_all(request).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before the response head",
                ));
            }
            buf.extend_from_slice(&chunk[..read]);
            if let Some(head_end) = response_head_len(&buf) {
                break head_end;
            }
        };

        let code = status_code(&buf[..head_end]).unwrap_or(0);
        if (500..600).contains(&code) {
            return Err(io::Error::other(format!("HTTP {code}")));
        }
        // HEAD answers and body-less statuses are complete at the head. Any
        // other valid status, including 401/403/404, proves the path only
        // after its whole body has arrived.
        if head_only || code == 204 || code == 304 {
            return Ok(());
        }
        let framing = response_framing(&buf[..head_end])?;
        // Body bytes are counted, never retained: a large model list is read
        // to completion for the full request time, but the probe keeps only
        // the leftover head bytes plus a bounded parser window.
        let mut leftover: Vec<u8> = buf[head_end..].to_vec();
        let mut seen: u64 = 0;
        let mut chunked = match framing {
            ResponseFraming::Chunked => Some(ChunkedParser::new()),
            _ => None,
        };
        match framing {
            ResponseFraming::Length(length) => {
                seen = leftover.len() as u64;
                if seen >= length {
                    return Ok(());
                }
                leftover.clear();
            }
            ResponseFraming::Chunked => {
                let parser = chunked.as_mut().expect("chunked framing has a parser");
                if parser.advance(&leftover)? == ParseOutcome::Complete {
                    return Ok(());
                }
                leftover.clear();
            }
            ResponseFraming::UntilEof => {
                if !leftover.is_empty() {
                    leftover.clear();
                }
            }
        }
        loop {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return match framing {
                    ResponseFraming::UntilEof => Ok(()),
                    ResponseFraming::Length(length) => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "connection closed after {seen} of {length} body bytes"
                        ),
                    )),
                    ResponseFraming::Chunked => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed inside a chunked response body",
                    )),
                };
            }
            match framing {
                ResponseFraming::Length(length) => {
                    seen += read as u64;
                    if seen >= length {
                        return Ok(());
                    }
                }
                ResponseFraming::Chunked => {
                    let parser = chunked.as_mut().expect("chunked framing has a parser");
                    if parser.advance(&chunk[..read])? == ParseOutcome::Complete {
                        return Ok(());
                    }
                }
                ResponseFraming::UntilEof => {}
            }
        }
    }

    #[cfg(test)]
    mod strike_tests {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};

        fn attempt(sample: Sample) -> FamilyAttempt {
            FamilyAttempt {
                outcome: FamilyOutcome {
                    sample,
                    dialed: None,
                    ok: matches!(sample, Sample::Fast | Sample::Slow),
                    tcp_ms: None,
                    method_ms: None,
                    candidates: Vec::new(),
                    attempts: Vec::new(),
                    reason: None,
                },
                dial_failed: sample == Sample::Failed,
                dial_ok: matches!(sample, Sample::Fast | Sample::Slow),
            }
        }

        #[tokio::test]
        async fn two_consecutive_dial_failures_re_resolve_once() {
            let domain = "two-strike.example";
            let lookups = AtomicUsize::new(0);
            let invalidations = AtomicUsize::new(0);
            // The immediate retry (call 3 and call 6) succeeds; every other
            // call is a failed round.
            let mut attempt = || {
                let call = lookups.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if call == 3 || call == 6 {
                        attempt(Sample::Fast)
                    } else {
                        attempt(Sample::Failed)
                    }
                }
            };
            let invalidate = || {
                invalidations.fetch_add(1, Ordering::SeqCst);
            };

            // First failure: recorded only; the cache is left alone.
            let round = attempt_with_two_strikes(
                domain,
                Family::V4,
                443,
                &mut attempt,
                &invalidate,
            )
            .await;
            assert_eq!(round.sample, Sample::Failed);
            assert_eq!(lookups.load(Ordering::SeqCst), 1, "no retry on strike one");
            assert_eq!(invalidations.load(Ordering::SeqCst), 0);

            // Second consecutive failure: invalidate + exactly one fresh
            // resolve/rank/dial happens in the same round.
            let round = attempt_with_two_strikes(
                domain,
                Family::V4,
                443,
                &mut attempt,
                &invalidate,
            )
            .await;
            assert_eq!(round.sample, Sample::Fast);
            assert_eq!(
                lookups.load(Ordering::SeqCst),
                3,
                "one extra lookup in the second round"
            );
            assert_eq!(
                invalidations.load(Ordering::SeqCst),
                1,
                "the second strike invalidates the cache once"
            );

            // The trigger reset the counter: the next failure is strike one
            // again and must not re-resolve.
            let round = attempt_with_two_strikes(
                domain,
                Family::V4,
                443,
                &mut attempt,
                &invalidate,
            )
            .await;
            assert_eq!(round.sample, Sample::Failed);
            assert_eq!(lookups.load(Ordering::SeqCst), 4);
            assert_eq!(invalidations.load(Ordering::SeqCst), 1);

            // ... and the failure after that is strike two once more.
            let round = attempt_with_two_strikes(
                domain,
                Family::V4,
                443,
                &mut attempt,
                &invalidate,
            )
            .await;
            assert_eq!(round.sample, Sample::Fast);
            assert_eq!(lookups.load(Ordering::SeqCst), 6);
            assert_eq!(invalidations.load(Ordering::SeqCst), 2);
        }
    }

    /// The live B2 deadlock, reproduced deterministically: the only address a
    /// row can reach was quarantined by a real flow, so every round filtered
    /// it away, published nothing, and the quarantine could never be cleared
    /// (`opencode.ai` showed `state=free, pin=null, last.v4=slow`, and the
    /// panel said there was no measured candidate).
    #[cfg(all(test, windows))]
    mod recovery_tests {
        use super::*;
        use sv_smart::{Exits, State};

        fn install(model: sv_smart::Smart, profile: &str) -> u64 {
            crate::install_routing(crate::RoutingUpdate::Smart {
                profile,
                smart: Arc::new(model),
            })
        }

        fn free_v4_row(name: &str) -> u64 {
            let mut row = Domain::new(name);
            row.state = State::Free;
            row.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
            row.pin = None;
            let mut model = sv_smart::Smart::default();
            model.domains = vec![row];
            install(model, "A")
        }

        fn spec_for(name: &str, port: u16, epoch: u64) -> ProbeSpec {
            let url = format!("http://127.0.0.1:{port}/");
            ProbeSpec {
                domain: name.to_string(),
                method: Method::Http,
                request: url.clone(),
                auto_http: false,
                target: target_of(name, &url, Method::Http),
                resolvers: Vec::new(),
                slow_ms: 800,
                generation: 0,
                profile: "A".to_string(),
                epoch,
                families: vec![sv_smart::Family::V4],
                tunnel: false,
            }
        }

        /// A quarantined-only candidate set, a probe that succeeds: the round
        /// must re-test the quarantined address, clear the quarantine and
        /// publish the pin the panel lost.
        #[tokio::test]
        async fn a_quarantined_only_candidate_is_retested_and_publishes_a_pin() {
            let _guard = super::super::PROMPT_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let name = "fallback-pin.example";
            let epoch = free_v4_row(name);

            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
            let port = listener.local_addr().expect("listener port").port();
            let server = std::thread::spawn(move || {
                for incoming in listener.incoming().take(1) {
                    if let Ok(mut stream) = incoming {
                        use std::io::{Read, Write};
                        let _ = stream.read(&mut [0u8; 2048]);
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx");
                        let _ = stream.flush();
                        std::thread::sleep(std::time::Duration::from_millis(200));
                    }
                }
            });

            let loopback = "127.0.0.1".parse::<std::net::IpAddr>().unwrap();
            // The real flow already failed on this row's only address.
            super::super::mark_address_bad("A", name, loopback);
            let spec = spec_for(name, port, epoch);

            // The dial is pinned like production's; loopback answers on index 1.
            crate::mark_takeover(true);
            crate::set_egress_if(1);
            let attempt = family_attempt(&spec, Family::V4, 1).await;
            crate::mark_takeover(false);
            crate::set_egress_if(0);

            assert_eq!(
                attempt.outcome.sample,
                Sample::Fast,
                "the quarantined-only address must be retested, not skipped"
            );
            assert_eq!(attempt.outcome.dialed, Some(loopback));
            assert_eq!(
                attempt.outcome.reason,
                None,
                "a recovered fallback round reports no failure"
            );
            assert_eq!(
                super::super::bad_pin_ips("A", name),
                Vec::<std::net::IpAddr>::new(),
                "a successful retest clears the quarantine"
            );

            let v4 = ProbeFamily {
                sample: attempt.outcome.sample,
                addr: attempt.outcome.dialed.map(|addr| addr.to_string()),
                method_ms: attempt.outcome.method_ms,
                tcp_ms: attempt.outcome.tcp_ms,
                ok: attempt.outcome.ok,
            };
            let v6 = ProbeFamily {
                sample: Sample::NotMeasured,
                addr: None,
                method_ms: None,
                tcp_ms: None,
                ok: false,
            };
            let updated = update_live(
                &spec,
                attempt.outcome.sample,
                Sample::NotMeasured,
                TunnelSample::NotMeasured,
                (v4, v6),
                1_000,
                0,
            )
            .expect("a recovered pin is a change worth committing");
            assert_eq!(
                updated.pin.as_ref().and_then(|pin| pin.ips.first()).map(String::as_str),
                Some("127.0.0.1"),
                "the successful fallback must publish the pin the panel lost"
            );
            let _ = server.join();
            super::super::clear_bad_pin("A", name);
            install(sv_smart::Smart::default(), "A");
        }

        /// The recovery is not a blank cheque: a fallback round that fails
        /// re-tests the address, publishes nothing, and leaves the quarantine
        /// where it was.
        #[tokio::test]
        async fn a_failed_fallback_round_keeps_the_quarantine() {
            let _guard = super::super::PROMPT_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let name = "fallback-failed.example";
            let epoch = free_v4_row(name);

            let free = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
            let port = free.local_addr().expect("free port address").port();
            drop(free);

            let loopback = "127.0.0.1".parse::<std::net::IpAddr>().unwrap();
            super::super::mark_address_bad("A", name, loopback);
            let before_stamp = super::super::bad_pin_entries("A", name)
                .first()
                .map(|(_, at)| *at)
                .expect("the address starts quarantined");
            std::thread::sleep(std::time::Duration::from_millis(5));
            let spec = spec_for(name, port, epoch);

            crate::mark_takeover(true);
            crate::set_egress_if(1);
            let attempt = family_attempt(&spec, Family::V4, 1).await;
            crate::mark_takeover(false);
            crate::set_egress_if(0);

            assert_eq!(attempt.outcome.sample, Sample::Failed);
            assert_eq!(
                attempt.outcome.attempts.len(),
                1,
                "the quarantined address was actually re-tested"
            );
            assert_eq!(
                super::super::bad_pin_ips("A", name),
                vec![loopback],
                "a failed retest must not clear the quarantine"
            );
            let after = super::super::bad_pin_entries("A", name);
            assert_eq!(after.len(), 1);
            assert!(
                after[0].1 > before_stamp,
                "a failed FIFO re-test refreshes the timestamp to the back of the queue"
            );

            let v4 = ProbeFamily { sample: Sample::Failed, addr: None, method_ms: None, tcp_ms: None, ok: false };
            let v6 = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
            let updated = update_live(&spec, Sample::Failed, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, v6), 1_000, 0);
            assert!(
                updated.and_then(|entry| entry.pin).is_none(),
                "a failed fallback publishes no pin"
            );
            super::super::clear_bad_pin("A", name);
            install(sv_smart::Smart::default(), "A");
        }

        fn resolved(family: Family, addrs: &[&str]) -> ResolvedFamily {
            ResolvedFamily {
                name: "row-quarantine.example".into(),
                family,
                addrs: addrs
                    .iter()
                    .map(|addr| crate::resolve::ResolvedAddr {
                        addr: addr.parse().unwrap(),
                        source: "dns".into(),
                    })
                    .collect(),
                empty: None,
            }
        }

        #[test]
        fn a_healthy_family_is_dialled_and_the_quarantined_family_is_not_retested() {
            let v4 = resolved(Family::V4, &["203.0.113.31"]);
            let v6 = resolved(Family::V6, &["2001:db8::31"]);
            let bad = vec![(v4.addrs[0].addr, 10)];
            let (p4, p6) = plan_row(Some(&v4), Some(&v6), &bad, false);
            match p4.unwrap() {
                FamilyPlan::Static { sample, .. } => {
                    assert_eq!(sample, Sample::Failed, "quarantined V4 is never dialled");
                }
                _ => panic!("V4 must not be dialled while V6 is healthy"),
            }
            match p6.unwrap() {
                FamilyPlan::Dial { indices, fifo } => {
                    assert_eq!(indices, vec![0], "only the healthy V6 candidate is dialled");
                    assert!(fifo.is_none());
                }
                _ => panic!("the healthy V6 family must be dialled"),
            }
            // A healthy candidate beside a quarantined one in the same family is
            // the only one dialled.
            let mixed = resolved(Family::V4, &["203.0.113.32", "203.0.113.33"]);
            let bad = vec![(mixed.addrs[0].addr, 5)];
            let (p4, _) = plan_row(Some(&mixed), None, &bad, false);
            match p4.unwrap() {
                FamilyPlan::Dial { indices, fifo } => {
                    assert_eq!(indices, vec![1], "the quarantined sibling stays out");
                    assert!(fifo.is_none());
                }
                _ => panic!("the healthy sibling is dialled"),
            }
        }

        #[test]
        fn a_healthy_round_never_releases_a_fifo_candidate_on_retry() {
            let v4 = resolved(Family::V4, &["203.0.113.21", "203.0.113.22"]);
            let bad = vec![(v4.addrs[0].addr, 100), (v4.addrs[1].addr, 50)];
            let plan = plan_family_single(&v4, &bad, false, false);
            match plan {
                FamilyPlan::Static { sample, .. } => assert_eq!(sample, Sample::Failed),
                _ => panic!("a healthy round retry must not release a quarantined FIFO candidate"),
            }
        }

        #[test]
        fn all_quarantined_row_releases_one_fifo_candidate_or_goes_tunnel() {
            let v4 = resolved(Family::V4, &["203.0.113.41"]);
            let v6 = resolved(Family::V6, &["2001:db8::41"]);
            let bad = vec![(v4.addrs[0].addr, 20), (v6.addrs[0].addr, 10)];

            // No tunnel: only the globally earliest quarantined address is
            // dialled; the other family reports Failed.
            let (p4, p6) = plan_row(Some(&v4), Some(&v6), &bad, false);
            match p4.unwrap() {
                FamilyPlan::Static { sample, .. } => assert_eq!(sample, Sample::Failed),
                _ => panic!("the later V4 address is not dialled"),
            }
            match p6.unwrap() {
                FamilyPlan::Dial { indices, fifo } => {
                    assert_eq!(indices, vec![0]);
                    assert_eq!(
                        fifo,
                        Some(10),
                        "the single FIFO candidate carries its quarantine stamp"
                    );
                }
                _ => panic!("the earliest quarantined V6 address is the FIFO candidate"),
            }

            // Tunnel: neither family dials; both report Failed so the direct
            // failure vote hands the row to the tunnel leg.
            let (p4, p6) = plan_row(Some(&v4), Some(&v6), &bad, true);
            for plan in [p4.unwrap(), p6.unwrap()] {
                match plan {
                    FamilyPlan::Static { sample, .. } => assert_eq!(sample, Sample::Failed),
                    _ => panic!("a tunnel row never dials a quarantined address"),
                }
            }
            let exits = sv_smart::Exits::new(
                vec![sv_smart::Family::V4, sv_smart::Family::V6],
                true,
            );
            assert!(sv_smart::direct_failure_vote(&exits, Sample::Failed, Sample::Failed));
        }
    }
}

pub use imp::spawn;

/// §17: the order check the coordinator applies to a validated tunnel verdict.
#[cfg(any(windows, target_os = "macos"))]
pub use imp::node_order_fixed;

#[cfg(all(test, windows))]
pub(crate) use imp::evaluate_sync_round;

/// The apply step and its captured identity, visible to the routing tests that
/// prove a stale round cannot commit.
#[cfg(all(test, windows))]
pub(crate) use imp::{update_live, ProbeSpec};

#[cfg(test)]
mod tests {
    /// macOS without a capture has nothing to pin, so the panel's 节点探测 must
    /// measure instead of answering "接管未运行". Windows keeps refusing: there
    /// the flag also proves the engine is alive and its routes own the egress.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_absent_capture_does_not_block_a_measurement() {
        assert!(super::precondition_sample(false, 0).is_none());
        assert!(super::precondition_reason(false, 0).is_none());
        // A capture that is up but has no egress index is still unpinnable.
        assert!(super::precondition_sample(true, 0).is_some());
    }

    #[test]
    fn scope_is_the_selected_family_set() {
        let mut row = Domain::new("v4-only.example.com");
        row.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        assert_eq!(probe_scope(&row.exit_set().families), Scope { v4: true, v6: false });
        assert!(probing_enabled(&row));

        row.exits = Some(sv_smart::Exits::new(vec![], true));
        assert_eq!(probe_scope(&row.exit_set().families), Scope { v4: false, v6: false });
        assert!(!probing_enabled(&row), "tunnel-only must not be probed");
    }

    #[test]
    fn a_probe_self_write_is_not_an_external_edit() {
        let path = std::env::temp_dir().join(format!(
            "smartvpn-self-write-{}.json",
            std::process::id()
        ));
        std::fs::write(&path, "{}").unwrap();
        super::note_self_write(&path);
        assert!(super::is_self_write(&path), "the probe's own write is recognized");
        std::fs::write(&path, "{\"changed\":true}").unwrap();
        assert!(!super::is_self_write(&path), "a later edit is not suppressed");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_live_direct_dial_failure_quarantines_the_peer() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "direct-fail.example.com";
        let target: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
        super::clear_bad_pin("A", name);

        crate::decision::note_direct_dial_failure(Some(name), "A", target);

        assert_eq!(
            super::bad_pin_ips("A", name),
            vec!["203.0.113.9".parse::<std::net::IpAddr>().unwrap()],
            "the exact peer a live direct dial failed on is quarantined"
        );
        super::clear_bad_pin("A", name);
    }

    #[test]
    fn a_failed_pin_is_quarantined_until_a_replacement_passes() {
        // The quarantine is looked up through the published routing snapshot,
        // so this row must not race another test's `install`.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut row = Domain::new("bad-pin.example.com");
        row.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 0,
        });
        let mut model = Smart::default();
        model.domains.push(row);
        install(model, "A");

        assert!(super::mark_pin_bad("A", "bad-pin.example.com"));
        assert_eq!(
            super::bad_pin_ips("A", "bad-pin.example.com"),
            vec!["203.0.113.9".parse::<std::net::IpAddr>().unwrap()]
        );
        // §4: the quarantine action itself withdraws the pin that hit it.
        let live = crate::routing_snapshot();
        let row = live.smart.domains.iter().find(|e| e.domain == "bad-pin.example.com").unwrap();
        assert!(row.pin.is_none(), "a quarantined pin is withdrawn immediately");
        assert_eq!(row.selection_rev, 1, "withdrawing the pin is a real move");
        // A second call finds no pin to blame; the address stays quarantined.
        assert!(!super::mark_pin_bad("A", "bad-pin.example.com"));
        assert_eq!(
            super::bad_pin_ips("A", "bad-pin.example.com"),
            vec!["203.0.113.9".parse::<std::net::IpAddr>().unwrap()]
        );
        super::clear_bad_pin("A", "bad-pin.example.com");
        assert!(super::bad_pin_ips("A", "bad-pin.example.com").is_empty());
    }

    #[test]
    fn route_specific_quarantine_refuses_a_newer_pin() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut row = Domain::new("stale-pin.example.com");
        row.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 0,
        });
        let mut model = Smart::default();
        model.domains.push(row);
        install(model, "A");
        let route = crate::smart::route_id("stale-pin.example.com").unwrap();

        assert!(!super::mark_pin_bad_for_route("A", "stale-pin.example.com", route.pin_fp + 1));
        assert!(super::bad_pin_ips("A", "stale-pin.example.com").is_empty());
        assert!(super::mark_pin_bad_for_route("A", "stale-pin.example.com", route.pin_fp));
        assert_eq!(
            super::bad_pin_ips("A", "stale-pin.example.com"),
            vec!["203.0.113.9".parse::<std::net::IpAddr>().unwrap()]
        );
        super::clear_bad_pin("A", "stale-pin.example.com");
    }

    /// §4: quarantine withdraws the matching pin as a real commit: CAS clears
    /// the pin, bumps `selection_rev`, persists the row, and runs hosts sync —
    /// which must not publish the quarantined address.
    #[test]
    fn quarantined_pin_withdrawal_commits_persists_and_hosts_omits_it() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _hosts_serial = crate::hosts_sync::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let name = "quarantine-persist.example";
        let ip = "203.0.113.45".parse::<std::net::IpAddr>().unwrap();
        super::clear_bad_pin("A", name);
        let path = temp_path("quarantine-pin");
        std::fs::write(
            &path,
            r#"{
  "version": 2,
  "profiles": [
    {
      "group": "A",
      "resolvers": [],
      "domains": [
        {
          "domain": "quarantine-persist.example",
          "method": "tls",
          "state": "force_v4",
          "exits": {"families": ["v4"], "tunnel": false},
          "selection_rev": 4,
          "pin": {"family": "v4", "ips": ["203.0.113.45"], "source": "probe", "at_ms": 1, "target": "", "rev_stamp": 4}
        }
      ]
    }
  ]
}"#,
        )
        .unwrap();
        let mut row = Domain::new(name);
        row.state = State::ForceV4;
        row.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        row.selection_rev = 4;
        row.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec![ip.to_string()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 4,
        });
        let mut model = Smart::default();
        model.domains = vec![row];
        install(model, "A");
        super::set_store_path(Some(path.clone()));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_writer = std::sync::Arc::clone(&seen);
        let sync_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_writer = std::sync::Arc::clone(&sync_calls);
        crate::hosts_sync::set_writer(move |requests| {
            calls_writer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            seen_writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(requests.iter().cloned());
            crate::hosts_file::Outcome { applied: true, ..Default::default() }
        });

        super::mark_address_bad("A", name, ip);
        assert!(
            sync_calls.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the quarantine pin withdrawal runs a hosts sync"
        );

        let live = crate::routing_snapshot();
        let row = live.smart.domains.iter().find(|e| e.domain == name).unwrap();
        assert!(row.pin.is_none(), "quarantine clears the matching pin");
        assert_eq!(row.selection_rev, 5, "the withdrawal bumps the selection rev");
        let reloaded = profile_of(&path, "A");
        assert!(reloaded.domains[0].pin.is_none(), "the withdrawal is persisted");
        assert_eq!(reloaded.domains[0].selection_rev, 5);
        assert!(
            super::quarantine_rev_alias_covers("A", name, 4, 5),
            "the round opened at the post-quarantine rev still covers the joiner at the old rev"
        );
        let written = seen.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            written.iter().all(|request| !request.ips.iter().any(|a| a == "203.0.113.45")),
            "hosts sync must not publish the quarantined address: {written:?}"
        );
        assert!(
            written.iter().all(|request| !request.names.iter().any(|n| n == name)),
            "the row has no published address while its only pin is quarantined"
        );

        super::set_store_path(None);
        crate::hosts_sync::set_writer(|_| crate::hosts_file::Outcome { applied: true, ..Default::default() });
        super::clear_bad_pin("A", name);
        install(sv_smart::Smart::default(), "");
        cleanup(&path);
    }

    /// §4: a healthy address succeeding does not clear the rest of the row's
    /// quarantine. A and B stay quarantined while C becomes the pin.
    #[test]
    fn a_success_clears_only_its_own_address_not_the_whole_quarantine() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "quarantine-others.example";
        let a = "203.0.113.51".parse::<std::net::IpAddr>().unwrap();
        let b = "203.0.113.52".parse::<std::net::IpAddr>().unwrap();
        let c = "203.0.113.53".parse::<std::net::IpAddr>().unwrap();
        super::clear_bad_pin("A", name);
        let mut row = Domain::new(name);
        row.state = State::Free;
        row.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        let (spec, _epoch) = rev_setup(row, vec![sv_smart::Family::V4]);
        super::mark_address_bad("A", name, a);
        super::mark_address_bad("A", name, b);

        let v4 = ProbeFamily {
            sample: Sample::Fast,
            addr: Some(c.to_string()),
            method_ms: Some(10),
            tcp_ms: Some(10),
            ok: true,
        };
        let v6 = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(
            &spec,
            Sample::Fast,
            Sample::NotMeasured,
            TunnelSample::NotMeasured,
            (v4, v6),
            1_000,
            0,
        )
        .expect("a fresh pin is a change worth committing");
        assert_eq!(
            updated.pin.as_ref().and_then(|pin| pin.ips.first()).map(String::as_str),
            Some("203.0.113.53")
        );
        assert_eq!(
            super::bad_pin_ips("A", name),
            vec![a, b],
            "A and B remain quarantined after C succeeds"
        );
        super::clear_bad_pin("A", name);
        install(sv_smart::Smart::default(), "");
    }

    /// A quarantine is a verdict about one bad moment, not a permanent ban:
    /// once its TTL passes, the address re-enters the candidate set by itself,
    /// with no fallback involved.
    #[test]
    fn a_quarantine_expires_after_its_ttl_and_retries() {
        let key = "quarantine-ttl.example";
        let ip = "203.0.113.7".parse::<std::net::IpAddr>().unwrap();
        super::mark_address_bad_at("A", key, ip, 0);
        assert_eq!(super::bad_pin_ips_at("A", key, 0), vec![ip]);
        assert_eq!(
            super::bad_pin_ips_at("A", key, super::QUARANTINE_TTL_MS - 1),
            vec![ip],
            "inside the TTL the address stays quarantined"
        );
        assert!(
            super::bad_pin_ips_at("A", key, super::QUARANTINE_TTL_MS).is_empty(),
            "after the TTL the address must be retried"
        );
        // The expiry is recorded in the map itself: after the prune a fresh
        // verdict has to carry its own new stamp, and this write does.
        super::mark_address_bad_at("A", key, ip, super::QUARANTINE_TTL_MS * 2);
        assert_eq!(super::bad_pin_ips_at("A", key, super::QUARANTINE_TTL_MS * 2), vec![ip]);
        super::clear_bad_pin("A", key);
    }

    /// After the TTL the address re-enters the candidate set as healthy, not
    /// as a FIFO re-test.
    #[test]
    fn an_expired_quarantine_reenters_the_candidate_set() {
        let key = "expired-recandidate.example";
        let ip = "203.0.113.13".parse::<std::net::IpAddr>().unwrap();
        let cands = [crate::resolve::ResolvedAddr { addr: ip, source: "dns".into() }];
        super::mark_address_bad_at("A", key, ip, 100);
        let bad = super::bad_pin_entries_at("A", key, 100 + super::QUARANTINE_TTL_MS - 1);
        assert_eq!(bad, vec![(ip, 100)]);
        let (round, fifo) = super::imp::select_round_candidates(&cands, &bad);
        assert_eq!(round, vec![0]);
        assert!(fifo, "still quarantined at TTL-1: only the FIFO candidate is released");
        let bad = super::bad_pin_entries_at("A", key, 100 + super::QUARANTINE_TTL_MS);
        assert!(bad.is_empty(), "expired at the TTL boundary");
        let (round, fifo) = super::imp::select_round_candidates(&cands, &bad);
        assert_eq!(round, vec![0]);
        assert!(!fifo, "once expired, the address is an ordinary healthy candidate");
        super::clear_bad_pin("A", key);
    }

    /// A quarantine is measured from the newest bad moment. A second
    /// real-flow failure on an address that is already quarantined must
    /// refresh that address's stamp, or the fresh verdict would be pruned on
    /// the first stamp's schedule and a probe could re-pin the address the
    /// application just failed on.
    #[test]
    fn a_repeated_live_flow_failure_refreshes_the_quarantine_ttl() {
        let key = "quarantine-refresh.example";
        let ip = "203.0.113.8".parse::<std::net::IpAddr>().unwrap();
        let second = 1_000u64;
        super::mark_address_bad_at("A", key, ip, 0);
        // Another live flow fails on the very same address, inside the TTL.
        super::mark_address_bad_at("A", key, ip, second);

        assert_eq!(
            super::bad_pin_ips_at("A", key, super::QUARANTINE_TTL_MS),
            vec![ip],
            "past the first verdict's TTL, the newer one must still hold"
        );
        assert_eq!(
            super::bad_pin_ips_at("A", key, second + super::QUARANTINE_TTL_MS - 1),
            vec![ip],
            "and it protects the address for the full TTL of the newest mark"
        );
        assert!(
            super::bad_pin_ips_at("A", key, second + super::QUARANTINE_TTL_MS).is_empty(),
            "the refreshed TTL still ends, so the address is eventually retried"
        );
        super::clear_bad_pin("A", key);
    }

    /// Quarantined addresses stay out of the candidate set while a healthy one
    /// exists. When the whole answer is quarantined, only the single earliest
    /// FIFO address is released for a re-test, never the whole quarantined set.
    #[test]
    fn quarantined_addresses_stay_filtered_while_a_healthy_candidate_exists() {
        let cands = [
            crate::resolve::ResolvedAddr {
                addr: "203.0.113.1".parse::<std::net::IpAddr>().unwrap(),
                source: "dns".into(),
            },
            crate::resolve::ResolvedAddr {
                addr: "203.0.113.2".parse::<std::net::IpAddr>().unwrap(),
                source: "dns".into(),
            },
        ];
        let no_bad: Vec<(std::net::IpAddr, u64)> = Vec::new();
        let (round, fifo) = super::imp::select_round_candidates(&cands, &no_bad);
        assert_eq!(round, vec![0, 1]);
        assert!(!fifo, "nothing is quarantined");

        let bad = vec![(cands[1].addr, 10)];
        let (round, fifo) = super::imp::select_round_candidates(&cands, &bad);
        assert_eq!(round, vec![0], "the healthy candidate is still the round");
        assert!(!fifo, "a healthy address means no FIFO release");

        let bad = vec![(cands[0].addr, 20), (cands[1].addr, 10)];
        let (round, fifo) = super::imp::select_round_candidates(&cands, &bad);
        assert_eq!(
            round,
            vec![1],
            "every candidate is quarantined, so only the FIFO-earliest one is released"
        );
        assert!(fifo, "this round is the single-candidate FIFO re-test");
    }

    /// The FIFO selector invents nothing: with no resolved address at all there
    /// is no candidate to re-test.
    #[test]
    fn an_empty_answer_still_produces_no_candidates() {
        let no_bad: Vec<(std::net::IpAddr, u64)> = Vec::new();
        let (round, fifo) = super::imp::select_round_candidates(&[], &no_bad);
        assert!(round.is_empty(), "no address resolved, nothing to dial");
        assert!(!fifo, "there is no quarantined set to fall back to");

        let quarantined = "203.0.113.3".parse::<std::net::IpAddr>().unwrap();
        let (round, fifo) = super::imp::select_round_candidates(&[], &[(quarantined, 0)]);
        assert!(round.is_empty());
        assert!(!fifo, "a quarantine cannot manufacture a candidate");
    }

    /// The FIFO release is dead code unless the later `bad_after` retain lets
    /// the designated candidate's success survive; a normal round (and any
    /// other quarantined address) still has its success dropped.
    #[test]
    fn a_fifo_round_keeps_only_its_designated_success() {
        let q: Vec<std::net::IpAddr> = vec![
            "203.0.113.9".parse::<std::net::IpAddr>().unwrap(),
            "203.0.113.10".parse::<std::net::IpAddr>().unwrap(),
        ];
        let candidates = [
            crate::resolve::ResolvedAddr { addr: q[0], source: "dns".into() },
            crate::resolve::ResolvedAddr { addr: q[1], source: "dns".into() },
        ];
        let successes = vec![(0usize, 10u64, 30u64), (1usize, 15u64, 20u64)];
        let bad_after = vec![(q[0], 100), (q[1], 50)];

        let (kept, retained) =
            super::imp::retain_round_successes(&successes, &candidates, &bad_after, None);
        assert!(kept.is_empty(), "a quarantine that landed mid-round still wins normally");
        assert_eq!(retained, 2);

        let (kept, retained) = super::imp::retain_round_successes(
            &successes,
            &candidates,
            &bad_after,
            Some((q[0], 100)),
        );
        assert_eq!(
            kept,
            vec![(0usize, 10u64, 30u64)],
            "only the designated FIFO candidate's success survives"
        );
        assert_eq!(retained, 1, "the other quarantined success is filtered out");

        // A fresh real-flow verdict with a newer stamp than the one re-tested
        // must not be erased by the FIFO success.
        let fresher = vec![(q[0], 101)];
        let (kept, retained) = super::imp::retain_round_successes(
            &successes[..1],
            &candidates,
            &fresher,
            Some((q[0], 100)),
        );
        assert!(kept.is_empty(), "a newer quarantine wins over the re-tested stamp");
        assert_eq!(retained, 1);
    }

    /// FIFO order is the quarantine timestamp: the earliest address is
    /// released first, and a refreshed failure moves it to the back.
    #[test]
    fn fifo_order_follows_quarantine_timestamps_and_refresh() {
        let key = "fifo-order.example";
        let a = "203.0.113.11".parse::<std::net::IpAddr>().unwrap();
        let b = "203.0.113.12".parse::<std::net::IpAddr>().unwrap();
        let cands = [
            crate::resolve::ResolvedAddr { addr: a, source: "dns".into() },
            crate::resolve::ResolvedAddr { addr: b, source: "dns".into() },
        ];
        super::mark_address_bad_at("A", key, a, 100);
        super::mark_address_bad_at("A", key, b, 200);
        let bad = super::bad_pin_entries_at("A", key, 1_000);
        let (round, fifo) = super::imp::select_round_candidates(&cands, &bad);
        assert_eq!(round, vec![0], "A entered quarantine first");
        assert!(fifo);

        // The FIFO re-test of A failed: its stamp refreshes to the back.
        super::refresh_bad_address_at("A", key, a, 300);
        let bad = super::bad_pin_entries_at("A", key, 1_000);
        let (round, fifo) = super::imp::select_round_candidates(&cands, &bad);
        assert_eq!(round, vec![1], "A's failure put B at the head of the FIFO");
        assert!(fifo);
        super::clear_bad_pin("A", key);
    }

    /// The quarantine period is 15 minutes, not the old 10.
    #[test]
    fn quarantine_ttl_is_fifteen_minutes() {
        assert_eq!(super::QUARANTINE_TTL_MS, 15 * 60 * 1000);
    }

    #[test]
    fn only_selected_families_can_produce_a_pin() {
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(20), tcp_ms: Some(20), ok: true };
        let v6 = ProbeFamily { sample: Sample::Fast, addr: Some("2001:db8::9".into()), method_ms: Some(10), tcp_ms: Some(10), ok: true };
        let pin = super::imp::chosen_pin(State::Free, &[sv_smart::Family::V4], &v4, &v6, 1).unwrap();
        assert_eq!(pin.family, sv_smart::Family::V4);
        assert_eq!(pin.ips, vec!["203.0.113.9".to_string()]);
        assert!(super::imp::chosen_pin(State::Free, &[], &v4, &v6, 1).is_none());
    }

    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use sv_smart::{Exits, LastSamples, Pin, State};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sv-probe-{}-{}-{tag}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("smart.json")
    }

    fn cleanup(path: &Path) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    const FIXTURE: &str = r#"{
      "version": 1,
      "group_id": "A",
      "resolvers": ["223.5.5.5", "2400:3200::1"],
      "domains": [
        {
          "domain": "example.com",
          "method": "tls",
          "request": "",
          "auto_http": false,
          "interval_s": 300,
          "thresholds": {"slow_ms": 900},
          "state": "tunnel",
          "manual": true,
          "generation": 3,
          "state_since_ms": 1000,
          "next_check_ms": 2000,
          "pin": {"family": "v6", "ips": ["2001:db8::1"], "source": "old", "at_ms": 1500},
          "last": {"v4": "slow", "v6": "fast"},
          "user_note": "keep me"
        },
        {
          "domain": "other.example",
          "method": "tls",
          "interval_s": 60
        }
      ],
      "unknown_top_level": {"keep": true}
    }"#;

    /// The same file as v2: two profiles, only the first one active. The probe
    /// owns the active slot's rows and nothing else.
    const FIXTURE_V2: &str = r#"{
  "version": 2,
  "profiles": [
    {
      "group": "A",
      "group_id": "A",
      "resolvers": ["223.5.5.5", "2400:3200::1"],
      "domains": [
        {
          "domain": "example.com",
          "method": "tls",
          "request": "",
          "auto_http": false,
          "interval_s": 300,
          "thresholds": {"slow_ms": 900},
          "state": "tunnel",
          "manual": true,
          "generation": 3,
          "state_since_ms": 1000,
          "next_check_ms": 2000,
          "pin": {"family": "v6", "ips": ["2001:db8::1"], "source": "old", "at_ms": 1500},
          "last": {"v4": "slow", "v6": "fast"},
          "user_note": "keep me"
        },
        {
          "domain": "other.example",
          "method": "tls",
          "interval_s": 60
        }
      ]
    },
    {
      "group": "B",
      "group_id": "B",
      "resolvers": [],
      "domains": [
        {
          "domain": "b.example.com",
          "state": "tunnel",
          "pin": {"family": "v4", "ips": ["203.0.113.1"], "source": "probe", "at_ms": 10, "target": ""}
        }
      ],
      "profile_note": "keep me"
    }
  ],
  "unknown_top_level": {"keep": true}
}"#;

    /// Publishes the routing snapshot and names the profile the engine owns.
    /// That name is what tells [`persist_transition`] which slot of a v2 file it
    /// may write, and the returned epoch is the identity every round carries.
    fn install(model: sv_smart::Smart, profile: &str) -> u64 {
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile,
            smart: std::sync::Arc::new(model),
        })
    }

    /// Publishes the snapshot and names the profile the engine owns. That name
    /// is what tells [`persist_transition`] which slot of a v2 file it may
    /// write, and the returned epoch is the identity the round (and so the
    /// writer) has to still be holding; every test that persists installs first.
    fn install_active(profile: &str, names: &[&str]) -> u64 {
        let mut model = sv_smart::Smart::default();
        model.domains = names.iter().map(|name| Domain::new(*name)).collect();
        install(model, profile)
    }

    /// Reads one profile back out of a v2 file, as the watcher would.
    fn profile_of(path: &Path, group: &str) -> sv_smart::Smart {
        sv_smart::SmartFile::from_json(&std::fs::read_to_string(path).unwrap())
            .unwrap()
            .profile_smart(group)
            .unwrap()
    }

    /// Replaces one profile's body in a v2 file, leaving the other slots alone.
    fn write_profile(path: &Path, group: &str, model: &sv_smart::Smart) {
        let text = std::fs::read_to_string(path).unwrap();
        let mut file = sv_smart::SmartFile::from_json(&text).unwrap();
        file.upsert(sv_smart::Profile {
            group: group.to_string(),
            resolvers: model.resolvers.clone(),
            domains: model.domains.clone(),
        });
        std::fs::write(path, serde_json::to_vec(&file).unwrap()).unwrap();
    }

    #[test]
    fn jitter_stays_within_ten_percent_and_the_60s_floor() {
        assert_eq!(jittered_interval_ms(300, 0), 300_000);
        assert_eq!(jittered_interval_ms(300, -100), 270_000);
        assert_eq!(jittered_interval_ms(300, 100), 330_000);
        assert_eq!(jittered_interval_ms(300, -1_000), 270_000, "clamped");
        assert_eq!(jittered_interval_ms(300, 1_000), 330_000, "clamped");
        assert_eq!(jittered_interval_ms(60, -100), 60_000, "60 s floor");
        assert_eq!(jittered_interval_ms(5, 0), 60_000, "interval floor");
    }

    #[test]
    fn jitter_seeds_are_bounded() {
        for seed in 0..2_000 {
            let jitter = jitter_permille(seed);
            assert!((-100..=100).contains(&jitter), "seed {seed} -> {jitter}");
        }
    }

    #[test]
    fn a_passive_trigger_backs_off_60_120_240_and_caps_at_ten_minutes() {
        let mut gate = TriggerGate::default();
        let mut now = 0u64;
        assert!(
            gate.allow("backoff.example", now),
            "the first trigger is free"
        );
        for wait in [60_000u64, 120_000, 240_000, 480_000, 600_000, 600_000] {
            assert!(
                !gate.allow("backoff.example", now + wait - 1),
                "must refuse 1 ms before the {wait} ms gap"
            );
            now += wait;
            assert!(
                gate.allow("backoff.example", now),
                "must allow at the {wait} ms gap"
            );
        }
    }

    #[test]
    fn a_probe_with_a_working_exit_resets_the_trigger_gap_and_a_no_exit_one_keeps_it() {
        let mut gate = TriggerGate::default();
        assert!(gate.allow("reset.example", 0));
        assert!(gate.allow("reset.example", 60_000), "gap is now 120 s");
        assert!(!gate.allow("reset.example", 120_000), "only 60 s elapsed");

        gate.note_probe("reset.example", false);
        assert!(
            gate.allow("reset.example", 120_000),
            "a probe with a working exit resets the gap to 60 s"
        );
        assert!(!gate.allow("reset.example", 180_000), "gap doubled again");

        gate.note_probe("reset.example", true);
        assert!(
            !gate.allow("reset.example", 180_000),
            "a round that found no working exit must keep the doubled gap"
        );
        assert!(gate.allow("reset.example", 240_000));
    }

    #[test]
    fn a_dual_stack_round_with_one_working_family_is_not_a_no_exit_round() {
        // The family the row actually uses answers; the other one is permanently
        // broken. That is a healthy round, whichever order the legs come in.
        let broken = || ProbeFamily {
            sample: Sample::Failed,
            addr: Some("203.0.113.9".into()),
            method_ms: None,
            tcp_ms: Some(30),
            ok: false,
        };
        for (sample, tag) in [(Sample::Fast, "Fast"), (Sample::Slow, "Slow")] {
            let working = ProbeFamily {
                sample,
                addr: Some("203.0.113.10".into()),
                method_ms: Some(1_200),
                tcp_ms: Some(20),
                ok: true,
            };
            assert!(
                !super::imp::no_working_exit(&working, &broken()),
                "a {tag} v4 next to a dead v6 served the row"
            );
            assert!(
                !super::imp::no_working_exit(&broken(), &working),
                "a {tag} v6 next to a dead v4 served the row"
            );
        }
        // And the gate treats such a round as a recovery, not a failure.
        let mut gate = TriggerGate::default();
        assert!(gate.allow("half-broken.example", 0));
        assert!(
            gate.allow("half-broken.example", 60_000),
            "gap is now 120 s"
        );
        assert!(!gate.allow("half-broken.example", 120_000), "only 60 s elapsed");
        gate.note_probe("half-broken.example", false);
        assert!(
            gate.allow("half-broken.example", 120_000),
            "the dead family alone must reset the gap to 60 s"
        );
    }

    #[test]
    fn a_round_that_found_no_working_exit_keeps_the_trigger_gap() {
        let v4 = ProbeFamily {
            sample: Sample::Failed,
            addr: Some("203.0.113.9".into()),
            method_ms: None,
            tcp_ms: Some(30),
            ok: false,
        };
        let skipped = || ProbeFamily {
            sample: Sample::NotMeasured,
            addr: None,
            method_ms: None,
            tcp_ms: None,
            ok: false,
        };
        assert!(
            super::imp::no_working_exit(&v4, &skipped()),
            "the only measured family failed"
        );
        assert!(
            super::imp::no_working_exit(&v4, &ProbeFamily {
                sample: Sample::Failed,
                addr: None,
                method_ms: None,
                tcp_ms: None,
                ok: false,
            }),
            "both families failing is the clearest no-exit round"
        );
        // Without a `Failed` leg the round has no verdict at all, which is not
        // evidence of a broken path.
        for sample in [Sample::Absent, Sample::Inconclusive, Sample::NotMeasured] {
            assert!(
                !super::imp::no_working_exit(&ProbeFamily { sample, ..skipped() }, &skipped()),
                "{sample:?} alone is not a no-exit round"
            );
        }
        let mut gate = TriggerGate::default();
        assert!(gate.allow("no-exit.example", 0));
        assert!(
            gate.allow("no-exit.example", 60_000),
            "gap is now 120 s"
        );
        assert!(!gate.allow("no-exit.example", 120_000), "only 60 s elapsed");
        gate.note_probe("no-exit.example", true);
        assert!(
            !gate.allow("no-exit.example", 179_999),
            "a no-exit round keeps the doubled gap"
        );
        assert!(
            gate.allow("no-exit.example", 180_000),
            "120 s after the accepted trigger it is free again"
        );
    }

    #[test]
    fn repeated_requests_queue_only_one_probe_per_domain() {
        let name = "queue-once.example";
        clear_pending(name);
        request_now(name);
        request_now(name);
        assert_eq!(pending_count(name), 1, "requests coalesce per domain");
        clear_pending(name);
        assert_eq!(pending_count(name), 0);
    }

    #[test]
    fn a_prompt_for_an_in_flight_domain_is_requeued_not_dropped() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "prompt-in-flight.example";
        clear_prompt(name);
        let mut smart = Smart::default();
        smart.domains.push(Domain::new(name));
        let in_flight: HashSet<String> = [name.to_string()].into_iter().collect();
        let mut slots = CONCURRENCY;

        request_prompt(name);
        assert_eq!(
            drain_prompts(&smart, &in_flight, &mut slots),
            Vec::<String>::new(),
            "an in-flight domain must not be probed twice"
        );
        assert_eq!(prompt_count(name), 1, "it stays queued for the next tick");
        assert_eq!(slots, CONCURRENCY, "no slot was consumed");

        let mut slots = CONCURRENCY;
        assert_eq!(
            drain_prompts(&smart, &HashSet::new(), &mut slots),
            vec![name.to_string()],
            "the retry runs once the domain is free"
        );
        assert_eq!(prompt_count(name), 0);
    }

    #[test]
    fn a_prompt_bypasses_the_passive_trigger_backoff() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "prompt-backoff.example";
        clear_prompt(name);
        clear_pending(name);
        let mut gate = TriggerGate::default();
        assert!(gate.allow(name, 0));
        assert!(gate.allow(name, 60_000), "the passive gap doubles to 120 s");
        assert!(!gate.allow(name, 120_000), "the passive gate would refuse here");

        request_prompt(name);
        request_prompt(name);
        assert_eq!(prompt_count(name), 1, "prompt requests coalesce per domain");
        assert_eq!(pending_count(name), 0, "the prompt uses its own channel");

        let mut smart = Smart::default();
        smart.domains.push(Domain::new(name));
        let mut slots = CONCURRENCY;
        assert_eq!(
            drain_prompts(&smart, &HashSet::new(), &mut slots),
            vec![name.to_string()],
            "the prompt drain never consults TriggerGate"
        );
        assert!(!gate.allow(name, 120_000), "the passive gate is untouched");
    }

    // ---- Task 3: the failure-only channel (spec §3.2 step 2) ----
    //
    // The prompt channel stays immediate because a user config change is not a
    // failure. Every failure path moves to `request_failure`, which probes
    // immediately with no time gate; the queued set coalesces repeats for the row.

    /// A failure asks for a probe immediately, whatever the row's configured
    /// interval: there is no time gate between accepted failure requests.
    #[test]
    fn request_failure_accepts_immediately_no_time_gate() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let profile = "fail-gap";
        let fast = "fail-gap-60.example";
        let slow = "fail-gap-600.example";
        let mut model = Smart::default();
        let mut fast_row = Domain::new(fast);
        fast_row.interval_s = 60;
        model.domains.push(fast_row);
        let mut slow_row = Domain::new(slow);
        slow_row.interval_s = 600;
        model.domains.push(slow_row);
        install(model, profile);
        clear_failure(profile, fast);
        clear_failure(profile, slow);

        assert!(request_failure(profile, fast), "the first failure asks for a probe");
        assert_eq!(failure_count(profile, fast), 1, "the request is queued");
        assert!(
            request_failure(profile, fast),
            "a second failure is accepted immediately, with no time gate"
        );
        assert_eq!(failure_count(profile, fast), 1, "and coalesces into the queued request");
        assert!(
            request_failure(profile, slow),
            "a 600 s row is accepted immediately too"
        );
        assert_eq!(failure_count(profile, slow), 1, "its request is queued");

        clear_failure(profile, fast);
        clear_failure(profile, slow);
    }

    /// A row already on the tunnel is outside the retrans rule: its direct
    /// re-measurement is the 60 s [`sv_smart::TUNNEL_RETRY_S`] schedule's job, so
    /// the failure channel refuses it. So does a row this profile does not have.
    #[test]
    fn request_failure_refused_for_tunnel_row() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let profile = "fail-tunnel";
        let tunneled = "fail-tunnel.example";
        let no_family = "fail-noexit.example";
        let mut model = Smart::default();
        let mut row = Domain::new(tunneled);
        row.state = sv_smart::State::Tunnel;
        row.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        model.domains.push(row);
        let mut bare = Domain::new(no_family);
        bare.exits = Some(sv_smart::Exits::new(vec![], false));
        model.domains.push(bare);
        install(model, profile);
        clear_failure(profile, tunneled);

        assert!(
            !request_failure(profile, tunneled),
            "a tunnel row gets no failure probe, even with a direct family selected"
        );
        assert_eq!(failure_count(profile, tunneled), 0, "and nothing is queued for it");
        assert!(
            !request_failure(profile, no_family),
            "a row with no measured family has nothing to probe"
        );
        assert!(
            !request_failure(profile, "fail-missing.example"),
            "no live row, no request"
        );
        assert!(
            !request_failure("fail-tunnel-other", tunneled),
            "a row of another group is not this profile's"
        );
    }

    /// A failure during a running round is answered by that round: the request is
    /// dropped rather than requeued, so a churning bad route cannot queue a second
    /// round behind the first. With no free slot the request is kept for the next
    /// tick, like a prompt.
    #[test]
    fn request_failure_dropped_while_in_flight_not_requeued() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let profile = "fail-inflight";
        let name = "fail-inflight.example";
        let mut model = Smart::default();
        model.domains.push(Domain::new(name));
        install(model, profile);
        clear_failure(profile, name);
        assert!(request_failure(profile, name));
        assert_eq!(failure_count(profile, name), 1);

        let in_flight: HashSet<String> = [name.to_string()].into_iter().collect();
        let mut slots = CONCURRENCY;
        assert!(
            drain_failures(profile, &crate::routing_snapshot().smart, &in_flight, &mut slots)
                .is_empty(),
            "the running round is this failure's answer"
        );
        assert_eq!(failure_count(profile, name), 0, "dropped, not queued again");
        assert_eq!(slots, CONCURRENCY, "no slot was spent");

        // No free slot is a different case: the failure still has no answer, so
        // the request waits for the next tick.
        requeue_failure(&failure_key(profile, name));
        let mut no_slots = 0usize;
        assert!(
            drain_failures(profile, &crate::routing_snapshot().smart, &HashSet::new(), &mut no_slots)
                .is_empty()
        );
        assert_eq!(failure_count(profile, name), 1, "a full tick keeps it");

        let mut slots = CONCURRENCY;
        assert_eq!(
            drain_failures(profile, &crate::routing_snapshot().smart, &HashSet::new(), &mut slots),
            vec![(name.to_string(), RoundOrigin::Retrans)],
            "the next free tick takes it"
        );
        assert_eq!(slots, CONCURRENCY - 1, "and pays for the slot");
        assert_eq!(failure_count(profile, name), 0);
    }

    /// The origin is decided by the channel that started the round and carried with
    /// it: the failure drain names `Retrans`, and the token the round hands
    /// `evaluate` is what the commit point reads.
    #[test]
    fn failure_drain_passes_retrans_origin() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let profile = "fail-origin";
        let name = "fail-origin.example";
        let mut model = Smart::default();
        model.domains.push(Domain::new(name));
        install(model, profile);
        clear_failure(profile, name);
        assert!(request_failure(profile, name));

        let routing = crate::routing_snapshot();
        let mut slots = CONCURRENCY;
        let drained = drain_failures(profile, &routing.smart, &HashSet::new(), &mut slots);
        assert_eq!(
            drained,
            vec![(name.to_string(), RoundOrigin::Retrans)],
            "the failure drain says what its rounds are for"
        );

        let entry = routing
            .smart
            .domains
            .iter()
            .find(|entry| entry.domain == name)
            .expect("the installed row");
        let now = now_ms();
        let (_spec, _jitter, token) =
            imp::start_round(entry, &routing.smart, &routing, 1, now, RoundOrigin::Retrans);
        let token = token.expect("the live row opens a round");
        assert_eq!(token.origin, RoundOrigin::Retrans, "evaluate receives that origin");
        assert_eq!(
            round_outcome(profile, name).expect("the round owns its slot").origin,
            RoundOrigin::Retrans,
            "and the slot names the same round"
        );

        // The control: the prompt, passive and timed channels carry Normal.
        let (_spec, _jitter, normal) =
            imp::start_round(entry, &routing.smart, &routing, 2, now, RoundOrigin::Normal);
        assert_eq!(normal.expect("reopened round").origin, RoundOrigin::Normal);

        round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(profile.to_string(), name.to_string()));
    }

    /// A join joins the round that is already running: it never restamps why that
    /// round started, and the origin only changes when a new round does.
    #[test]
    fn join_round_does_not_change_origin() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let profile = "join-origin";
        let name = "join-origin.example";
        let mut model = Smart::default();
        model.domains.push(Domain::new(name));
        install(model, profile);
        let key = (profile.to_string(), name.to_string());

        let opened = begin_round(profile, name, RoundOrigin::Retrans).expect("the live row opens a slot");
        assert_eq!(opened.origin, RoundOrigin::Retrans, "a failure round is marked as one");

        let joined = join_round(profile, name, 77).expect("the running slot takes the joiner");
        assert!(joined.join_set.contains(&77), "the join itself lands");
        assert_eq!(joined.origin, RoundOrigin::Retrans, "a join never restamps the origin");
        let again = join_round(profile, name, 78).expect("the second joiner joins the same round");
        assert_eq!(again.origin, RoundOrigin::Retrans);

        let reopened = begin_round(profile, name, RoundOrigin::Normal).expect("a new round takes the slot over");
        assert_eq!(reopened.origin, RoundOrigin::Normal, "only a new round moves the origin");

        round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    #[test]
    fn due_math_respects_next_check_and_the_minimum_gap() {
        assert!(!is_due(1_000, 2_000, None, 60), "next_check in the future");
        assert!(is_due(2_000, 2_000, None, 60), "next_check reached");
        assert!(is_due(2_001, 0, None, 60));
        assert!(!is_due(10_000, 0, Some(9_000), 60), "one second apart");
        assert!(!is_due(69_999, 0, Some(10_000), 60), "just below 60 s");
        assert!(is_due(70_000, 0, Some(10_000), 60), "at 60 s");
        assert!(
            !is_due(279_999, 0, Some(10_000), 300),
            "below 90% of a 300 s interval"
        );
        assert!(is_due(280_000, 0, Some(10_000), 300), "at 90%");

        // The scheduler passes retry_interval_s(), not the user's 600 s, so a
        // tunnel row really is due after 60 s.
        let mut tunnel = sv_smart::Domain::new("tunnel.example");
        tunnel.interval_s = 600;
        tunnel.state = sv_smart::State::Tunnel;
        tunnel.exits = Some(Exits::new(vec![], true));
        assert_eq!(tunnel.retry_interval_s(), 60);
        assert!(is_due(100_000, 100_000, Some(40_000), tunnel.retry_interval_s()));
        assert_eq!(min_gap_ms(60), 60_000, "the floor wins over 54 s");
        assert_eq!(min_gap_ms(300), 270_000);
    }

    /// A live flow is not a reason to skip a timed round: a managed row is
    /// measured on its own schedule whatever its traffic looks like, because the
    /// alternative has to be in hand the moment a later breach needs it. The
    /// timed round only schedules, so measuring a healthy row cannot interrupt
    /// the traffic it happens to be carrying. What still bounds the round is the
    /// in-process floor: `MIN_GAP_MS` (60 s) between two probes of one row.
    #[cfg(windows)]
    #[test]
    fn a_live_flow_does_not_hold_back_a_timed_round() {
        let name = "timed-always-a.example";
        let (_guard, ctl) = crate::watchdog::register_flow(live_flow_meta(name));
        let mut smart = Smart::default();
        let mut entry = Domain::new(name);
        entry.interval_s = 60;
        entry.next_check_ms = 200_000;
        smart.domains.push(entry);

        let mut slots = CONCURRENCY;
        let due = due_domains(&smart, 200_000, &HashSet::new(), &HashMap::new(), &mut slots);
        assert_eq!(
            due.iter().map(|entry| entry.domain.as_str()).collect::<Vec<_>>(),
            vec![name],
            "the row is measured while its own traffic is moving"
        );
        assert!(!ctl.cancel_issued(), "the timed round schedules; it never closes a flow");

        let mut last_probe = HashMap::new();
        last_probe.insert(name.to_string(), 200_000 - 30_000);
        let mut slots = CONCURRENCY;
        assert!(
            due_domains(&smart, 200_000, &HashSet::new(), &last_probe, &mut slots).is_empty(),
            "30 s after its last probe the live flow does not make the row due early"
        );
    }

    /// With the traffic gate gone the timed round is still bounded: the cap is
    /// spent by the selector, and a row already probing is not started twice.
    #[test]
    fn the_timed_round_still_spends_the_cap_and_skips_a_probing_row() {
        let mut smart = Smart::default();
        smart.domains.push(Domain::new("timed-cap-a.example"));
        smart.domains.push(Domain::new("timed-cap-b.example"));

        let mut slots = 1;
        let due = due_domains(&smart, 900_000, &HashSet::new(), &HashMap::new(), &mut slots);
        assert_eq!(
            due.iter().map(|entry| entry.domain.as_str()).collect::<Vec<_>>(),
            vec!["timed-cap-a.example"],
            "one row per tick when one slot is left"
        );
        assert_eq!(slots, 0, "the selector pays for what it hands back");

        let mut in_flight = HashSet::new();
        in_flight.insert("timed-cap-a.example".to_string());
        let mut slots = CONCURRENCY;
        let due = due_domains(&smart, 900_000, &in_flight, &HashMap::new(), &mut slots);
        assert_eq!(
            due.iter().map(|entry| entry.domain.as_str()).collect::<Vec<_>>(),
            vec!["timed-cap-b.example"],
            "one probe per row at a time"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_healthy_flow_does_not_hold_back_a_prompted_probe() {
        // An exit-set change is a prompt: the flow that is running is exactly what
        // the user changed the route for, so nothing may hold its probe back. The
        // prompt path never consulted the old traffic gate, and the timed path no
        // longer has one either (§21): a live flow is never a reason to skip a
        // measurement.
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "timed-gate-c.example";
        clear_prompt(name);
        let (_guard, _c) = crate::watchdog::register_flow(live_flow_meta(name));
        let mut smart = Smart::default();
        smart.domains.push(Domain::new(name));
        let mut slots = CONCURRENCY;
        request_prompt(name);
        assert_eq!(
            drain_prompts(&smart, &HashSet::new(), &mut slots),
            vec![name.to_string()],
            "a live flow is not in the prompt path's way"
        );
        assert_eq!(prompt_count(name), 0, "the drain consumed the request");
    }

    /// A direct flow on one domain: the registry shape a live smart-managed flow
    /// has, for the cells that ask what a running flow does (and does not) change.
    #[cfg(windows)]
    fn live_flow_meta(domain: &str) -> crate::watchdog::FlowMeta {
        crate::watchdog::FlowMeta {
            id: 0, key: domain.into(), domain: Some(domain.into()),
            state: Some(State::Free), profile: "A".into(),
            route: Some(crate::smart::RouteId { state: State::Free, pin_fp: 1 }),
            node: None, endpoint_fp: 0, peer: None,
            target: "203.0.113.9:443".parse().unwrap(), via: "direct",
            identity: crate::watchdog::ProbeIdentity::unmanaged(
                "A",
                "203.0.113.9:443".parse().unwrap(),
                None,
                0,
            ),
        }
    }

    /// The selection ranks by the time the configured method took, not by the
    /// TCP leg: a candidate that answers later wins over one that connects
    /// faster and then stalls.
    #[test]
    fn choice_ranks_by_the_full_method_not_the_tcp_leg() {
        // (index, tcp_ms, method_ms): the 172 ms dial answered in 2091 ms, the
        // 104 ms dial in 1378 ms.
        assert_eq!(
            super::imp::choose_success(&[(0usize, 172u64, 2091u64), (1, 104, 1378)]),
            Some((1, 104, 1378)),
            "the faster dial must not win the selection"
        );
        // 4227 ms of dial plus 14 ms of TLS/HTTP still beats a 37 ms dial that
        // spent 4251 ms on the method: the budget decides together with the
        // method time, not the connect leg alone.
        assert_eq!(
            super::imp::choose_success(&[(0, 4227, 4241), (1, 37, 4251)]),
            Some((0, 4227, 4241))
        );
        assert_eq!(
            super::imp::choose_success(&[(0, 300, 400), (1, 120, 400)]),
            Some((1, 120, 400)),
            "a tie on the method falls back to the TCP leg"
        );
        assert_eq!(super::imp::choose_success(&[]), None);
    }

    #[test]
    fn an_unfinished_candidate_is_only_marked_by_a_deadline() {
        let make = || MethodAttempt {
            addr: "203.0.113.9".into(),
            source: "223.5.5.5".into(),
            ok: false,
            chosen: false,
            tested: false,
            tcp_ms: None,
            method_ms: None,
            reason: None,
        };
        let mut timed_out = vec![make()];
        super::imp::mark_unfinished(&mut timed_out, true);
        assert!(timed_out[0].tested, "a deadline miss is a tested failure");
        assert_eq!(timed_out[0].reason.as_deref(), Some("方法超时"));
    }

    #[test]
    fn resolver_failures_are_absent_only_when_the_family_is_really_empty() {
        use crate::resolve::ResolveError as E;
        assert_eq!(resolve_error_sample(&E::NoAddress), Sample::Absent);
        assert_eq!(resolve_error_sample(&E::Rcode(3)), Sample::Absent);
        for err in [
            E::InvalidName,
            E::NoResolver,
            E::Timeout,
            E::Truncated,
            E::Rcode(2),
            E::BadId,
            E::Malformed("bad"),
            E::Io("down".into()),
        ] {
            assert_eq!(
                resolve_error_sample(&err),
                Sample::Inconclusive,
                "{err} must not move a state"
            );
        }
    }

    /// With a tunnel exit allowed, a direct-family resolver failure is a direct
    /// failure (`Failed`), so the all-failed arm commits `State::Tunnel` without
    /// waiting on the tunnel leg. "No record in this family" stays `Absent` in
    /// both modes, and a row without a tunnel is untouched.
    #[test]
    fn resolve_error_is_failed_when_tunnel_enabled_and_absent_stays_absent() {
        use crate::resolve::ResolveError as E;
        assert_eq!(super::resolve_family_error_sample(&E::Timeout, true), Sample::Failed);
        assert_eq!(super::resolve_family_error_sample(&E::Timeout, false), Sample::Inconclusive);
        assert_eq!(super::resolve_family_error_sample(&E::NoAddress, true), Sample::Absent);
        assert_eq!(super::resolve_family_error_sample(&E::Rcode(3), true), Sample::Absent);
        assert_eq!(super::resolve_family_error_sample(&E::InvalidName, true), Sample::Failed);
        assert_eq!(super::resolve_family_error_sample(&E::NoResolver, false), Sample::Inconclusive);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn no_takeover_or_no_pin_is_inconclusive() {
        assert_eq!(precondition_sample(false, 7), Some(Sample::Inconclusive));
        assert_eq!(precondition_sample(true, 0), Some(Sample::Inconclusive));
        assert_eq!(precondition_sample(true, 7), None);
        assert!(precondition_reason(false, 7).is_some());
        assert!(precondition_reason(true, 0).is_some());
        assert_eq!(precondition_reason(true, 7), None);
    }

    #[test]
    fn test_report_maps_fast_failed_and_absent_with_the_candidate_table() {
        use crate::resolve::{Candidate, Family};
        let addr: std::net::IpAddr = "203.0.113.7".parse().expect("v4");
        let candidate = Candidate {
            addr,
            source: "223.5.5.5".into(),
            connect_ms: 11,
            ok: true,
        };

        let fast = serde_json::to_value(family_test(
            Family::V4,
            Sample::Fast,
            Some(addr),
            true,
            Some(12),
            vec![candidate.clone()],
            Vec::new(),
            Some(12),
            None,
        ))
        .expect("serialize");
        assert_eq!(fast["family"], "v4");
        assert_eq!(fast["sample"], "fast");
        assert_eq!(fast["chosen"], "203.0.113.7");
        assert_eq!(fast["method_ok"], true);
        assert_eq!(fast["tcp_ms"], 12);
        assert_eq!(fast["method_ms"], 12);
        assert_eq!(
            fast["candidates"][0],
            serde_json::json!({
                "addr": "203.0.113.7",
                "source": "223.5.5.5",
                "connect_ms": 11,
                "ok": true,
            })
        );
        assert!(fast.get("reason").is_none(), "no reason on a good dial");

        // Over the budget there is no slow answer: the dial is reported, the
        // method is not.
        let failed = serde_json::to_value(family_test(
            Family::V4,
            Sample::Failed,
            Some(addr),
            false,
            Some(4_001),
            vec![candidate],
            Vec::new(),
            None,
            Some("没有候选在 4000ms 预算内完成 TLS/HTTP".into()),
        ))
        .expect("serialize");
        assert_eq!(failed["sample"], "failed");
        assert_eq!(failed["method_ok"], false);
        assert_eq!(failed["tcp_ms"], 4_001);
        assert!(
            failed["method_ms"].is_null(),
            "an over-budget method has no time to show"
        );
        assert_eq!(failed["chosen"], "203.0.113.7", "the dial is still shown");

        let absent = serde_json::to_value(family_test(
            Family::V6,
            Sample::Absent,
            None,
            false,
            None,
            Vec::new(),
            Vec::new(),
            None,
            Some("no address in the requested family".into()),
        ))
        .expect("serialize");
        assert_eq!(absent["family"], "v6");
        assert_eq!(absent["sample"], "absent");
        assert_eq!(absent["method_ok"], false);
        assert!(absent["chosen"].is_null());
        assert_eq!(absent["candidates"], serde_json::json!([]));
        assert_eq!(absent["reason"], "no address in the requested family");
    }

    #[test]
    fn lf_only_templates_are_sent_as_crlf_with_a_blank_line() {
        let bytes = http_request(
            "example.com",
            "HEAD / HTTP/1.1\nHost: {host}\nConnection: close\n",
        );
        let text = String::from_utf8(bytes).expect("ascii");
        assert_eq!(
            text,
            "HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn an_already_terminated_template_gains_connection_close_without_extra_blank_lines() {
        let bytes = http_request(
            "example.com",
            "GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n",
        );
        assert_eq!(
            String::from_utf8(bytes).expect("ascii"),
            "GET /x HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn a_template_connection_policy_is_left_alone() {
        let bytes = http_request(
            "example.com",
            "GET /x HTTP/1.1\nHost: {host}\nConnection: keep-alive\n",
        );
        assert_eq!(
            String::from_utf8(bytes).expect("ascii"),
            "GET /x HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"
        );
    }

    #[test]
    fn an_empty_http_request_is_the_default_url_not_an_error() {
        let target = target_of("example.com", "", Method::Http);
        assert_eq!(target.kind, Kind::Url);
        assert!(target.tls);
        assert_eq!(target.port, 443);
        assert_eq!(target.path_and_query, "/");
        let request = String::from_utf8(url_request(&target)).unwrap();
        assert_eq!(
            request,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn a_url_keeps_scheme_port_path_and_query() {
        let https = target_of("example.com", "https://example.com/v1/models?x=1", Method::Http);
        assert_eq!(https.kind, Kind::Url);
        assert!(https.tls);
        assert_eq!(https.port, 443);
        assert_eq!(https.path_and_query, "/v1/models?x=1");
        assert_eq!(https.host_header, "example.com");

        let port = target_of("example.com", "https://example.com:8443/p?q=1", Method::Http);
        assert_eq!(port.port, 8443);
        assert_eq!(port.host_header, "example.com:8443");
        assert_eq!(port.path_and_query, "/p?q=1");

        let plain = target_of("example.com", "http://example.com/x", Method::Http);
        assert!(!plain.tls);
        assert_eq!(plain.port, 80);

        // An IPv6 literal is dialled as-is; the Host header keeps the brackets
        // the URL lost, so the server sees a valid authority.
        let v6 = target_of("example.com", "https://[::1]:8443/x", Method::Http);
        assert_eq!(v6.kind, Kind::Url);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8443);
        assert_eq!(v6.host_header, "[::1]:8443");
    }

    #[test]
    fn a_url_for_another_host_is_used_verbatim() {
        let target = target_of("example.com", "https://m.example.com/x", Method::Http);
        assert_eq!(target.kind, Kind::Url);
        assert_eq!(target.host, "m.example.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.path_and_query, "/x");
    }

    #[test]
    fn a_custom_url_resolves_its_own_host() {
        let url = target_of("example.com", "https://m.example.com/x", Method::Http);
        assert_eq!(resolve_name("example.com", &url), "m.example.com");

        let default = target_of("example.com", "", Method::Http);
        assert_eq!(resolve_name("example.com", &default), "example.com");

        let tcp = target_of("example.com", "https://m.example.com/x", Method::Tls);
        assert_eq!(resolve_name("example.com", &tcp), "example.com");
    }

    #[test]
    fn an_ip_literal_target_never_reaches_the_resolver() {
        let v6 = literal_resolved("::1", crate::resolve::Family::V6)
            .expect("an IP literal is its own answer");
        assert_eq!(v6.addrs.len(), 1);
        assert_eq!(v6.addrs[0].addr.to_string(), "::1");
        assert_eq!(v6.addrs[0].source, "literal");
        assert_eq!(v6.ttl, None);

        // The other family has nothing to dial, and must not ask DNS for it.
        let wrong = literal_resolved("::1", crate::resolve::Family::V4)
            .expect("the other family gets an empty answer, not a query");
        assert!(wrong.addrs.is_empty());

        let v4 = literal_resolved("203.0.113.9", crate::resolve::Family::V4)
            .expect("a v4 literal");
        assert_eq!(v4.addrs[0].addr.to_string(), "203.0.113.9");

        assert!(literal_resolved("m.example.com", crate::resolve::Family::V4).is_none());
    }

    #[test]
    fn a_wrong_family_literal_is_absent_not_inconclusive() {
        // A name with no address in this family is Absent: classify ignores any
        // pairing that contains Inconclusive, so a literal row could never move.
        let other_family = literal_resolved("::1", crate::resolve::Family::V4);
        assert_eq!(
            empty_report_outcome(other_family.as_ref()),
            (Sample::Absent, "该 IP 字面量不属于这个地址族")
        );

        // A real name whose ranking never produced a verdict stays untrustworthy,
        // and so does a literal of this family that got no verdict.
        assert_eq!(
            empty_report_outcome(None),
            (Sample::Inconclusive, "没有候选地址完成建连（排序超时）")
        );
        let same_family = literal_resolved("::1", crate::resolve::Family::V6);
        assert_eq!(
            empty_report_outcome(same_family.as_ref()),
            (Sample::Inconclusive, "没有候选地址完成建连（排序超时）")
        );
    }

    #[test]
    fn a_non_http_method_ignores_a_url_request() {
        let target = target_of("example.com", "https://example.com:8443/x", Method::Tls);
        assert_eq!(target.kind, Kind::Template);
        assert!(target.tls);
        assert_eq!(target.port, 443);
    }

    #[test]
    fn a_malformed_target_is_invalid_and_never_dials_443() {
        for bad in ["ftp://example.com/x", "example.com:8443", "hello"] {
            let target = target_of("example.com", bad, Method::Http);
            assert!(
                matches!(target.kind, Kind::Invalid(_)),
                "{bad} must not be treated as a target: {target:?}"
            );
            assert_eq!(target.port, 0, "{bad} must not carry a dialable port");
        }
        let zero_port = target_of("example.com", "https://example.com:0/", Method::Http);
        assert!(matches!(zero_port.kind, Kind::Invalid(_)), "port 0 must not dial");
    }

    #[test]
    fn a_pinned_template_is_sent_with_the_host_placeholder_filled() {
        let request = String::from_utf8(http_request(
            "example.com",
            "GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
        ))
        .unwrap();
        assert!(request.contains("Host: example.com\r\n"), "{request}");
        assert!(request.starts_with("GET /health HTTP/1.1\r\n"), "{request}");
    }

    #[test]
    fn a_partial_response_head_is_not_an_answer() {
        assert_eq!(response_head_len(b"HTTP/1.1 200 OK\r\nContent-Len"), None);
        let full = b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno";
        let end = response_head_len(full).expect("complete head");
        assert_eq!(&full[end..], b"no");
        assert_eq!(status_code(full), Some(404));
    }

    fn updated_domain() -> Domain {
        let mut domain = Domain::new("Example.COM.");
        domain.state = State::ForceV4;
        domain.generation = 7;
        domain.state_since_ms = 1_700_000_000_000;
        domain.next_check_ms = 1_700_000_300_000;
        domain.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe-direct".into(),
            at_ms: 1_700_000_000_000,
            target: String::new(),
            rev_stamp: 0,
        });
        domain.last = LastSamples {
            v4: Sample::Fast,
            v6: Sample::Absent,
        };
        domain
    }

    #[test]
    fn persist_merges_only_engine_owned_fields() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("merge");
        std::fs::write(&path, FIXTURE_V2).unwrap();
        let before: serde_json::Value = serde_json::from_str(FIXTURE_V2).unwrap();
        let epoch = install_active("A", &["example.com", "other.example"]);
        assert!(persist_transition(&path, &updated_domain(), "A", epoch));

        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entry = &raw["profiles"][0]["domains"][0];
        assert_eq!(entry["state"], "force_v4");
        assert_eq!(entry["generation"], 7);
        assert_eq!(entry["state_since_ms"], 1_700_000_000_000u64);
        assert_eq!(entry["next_check_ms"], 1_700_000_300_000u64);
        assert_eq!(entry["pin"]["ips"][0], "203.0.113.9");
        assert_eq!(entry["last"]["v4"], "fast");
        assert_eq!(entry["last"]["v6"], "absent");

        // User-owned fields are untouched, including ones absent from the
        // in-memory value used for the merge. A legacy `group_id` a pre-stage-3
        // file still carries is dead schema, but this writer is not the one
        // that removes it: the panel's full save is.
        assert_eq!(raw["profiles"][0]["group_id"], "A");
        assert_eq!(raw["profiles"][0]["resolvers"][0], "223.5.5.5");
        assert_eq!(entry["method"], "tls");
        assert_eq!(entry["interval_s"], 300);
        assert_eq!(entry["thresholds"]["slow_ms"], 900);
        // The exit set and the cleared legacy lock are engine-written too.
        assert_eq!(entry["manual"], false);
        assert_eq!(
            entry["exits"],
            serde_json::json!({"families": ["v4", "v6"], "tunnel": false})
        );
        assert_eq!(entry["user_note"], "keep me");
        assert_eq!(raw["unknown_top_level"]["keep"], true);
        assert_eq!(
            raw["profiles"][0]["domains"][1], before["profiles"][0]["domains"][1],
            "other entry untouched"
        );
        assert_eq!(
            raw["profiles"][1], before["profiles"][1],
            "the inactive profile keeps its bytes"
        );
        // The commit writes the store and nothing else: the dead curve file a
        // pre-removal build used to keep beside it does not come back.
        assert!(
            !path.with_file_name("smart-baseline.json").exists(),
            "a committed round recreates no legacy curve file"
        );
        cleanup(&path);
    }

    #[test]
    fn legacy_row_exit_set_survives_an_engine_transition() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("legacy-exits");
        std::fs::write(&path, FIXTURE_V2).unwrap();
        let epoch = install_active("A", &["example.com", "other.example"]);

        // The load path derives the exit set from the legacy manual/state pair
        // and clears the lock. This is the state an automatic round starts from.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut row = sv_smart::SmartFile::from_json(&text)
            .unwrap()
            .profile_smart("A")
            .unwrap()
            .domains[0]
            .clone();
        assert_eq!(row.exit_set(), Exits::new(Vec::new(), true));
        assert!(!row.manual, "the legacy lock is cleared on load");

        // A round commits a different state. If the write left `exits` out, the
        // next reload would re-derive the legacy set from this new state
        // (force_v6 would become v6-only) instead of keeping the migrated
        // selection.
        row.state = State::ForceV6;
        row.generation = 8;
        assert!(persist_transition(&path, &row, "A", epoch));

        let text = std::fs::read_to_string(&path).unwrap();
        let reloaded = sv_smart::SmartFile::from_json(&text)
            .unwrap()
            .profile_smart("A")
            .unwrap();
        assert_eq!(
            reloaded.domains[0].exit_set(),
            Exits::new(Vec::new(), true),
            "the migrated exit set must not be recomputed from the new state"
        );
        assert_eq!(reloaded.domains[0].state, State::ForceV6);
        assert!(!reloaded.domains[0].manual, "manual stays cleared on disk");

        let raw: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(raw["profiles"][0]["domains"][0]["manual"], false);
        cleanup(&path);
    }

    #[test]
    fn probe_persistence_updates_only_the_active_profile() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("two-profiles");
        std::fs::write(&path, FIXTURE_V2).unwrap();
        let before: serde_json::Value = serde_json::from_str(FIXTURE_V2).unwrap();
        let epoch = install_active("A", &["example.com", "other.example"]);

        assert!(persist_transition_at(
            &path,
            "example.com",
            &updated_domain(),
            "A",
            epoch
        ));

        let text = std::fs::read_to_string(&path).unwrap();
        let file = sv_smart::SmartFile::from_json(&text).unwrap();
        assert!(
            file.profile_smart("A").unwrap().domains[0].pin.is_some(),
            "the active profile takes the new pin"
        );
        assert_eq!(
            file.profile_smart("A").unwrap().domains[0].state,
            State::ForceV4
        );
        let raw: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            raw["profiles"][1], before["profiles"][1],
            "the other profile is byte-for-value identical"
        );
        assert_eq!(raw["profiles"][1]["profile_note"], "keep me");
        cleanup(&path);
    }

    /// The window the round identity closes: a round for A commits while A is
    /// live, an activation of B lands before the blocking write runs, and **both
    /// groups list the same domain**. The row itself cannot tell the two profiles
    /// apart, so the writer has to check the identity it was handed rather than
    /// ask the live routing which profile it owns at write time.
    #[test]
    fn a_committed_round_cannot_persist_into_the_group_that_replaced_it() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _probe = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _smart = crate::smart::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("activate-race");
        // B lists the same domain A's round measured: the shape that turns a
        // profile-blind writer into a cross-profile write.
        let fixture = FIXTURE_V2.replace("\"domain\": \"b.example.com\"", "\"domain\": \"example.com\"");
        std::fs::write(&path, &fixture).unwrap();
        let before: serde_json::Value = serde_json::from_str(&fixture).unwrap();

        let mut domain = Domain::new("example.com");
        domain.state = State::ForceV4;
        domain.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        domain.pin = None;
        let mut model = sv_smart::Smart::default();
        model.domains = vec![domain];
        let epoch = install(model, "A");

        let spec = super::imp::ProbeSpec {
            domain: "example.com".to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of("example.com", "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };
        let v4 = ProbeFamily {
            sample: Sample::Fast,
            addr: Some("203.0.113.9".into()),
            method_ms: Some(9),
            tcp_ms: Some(9),
            ok: true,
        };
        let v6 = ProbeFamily {
            sample: Sample::NotMeasured,
            addr: None,
            method_ms: None,
            tcp_ms: None,
            ok: false,
        };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, v6), 1_000, 0)
            .expect("the round commits while A is live");

        // The same write with the identity still live does land, so the refusal
        // below is the identity check and not a writer that never writes.
        assert!(
            persist_transition(&path, &updated, "A", epoch),
            "A is still the live profile"
        );
        let landed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(landed["profiles"][0]["domains"][0]["state"], "force_v4");
        assert_eq!(
            landed["profiles"][1], before["profiles"][1],
            "B's row is untouched while A is live"
        );

        // The activation lands in the gap before the blocking write runs: B is
        // live now, with its own row for the very same domain.
        let mut b_model = sv_smart::Smart::default();
        b_model.domains = vec![Domain::new("example.com")];
        let pipeline = sv_rules::policy::Policy::seeded()
            .active_pipeline()
            .cloned()
            .expect("the seeded policy has a group");
        let activated = crate::install_routing(crate::RoutingUpdate::Activate {
            profile: "B",
            smart: std::sync::Arc::new(b_model),
            pipeline: std::sync::Arc::new(pipeline),
        });
        assert!(activated > epoch, "an activation is a new identity");

        assert!(
            !persist_transition(&path, &updated, "A", epoch),
            "A's round must not write the group that replaced it"
        );
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            raw["profiles"][1], before["profiles"][1],
            "B's row never took A's sample: {}",
            raw["profiles"][1]
        );
        assert_eq!(raw, landed, "and nothing else moved either");

        install(sv_smart::Smart::default(), "");
        cleanup(&path);
    }

    #[test]
    fn a_padded_group_name_in_the_file_is_still_the_active_profile() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The policy parser trims group names; a hand-edited store may not have
        // been. The probe still owns that slot, and it leaves the stored name
        // exactly as the user wrote it.
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("padded-group");
        let text = FIXTURE_V2.replace("\"group\": \"A\"", "\"group\": \" A \"");
        std::fs::write(&path, &text).unwrap();
        let epoch = install_active("A", &["example.com", "other.example"]);

        assert!(
            persist_transition_at(&path, "example.com", &updated_domain(), "A", epoch),
            "the padded slot is the active profile's slot"
        );

        let text = std::fs::read_to_string(&path).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(raw["profiles"][0]["group"], " A ", "the padding survives the write");
        let written = serde_json::from_value::<sv_smart::Profile>(
            raw["profiles"][0].clone(),
        )
        .expect("the padded slot still parses");
        assert_eq!(
            written.domains[0].state,
            State::ForceV4,
            "the padded slot took the new state"
        );
        assert!(written.domains[0].pin.is_some(), "and the new pin");
        let before: serde_json::Value = serde_json::from_str(FIXTURE_V2).unwrap();
        assert_eq!(
            raw["profiles"][1], before["profiles"][1],
            "the other profile is byte-for-value identical"
        );
        cleanup(&path);
    }

    #[test]
    fn a_probe_never_rewrites_a_v1_file() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Migrating the store is the load path's job; a probe result must not
        // half-convert a file the engine has not migrated yet.
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("v1");
        std::fs::write(&path, FIXTURE).unwrap();
        let epoch = install_active("A", &["example.com"]);
        assert!(!persist_transition(&path, &updated_domain(), "A", epoch));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), FIXTURE);
        cleanup(&path);
    }

    #[test]
    fn persist_skips_an_unknown_domain_without_touching_the_bytes() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("unknown");
        std::fs::write(&path, FIXTURE_V2).unwrap();
        let epoch = install_active("A", &["example.com"]);
        let mut missing = updated_domain();
        missing.domain = "missing.example".into();
        assert!(!persist_transition(&path, &missing, "A", epoch));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), FIXTURE_V2);
        cleanup(&path);
    }

    #[test]
    fn persist_leaves_a_malformed_or_missing_file_alone() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = install_active("A", &["example.com"]);

        let path = temp_path("malformed");
        let broken = "{ this is not json";
        std::fs::write(&path, broken).unwrap();
        assert!(!persist_transition(&path, &updated_domain(), "A", epoch));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
        cleanup(&path);

        let missing = temp_path("missing");
        assert!(!persist_transition(&missing, &updated_domain(), "A", epoch));
        assert!(!missing.exists(), "a missing file must not be created");
        cleanup(&missing);
    }

    #[test]
    fn a_pin_change_is_persisted_even_without_a_transition() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // `install` publishes the routing snapshot and queues a prompt for exit
        // changes; serialize with the smart tests.
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut domain = Domain::new("pin-persist.example");
        domain.state = sv_smart::State::ForceV4;
        domain.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        domain.pin = None;
        let mut model = sv_smart::Smart::default();
        model.domains = vec![domain];
        let epoch = install(model, "A");

        let spec = super::imp::ProbeSpec {
            domain: "pin-persist.example".to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of("pin-persist.example", "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let v6 = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, v6), 1_000, 0)
            .expect("a pin change must be returned for persistence");
        assert_eq!(updated.pin.as_ref().and_then(|p| p.ips.first()).map(String::as_str), Some("203.0.113.9"));
        assert_eq!(updated.generation, 0, "pin refresh is not a state transition");

        // A later round that measures the same address must not rewrite the
        // file: the watcher would otherwise run a second hosts sync per round.
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let v6 = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        assert!(
            super::imp::update_live(
                &spec,
                Sample::Fast,
                Sample::NotMeasured,
                TunnelSample::NotMeasured,
                (v4, v6),
                2_000,
                0
            )
            .is_none(),
            "the same address with a new at_ms must not be persisted again"
        );
    }

    /// §7 condition 4: a direct commit exists only once the hosts record for
    /// the committed address is on disk. Every other condition passing is not
    /// enough — that is the difference between a commit and a plan.
    #[cfg(windows)]
    #[test]
    fn the_direct_receipt_requires_the_committed_address_in_the_written_records() {
        let name = "receipt-direct.example";
        let mut entry = Domain::new(name);
        entry.state = State::ForceV4;
        entry.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        entry.selection_rev = 3;
        entry.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1_000,
            target: String::new(),
            rev_stamp: 3,
        });
        let hosts = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "203.0.113.9".into(),
            }],
            ..Default::default()
        };
        let receipt = super::imp::commit_receipt(name, &entry, true, &hosts)
            .expect("state, pin, row, record and flush all line up");
        assert_eq!(
            receipt,
            super::imp::CommitReceipt::Direct {
                rev: 3,
                family: sv_smart::Family::V4,
                addr: "203.0.113.9".into(),
                hosts: hosts.clone(),
            },
            "the receipt carries the published rev and the address it verified"
        );

        // A write that landed a different address is not this commit.
        let missed = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "203.0.113.70".into(),
            }],
            ..Default::default()
        };
        assert!(
            super::imp::commit_receipt(name, &entry, true, &missed).is_none(),
            "a hosts write that misses the committed address yields no receipt"
        );

        // A row that was never persisted, an unapplied write, and a write whose
        // resolver-cache flush failed each fail a mandatory condition.
        assert!(
            super::imp::commit_receipt(name, &entry, false, &hosts).is_none(),
            "condition 2: the row must be on disk"
        );
        let unapplied = crate::hosts_file::Outcome { applied: false, ..hosts.clone() };
        assert!(
            super::imp::commit_receipt(name, &entry, true, &unapplied).is_none(),
            "condition 3: nothing was applied"
        );
        let flush_failed = crate::hosts_file::Outcome {
            error: Some("resolver cache flush failed".into()),
            ..hosts
        };
        assert!(
            super::imp::commit_receipt(name, &entry, true, &flush_failed).is_none(),
            "condition 5: a flush failure surfaces in the outcome"
        );
    }

    /// M2: the tunnel commit is verified by the **absence** of the record. A
    /// surviving entry keeps the client resolving the dead direct address, so
    /// the validated tunnel would never be used.
    #[cfg(windows)]
    #[test]
    fn the_tunnel_receipt_is_verified_by_the_record_being_gone() {
        let name = "receipt-tunnel.example";
        let mut entry = Domain::new(name);
        entry.state = State::Tunnel;
        entry.exits = Some(Exits::new(vec![], true));
        entry.selection_rev = 5;
        entry.pin = None;
        let hosts = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: "other.example".into(),
                ip: "203.0.113.4".into(),
            }],
            ..Default::default()
        };
        let receipt = super::imp::commit_receipt(name, &entry, true, &hosts)
            .expect("the tunnel state is installed and the record is gone");
        assert_eq!(
            receipt,
            super::imp::CommitReceipt::Tunnel { rev: 5, hosts: hosts.clone() },
            "the tunnel receipt carries the same published rev"
        );
        assert_eq!(receipt.rev(), 5);

        // The old record survived the sync: no receipt, whatever else happened.
        let survived = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "203.0.113.9".into(),
            }],
            ..Default::default()
        };
        assert!(super::imp::commit_receipt(name, &entry, true, &survived).is_none());

        // Condition 1: a tunnel commit withdraws the pin. One that left a
        // direct address installed is not a tunnel commit.
        let mut with_pin = entry.clone();
        with_pin.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 5,
        });
        assert!(super::imp::commit_receipt(name, &with_pin, true, &hosts).is_none());
    }

    /// §4 (M4): the stored round is published only after the receipt, and it
    /// carries the rev the receipt published. An unverified commit records
    /// nothing, so the previously stored round — the one the live row still
    /// agrees with — stays available to the planner.
    #[cfg(windows)]
    #[test]
    fn a_round_is_recorded_only_once_its_commit_verifies() {
        let name = "record-order.example";
        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch: 0,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };
        // The round the planner may still use, from the previous commit.
        record_last_probe(
            name,
            LastProbe {
                at_ms: 1,
                target: String::new(),
                v4: ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.1".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true },
                v6: ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false },
                selected: Some(Selected {
                    family: sv_smart::Family::V4,
                    addr: "203.0.113.1".into(),
                    method_ms: Some(9),
                    tcp_ms: Some(9),
                }),
                selection_rev: 1,
                tunnel: sv_smart::TunnelSample::NotMeasured,
            },
        );

        let mut updated = Domain::new(name);
        updated.state = State::ForceV4;
        updated.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        updated.selection_rev = 2;
        updated.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 3_000,
            target: String::new(),
            rev_stamp: 2,
        });
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(11), tcp_ms: Some(4), ok: true };
        let probes = (
            v4,
            ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false },
        );

        // The hosts write missed the address: the commit is not verified.
        let missed = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "203.0.113.70".into(),
            }],
            ..Default::default()
        };
        assert!(
            super::imp::record_committed_round(&spec, &updated, &probes, 3_000, true, &missed, TunnelSample::NotMeasured)
                .is_none(),
            "an unverified commit owes no round"
        );
        let stored = last_probe(name).expect("the previous round is still there");
        assert_eq!(stored.at_ms, 1, "a failed commit cannot replace the round");
        assert_eq!(
            stored.selected.as_ref().map(|s| s.addr.as_str()),
            Some("203.0.113.1"),
            "so hosts still sees the address the live row agrees with"
        );

        // The same commit, this time with the record on disk.
        let landed = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "203.0.113.9".into(),
            }],
            ..Default::default()
        };
        let receipt = super::imp::record_committed_round(&spec, &updated, &probes, 3_000, true, &landed, TunnelSample::NotMeasured)
            .expect("the record confirms the commit");
        assert_eq!(receipt.rev(), 2);
        let stored = last_probe(name).expect("the round is published");
        assert_eq!(stored.at_ms, 3_000);
        assert_eq!(
            stored.selection_rev, 2,
            "the stored round carries the rev the receipt published"
        );
        assert_eq!(
            stored.selected.as_ref().map(|s| (s.addr.as_str(), s.family, s.method_ms, s.tcp_ms)),
            Some(("203.0.113.9", sv_smart::Family::V4, Some(11), Some(4))),
            "selected mirrors the pin the commit installed, with this round's timings"
        );
        assert_eq!(stored.tunnel, sv_smart::TunnelSample::NotMeasured);
        assert_eq!(stored.target, resolve_name(name, &spec.target));
    }

    /// The §16 verdict travels with the round that measured it: the stored round
    /// keeps the tunnel sample this round produced, so what the planner and §15.4
    /// read about the tunnel is the verdict of the row they are looking at.
    #[cfg(windows)]
    #[test]
    fn a_stored_round_keeps_this_rounds_tunnel_verdict() {
        let name = "record-tunnel.example";
        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch: 0,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };
        let mut updated = Domain::new(name);
        updated.state = State::Tunnel;
        updated.exits = Some(Exits::new(vec![sv_smart::Family::V4], true));
        updated.selection_rev = 3;
        // A tunnel commit installs the state and withdraws the pin (§4), so its
        // receipt is verified by the hosts record's **absence**.
        updated.pin = None;
        let probes = (
            ProbeFamily { sample: Sample::Failed, addr: Some("203.0.113.31".into()), method_ms: None, tcp_ms: Some(6), ok: false },
            ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false },
        );
        let withdrawn = crate::hosts_file::Outcome {
            applied: true,
            written_pins: Vec::new(),
            ..Default::default()
        };
        super::imp::record_committed_round(&spec, &updated, &probes, 7_000, true, &withdrawn, TunnelSample::Validated)
            .expect("a validated tunnel commit owes no hosts record");
        let stored = last_probe(name).expect("the round is published");
        assert_eq!(
            stored.tunnel,
            sv_smart::TunnelSample::Validated,
            "the tunnel verdict this round measured is the one stored with it"
        );
        assert!(
            stored.selected.is_none(),
            "a tunnel commit has no direct exit to name"
        );

        // The next round moves the row back to a direct pin without re-measuring
        // the tunnel; it records its own (absent) verdict instead of inheriting
        // the older `Validated`.
        updated.state = State::ForceV4;
        updated.selection_rev = 4;
        updated.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.31".into()],
            source: "probe".into(),
            at_ms: 9_000,
            target: String::new(),
            rev_stamp: 4,
        });
        let probes = (
            ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.31".into()), method_ms: Some(13), tcp_ms: Some(6), ok: true },
            ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false },
        );
        let landed = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "203.0.113.31".into(),
            }],
            ..Default::default()
        };
        super::imp::record_committed_round(&spec, &updated, &probes, 9_000, true, &landed, TunnelSample::NotMeasured)
            .expect("the record confirms the direct commit");
        let stored = last_probe(name).expect("the newer round replaces it");
        assert_eq!(stored.at_ms, 9_000);
        assert_eq!(
            stored.tunnel,
            sv_smart::TunnelSample::NotMeasured,
            "a round that did not measure the tunnel does not inherit the old verdict"
        );
    }

    /// A pin this round did not install must not borrow this round's timings:
    /// `selected` describes the committed address, and those numbers were
    /// measured against a different one.
    #[cfg(windows)]
    #[test]
    fn a_kept_pin_carries_no_timings_from_the_round_that_kept_it() {
        let name = "kept-pin-timings.example";
        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch: 0,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };
        let mut updated = Domain::new(name);
        updated.state = State::ForceV4;
        updated.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        updated.selection_rev = 4;
        updated.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 1,
        });
        let probes = (
            ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.10".into()), method_ms: Some(7), tcp_ms: Some(3), ok: true },
            ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false },
        );
        let landed = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "203.0.113.9".into(),
            }],
            ..Default::default()
        };
        let receipt = super::imp::record_committed_round(&spec, &updated, &probes, 5_000, true, &landed, TunnelSample::NotMeasured)
            .expect("the record matches the kept pin");
        let stored = last_probe(name).expect("recorded");
        assert_eq!(receipt.rev(), 4);
        assert_eq!(
            stored.selected.as_ref().map(|s| (s.addr.as_str(), s.method_ms, s.tcp_ms)),
            Some(("203.0.113.9", None, None)),
            "the address is the pin's, the timings are not"
        );
    }

    /// A helper for the selection-identity tests: publish `row` as the live
    /// profile and hand back the round identity that names it. The row's own
    /// exit set decides what a single measurement means, so each test builds it.
    fn rev_setup(row: Domain, families: Vec<sv_smart::Family>) -> (super::imp::ProbeSpec, u64) {
        let name = row.domain.clone();
        let mut model = Smart::default();
        model.domains = vec![row];
        let epoch = install(model, "A");
        (
            super::imp::ProbeSpec {
                domain: name.clone(),
                method: Method::Tls,
                request: String::new(),
                auto_http: false,
                target: target_of(&name, "", Method::Tls),
                resolvers: Vec::new(),
                slow_ms: 800,
                generation: 0,
                profile: "A".to_string(),
                epoch,
                families,
                tunnel: false,
            },
            epoch,
        )
    }

    /// A row that is already ForceV4 with v4 as its only exit, so measuring one
    /// address is a pin move without a state change.
    #[cfg(windows)]
    fn force_v4_row(name: &str) -> Domain {
        let mut row = Domain::new(name);
        row.state = State::ForceV4;
        row.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        row.pin = None;
        row
    }

    /// Design §6: the rev is the identity of the committed choice, so it moves
    /// exactly when the choice moves. A re-measurement of the same address is
    /// not a new choice, and a pin committed in the same closure always carries
    /// the rev it was committed at (§8 step 3 depends on that equality).
    #[cfg(windows)]
    #[test]
    fn the_selection_rev_bumps_once_per_real_move() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "rev-move.example";
        let (spec, _epoch) = rev_setup(force_v4_row(name), vec![sv_smart::Family::V4]);
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };

        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched.clone()), 1_000, 0)
            .expect("the first address is a move");
        assert_eq!(updated.selection_rev, 1, "installing an address is a move");
        assert_eq!(
            updated.pin.as_ref().map(|pin| pin.rev_stamp),
            Some(1),
            "a freshly committed pin is stamped with the rev it was committed at"
        );

        // The next poll measures the same address: `at_ms` moves, the decision
        // does not, so the rev must not churn (§6).
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        assert!(
            super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched.clone()), 2_000, 0)
                .is_none(),
            "a re-stamp writes nothing"
        );
        let live = crate::routing_snapshot();
        let row = &live.smart.domains[0];
        assert_eq!(row.selection_rev, 1, "an at_ms-only re-stamp is not a move");
        assert_eq!(
            row.pin.as_ref().map(|pin| pin.rev_stamp),
            Some(row.selection_rev),
            "a pin re-committed this round still matches the live rev"
        );

        // A different address is a move again.
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.10".into()), method_ms: Some(4), tcp_ms: Some(4), ok: true };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched), 3_000, 0)
            .expect("the new address is a move");
        assert_eq!(updated.selection_rev, 2, "a family/address change bumps the rev");
        assert_eq!(updated.pin.as_ref().map(|pin| pin.rev_stamp), Some(2));

        install(sv_smart::Smart::default(), "A");
    }

    /// §6/§8: a row upgraded from before the rev carries a pin with no stamp.
    /// The first round that re-measures that very address stamps it with the
    /// row's rev — without calling the keep a move — so from then on the live
    /// choice can be trusted. A pin this round did **not** install keeps its old
    /// stamp and stays refused.
    #[cfg(windows)]
    #[test]
    fn a_legacy_pin_adopts_the_row_rev_only_when_this_round_installs_it() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "legacy-rev.example";
        let mut row = force_v4_row(name);
        row.selection_rev = 5;
        row.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            // The name this pin was measured against, so the round below is a
            // re-measurement of the same decision and not a move.
            target: name.to_string(),
            rev_stamp: 0,
        });
        let (spec, _epoch) = rev_setup(row, vec![sv_smart::Family::V4]);
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };

        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched), 2_000, 0)
            .expect("the adopted stamp is a change worth persisting, the address is not");
        assert_eq!(updated.selection_rev, 5, "re-measuring the pin invents no move");
        assert_eq!(
            updated.pin.as_ref().map(|pin| pin.rev_stamp),
            Some(5),
            "the address this round installed is stamped with the live rev"
        );
        let live = crate::routing_snapshot();
        let row = &live.smart.domains[0];
        assert_eq!(row.selection_rev, 5, "re-measuring the pin invents no move");
        assert_eq!(
            row.pin.as_ref().map(|pin| pin.rev_stamp),
            Some(5),
            "and the live row carries it"
        );

        install(sv_smart::Smart::default(), "A");
    }

    /// B5: `update_live` retries against a fresh snapshot, so the live row may
    /// already be ahead of the round that started earlier. The bump must come
    /// from the entry being mutated — never `base + 1` — or two commits could
    /// publish the same rev and a close could act on a superseded decision.
    #[cfg(windows)]
    #[test]
    fn the_rev_is_derived_from_the_live_row_not_from_the_round() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "rev-ahead.example";
        // The live row is already ahead of anything an older round could carry:
        // it has moved four times since, and its pin was committed at 9.
        let mut row = force_v4_row(name);
        row.selection_rev = 9;
        row.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.1".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 9,
        });
        let (spec, _epoch) = rev_setup(row, vec![sv_smart::Family::V4]);

        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched), 1_000, 0)
            .expect("a new address over a row that already moved is still a move");
        assert_eq!(
            updated.selection_rev, 10,
            "the bump comes from the live entry, not from a copy the round carried"
        );
        assert_eq!(
            updated.pin.as_ref().map(|pin| pin.rev_stamp),
            Some(10),
            "and the published token is that same number"
        );

        install(sv_smart::Smart::default(), "A");
    }

    /// M3: without the persistence half, the rev resets on every write and the
    /// ordering guard silently degrades. The pin stamp rides inside the pin
    /// object, so only one new key has to be whitelisted.
    #[cfg(windows)]
    #[test]
    fn the_selection_rev_survives_a_write_and_a_reload() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "example.com";
        let path = temp_path("selection-rev");
        std::fs::write(&path, FIXTURE_V2).unwrap();
        let epoch = install_active("A", &[name]);
        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched), 1_000, 0)
            .expect("the round commits");
        assert_eq!(updated.selection_rev, 1);
        assert!(persist_transition(&path, &updated, "A", epoch), "the row is written");

        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            raw["profiles"][0]["domains"][0]["selection_rev"],
            serde_json::json!(1),
            "the writer must not drop the rev"
        );
        let reloaded = profile_of(&path, "A");
        assert_eq!(reloaded.domains[0].selection_rev, 1, "and the loader reads it back");
        assert_eq!(
            reloaded.domains[0].pin.as_ref().map(|pin| pin.rev_stamp),
            Some(1),
            "the pin stamp round-trips inside the pin object"
        );

        // A store written before this field existed is still readable, at 0.
        let legacy = sv_smart::SmartFile::from_json(FIXTURE_V2)
            .unwrap()
            .profile_smart("A")
            .expect("the fixture has an A profile");
        assert_eq!(legacy.domains[0].selection_rev, 0, "an old row has no rev yet");
        assert_eq!(
            legacy.domains[0].pin.as_ref().map(|pin| pin.rev_stamp),
            Some(0),
            "and an old pin has no stamp"
        );

        install(sv_smart::Smart::default(), "A");
        cleanup(&path);
    }

    /// §6: a stamp this round adopted has to reach the store. A legacy pin whose
    /// address stays stable would otherwise stay legacy forever — the file says
    /// `rev_stamp 0` while the row sits at 5 — and §8 step 3 would refuse the
    /// row's own live choice after every restart. Persisting the stamp must not
    /// pretend the address moved.
    #[cfg(windows)]
    #[test]
    fn an_adopted_stamp_survives_a_write_and_a_reload() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "example.com";
        let path = temp_path("adopted-stamp");
        // A row the engine moved five times, whose pin predates the stamp and
        // still holds the address the next round measures again. `generation`
        // and the exit set match what the round below carries, so the round is
        // accepted and changes nothing but the stamp.
        std::fs::write(
            &path,
            r#"{
  "version": 2,
  "profiles": [
    {
      "group": "A",
      "resolvers": [],
      "domains": [
        {
          "domain": "example.com",
          "method": "tls",
          "state": "force_v4",
          "manual": false,
          "exits": {"families": ["v4"], "tunnel": false},
          "selection_rev": 5,
          "pin": {"family": "v4", "ips": ["203.0.113.9"], "source": "probe", "at_ms": 1, "target": "example.com", "rev_stamp": 0}
        }
      ]
    }
  ]
}"#,
        )
        .unwrap();
        let target = target_of(name, "", Method::Tls);
        let model = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap())
            .expect("the store is a v2 file")
            .profile_smart("A")
            .expect("A has a profile");
        let epoch = install(model, "A");
        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target,
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };

        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched), 2_000, 0)
            .expect("an adopted stamp is a change worth persisting");
        assert_eq!(updated.selection_rev, 5, "keeping the address invents no move");
        assert_eq!(updated.pin.as_ref().map(|pin| pin.rev_stamp), Some(5));
        assert!(
            persist_transition(&path, &updated, "A", epoch),
            "the row is written"
        );

        let reloaded = profile_of(&path, "A");
        assert_eq!(reloaded.domains[0].selection_rev, 5, "the rev stayed put");
        assert_eq!(
            reloaded.domains[0].pin.as_ref().map(|pin| pin.rev_stamp),
            Some(5),
            "the adopted stamp is on disk, so a restart does not lose it"
        );

        install(sv_smart::Smart::default(), "A");
        cleanup(&path);
    }

    /// §4: a chosen address the quarantine already covers is not a reason to
    /// keep the old pin. The row loses its pin (a real move) and never
    /// publishes the quarantined address.
    #[cfg(windows)]
    #[test]
    fn a_quarantined_winner_does_not_keep_the_previous_pin() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "quarantine-winner.example";
        let mut row = force_v4_row(name);
        row.selection_rev = 3;
        row.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 1,
        });
        let (spec, _epoch) = rev_setup(row, vec![sv_smart::Family::V4]);
        mark_address_bad("A", name, "203.0.113.10".parse::<std::net::IpAddr>().unwrap());

        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.10".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, untouched), 1_000, 0);

        let live = crate::routing_snapshot();
        let row = &live.smart.domains[0];
        assert!(
            row.pin.is_none(),
            "a winner the quarantine already covers leaves no pin and no hosts record"
        );
        assert_eq!(row.selection_rev, 4, "withdrawing the previous pin is a move");
        assert!(updated.is_some(), "the withdrawal is worth committing");
        assert!(updated.unwrap().pin.is_none());

        clear_bad_pin("A", name);
        install(sv_smart::Smart::default(), "A");
    }

    /// §4: quarantining the pinned address withdraws the pin immediately and
    /// keeps it withdrawn when the failed round finds no alternative.
    #[cfg(windows)]
    #[test]
    fn a_quarantine_with_no_alternative_withdraws_pin_and_hosts() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "quarantine-none.example";
        let mut row = force_v4_row(name);
        row.state = State::Free;
        row.pin = Some(Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 0,
        });
        let (spec, _epoch) = rev_setup(row, vec![sv_smart::Family::V4]);
        mark_address_bad("A", name, "203.0.113.9".parse::<std::net::IpAddr>().unwrap());

        let failed = ProbeFamily { sample: Sample::Failed, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(&spec, Sample::Failed, Sample::NotMeasured, TunnelSample::NotMeasured, (failed, untouched), 1_000, 0);

        let live = crate::routing_snapshot();
        let row = &live.smart.domains[0];
        assert!(
            row.pin.is_none(),
            "a quarantined address is never kept as pin or hosts record"
        );
        assert_eq!(row.selection_rev, 1, "the quarantine withdrawal is a move");
        assert!(
            updated.is_none(),
            "the failed round finds nothing new to write"
        );

        clear_bad_pin("A", name);
        install(sv_smart::Smart::default(), "A");
    }

    /// A round that fails without finding a new address must keep the last
    /// published pin when the row stays out of the tunnel: dropping it would
    /// erase the managed hosts record on one transient failure.
    #[test]
    fn a_direct_transition_without_a_new_pin_keeps_the_previous_one() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "keep-pin.example";
        let old_pin = Pin {
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".into()],
            source: "probe".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 0,
        };
        let make_spec = |epoch| super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };
        let failed = ProbeFamily { sample: Sample::Failed, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let untouched = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };

        // v4 dial failed and the tunnel is off: ForceV4 -> Free commits, but
        // there is no new address, so the old pin must survive.
        let mut row = Domain::new(name);
        row.state = State::ForceV4;
        row.exits = Some(Exits::new(vec![sv_smart::Family::V4], false));
        row.pin = Some(old_pin.clone());
        let mut model = sv_smart::Smart::default();
        model.domains = vec![row];
        let epoch = install(model, "A");
        let updated = super::imp::update_live(
            &make_spec(epoch),
            Sample::Failed,
            Sample::NotMeasured,
            TunnelSample::NotMeasured,
            (failed.clone(), untouched.clone()),
            2_000,
            0,
        )
        .expect("ForceV4 -> Free is a committed transition");
        assert_eq!(updated.state, State::Free);
        assert_eq!(
            updated.pin,
            Some(old_pin.clone()),
            "a no-tunnel failure keeps the last published pin"
        );
        assert_eq!(
            crate::routing_snapshot().smart.domains[0].pin,
            Some(old_pin.clone()),
            "the live row keeps it too"
        );

        // The tunnel exit has no direct address: committing it clears the pin.
        let mut row = Domain::new(name);
        row.state = State::ForceV4;
        row.exits = Some(Exits::new(vec![sv_smart::Family::V4], true));
        row.pin = Some(old_pin);
        let mut model = sv_smart::Smart::default();
        model.domains = vec![row];
        let epoch = install(model, "A");
        let updated = super::imp::update_live(
            &make_spec(epoch),
            Sample::Failed,
            Sample::NotMeasured,
            TunnelSample::Validated,
            (failed, untouched),
            3_000,
            0,
        )
        .expect("ForceV4 -> Tunnel is a committed transition");
        assert_eq!(updated.state, State::Tunnel);
        assert!(updated.pin.is_none(), "the tunnel exit clears the direct pin");
        assert!(
            crate::routing_snapshot().smart.domains[0].pin.is_none(),
            "the live row clears it too"
        );
    }

    #[test]
    fn a_round_pin_records_the_name_it_measured() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // `install` publishes the routing snapshot; serialize with the smart
        // tests like the other `update_live` test does.
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "target-pin.example";
        let mut model = sv_smart::Smart::default();
        model.domains = vec![Domain::new(name)];
        let epoch = install(model, "A");

        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch,
            families: vec![sv_smart::Family::V4, sv_smart::Family::V6],
            tunnel: false,
        };
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true };
        let v6 = ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false };
        let updated = super::imp::update_live(&spec, Sample::Fast, Sample::NotMeasured, TunnelSample::NotMeasured, (v4, v6), 1_000, 0)
            .expect("a fresh pin is a change worth committing");
        assert_eq!(
            updated.pin.as_ref().map(|pin| pin.target.as_str()),
            Some(resolve_name(&spec.domain, &spec.target).as_str()),
            "the pin records the exact name resolution used"
        );

        install(sv_smart::Smart::default(), "A");
    }

    /// §4/§7: the retired contract was "every round overwrites the stored one".
    /// The live contract is "a round is stored once its commit receipt verifies",
    /// so what the planner is left with is a **failed** round — this family
    /// answered nothing — that still committed an address through the other one,
    /// carrying the rev the receipt published. A round that verifies nothing
    /// leaves the prior round alone; `a_round_is_recorded_only_once_its_commit_verifies`
    /// covers that half.
    #[test]
    fn a_verified_failed_round_replaces_the_previous_last_probe() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "last-probe.example";
        record_last_probe(
            name,
            LastProbe {
                at_ms: 10,
                target: String::new(),
                v4: ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true },
                v6: ProbeFamily { sample: Sample::Fast, addr: Some("2001:db8::9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true },
                selected: Some(Selected {
                    family: sv_smart::Family::V6,
                    addr: "2001:db8::9".into(),
                    method_ms: Some(9),
                    tcp_ms: Some(9),
                }),
                selection_rev: 1,
                tunnel: sv_smart::TunnelSample::NotMeasured,
            },
        );
        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "A".to_string(),
            epoch: 0,
            families: vec![sv_smart::Family::V4, sv_smart::Family::V6],
            tunnel: false,
        };
        // The v4 family stopped answering; the row moved to the v6 address it
        // already served, and that commit wrote the record.
        let mut updated = Domain::new(name);
        updated.state = State::ForceV6;
        updated.exits = Some(Exits::new(
            vec![sv_smart::Family::V4, sv_smart::Family::V6],
            false,
        ));
        updated.selection_rev = 2;
        updated.pin = Some(Pin {
            family: sv_smart::Family::V6,
            ips: vec!["2001:db8::9".into()],
            source: "probe".into(),
            at_ms: 20,
            target: String::new(),
            rev_stamp: 2,
        });
        let probes = (
            ProbeFamily { sample: Sample::Absent, addr: None, method_ms: None, tcp_ms: None, ok: false },
            ProbeFamily { sample: Sample::Fast, addr: Some("2001:db8::9".into()), method_ms: Some(9), tcp_ms: Some(9), ok: true },
        );
        let landed = crate::hosts_file::Outcome {
            applied: true,
            written_pins: vec![crate::hosts_file::WrittenPin {
                domain: name.into(),
                ip: "2001:db8::9".into(),
            }],
            ..Default::default()
        };
        let receipt = super::imp::record_committed_round(&spec, &updated, &probes, 20, true, &landed, TunnelSample::NotMeasured)
            .expect("the record confirms the commit");

        let last = last_probe(name).expect("recorded");
        assert_eq!(last.at_ms, 20, "the verified round replaced the older one");
        assert_eq!(last.selection_rev, receipt.rev());
        assert_eq!(
            last.v4.sample,
            Sample::Absent,
            "the planner must see this round's failure, not the previous round's success"
        );
        assert!(last.v4.addr.is_none());
        assert_eq!(
            last.selected.as_ref().map(|s| (s.addr.as_str(), s.family)),
            Some(("2001:db8::9", sv_smart::Family::V6)),
            "and the address this commit installed"
        );
    }

    #[test]
    fn the_pin_records_the_exit_each_state_would_use() {
        let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), method_ms: Some(40), tcp_ms: Some(40), ok: true };
        let v6 = ProbeFamily { sample: Sample::Fast, addr: Some("2001:db8::9".into()), method_ms: Some(12), tcp_ms: Some(12), ok: true };
        let both = [sv_smart::Family::V4, sv_smart::Family::V6];

        // Free: the probe picks the family that answered the method fastest;
        // hosts is written from this pin, so it must exist.
        let free = super::imp::chosen_pin(sv_smart::State::Free, &both, &v4, &v6, 7).expect("free pin");
        assert_eq!(free.ips, vec!["2001:db8::9".to_string()]);
        assert_eq!(free.family, sv_smart::Family::V6);

        // The verdict label is not a preference: the full method time decides.
        // A `Slow` exit that answered in 5 ms is the better exit, and pinning
        // it is what keeps a slow-but-working address in the hosts block.
        let slow_v4 = ProbeFamily { sample: Sample::Slow, addr: Some("203.0.113.9".into()), method_ms: Some(5), tcp_ms: Some(5), ok: true };
        let free = super::imp::chosen_pin(sv_smart::State::Free, &both, &slow_v4, &v6, 7).expect("free pin");
        assert_eq!(free.family, sv_smart::Family::V4);
        assert_eq!(free.ips, vec!["203.0.113.9".to_string()]);

        let forced = super::imp::chosen_pin(sv_smart::State::ForceV6, &both, &v4, &v6, 7).expect("forced pin");
        assert_eq!(forced.ips, vec!["2001:db8::9".to_string()]);
        let forced_v4 = super::imp::chosen_pin(sv_smart::State::ForceV4, &both, &v4, &v6, 7).expect("forced v4 pin");
        assert_eq!(forced_v4.ips, vec!["203.0.113.9".to_string()]);

        assert!(super::imp::chosen_pin(sv_smart::State::Tunnel, &both, &v4, &v6, 7).is_none());
        let absent = ProbeFamily { sample: Sample::Absent, addr: None, method_ms: None, tcp_ms: None, ok: false };
        assert!(
            super::imp::chosen_pin(sv_smart::State::ForceV4, &both, &absent, &absent, 7).is_none(),
            "no measurement this round must not invent a pin"
        );
    }

    #[test]
    fn a_failed_method_has_no_usable_address() {
        let failed = ProbeFamily {
            sample: Sample::Failed,
            addr: Some("203.0.113.9".into()),
            method_ms: None,
            tcp_ms: Some(5),
            ok: false,
        };
        assert!(
            failed.measured_addr().is_none(),
            "a TLS/HTTP failure must not be published as an exit"
        );
        assert!(failed.method_failed(), "TCP answered but the method failed");

        let dead = ProbeFamily {
            sample: Sample::Failed,
            addr: None,
            method_ms: None,
            tcp_ms: None,
            ok: false,
        };
        assert!(dead.measured_addr().is_none());
        assert!(dead.dial_failed(), "no candidate completed a connection");
        assert!(!dead.method_failed());

        let usable = ProbeFamily {
            sample: Sample::Slow,
            addr: Some("203.0.113.9".into()),
            method_ms: Some(5),
            tcp_ms: Some(5),
            ok: true,
        };
        assert_eq!(usable.measured_addr(), Some("203.0.113.9"));
    }

    #[test]
    fn a_refreshed_pin_with_the_same_address_is_not_a_change() {
        let pin = |at_ms| Pin {
            rev_stamp: 0,
            family: sv_smart::Family::V4,
            ips: vec!["203.0.113.9".to_string()],
            source: "probe".to_string(),
            at_ms,
            target: String::new(),
        };
        let first = pin(1_000);
        let same = pin(2_000);
        assert!(
            !super::imp::pin_changed(Some(&first), Some(&same)),
            "a new at_ms with the same family/ips/source is not a change"
        );
        let moved = Pin {
            ips: vec!["203.0.113.10".to_string()],
            ..pin(3_000)
        };
        assert!(
            super::imp::pin_changed(Some(&first), Some(&moved)),
            "a new address is a change"
        );
        // Same address, different name: the pin is now a record of a different
        // host, so it has to reach smart.json or the next start republishes it
        // under the wrong row.
        let retargeted = Pin {
            target: "other.example.net".to_string(),
            ..pin(4_000)
        };
        assert!(
            super::imp::pin_changed(Some(&first), Some(&retargeted)),
            "a new target name is a change even when the address did not move"
        );
        assert!(super::imp::pin_changed(None, Some(&first)));
        assert!(!super::imp::pin_changed(None, None));
    }

    #[test]
    fn a_committed_transition_survives_a_reload_but_the_streak_does_not() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_path("reload");
        std::fs::write(&path, FIXTURE_V2).unwrap();
        let epoch = install_active("A", &["example.com", "other.example"]);

        // Put the fixture's first entry into the initial free state, as the
        // engine would see it after a user save. The legacy manual tunnel
        // migrated to a tunnel-only set; this row must keep both families and
        // the tunnel so the reload proves a round can still recover.
        let mut model = profile_of(&path, "A");
        {
            let entry = &mut model.domains[0];
            entry.state = State::Free;
            entry.exits = Some(Exits::new(
                vec![sv_smart::Family::V4, sv_smart::Family::V6],
                true,
            ));
            entry.manual = false;
            entry.generation = 0;
            entry.state_since_ms = 0;
            entry.next_check_ms = 0;
            entry.pin = None;
            entry.last = LastSamples::default();
        }
        write_profile(&path, "A", &model);

        // One failed evaluation commits tunnel immediately.
        let mut live = profile_of(&path, "A");
        let entry = &mut live.domains[0];
        assert_eq!(
            entry.apply(Sample::Failed, Sample::Failed, TunnelSample::Validated, 61_000),
            Some(State::Tunnel)
        );
        entry.generation = entry.generation.saturating_add(1);
        entry.next_check_ms = 181_000;
        assert!(persist_transition(&path, entry, "A", epoch));

        // What the 2 s watcher installs.
        let text = std::fs::read_to_string(&path).unwrap();
        let reloaded = profile_of(&path, "A");
        assert_eq!(reloaded.domains[0].state, State::Tunnel);
        assert_eq!(reloaded.domains[0].state_since_ms, 61_000);
        assert_eq!(
            profile_of(&path, "B").domains[0].state,
            State::Tunnel,
            "the other profile never moved"
        );

        // One successful evaluation returns to direct, before and after a
        // reload: there is no streak to carry.
        let mut memory = reloaded.domains[0].clone();
        assert_eq!(
            memory.apply(Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, 181_000),
            Some(State::Free)
        );

        let mut installed = sv_smart::SmartFile::from_json(&text)
            .unwrap()
            .profile_smart("A")
            .unwrap();
        let installed_entry = &mut installed.domains[0];
        assert_eq!(
            installed_entry.apply(Sample::Fast, Sample::Fast, TunnelSample::NotMeasured, 181_001),
            Some(State::Free)
        );
        cleanup(&path);
    }

    // ---- Task 11: the round-outcome slot (design §14.2, §15.2) ----
    //
    // The slot's behaviour through the public API lives in
    // `crates/sv-net/tests/round_outcomes.rs`: these tests install profiles into
    // the process-wide routing slot, and `sv-net`'s unit tests do the same
    // without a shared lock, so the round tests run in their own binary. What
    // stays here is the bookkeeping that needs the private map.

    #[test]
    fn round_slots_expire_and_stay_inside_the_domain_cap() {
        let now = 1_000_000u64;
        let slot = |at_ms: u64| RoundOutcome {
            base_rev: 1,
            round_gen: 1,
            origin: RoundOrigin::Normal,
            validated_rev: 1,
            join_set: HashSet::new(),
            outcome: Some(Outcome::NoAlternative),
            at_ms,
        };
        // The TTL is a hard edge: an answer at exactly 90 s is gone, one ms
        // inside it survives.
        let mut map = HashMap::new();
        map.insert(("p".to_string(), "fresh.example".to_string()), slot(now - ROUND_OUTCOME_TTL_MS + 1));
        map.insert(("p".to_string(), "stale.example".to_string()), slot(now - ROUND_OUTCOME_TTL_MS));
        prune_rounds(&mut map, now);
        assert!(map.contains_key(&("p".to_string(), "fresh.example".to_string())));
        assert!(
            !map.contains_key(&("p".to_string(), "stale.example".to_string())),
            "a 90-second-old answer stops being an answer"
        );

        // Capacity is the configured domain count, oldest evicted, and the pass
        // leaves room for the slot the caller is about to write.
        let mut map = HashMap::new();
        for i in 0..sv_smart::MAX_DOMAINS {
            map.insert(
                ("p".to_string(), format!("cap-{i}.example")),
                slot(now - i as u64),
            );
        }
        prune_rounds(&mut map, now);
        assert_eq!(map.len(), sv_smart::MAX_DOMAINS - 1, "one slot's room for the write");
        assert!(
            !map.contains_key(&("p".to_string(), format!("cap-{}.example", sv_smart::MAX_DOMAINS - 1))),
            "the oldest published slot goes first"
        );
    }

    #[test]
    fn a_running_round_is_never_pruned_or_evicted() {
        let now = 1_000_000u64;
        // A round somebody is waiting on: the join set is what earns the
        // exemption (see `an_open_slot_nobody_joined_is_reclaimed_like_an_answer`).
        let running = || RoundOutcome {
            base_rev: 1,
            round_gen: 1,
            origin: RoundOrigin::Normal,
            validated_rev: 0,
            join_set: HashSet::from([7u64]),
            outcome: None,
            at_ms: now - ROUND_OUTCOME_TTL_MS - 60_000,
        };
        let published = |at_ms: u64| RoundOutcome {
            base_rev: 1,
            round_gen: 1,
            origin: RoundOrigin::Normal,
            validated_rev: 1,
            join_set: HashSet::new(),
            outcome: Some(Outcome::NoAlternative),
            at_ms,
        };

        // Older than the TTL and still present: a round in flight is owed an
        // outcome by its joiners, and dropping the slot would leave them
        // `Waiting` with nothing left to publish into.
        let live = ("p".to_string(), "running.example".to_string());
        let mut map = HashMap::new();
        map.insert(live.clone(), running());
        map.insert(("p".to_string(), "stale.example".to_string()), published(now - ROUND_OUTCOME_TTL_MS));
        prune_rounds(&mut map, now);
        assert!(map.contains_key(&live), "a running round outlives the TTL");
        assert!(
            !map.contains_key(&("p".to_string(), "stale.example".to_string())),
            "a published answer still expires on its own clock"
        );

        // Under capacity pressure the eviction order skips running slots.
        let mut map = HashMap::new();
        map.insert(live.clone(), running());
        for i in 0..sv_smart::MAX_DOMAINS {
            map.insert(("p".to_string(), format!("cap-{i}.example")), published(now - i as u64));
        }
        prune_rounds(&mut map, now);
        assert!(map.contains_key(&live), "capacity pressure does not cancel a round");
        assert_eq!(map.len(), sv_smart::MAX_DOMAINS - 1, "still one slot's room for the write");
        assert!(
            !map.contains_key(&("p".to_string(), format!("cap-{}.example", sv_smart::MAX_DOMAINS - 1))),
            "and the oldest published slot is the one that goes"
        );

        // Nothing is evictable while every round is running: the cap waits for
        // the rounds to finish rather than silently dropping join sets.
        let mut all = HashMap::new();
        for i in 0..=sv_smart::MAX_DOMAINS {
            all.insert(("p".to_string(), format!("run-{i}.example")), running());
        }
        prune_rounds(&mut all, now);
        assert_eq!(all.len(), sv_smart::MAX_DOMAINS + 1, "a running slot is never a victim");
    }

    #[test]
    fn an_open_slot_nobody_joined_is_reclaimed_like_an_answer() {
        // The exemption is for a round someone is waiting on. A running slot with
        // an empty join set owes nothing to anyone, and `join_round` does not
        // restamp an existing slot — so if it were exempt it would squat in the
        // map forever and a later joiner would be covered by a base rev that is
        // no longer the live one.
        let now = 1_000_000u64;
        let open = |at_ms: u64| RoundOutcome {
            base_rev: 1,
            round_gen: 1,
            origin: RoundOrigin::Normal,
            validated_rev: 0,
            join_set: HashSet::new(),
            outcome: None,
            at_ms,
        };
        let waited = |at_ms: u64| RoundOutcome {
            base_rev: 1,
            round_gen: 1,
            origin: RoundOrigin::Normal,
            validated_rev: 0,
            join_set: HashSet::from([7u64]),
            outcome: None,
            at_ms,
        };

        let empty = ("p".to_string(), "open.example".to_string());
        let joined = ("p".to_string(), "waited.example".to_string());
        let mut map = HashMap::new();
        map.insert(empty.clone(), open(now - ROUND_OUTCOME_TTL_MS - 1));
        map.insert(joined.clone(), waited(now - ROUND_OUTCOME_TTL_MS - 1));
        map.insert(
            ("p".to_string(), "answer.example".to_string()),
            RoundOutcome {
                base_rev: 1,
                round_gen: 1,
                origin: RoundOrigin::Normal,
                validated_rev: 1,
                join_set: HashSet::new(),
                outcome: Some(Outcome::NoAlternative),
                at_ms: now - ROUND_OUTCOME_TTL_MS - 1,
            },
        );
        prune_rounds(&mut map, now);
        assert!(!map.contains_key(&empty), "an unclaimed open round ages out");
        assert!(map.contains_key(&joined), "a round with joiners does not");
        assert!(
            !map.contains_key(&("p".to_string(), "answer.example".to_string())),
            "and neither does an expired answer"
        );

        // Under the cap, an unclaimed open round is evictable before any round
        // someone is waiting on — and it is the only one that goes.
        let mut map = HashMap::new();
        map.insert(empty.clone(), open(now));
        for i in 0..sv_smart::MAX_DOMAINS - 1 {
            map.insert(("p".to_string(), format!("waited-{i}.example")), waited(now - i as u64 - 1));
        }
        assert_eq!(map.len(), sv_smart::MAX_DOMAINS);
        prune_rounds(&mut map, now);
        assert!(!map.contains_key(&empty), "the unclaimed round is the victim");
        assert_eq!(
            map.len(),
            sv_smart::MAX_DOMAINS - 1,
            "one slot's room for the write, and no waited round lost"
        );
        for i in 0..sv_smart::MAX_DOMAINS - 1 {
            assert!(
                map.contains_key(&("p".to_string(), format!("waited-{i}.example"))),
                "waited-{i} survives capacity pressure"
            );
        }
    }

    #[test]
    fn a_late_publication_reopens_a_reclaimed_slot_at_its_own_rev() {
        // §14.2 with §14.3/§15.2: a round whose slot was reclaimed before it
        // finished still owns its verdict, and the recreate carries the rev **that
        // round started at** — the stamp it was opened with. The reclaim pass keeps
        // no exemption for the publishing key, which is the point: every other
        // domain's round runs the same pass over the whole map, so the slot can be
        // gone long before the verdict lands. Stamping the recreate from the
        // receipt rev (or from whatever row is live at publication time) hands a
        // verdict measured against rev 3 to a flow dialled under rev 5.
        let profile = "round-late";
        let name = "late-publish.example";
        let key = (profile.to_string(), name.to_string());
        let other_key = (profile.to_string(), "late-other.example".to_string());

        // An open round that expired long ago: `at_ms` is 0, so any reclaim pass
        // sees it as past the TTL, and nobody joined it, so nothing is owed to it.
        // The round itself is still running, and its verdict is the last line of
        // this test.
        round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                key.clone(),
                RoundOutcome {
                    base_rev: 3,
                    round_gen: 3,
                    origin: RoundOrigin::Normal,
                    validated_rev: 0,
                    join_set: HashSet::new(),
                    outcome: None,
                    at_ms: 0,
                },
            );

        // Another domain's publication is what reclaims it: the pass runs over the
        // whole map, and nothing exempts an in-flight round's stale slot from it.
        publish_round_outcome(
            profile,
            "late-other.example",
            Outcome::NoAlternative,
            8,
            RoundToken { gen: 8, base_rev: 8, origin: RoundOrigin::Normal },
        )
        .expect("published");
        assert!(
            !round_outcomes().lock().unwrap_or_else(|e| e.into_inner()).contains_key(&key),
            "the stale unclaimed slot is reclaimed by the next round that runs"
        );

        // The late verdict lands, carrying the rev its own round opened at.
        let published = publish_round_outcome(
            profile,
            name,
            Outcome::NoAlternative,
            5,
            RoundToken { gen: 3, base_rev: 3, origin: RoundOrigin::Normal },
        )
        .expect("published");
        assert_eq!(published.base_rev, 3, "a late verdict keeps the rev its round started at");
        assert_eq!(published.round_gen, 3, "and the round that measured it stays the owner");
        assert!(
            publish_round_outcome(
                profile,
                name,
                Outcome::NoAlternative,
                5,
                RoundToken { gen: 2, base_rev: 3, origin: RoundOrigin::Normal },
            )
            .is_none(),
            "a round behind that owner cannot write the slot it just reclaimed"
        );
        assert_eq!(published.validated_rev, 5, "the receipt is still recorded");
        assert_eq!(published.join_set, HashSet::new(), "a reclaimed join set is not resurrected");

        // §15.2: the recreated slot answers a rev-3 intent and refuses a rev-5 one,
        // even though it was published after both.
        let intent_at = published.at_ms.saturating_sub(1);
        assert!(satisfying_round(profile, name, 3, intent_at).is_some(), "rev 3 asked for this");
        assert!(satisfying_round(profile, name, 5, intent_at).is_none(), "rev 5 did not");

        // §14.3: and a rev-5 flow that joins the recreated slot is not covered by
        // it. The join is written the way `join_round` writes it — the slot keeps
        // the `base_rev` it was reopened with — and the counterexample is the
        // recreate that used to happen, stamped from the rev live at publication.
        #[cfg(windows)]
        {
            let joined = RoundOutcome { join_set: HashSet::from([91u64]), ..published.clone() };
            let joiner = crate::watchdog::ProbeIdentity {
                id: 91,
                profile: profile.into(),
                domain: name.into(),
                selection_rev: 5,
                ..crate::watchdog::ProbeIdentity::unmanaged(
                    profile,
                    "203.0.113.43:443".parse().unwrap(),
                    None,
                    0,
                )
            };
            assert!(
                !joiner.covered_by(&joined),
                "a rev-5 flow is not covered by a round that started at rev 3"
            );
            let recreated = RoundOutcome { base_rev: 5, ..joined };
            assert!(
                joiner.covered_by(&recreated),
                "which is exactly the wrong answer the live-rev recreate handed it"
            );
        }

        let mut map = round_outcomes().lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
        map.remove(&other_key);
    }

    #[test]
    fn a_publication_in_the_intents_own_millisecond_answers_it() {
        // §15.2: `intent_at` and `at_ms` are read from the same millisecond
        // clock, and a round woken by an intent can publish inside the
        // intent's own millisecond. `at_ms > intent_at` refused exactly that
        // round and made the pass wait for a verdict that had already landed.
        // The refusal has to stay for an intent that postdates the verdict.
        let profile = "same-ms";
        let name = "same-ms.example";
        let key = (profile.to_string(), name.to_string());
        let at = now_ms();
        round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                key.clone(),
                RoundOutcome {
                    base_rev: 5,
                    round_gen: 9,
                    origin: RoundOrigin::Normal,
                    validated_rev: 0,
                    join_set: HashSet::new(),
                    outcome: Some(Outcome::NoAlternative),
                    at_ms: at,
                },
            );
        assert!(
            satisfying_round(profile, name, 5, at).is_some(),
            "an intent stamped in the publication's own millisecond is satisfied by it"
        );
        assert!(
            satisfying_round(profile, name, 5, at + 1).is_none(),
            "an intent born after the verdict is still a stale one"
        );
        round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    /// §14.2: a flow that stopped waiting on a round must also leave its join
    /// set. A budget-expired pass re-arms its flows
    /// ([`crate::watchdog::rearm_waiting_flows`]); until the id is out of the
    /// set, §14.3's coverage still names that flow, and the round's late
    /// publication reaches it.
    #[test]
    fn leave_round_takes_one_id_out_of_one_slots_join_set() {
        let profile = "leave-one";
        let name = "leave-one.example";
        let key = (profile.to_string(), name.to_string());
        round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                key.clone(),
                RoundOutcome {
                    base_rev: 4,
                    round_gen: 6,
                    origin: RoundOrigin::Normal,
                    validated_rev: 0,
                    join_set: HashSet::from([41u64, 42u64]),
                    outcome: None,
                    at_ms: now_ms(),
                },
            );
        assert!(leave_round(profile, name, 41), "the id leaves the slot it joined");
        assert!(!leave_round(profile, name, 41), "and leaving again is already done");
        assert!(!leave_round(profile, "leave-none.example", 42), "no slot, nothing to leave");
        let slot = round_outcome(profile, name).expect("the round itself survives");
        assert_eq!(slot.join_set, HashSet::from([42u64]), "the other joiner stays");
        assert_eq!(slot.round_gen, 6, "a departure never moves the owner token");
        assert!(slot.running(), "and never finishes the round either");
        round_outcomes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    // ---- Task 12: marking at the §7 receipt (§10.2, §10.3) ----

    /// One family's leg of the round that just committed.
    #[cfg(windows)]
    fn round_leg(sample: Sample, addr: Option<&str>) -> ProbeFamily {
        ProbeFamily {
            sample,
            addr: addr.map(str::to_string),
            method_ms: Some(120),
            tcp_ms: Some(40),
            ok: matches!(sample, Sample::Fast | Sample::Slow),
        }
    }

    #[cfg(windows)]
    fn quiet_v6() -> ProbeFamily {
        ProbeFamily { sample: Sample::NotMeasured, addr: None, method_ms: None, tcp_ms: None, ok: false }
    }

    #[cfg(windows)]
    fn hosts_ok() -> crate::hosts_file::Outcome {
        crate::hosts_file::Outcome { applied: true, ..Default::default() }
    }

    #[cfg(windows)]
    fn direct_receipt(rev: u64, addr: &str) -> super::imp::CommitReceipt {
        super::imp::CommitReceipt::Direct {
            rev,
            family: sv_smart::Family::V4,
            addr: addr.into(),
            hosts: hosts_ok(),
        }
    }

    #[cfg(windows)]
    fn tunnel_receipt(rev: u64) -> super::imp::CommitReceipt {
        super::imp::CommitReceipt::Tunnel { rev, hosts: hosts_ok() }
    }

    /// The row one round's CAS wrote, under the name a cell uses: both the
    /// `updated` value `pool_after_commit` is handed and — installed live — the
    /// live selection the commit point verifies the receipt against. A `Tunnel`
    /// commit publishes no address, so an empty `ips` means no pin.
    #[cfg(windows)]
    fn committed_row(name: &str, state: State, ips: &[&str], rev: u64) -> Domain {
        let mut row = Domain::new(name);
        row.state = state;
        row.generation = 7;
        row.selection_rev = rev;
        row.state_since_ms = 1_700_000_000_000;
        row.next_check_ms = 1_700_000_300_000;
        row.pin = (!ips.is_empty()).then(|| Pin {
            family: sv_smart::Family::V4,
            ips: ips.iter().map(|ip| (*ip).to_string()).collect(),
            source: "probe-direct".into(),
            at_ms: 1_700_000_000_000,
            target: String::new(),
            rev_stamp: rev,
        });
        row.last = LastSamples { v4: Sample::Fast, v6: Sample::Absent };
        row
    }

    /// Publishes `row` as the live selection of `profile`. The commit point reads
    /// this back after its own CAS, so a cell that hands `pool_after_commit` a
    /// commit has to install the same selection it committed; moving it is how a
    /// cell makes that commit stale.
    #[cfg(windows)]
    fn install_live_row(profile: &str, row: &Domain) {
        let mut model = sv_smart::Smart::default();
        model.domains = vec![row.clone()];
        crate::install_routing(crate::RoutingUpdate::Smart {
            profile,
            smart: std::sync::Arc::new(model),
        });
    }

    #[cfg(windows)]
    #[test]
    fn a_round_that_reached_no_receipt_pools_nothing() {
        // Owner rule 1 / design 41: an all-fail round produces no receipt, so it
        // marks nothing, pools nothing and closes nothing — the flows stay open to
        // the application's own timeout.
        let _pool = crate::watchdog::pool_test_lock();
        crate::watchdog::drain_superseded_pool();
        let name = "receipt-none.example";
        let (_guard, c) = crate::watchdog::register_flow(live_flow_meta(name));
        let ev = super::imp::RetiredEvidence {
            prev_addr: Some("203.0.113.9".into()),
            prev_state: Some(State::Free),
            quarantined: false,
            streak_fired: false,
        };
        let probes = (round_leg(Sample::Failed, Some("203.0.113.9")), quiet_v6());
        let n = super::imp::pool_after_commit(None, "A", name, RoundOrigin::Normal, &ev, &updated_domain(), &probes, true, std::time::Instant::now());
        assert_eq!(n, 0, "no receipt, no pool");
        assert!(!c.grace().marked(), "and no marking either");
        assert_eq!(crate::watchdog::superseded_pool_stats(std::time::Instant::now()).entries, 0);
    }

    #[cfg(windows)]
    #[test]
    fn a_verified_commit_marks_at_the_receipt_rev_and_closes_nothing() {
        // design 39/44: the entry's rev is the receipt's, the label is the
        // evidence's, and the commit site itself cancels nothing.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _prompt = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _pool = crate::watchdog::pool_test_lock();
        crate::watchdog::drain_superseded_pool();
        let name = "receipt-direct.example";
        // The row this round committed: rev 12, ForceV4, pinned to 203.0.113.9.
        let row = updated_domain();
        // The same selection installed live, which is what the CAS left behind and
        // what the commit point verifies the receipt against.
        install_live_row("A", &committed_row(name, State::ForceV4, &["203.0.113.9"], 12));
        clear_prompt(name);
        let published = crate::smart::route_id_for(&row);
        let (_g_stale, stale) = crate::watchdog::register_flow(live_flow_meta(name));
        // A flow dialled **at** this commit: its rev and its recorded route are
        // the ones the round published, so §10.2's mismatch says it is current.
        let fresh = crate::watchdog::FlowMeta {
            route: Some(published),
            identity: crate::watchdog::ProbeIdentity {
                selection_rev: 12,
                route: Some(published),
                ..live_flow_meta(name).identity.clone()
            },
            ..live_flow_meta(name)
        };
        let (_g_fresh, fresh) = crate::watchdog::register_flow(fresh);
        let now = std::time::Instant::now();
        let ev = super::imp::RetiredEvidence {
            prev_addr: Some("203.0.113.9".into()),
            prev_state: Some(State::ForceV4),
            quarantined: false,
            streak_fired: false,
        };
        let probes = (round_leg(Sample::Fast, Some("203.0.113.10")), quiet_v6());
        let receipt = direct_receipt(12, "203.0.113.10");
        let n = super::imp::pool_after_commit(Some(&receipt), "A", name, RoundOrigin::Normal, &ev, &row, &probes, false, now);
        assert_eq!(n, 1, "the flow on the retired rev, and not the one dialled at it");
        assert_eq!(
            stale.grace().supersede_reason,
            Some(crate::watchdog::SupersedeReason::Preference),
            "a re-rank that discredited nothing",
        );
        assert_eq!(stale.grace().superseded_at, Some(now));
        for c in [&stale, &fresh] {
            assert!(!c.cancel_issued(), "marking is not closing");
        }
        assert_eq!(crate::watchdog::superseded_pool_stats(now).entries, 1);
        crate::watchdog::drain_superseded_pool();
    }

    #[cfg(windows)]
    #[test]
    fn the_reason_label_reads_the_evidence_of_the_retired_route() {
        // §10.2: `Failure` when the retired route was discredited, `Preference`
        // when a poll simply ranked another address faster. The label orders
        // eviction and names the log line; it never gates the close.
        let ev = |quarantined: bool, streak_fired: bool, prev: Option<State>| super::imp::RetiredEvidence {
            prev_addr: Some("203.0.113.9".into()),
            prev_state: prev,
            quarantined,
            streak_fired,
        };
        let probes = |sample: Sample, addr: &str| (round_leg(sample, Some(addr)), quiet_v6());

        let cell = |e: &super::imp::RetiredEvidence, p: (ProbeFamily, ProbeFamily), moved: State, failed: bool| {
            super::imp::supersede_reason(e, &p, moved, failed)
        };
        assert_eq!(
            cell(&ev(false, false, Some(State::Free)), probes(Sample::Slow, "203.0.113.9"), State::Free, false),
            crate::watchdog::SupersedeReason::Preference,
            "the retired address answered the configured request; a faster one won",
        );
        assert_eq!(
            cell(&ev(false, false, Some(State::Free)), probes(Sample::Failed, "203.0.113.9"), State::Free, false),
            crate::watchdog::SupersedeReason::Failure,
            "a dead address cannot win a round, and the round's own sample says so",
        );
        assert_eq!(
            cell(&ev(false, false, Some(State::Free)), probes(Sample::Absent, "203.0.113.9"), State::Free, false),
            crate::watchdog::SupersedeReason::Failure,
            "`Absent` is no method success either",
        );
        assert_eq!(
            cell(&ev(true, false, Some(State::Free)), probes(Sample::Fast, "203.0.113.10"), State::Free, false),
            crate::watchdog::SupersedeReason::Failure,
            "the previous pin was quarantined by a live flow",
        );
        assert_eq!(
            cell(&ev(false, true, Some(State::Free)), probes(Sample::Fast, "203.0.113.10"), State::Free, true),
            crate::watchdog::SupersedeReason::Failure,
            "the round was asked for by the §11 failure streak",
        );
        assert_eq!(
            cell(&ev(false, false, Some(State::Free)), probes(Sample::Failed, "203.0.113.9"), State::Tunnel, true),
            crate::watchdog::SupersedeReason::Failure,
            "the state moved on a `Failed` verdict for the old route",
        );
        assert_eq!(
            cell(&ev(false, false, Some(State::Tunnel)), probes(Sample::Fast, "203.0.113.9"), State::Free, false),
            crate::watchdog::SupersedeReason::Preference,
            "a tunnel -> direct recovery on a working answer is not a discredit",
        );
        assert_eq!(
            cell(&ev(false, false, Some(State::Free)), probes(Sample::Fast, "203.0.113.10"), State::Free, false),
            crate::watchdog::SupersedeReason::Preference,
            "the retired address was not a candidate this round, so this round says nothing about it",
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_tunnel_commit_pools_the_direct_flows_it_retired_and_never_a_tunnel_flow() {
        // design 70 + §10.2's origin filter: the move to `Tunnel` retires the
        // direct address, so direct-origin flows become superseded; the
        // `via = "node"` flow on the other family is never marked at all.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _prompt = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _pool = crate::watchdog::pool_test_lock();
        crate::watchdog::drain_superseded_pool();
        let name = "receipt-tunnel.example";
        let (_g_direct, direct) = crate::watchdog::register_flow(live_flow_meta(name));
        let node = crate::watchdog::FlowMeta { via: "node", ..live_flow_meta(name) };
        let (_g_node, tunneled) = crate::watchdog::register_flow(node);
        let mut row = updated_domain();
        row.state = State::Tunnel;
        row.pin = None;
        // The tunnel is the live selection this commit published: rev 12, no pin.
        install_live_row("A", &committed_row(name, State::Tunnel, &[], 12));
        clear_prompt(name);
        let ev = super::imp::RetiredEvidence {
            prev_addr: Some("203.0.113.9".into()),
            prev_state: Some(State::Free),
            quarantined: false,
            streak_fired: false,
        };
        let probes = (round_leg(Sample::Fast, Some("203.0.113.9")), quiet_v6());
        let now = std::time::Instant::now();
        let n = super::imp::pool_after_commit(Some(&tunnel_receipt(12)), "A", name, RoundOrigin::Normal, &ev, &row, &probes, false, now);
        assert_eq!(n, 1, "the direct-origin flow only");
        assert!(direct.grace().marked());
        assert!(!tunneled.grace().marked(), "a tunnel-origin flow is never marked by a commit on the other family");
        assert_eq!(crate::watchdog::superseded_pool_stats(now).entries, 1);
        crate::watchdog::drain_superseded_pool();
    }

    // ---- Task 4 §3.2 steps 4-6: the commit point decides by the round's origin ----

    /// The evidence half every cell below shares: the retired address was a working
    /// one, so a silence pool would call this a `Preference` move.
    #[cfg(windows)]
    fn retired_preference() -> super::imp::RetiredEvidence {
        super::imp::RetiredEvidence {
            prev_addr: Some("203.0.113.9".into()),
            prev_state: Some(State::ForceV4),
            quarantined: false,
            streak_fired: false,
        }
    }

    #[cfg(windows)]
    #[test]
    fn retrans_origin_commit_arms_and_skips_pool() {
        // §3.2 steps 4-5: the round a flow's own retrans verdict asked for decides
        // that flow's close by re-reading the counter for 20 s, so its verified
        // commit opens the window and the silence pool is left out entirely.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _prompt = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _pool = crate::watchdog::pool_test_lock();
        crate::watchdog::drain_superseded_pool();
        let name = "commit-arm-retrans.example";
        let row = committed_row(name, State::ForceV4, &["203.0.113.10"], 12);
        install_live_row("A", &row);
        clear_prompt(name);
        let (_g_stale, stale) = crate::watchdog::register_flow(live_flow_meta(name));
        // The count the detection tick recorded (§3.2 step 4): the window compares
        // against this, not against whatever the probe round itself retransmitted.
        stale.note_pre_probe_retrans(77);
        let probes = (round_leg(Sample::Fast, Some("203.0.113.10")), quiet_v6());
        let now = std::time::Instant::now();
        let n = super::imp::pool_after_commit(
            Some(&direct_receipt(12, "203.0.113.10")),
            "A",
            name,
            RoundOrigin::Retrans,
            &retired_preference(),
            &row,
            &probes,
            false,
            now,
        );
        assert_eq!(n, 1, "the flow the move left behind");
        assert!(stale.is_post_switch_armed(), "the commit armed this flow's window");
        assert_eq!(
            stale.take_post_switch(),
            Some((now, Some(77))),
            "anchored at the commit, against the pre-probe count",
        );
        assert!(!stale.grace().marked(), "the pool's silence clock no longer owns it");
        assert_eq!(
            crate::watchdog::superseded_pool_stats(now).entries,
            0,
            "a retrans commit pools nothing at all",
        );
        assert!(!stale.cancel_issued(), "and the commit point closes nothing");
        crate::watchdog::drain_superseded_pool();
        drop(_g_stale);
    }

    #[cfg(windows)]
    #[test]
    fn normal_origin_commit_pools_no_arm() {
        // §3.3: only a round asked for by a flow's failure goes on the 20 s re-read.
        // A timed or user-prompted commit moves the route too, and its superseded
        // flows stay on the silence pool, with no window opened for them.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _prompt = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _pool = crate::watchdog::pool_test_lock();
        crate::watchdog::drain_superseded_pool();
        let name = "commit-pool-normal.example";
        let row = committed_row(name, State::ForceV4, &["203.0.113.10"], 12);
        install_live_row("A", &row);
        clear_prompt(name);
        let (_g_stale, stale) = crate::watchdog::register_flow(live_flow_meta(name));
        stale.note_pre_probe_retrans(77);
        let probes = (round_leg(Sample::Fast, Some("203.0.113.10")), quiet_v6());
        let now = std::time::Instant::now();
        let n = super::imp::pool_after_commit(
            Some(&direct_receipt(12, "203.0.113.10")),
            "A",
            name,
            RoundOrigin::Normal,
            &retired_preference(),
            &row,
            &probes,
            false,
            now,
        );
        assert_eq!(n, 1, "the silence pool, as before");
        assert!(stale.grace().marked(), "and its mark names the retired route");
        assert!(
            !stale.is_post_switch_armed(),
            "a commit nobody was waiting on opens no window",
        );
        assert_eq!(stale.take_post_switch(), None, "and leaves no handoff behind");
        crate::watchdog::drain_superseded_pool();
        drop(_g_stale);
    }

    #[cfg(windows)]
    #[test]
    fn stale_commit_between_evaluate_and_coordinator_is_not_armed() {
        // The commit point's own three-way check, the same one `round_commit` runs
        // for a waiting pass: receipt rev, live row's `selection_rev` and live route
        // together. A newer round moved the row between the CAS and this decision, so
        // the round is nobody's answer any more — and it neither arms nor marks.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _prompt = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _pool = crate::watchdog::pool_test_lock();
        crate::watchdog::drain_superseded_pool();
        let name = "commit-stale.example";
        let row = committed_row(name, State::ForceV4, &["203.0.113.10"], 12);
        let probes = (round_leg(Sample::Fast, Some("203.0.113.10")), quiet_v6());
        let receipt = direct_receipt(12, "203.0.113.10");
        // The live row has moved to rev 13 under a different address.
        install_live_row("A", &committed_row(name, State::ForceV4, &["203.0.113.11"], 13));
        clear_prompt(name);
        let (_g_stale, stale) = crate::watchdog::register_flow(live_flow_meta(name));
        stale.note_pre_probe_retrans(77);
        let now = std::time::Instant::now();
        let n = super::imp::pool_after_commit(
            Some(&receipt), "A", name, RoundOrigin::Retrans, &retired_preference(), &row, &probes, false, now,
        );
        assert_eq!(n, 0, "a commit at a retired rev arms nothing");
        assert!(!stale.is_post_switch_armed(), "and leaves no window behind");
        let n = super::imp::pool_after_commit(
            Some(&receipt), "A", name, RoundOrigin::Normal, &retired_preference(), &row, &probes, false, now,
        );
        assert_eq!(n, 0, "nor does it pool anything");
        assert!(!stale.grace().marked(), "the newer round's own commit owns this flow");
        // Same rev, different published route: still not the live selection.
        install_live_row("A", &committed_row(name, State::Free, &["203.0.113.10"], 12));
        let n = super::imp::pool_after_commit(
            Some(&receipt), "A", name, RoundOrigin::Retrans, &retired_preference(), &row, &probes, false, now,
        );
        assert_eq!(n, 0, "a route the live row no longer publishes arms nothing");
        assert!(!stale.is_post_switch_armed());
        assert_eq!(crate::watchdog::superseded_pool_stats(now).entries, 0);
        assert!(!stale.cancel_issued(), "and nothing was closed either");
        crate::watchdog::drain_superseded_pool();
        drop(_g_stale);
    }

    #[cfg(windows)]
    #[test]
    fn armed_flow_survives_later_pool_attempt_and_reaper_inside_window() {
        // A later commit for the same row tries to take the armed flow onto the
        // silence pool, and the reaper scans while the window flag still stands
        // (the copy loop is what clears it, §3.2 step 5). Both step aside: the
        // neighbour the newer commit retired is pooled and reaped, the armed flow
        // is neither marked nor closed.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _prompt = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _pool = crate::watchdog::pool_test_lock();
        crate::watchdog::drain_superseded_pool();
        let name = "commit-armed-survive.example";
        let row12 = committed_row(name, State::ForceV4, &["203.0.113.10"], 12);
        install_live_row("A", &row12);
        clear_prompt(name);
        let (_g_armed, armed) = crate::watchdog::register_flow(live_flow_meta(name));
        let probes = (round_leg(Sample::Fast, Some("203.0.113.10")), quiet_v6());
        let armed_at = std::time::Instant::now();
        assert_eq!(
            super::imp::pool_after_commit(
                Some(&direct_receipt(12, "203.0.113.10")), "A", name, RoundOrigin::Retrans,
                &retired_preference(), &row12, &probes, false, armed_at,
            ),
            1,
            "the retrans commit armed it",
        );
        assert!(armed.is_post_switch_armed());
        // The next round for this row: a timed (Normal) one at a newer rev.
        let row13 = committed_row(name, State::ForceV4, &["203.0.113.11"], 13);
        install_live_row("A", &row13);
        let (_g_late, late) = crate::watchdog::register_flow(live_flow_meta(name));
        let later = armed_at + std::time::Duration::from_secs(9);
        assert_eq!(
            super::imp::pool_after_commit(
                Some(&direct_receipt(13, "203.0.113.11")), "A", name, RoundOrigin::Normal,
                &retired_preference(), &row13, &probes, false, later,
            ),
            1,
            "the newer commit pools the flow it retired",
        );
        assert!(late.grace().marked());
        assert_eq!(crate::watchdog::superseded_pool_stats(later).entries, 1, "the armed flow is not in it");
        assert!(!armed.grace().marked(), "the pool filter skipped the armed flow");
        assert!(armed.is_post_switch_armed(), "and left its window standing");
        let scan = later + std::time::Duration::from_millis(crate::watchdog::SUPERSEDED_GRACE_MS + 1);
        assert_eq!(
            crate::watchdog::reap_superseded(scan, crate::watchdog::RESET_CAP),
            1,
            "the reaper closes the pooled neighbour",
        );
        assert!(late.cancel_issued());
        assert!(!armed.cancel_issued(), "the 20 s verdict owns the armed flow's close");
        crate::watchdog::drain_superseded_pool();
        drop((_g_armed, _g_late));
    }

    // ---- Task 13 §16: the tunnel leg's route, and what a round may promise ----

    /// A pipeline whose stage three sends everything to group 0, with no gate in
    /// the way — the shape a user gets from the default three-stage plan.
    #[cfg(windows)]
    fn stage3_pipeline() -> sv_rules::pipeline::Pipeline {
        use sv_rules::pipeline::{Decide, Decision, Gate, Mode};
        sv_rules::pipeline::Pipeline {
            first: Gate { name: "黑名单".into(), mode: Mode::Blacklist, entries: Vec::new() },
            second: Gate { name: "白名单".into(), mode: Mode::Whitelist, entries: Vec::new() },
            decide: Decide {
                name: "统一处置".into(),
                entries: vec![(sv_rules::Conditions::default(), Decision::Tunnel(0), "任何流量".into())],
                default: Decision::Direct,
            },
            miss: Decision::Direct,
        }
    }

    #[cfg(windows)]
    fn direct_pipeline() -> sv_rules::pipeline::Pipeline {
        let mut p = stage3_pipeline();
        p.decide.entries.clear();
        p.decide.default = sv_rules::pipeline::Decision::Direct;
        p
    }

    #[cfg(windows)]
    fn node_named(name: &str, server: &str, port: u16) -> sv_model::Node {
        sv_model::Node::new(
            1,
            name.into(),
            server.into(),
            port,
            "pw".into(),
            "example.invalid".into(),
            true,
        )
    }

    /// §16: the leg measures the route the **relay** would have given this flow —
    /// the same decision function, the same node order. A row the pipeline sends
    /// direct, or a stage-three group with nothing diallable in it, has no tunnel
    /// to measure, and the probe must not invent one.
    #[cfg(windows)]
    #[test]
    fn the_tunnel_leg_only_measures_the_route_the_relay_would_take() {
        let nodes = vec![node_named("hk", "198.51.100.7", 443)];
        let groups = vec![crate::groups::Cfg {
            id: "A".into(),
            members: vec!["hk".into()],
            ..Default::default()
        }];
        let hit = super::imp::tunnel_decision(&stage3_pipeline(), "tunnel-route.example", &nodes, &groups)
            .expect("a stage-three route with a diallable group");
        assert_eq!(hit.0, 0, "the group the decide stage named");
        assert_eq!(hit.1.name, "hk", "and the head of that group's flow order");

        // The same decision with an empty group: `resolve_action` degrades the
        // proxy to direct, and an empty tunnel is not something to measure.
        assert!(
            super::imp::tunnel_decision(&stage3_pipeline(), "tunnel-route.example", &nodes, &[]).is_none(),
            "a group that does not exist gives the flow no tunnel either"
        );
        assert!(
            super::imp::tunnel_decision(&stage3_pipeline(), "tunnel-route.example", &[], &groups).is_none(),
            "no nodes at all, no tunnel"
        );
        assert!(
            super::imp::tunnel_decision(&direct_pipeline(), "tunnel-route.example", &nodes, &groups).is_none(),
            "the row is not a stage-three row: nothing to measure"
        );
    }

    /// A row whose own target the parser refused (`Kind::Invalid`: a port of 0,
    /// text that is neither an http(s) URL nor a GET/HEAD line) has no request
    /// shape to measure, direct or through a node. The direct families refuse it
    /// without dialling (`family_attempt`); if the tunnel leg dialled anyway it
    /// would send port 0 and the mis-typed text, report `Failed` against a
    /// healthy node, and let §17's pass consume its candidates and park nodes
    /// for a row that can never answer. The refusal must therefore happen before
    /// any node is touched — and this fixture makes that checkable: with a live
    /// stage-three route, a live node and an installed group, the old probe
    /// would have reached the dial instead.
    #[cfg(windows)]
    #[tokio::test]
    async fn an_invalid_target_is_refused_before_any_node_is_dialled() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "tun-invalid.example";
        let node = node_named("tun-bad-node", "198.51.100.21", 443);
        let prev_nodes = crate::live_nodes();
        let prev_groups = crate::select::installed_groups();
        crate::set_live_nodes(vec![node.clone()]);
        crate::select::install_groups(vec![crate::groups::Cfg {
            id: "A".into(),
            members: vec![node.name.clone()],
            ..Default::default()
        }]);
        let mut model = sv_smart::Smart::default();
        model.domains = vec![Domain::new(name)];
        // Stage three for every domain: the route this row would take exists and
        // names `node`, so only the target itself can stop the probe now.
        crate::install_routing(crate::RoutingUpdate::Activate {
            profile: "A",
            smart: std::sync::Arc::new(model),
            pipeline: std::sync::Arc::new(stage3_pipeline()),
        });

        let request = "not a url at all";
        let identity = http_identity(name, request);
        assert!(
            matches!(target_of(name, request, sv_smart::Method::Http).kind, Kind::Invalid(_)),
            "the fixture row is one the parser refused (dial port {})",
            identity.port
        );

        // §17: the pass's forced candidate is refused before it is spent.
        assert_eq!(
            super::imp::tunnel_probe(&identity, Some(&node)).await,
            TunnelVerdict::Unavailable,
            "the candidate is neither consumed nor blamed for a row that can never answer"
        );
        // §16: the scheduled head leg gets the same refusal.
        assert_eq!(
            super::imp::tunnel_probe(&identity, None).await,
            TunnelVerdict::Unavailable,
            "the head route is refused for the same reason"
        );

        crate::set_live_nodes(prev_nodes);
        crate::select::install_groups(prev_groups);
    }

    /// A node's health is process-wide; a test that parks or credits one has to
    /// put it back, or the next test in this binary inherits a parked node.
    struct HealthReset(&'static [&'static str]);

    impl Drop for HealthReset {
        fn drop(&mut self) {
            for name in self.0 {
                crate::health::reset(name);
            }
        }
    }

    /// §17 (tests 51/52): the stale-order rule. After the park and the `note_ok`,
    /// the blamed node has to be gone from the order **entirely** and the validated
    /// node has to be the head: the next flow dials the head, so any other order
    /// means it re-fails and this pass bought nothing observable.
    #[cfg(windows)]
    #[test]
    fn the_node_pass_needs_the_witness_at_the_head_and_the_blamed_node_gone() {
        let nodes = [("np-head", 1), ("np-next", 2)]
            .iter()
            .map(|(name, cost)| {
                let mut n = node_named(name, "198.51.100.10", 443);
                n.cost_multiplier = *cost;
                n
            })
            .collect::<Vec<_>>();

        // Nothing parked: the blamed node is still the head, so a candidate that
        // answered is not the route the next flow would take.
        assert!(
            !super::imp::node_order_fixed_from(0, &nodes, "np-next", "np-head"),
            "the blamed node is still at the head: the fix is not observable"
        );

        let _reset = HealthReset(&["np-next", "np-head"]);
        crate::health::note_ok("np-next", crate::health::endpoint_fp(&nodes[1]), 60.0);
        crate::health::park("np-head");
        assert!(
            super::imp::node_order_fixed_from(0, &nodes, "np-next", "np-head"),
            "parked out, witness at the head"
        );
        assert!(
            !super::imp::node_order_fixed_from(0, &nodes, "np-late-witness", "np-head"),
            "a validated node that is not the head does not satisfy the rule"
        );
    }

    /// §16 vs §17: the head rule belongs to the probe that measured the route the
    /// flow already dials. §17's candidate is picked precisely because it sits
    /// **behind** the blamed node, and the pass parks that node only *after* the
    /// answer — so a head gate applied to a forced probe rejects every candidate it
    /// has just measured, and the pass spends its budget with nothing to promote.
    #[cfg(windows)]
    #[test]
    fn the_head_rule_gates_the_scheduled_probe_and_not_the_pass_candidate() {
        // §16's own probe: the node it measured still heads the order, so the
        // answer stands; an order that moved on (parked, cost-cut, refreshed away)
        // must not switch to a node the next flow would not dial.
        assert!(super::imp::head_rule_gate(false, "fg-hk", Some("fg-hk")).is_none());
        assert_eq!(
            super::imp::head_rule_gate(false, "fg-hk", Some("fg-jp")).as_deref(),
            Some("fg-jp"),
            "the next flow dials fg-jp, so a switch to fg-hk is a switch to nothing"
        );
        assert!(
            super::imp::head_rule_gate(false, "fg-hk", None).is_some(),
            "a node that left the order entirely is not the route either"
        );

        // §17: a candidate measured behind a blamed head that is still at the head —
        // the state every forced probe is measured in. Rejecting it here is the
        // defect: nothing has been parked yet, so this is not evidence about the
        // candidate.
        assert!(
            super::imp::head_rule_gate(true, "fg-next", Some("fg-head")).is_none(),
            "a forced candidate is never required to head the pre-park order"
        );

        // And the check that *is* authoritative for it stays strict: the switch only
        // counts once the park is observable in the order.
        let nodes = [("fg-head", 1), ("fg-next", 2)]
            .iter()
            .map(|(name, cost)| {
                let mut n = node_named(name, "198.51.100.11", 443);
                n.cost_multiplier = *cost;
                n
            })
            .collect::<Vec<_>>();
        let _reset = HealthReset(&["fg-next", "fg-head"]);
        crate::health::note_ok("fg-next", crate::health::endpoint_fp(&nodes[1]), 70.0);
        assert!(
            !super::imp::node_order_fixed_from(0, &nodes, "fg-next", "fg-head"),
            "before the park this is not yet the route the next flow takes"
        );
        crate::health::park("fg-head");
        assert!(
            super::imp::node_order_fixed_from(0, &nodes, "fg-next", "fg-head"),
            "after the park the pass validates through the order, not the head gate"
        );
    }

    /// A row whose probe target is `https://` has to be measured over TLS **inside**
    /// the tunnel. `sv_out::open_tunnel` already hands back a TLS session to the
    /// node, so writing the request as cleartext on top of it is something no target
    /// parses: the leg reports a node that works and the flow then cannot use it. The
    /// direct probe makes that choice from the same [`Target`] (`http_roundtrip`).
    #[cfg(windows)]
    #[tokio::test]
    async fn an_https_row_speaks_tls_inside_the_tunnel() {
        use tokio::io::AsyncReadExt;
        let (client, mut peer) = tokio::io::duplex(16 * 1024);
        let witness = tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut chunk = [0u8; 512];
            while seen.len() < 5 {
                match peer.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&chunk[..n]),
                }
            }
            seen
        });
        let identity = http_identity("fg-tls-tunnel.example", "https://fg-tls-tunnel.example/health");
        let target = super::target_of(&identity.domain, &identity.request, identity.method);
        assert!(target.tls && identity.tls, "the row's own target is TLS");
        let out = super::imp::tunnel_method(client, &identity, &target).await;
        let seen = witness.await.expect("the witness reads the first bytes");
        assert_eq!(
            seen.first().copied(),
            Some(0x16),
            "a TLS handshake record on the tunnel, not cleartext: {seen:02x?}"
        );
        assert!(!seen.starts_with(b"GET "), "the request never leaves in the clear: {seen:02x?}");
        assert!(out.is_err(), "a peer that never finishes the handshake is a failure: {out:?}");
    }

    /// The other half of the same rule: a plain `http://` row stays plain, or the
    /// tunnel leg would fail the rows the tunnel is currently the only answer for.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_plain_http_row_stays_plain_through_the_tunnel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut peer) = tokio::io::duplex(16 * 1024);
        let witness = tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut chunk = [0u8; 512];
            while !seen.ends_with(b"\r\n\r\n") {
                match peer.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&chunk[..n]),
                }
            }
            peer.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .ok();
            seen
        });
        let identity = http_identity("fg-plain-tunnel.example", "http://fg-plain-tunnel.example/health");
        let target = super::target_of(&identity.domain, &identity.request, identity.method);
        assert!(!target.tls && !identity.tls, "the row's own target is plain HTTP");
        let out = super::imp::tunnel_method(client, &identity, &target).await;
        let seen = witness.await.expect("the witness reads the request");
        assert!(out.is_ok(), "the answer completes the method leg: {out:?}");
        assert!(
            seen.starts_with(b"GET /health HTTP/1.1"),
            "cleartext, exactly as the direct probe sends it: {seen:?}"
        );
        assert!(
            String::from_utf8_lossy(&seen).contains("Host: fg-plain-tunnel.example"),
            "{seen:?}"
        );
    }

    /// §25: the cap is the whole measurement's, so every leg is granted what the cap
    /// still leaves rather than its nominal budget on top of the legs before it. The
    /// exempt-address check (resolve, then `route.exe`) used to sit outside the sum,
    /// which put the worst case at 2.5 + 4 + 5 + 4 = 15.5 s against a 13 s deadline.
    #[cfg(windows)]
    #[test]
    fn the_tunnel_legs_are_granted_out_of_the_cap_not_on_top_of_it() {
        // The §25 sum is the cap on its own, so the address check has to be absorbed
        // inside it rather than added in front of it.
        assert_eq!(
            super::NODE_DIAL_BUDGET_MS + super::TUNNEL_SETUP_BUDGET_MS + sv_smart::METHOD_BUDGET_MS,
            super::TUNNEL_PROBE_CAP_MS,
            "the dial, the handshake and the method leg are the whole cap"
        );
        assert!(super::NODE_ADDR_CHECK_MS > 0, "and the address check is a leg with a budget of its own");

        // The worst case, granted leg by leg: a full address check, then a full dial
        // and handshake, and a method leg that takes only the remainder — not its
        // nominal 4 s on top.
        let addr = super::imp::leg_budget(0, super::NODE_ADDR_CHECK_MS);
        let dial = super::imp::leg_budget(addr, super::NODE_DIAL_BUDGET_MS + super::TUNNEL_SETUP_BUDGET_MS);
        let method = super::imp::leg_budget(addr + dial, super::imp::method_budget_ms());
        assert_eq!(addr, super::NODE_ADDR_CHECK_MS);
        assert_eq!(
            dial,
            super::NODE_DIAL_BUDGET_MS + super::TUNNEL_SETUP_BUDGET_MS,
            "counting the address check must not starve the dial"
        );
        let left = super::TUNNEL_PROBE_CAP_MS - addr - dial;
        assert!(
            method <= left,
            "the method leg asked for {method} ms with only {left} ms of cap left"
        );
        assert!(
            addr + dial + method <= super::TUNNEL_PROBE_CAP_MS,
            "the whole measurement fits the cap: {} ms",
            addr + dial + method
        );

        // The same rule for any leg started at any point: never more than what the
        // cap still has.
        for spent in [0u64, 1_000, 2_500, 4_000, 7_777, 11_000, 12_999, 13_000, 60_000] {
            for nominal in [
                super::NODE_ADDR_CHECK_MS,
                super::NODE_DIAL_BUDGET_MS + super::TUNNEL_SETUP_BUDGET_MS,
                super::imp::method_budget_ms(),
            ] {
                let grant = super::imp::leg_budget(spent, nominal);
                assert!(
                    grant <= super::TUNNEL_PROBE_CAP_MS.saturating_sub(spent),
                    "{spent} ms spent and a {nominal} ms leg granted {grant} ms: past the cap"
                );
            }
        }

        // A cap already spent grants nothing, which is the probe refusing to start a
        // leg — or open a socket — it cannot finish.
        assert_eq!(super::imp::leg_budget(super::TUNNEL_PROBE_CAP_MS, 9_000), 0);
        assert_eq!(super::imp::leg_budget(60_000, super::NODE_ADDR_CHECK_MS), 0);
    }

    /// §25/§16: a grant of zero says the legs before it spent the whole cap, so the
    /// method leg never started and no request ever went through the tunnel. That is
    /// the same fact the dial leg's zero grant reports, and it gets the same verdict:
    /// `Inconclusive`, no vote against the tunnel. A `Failed` here would have §15/§17
    /// blame — and §17 park — a node that was never measured.
    #[test]
    fn the_method_leg_the_cap_left_no_time_for_is_not_a_failed_tunnel() {
        assert_eq!(
            super::imp::method_leg_verdict(0, false, "m.example", "hk-1"),
            Some(TunnelVerdict::Inconclusive),
            "a leg that never ran says nothing about the node"
        );

        // A leg that did run and did not answer is still evidence about the node,
        // and it names the phase so the pass can say what broke.
        match super::imp::method_leg_verdict(4_000, false, "m.example", "hk-1") {
            Some(TunnelVerdict::Failed { phase, reason }) => {
                assert_eq!(phase, "method");
                assert_eq!(reason, "m.example did not answer through hk-1 inside 4000 ms");
            }
            other => panic!("a leg that ran out of its grant names the phase: {other:?}"),
        }

        assert_eq!(super::imp::method_leg_verdict(4_000, true, "m.example", "hk-1"), None);
    }

    /// §25's outer cap: an expired measurement is `Inconclusive`, never a `Failed`
    /// for §15/§17 to park a node on. The clock running out is not a fact about the
    /// tunnel, and §17's node pass has no cap of its own on a single candidate
    /// except this one.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_tunnel_measurement_that_outruns_the_cap_is_inconclusive() {
        let slow = super::imp::within_cap(
            std::time::Duration::from_millis(20),
            "fg-late",
            async {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                TunnelVerdict::Validated {
                    group: 1,
                    node: "fg-late".into(),
                    endpoint_fp: 7,
                    method_ms: 400,
                }
            },
        )
        .await;
        assert_eq!(slow, TunnelVerdict::Inconclusive, "the cap expired; nothing is known about fg-late");

        let fast = super::imp::within_cap(
            std::time::Duration::from_millis(500),
            "fg-early",
            async { TunnelVerdict::Failed { phase: "tunnel", reason: "refused".into() } },
        )
        .await;
        assert_eq!(
            fast,
            TunnelVerdict::Failed { phase: "tunnel", reason: "refused".into() },
            "inside the cap the verdict passes through untouched"
        );
    }

    /// A flow identity for a smart row with an `http(s)://` request: leg 3 only reads
    /// the request shape, and `tls` is stamped the way `ProbeIdentity::for_row`
    /// stamps it — from the same [`target_of`] the leg re-derives.
    #[cfg(windows)]
    fn http_identity(domain: &str, request: &str) -> crate::watchdog::ProbeIdentity {
        let target = super::target_of(domain, request, sv_smart::Method::Http);
        let mut identity = crate::watchdog::ProbeIdentity::unmanaged(
            "fg-tunnel-leg",
            std::net::SocketAddr::from(([203, 0, 113, 9], target.port)),
            None,
            0,
        );
        identity.domain = domain.into();
        identity.request = request.into();
        identity.method = sv_smart::Method::Http;
        identity.target = target.host.clone();
        identity.port = target.port;
        identity.tls = target.tls;
        identity
    }

    /// §3.3's narrowing at the model boundary: a `Validated` verdict is a
    /// validated vote, a measured failure is a failure, and "nothing to measure"
    /// / "could not be trusted" are both no vote. The direct-failure fallback no
    /// longer gates the switch to `Tunnel` on this sample (§3.3), but the
    /// four-value shadow still reaches the probe display.
    #[test]
    fn tunnel_verdict_narrows_to_the_model_sample() {
        assert_eq!(
            TunnelVerdict::Validated {
                group: 3,
                node: "hk".into(),
                endpoint_fp: 9,
                method_ms: 90,
            }
            .sample(),
            TunnelSample::Validated
        );
        assert_eq!(
            TunnelVerdict::Failed { phase: "tunnel", reason: "refused".into() }.sample(),
            TunnelSample::Failed
        );
        assert_eq!(TunnelVerdict::Unavailable.sample(), TunnelSample::Inconclusive);
        assert_eq!(TunnelVerdict::Inconclusive.sample(), TunnelSample::Inconclusive);
        assert!(
            TunnelVerdict::Unavailable != TunnelVerdict::Failed {
                phase: "tunnel",
                reason: String::new()
            },
            "'nothing to dial' and 'it broke' stay different facts for the panel"
        );
    }

    /// §14.2 with §15.2: a round may only promise what it committed and had
    /// confirmed. The rev it names is the receipt's, because that is the number
    /// §15.4 re-checks against the live row and the stored round.
    #[cfg(windows)]
    #[test]
    fn a_round_answers_with_what_it_actually_committed() {
        use sv_smart::{Exits, Family, State};
        // The publication gate compares the spec against the live routing, so
        // pin the snapshot this test owns first: the gate then finds the very
        // profile and epoch the spec names.
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut model = sv_smart::Smart::default();
        model.domains = vec![Domain::new("publish-cell.example")];
        let epoch = install(model, "publish-cell-profile");
        let spec = super::imp::ProbeSpec {
            domain: "publish-cell.example".to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of("publish-cell.example", "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "publish-cell-profile".to_string(),
            epoch,
            families: vec![Family::V4],
            tunnel: false,
        };
        let row = |state: State| {
            let mut row = Domain::new("publish-cell.example");
            row.state = state;
            row.exits = Some(Exits::new(vec![Family::V4], state != State::Tunnel));
            row.selection_rev = 7;
            row
        };
        let direct = super::imp::CommitReceipt::Direct {
            rev: 7,
            family: Family::V4,
            addr: "203.0.113.9".into(),
            hosts: crate::hosts_file::Outcome {
                applied: true,
                ..Default::default()
            },
        };
        let tunnel_receipt = super::imp::CommitReceipt::Tunnel {
            rev: 8,
            hosts: crate::hosts_file::Outcome { applied: true, ..Default::default() },
        };

        let (outcome, rev) = super::imp::round_publication(
            &spec,
            Some(&row(State::ForceV4)),
            Some(&direct),
            None,
            true,
            false,
        )
        .expect("the round measured the live routing");
        assert_eq!(rev, 7, "the receipt's rev, not the round's base rev");
        assert_eq!(
            outcome,
            Outcome::Alternative { route: crate::smart::route_id_for(&row(State::ForceV4)) },
            "a confirmed direct commit is the alternative the flows are owed"
        );

        let validated = TunnelVerdict::Validated {
            group: 3,
            node: "hk".into(),
            endpoint_fp: 9,
            method_ms: 90,
        };
        let (outcome, rev) = super::imp::round_publication(
            &spec,
            Some(&row(State::Tunnel)),
            Some(&tunnel_receipt),
            Some(&validated),
            true,
            false,
        )
        .expect("the round measured the live routing");
        assert_eq!(rev, 8);
        assert_eq!(
            outcome,
            Outcome::Tunnel {
                group: 3,
                node: "hk".into(),
                route: crate::smart::route_id_for(&row(State::Tunnel)),
            },
            "the tunnel arm names the node the §16 dial validated"
        );

        // A row that reached stage three without a measured tunnel (a tunnel-only
        // row) still publishes the tunnel outcome the state committed to; the
        // group and node fall back to the route the relay would take now.
        let (outcome, rev) = super::imp::round_publication(
            &spec,
            Some(&row(State::Tunnel)),
            Some(&tunnel_receipt),
            None,
            true,
            false,
        )
        .expect("the round measured the live routing");
        assert_eq!(rev, 8, "the tunnel receipt's rev, not the round's base rev");
        assert!(
            matches!(
                outcome,
                Outcome::Tunnel { route, .. } if route == crate::smart::route_id_for(&row(State::Tunnel))
            ),
            "no §16 verdict is still the tunnel answer the state committed, got {outcome:?}"
        );

        // A move the receipt did not confirm is not an answer either.
        assert_eq!(
            super::imp::round_publication(&spec, Some(&row(State::ForceV4)), None, None, true, false),
            Some((Outcome::Inconclusive, 0)),
            "the state moved but the hosts record or the file did not"
        );

        // Nothing moved and the round measured: an answer, and a fact.
        assert_eq!(
            super::imp::round_publication(&spec, None, None, None, true, false),
            Some((Outcome::NoAlternative, 0)),
            "test 24: nothing better, so the flow latches and keeps its connection"
        );
        // Nothing moved and nothing trustworthy was measured.
        assert_eq!(
            super::imp::round_publication(&spec, None, None, None, false, false),
            Some((Outcome::Inconclusive, 0)),
            "an empty round is not evidence that there is no alternative"
        );
    }

    /// A row the model committed to `State::Tunnel` on a direct failure has not
    /// validated the tunnel leg, yet the flows waiting on that round must still
    /// get `Outcome::Tunnel` on the receipt. Only a `Validated` verdict names
    /// the group and node; otherwise they fall back to the stage-three route the
    /// relay would take now, or `(0, "")` when there is none.
    #[cfg(windows)]
    #[test]
    fn tunnel_row_publishes_tunnel_outcome_even_when_tunnel_leg_unvalidated() {
        use sv_smart::{Exits, Family, State};
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "tunnel-b.example";
        let node = node_named("hk", "198.51.100.7", 443);
        let prev_nodes = crate::live_nodes();
        let prev_groups = crate::select::installed_groups();
        crate::set_live_nodes(vec![node.clone()]);
        crate::select::install_groups(vec![crate::groups::Cfg {
            id: "A".into(),
            members: vec![node.name.clone()],
            ..Default::default()
        }]);
        let mut model = sv_smart::Smart::default();
        model.domains = vec![Domain::new(name)];
        let epoch = crate::install_routing(crate::RoutingUpdate::Activate {
            profile: "tunnel-b-profile",
            smart: std::sync::Arc::new(model),
            pipeline: std::sync::Arc::new(stage3_pipeline()),
        });
        let spec = super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: "tunnel-b-profile".to_string(),
            epoch,
            families: vec![Family::V4],
            tunnel: true,
        };
        let mut row = Domain::new(name);
        row.state = State::Tunnel;
        row.exits = Some(Exits::new(vec![Family::V4], true));
        row.selection_rev = 7;
        let receipt = super::imp::CommitReceipt::Tunnel {
            rev: 8,
            hosts: crate::hosts_file::Outcome { applied: true, ..Default::default() },
        };
        let route = crate::smart::route_id_for(&row);
        let mut published = Vec::new();
        for verdict in [
            None,
            Some(TunnelVerdict::Failed { phase: "tunnel", reason: "refused".into() }),
            Some(TunnelVerdict::Inconclusive),
            Some(TunnelVerdict::Unavailable),
        ] {
            let (outcome, rev) = super::imp::round_publication(
                &spec,
                Some(&row),
                Some(&receipt),
                verdict.as_ref(),
                true,
                false,
            )
            .expect("the round measured the live routing");
            assert_eq!(rev, receipt.rev(), "the receipt's rev, not the round's base rev");
            published.push((verdict, outcome));
        }
        let validated = TunnelVerdict::Validated {
            group: 3,
            node: "sg".into(),
            endpoint_fp: 9,
            method_ms: 90,
        };
        let (validated_outcome, validated_rev) = super::imp::round_publication(
            &spec,
            Some(&row),
            Some(&receipt),
            Some(&validated),
            true,
            false,
        )
        .expect("the round measured the live routing");
        crate::set_live_nodes(prev_nodes);
        crate::select::install_groups(prev_groups);

        for (verdict, outcome) in published {
            assert_eq!(
                outcome,
                Outcome::Tunnel { group: 0, node: "hk".into(), route },
                "verdict {verdict:?} still publishes the tunnel the route would take"
            );
        }
        assert_eq!(validated_rev, receipt.rev());
        assert_eq!(
            validated_outcome,
            Outcome::Tunnel { group: 3, node: "sg".into(), route },
            "a validated verdict names the group and node it measured"
        );
    }

    /// A round whose samples `update_live` dropped because the live routing moved
    /// past its profile/epoch must publish nothing at all: its `NoAlternative`
    /// would terminally latch every joiner in the slot onto a routing the engine
    /// no longer owns. A genuine no-change round — same profile, same epoch —
    /// keeps publishing exactly as before.
    #[cfg(windows)]
    #[test]
    fn a_round_for_a_routing_that_is_no_longer_live_publishes_nothing() {
        let _guard = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let name = "stale-round.example";
        let mut model = sv_smart::Smart::default();
        model.domains = vec![Domain::new(name)];
        let epoch = install(model, "stale-profile");
        let make_spec = |profile: &str, epoch: u64| super::imp::ProbeSpec {
            domain: name.to_string(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            target: target_of(name, "", Method::Tls),
            resolvers: Vec::new(),
            slow_ms: 800,
            generation: 0,
            profile: profile.to_string(),
            epoch,
            families: vec![sv_smart::Family::V4],
            tunnel: false,
        };

        // Same profile, same epoch, nothing committed: `update_live` returned
        // `None` because the row did not move, and that stays a publishable
        // answer.
        assert_eq!(
            super::imp::round_publication(&make_spec("stale-profile", epoch), None, None, None, true, false),
            Some((Outcome::NoAlternative, 0)),
            "a real no-change round still answers the joiners"
        );

        // A generation change is the same class of drop: `update_live_status`
        // reports it directly, so the caller cannot mistake it for a stable
        // no-change round and publish a terminal NoAlternative.
        let mut moved = make_spec("stale-profile", epoch);
        moved.generation = moved.generation.saturating_add(1);
        let (updated, dropped) = super::imp::update_live_status(
            &moved,
            Sample::NotMeasured,
            Sample::NotMeasured,
            TunnelSample::NotMeasured,
            (
                ProbeFamily {
                    sample: Sample::NotMeasured,
                    addr: None,
                    method_ms: None,
                    tcp_ms: None,
                    ok: false,
                },
                ProbeFamily {
                    sample: Sample::NotMeasured,
                    addr: None,
                    method_ms: None,
                    tcp_ms: None,
                    ok: false,
                },
            ),
            1_000,
            0,
        );
        assert!(updated.is_none() && dropped);

        // The round measured a routing that is no longer live — the profile was
        // swapped, or a new install bumped the epoch. Its samples were dropped,
        // so it owes the slot nothing: no outcome, no wake.
        for (why, spec) in [
            ("the profile was swapped out", make_spec("gone-profile", epoch)),
            ("a new install moved the epoch", make_spec("stale-profile", epoch + 1)),
        ] {
            assert_eq!(
                super::imp::round_publication(&spec, None, None, None, true, false),
                None,
                "{why}: dropped samples are not a NoAlternative"
            );
            assert_eq!(
                super::imp::round_publication(&spec, None, None, None, false, false),
                None,
                "{why}: not even an Inconclusive for a routing nobody owns"
            );
            assert_eq!(
                super::imp::round_publication(&spec, Some(&Domain::new(name)), None, None, true, false),
                None,
                "{why}: a move against the old routing publishes no answer either"
            );
        }
    }
}

#[cfg(test)]
mod packet_tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x.example\r\nConnection: close\r\n\r\n";

    #[tokio::test]
    async fn first_body_chunk_shorter_than_the_buffer_is_success() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nabcdefg")
            .await
            .unwrap();
        let out = read_first_body(&mut client, GET).await.unwrap();
        assert!(out.ok, "{out:?}");
        assert_eq!(out.status, Some(200));
        assert_eq!(out.bytes_read, 7, "one short chunk is the whole measurement");
        assert!(out.reason.is_none(), "{out:?}");
    }

    #[tokio::test]
    async fn body_arriving_in_a_later_read_is_the_first_packet() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            server.write_all(b"ping").await.unwrap();
        });
        let out = read_first_body(&mut client, GET).await.unwrap();
        assert!(out.ok, "{out:?}");
        assert_eq!(out.bytes_read, 4);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn body_less_answers_fail_with_no_body() {
        for head in [
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            server.write_all(head.as_bytes()).await.unwrap();
            // Close only the write half: the reader's request still lands,
            // and the buffered head is followed by EOF.
            server.shutdown().await.unwrap();
            let out = read_first_body(&mut client, GET).await.unwrap();
            assert!(!out.ok, "{head:?}");
            assert_eq!(out.bytes_read, 0, "{head:?}");
            assert_eq!(out.reason.as_deref(), Some("no body"), "{head:?}");
        }
    }

    #[tokio::test]
    async fn eof_before_any_body_byte_is_a_no_body_failure() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let out = read_first_body(&mut client, GET).await.unwrap();
        assert!(!out.ok);
        assert_eq!(out.status, Some(200));
        assert_eq!(out.reason.as_deref(), Some("no body"));
    }

    #[tokio::test]
    async fn a_head_answer_never_waits_for_a_body() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let out = read_first_body(&mut client, b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(!out.ok);
        assert_eq!(out.reason.as_deref(), Some("no body"));
    }

    #[tokio::test]
    async fn a_truncated_head_is_an_error_not_a_body_answer() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let err = read_first_body(&mut client, GET).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn packet_test_records_nothing_and_syncs_nothing() {
        // Same order as every routing installer (PROMPT then hosts): taking
        // the hosts lock first here deadlocks against an install that syncs
        // hosts while holding PROMPT_TEST_LOCK.
        // This test installs routing and reads the snapshot back; every other
        // test that installs routing holds this lock.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _prompt = PROMPT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Serialize against the hosts-sync tests: they reset SYNC_CALLS.
        let _hosts_serial = crate::hosts_sync::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut model = Smart::default();
        model.domains = vec![Domain::new("packet-readonly.example")];
        crate::install_routing(crate::routing::RoutingUpdate::Smart {
            profile: "packet-readonly",
            smart: std::sync::Arc::new(model),
        });
        let stored_before = serde_json::to_value(
            crate::smart_snapshot()
                .expect("installed")
                .domains
                .iter()
                .find(|entry| entry.domain == "packet-readonly.example")
                .expect("the row"),
        )
        .unwrap();
        let syncs_before = crate::hosts_sync::SYNC_CALLS.load(Ordering::SeqCst);

        // Takeover is off in tests: the honest refusal path, no network.
        let report = packet_test("https://Packet-Diagnostic.example/x", 1000).await;
        assert!(!report.ok, "{report:?}");
        assert!(!report.stalled, "{report:?}");
        assert_eq!(report.host, "packet-diagnostic.example");
        assert_eq!(report.port, 443);
        assert!(report.tls);
        assert!(
            report.reason.as_deref().is_some_and(|r| !r.is_empty()),
            "a refused diagnostic must say why: {report:?}"
        );

        assert!(
            last_probe("packet-diagnostic.example").is_none(),
            "a diagnostic must not feed LAST_PROBES"
        );
        assert_eq!(
            crate::hosts_sync::SYNC_CALLS.load(Ordering::SeqCst),
            syncs_before,
            "a diagnostic must not run a hosts sync"
        );
        let stored_after = serde_json::to_value(
            crate::smart_snapshot()
                .expect("installed")
                .domains
                .iter()
                .find(|entry| entry.domain == "packet-readonly.example")
                .expect("the row"),
        )
        .unwrap();
        assert_eq!(stored_after, stored_before, "stored fields must not move");
    }
    #[tokio::test]
    async fn a_5xx_response_is_not_a_healthy_probe() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        server
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let err = super::imp::exchange(&mut client, GET).await.unwrap_err();
        assert!(err.to_string().contains("503"), "{err}");
    }
    #[tokio::test]
    async fn a_content_length_body_cut_short_by_eof_is_an_error() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\na")
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let out = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            super::imp::exchange(&mut client, GET),
        )
        .await
        .expect("EOF after a complete head must return");
        assert_eq!(out.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn multi_kb_content_length_body_is_read_to_completion() {
        let body = vec![b'x'; 64 * 1024];
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        let (mut client, mut server) = tokio::io::duplex(8 * 1024);
        let writer = tokio::spawn(async move {
            server.write_all(head.as_bytes()).await.unwrap();
            for piece in body.chunks(1000) {
                server.write_all(piece).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            super::imp::exchange(&mut client, GET),
        )
        .await
        .expect("a finite body completes");
        assert!(out.is_ok(), "{out:?}");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn content_length_body_must_arrive_in_full_before_success() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            server
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\nabcd",
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            server.write_all(b"efg").await.unwrap();
            // Keep the connection open: success must come from Content-Length,
            // not EOF.
            tokio::time::sleep(Duration::from_millis(400)).await;
        });
        let started = tokio::time::Instant::now();
        let out = tokio::time::timeout(
            Duration::from_millis(500),
            super::imp::exchange(&mut client, GET),
        )
        .await
        .expect("Content-Length completes without EOF");
        assert!(out.is_ok(), "{out:?}");
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "exchange returned before the declared body was complete"
        );
        writer.abort();
    }

    #[tokio::test]
    async fn keep_alive_content_length_response_completes_without_waiting_for_eof() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\nhello world",
                )
                .await
                .unwrap();
            // Hold the socket open: a probe that waited for EOF would hang.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let out = tokio::time::timeout(
            Duration::from_millis(500),
            super::imp::exchange(&mut client, GET),
        )
        .await
        .expect("keep-alive Content-Length completes without EOF");
        assert!(out.is_ok(), "{out:?}");
        server.abort();
    }

    #[tokio::test]
    async fn chunked_body_completes_at_the_terminating_chunk_without_eof() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            server
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            server
                .write_all(b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            server.write_all(b"0\r\nX-Trace: ok\r\n\r\n").await.unwrap();
            // Never close the connection: only the terminating chunk can
            // complete the response.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let out = tokio::time::timeout(
            Duration::from_millis(500),
            super::imp::exchange(&mut client, GET),
        )
        .await
        .expect("chunked completes at the terminating chunk");
        assert!(out.is_ok(), "{out:?}");
        writer.abort();
    }

    #[tokio::test]
    async fn close_delimited_body_without_content_length_reads_to_eof() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            server
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"models\":[\"a\",",
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            server.write_all(b"\"b\"]}").await.unwrap();
            server.shutdown().await.unwrap();
        });
        let started = tokio::time::Instant::now();
        let out = tokio::time::timeout(
            Duration::from_millis(500),
            super::imp::exchange(&mut client, GET),
        )
        .await
        .expect("EOF completes the close-delimited body");
        assert!(out.is_ok(), "{out:?}");
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "exchange returned before EOF"
        );
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn slow_trickle_body_exceeding_the_budget_fails() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            if server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\na")
                .await
                .is_err()
            {
                return;
            }
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if server.write_all(b"a").await.is_err() {
                    return;
                }
            }
        });
        // Mirrors `probe_method`'s timeout around the exchange: a body that
        // trickles past the method budget fails the candidate.
        let out = tokio::time::timeout(
            Duration::from_millis(100),
            super::imp::exchange(&mut client, GET),
        )
        .await;
        assert!(
            out.is_err(),
            "a body exceeding the method budget must not complete: {out:?}"
        );
        writer.abort();
    }

    #[tokio::test]
    async fn eof_before_the_response_head_is_an_error() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        server.write_all(b"HTTP/1.1 200").await.unwrap();
        server.shutdown().await.unwrap();
        let out = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            super::imp::exchange(&mut client, GET),
        )
        .await
        .expect("EOF before a head must return");
        assert_eq!(out.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

}

/// Real-socket proof that the shared prober runs here, with no elevation and no
/// second implementation. Both tests are ignored: they need outbound sockets
/// and process-wide takeover state, so they never run in the normal suite.
///
///     cargo test -p sv-net --lib live_tests -- --ignored --nocapture --test-threads=1
///
/// The engine only probes while a takeover is up, so these tests put the same
/// two process-wide values in place (`mark_takeover`, `set_egress_if`) and prove
/// the scheduler's own path from there: `resolve` → pinned dial → method. No
/// route, no utun and no root is involved.
#[cfg(all(test, target_os = "macos"))]
mod live_tests {
    use super::*;
    use crate::resolve::dns_mock::MockResolver;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// One live proof at a time: the takeover flags are process-wide.
    static LIVE_LOCK: Mutex<()> = Mutex::new(());

    /// The engine's post-takeover state, restored on the way out.
    struct Takeover;

    impl Takeover {
        fn enter() -> Self {
            let route = crate::os::default_route().expect("a default route to pin to");
            crate::set_egress_if(route.index);
            crate::mark_takeover(true);
            Self
        }
    }

    impl Drop for Takeover {
        fn drop(&mut self) {
            crate::mark_takeover(false);
            crate::set_egress_if(0);
        }
    }

    /// A loopback HTTP server that answers 200 with a body, so the method step
    /// has a real success to report instead of a refused socket.
    async fn http_ok_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind the proof HTTP server");
        let addr = listener.local_addr().expect("proof HTTP address");
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 1024];
                    // A client may connect and drop without sending; that read
                    // returns 0 and this connection is done.
                    loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                head.extend_from_slice(&chunk[..n]);
                                if head.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = stream.write_all(answer).await;
                    let _ = stream.flush().await;
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    #[ignore = "loopback mock resolver and HTTP server; proves the configured resolver list is queried"]
    async fn the_configured_loopback_resolver_answers_the_probe() {
        let _serial = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _takeover = Takeover::enter();
        let resolver = MockResolver::start([127, 0, 0, 1]);
        let (http, server) = http_ok_server().await;
        let domain = format!("configured-resolver-{}.invalid", std::process::id());
        let url = format!("http://{domain}:{}/", http.port());
        let resolvers = vec![resolver.addr().to_string()];
        let report = test(
            &domain,
            Method::Http,
            &url,
            false,
            &resolvers,
            &[sv_smart::Family::V4],
        )
        .await;
        println!(
            "mock resolver {} | queries {:?}\n{}",
            resolver.addr(),
            resolver.queried(),
            serde_json::to_string_pretty(&report).expect("report json")
        );
        assert!(
            resolver.queried().iter().any(|name| name == &domain),
            "the configured resolver was never asked for {domain}"
        );
        assert_eq!(report.v4.sample, Sample::Fast, "{report:?}");
        assert_eq!(report.v4.chosen.as_deref(), Some("127.0.0.1"), "{report:?}");
        assert!(report.v4.method_ok, "{report:?}");
        assert!(report.v4.tcp_ms.is_some(), "{report:?}");
        assert!(report.v4.method_ms.is_some(), "{report:?}");
        server.abort();
    }

    #[tokio::test]
    #[ignore = "needs outbound DNS+TLS; proves a real domain is probed on macOS without root"]
    async fn a_real_domain_is_probed_without_root() {
        let _serial = LIVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _takeover = Takeover::enter();
        // A configured resolver, so this also walks the pinned UDP query the
        // takeover depends on (`IP_BOUND_IF` on the egress interface).
        let resolvers = vec!["223.5.5.5".to_string()];
        let report = test(
            "example.com",
            Method::Tls,
            "",
            false,
            &resolvers,
            &[sv_smart::Family::V4],
        )
        .await;
        println!("{}", serde_json::to_string_pretty(&report).expect("report json"));
        assert!(
            matches!(report.v4.sample, Sample::Fast | Sample::Slow),
            "a completed measurement must produce a sample: {report:?}"
        );
        assert!(report.v4.method_ok, "{report:?}");
        assert!(report.v4.tcp_ms.is_some(), "{report:?}");
        assert!(report.v4.method_ms.is_some(), "{report:?}");
        assert!(
            report
                .v4
                .attempts
                .iter()
                .all(|attempt| attempt.source == "223.5.5.5"),
            "every answer must come from the configured resolver: {report:?}"
        );
    }
}
