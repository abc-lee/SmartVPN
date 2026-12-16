//! Turns the live snapshot plus the last probe round into hosts records.
//!
//! The planner is pure and takes the probe lookup as a parameter, so its rules
//! are testable without a network or a clock. Writing happens in `hosts_file`;
//! serialization, retries and shutdown live further down this module.

use std::net::IpAddr;

use sv_smart::{Domain, Sample, Smart, State};

use crate::hosts_file::{PinRequest, PinWarning, SkippedPin};
use crate::probe::LastProbe;

#[derive(Debug, Default)]
pub(crate) struct Plan {
    pub requests: Vec<PinRequest>,
    pub skipped: Vec<SkippedPin>,
    /// Degraded rounds: the previous address was kept, or a now-dead address
    /// was deliberately dropped. The reason is what the panel surfaces.
    pub warnings: Vec<PinWarning>,
    /// Rows whose persisted pin was refused (it was measured for another
    /// name): they must be probed now instead of waiting out `interval_s`.
    pub prompts: Vec<String>,
}

const NO_ADDRESS: &str = "无可用地址";
const INVALID_ADDRESS: &str = "地址无效";
const INVALID_NAME: &str = "域名不合法";
/// A transient failure — a failed dial, a failed method, or an absence on every
/// selected family — is not evidence that the record is wrong: keep the last
/// address and report the round as degraded.
const MEASURE_FAILED: &str = "本轮测量失败，保留上次地址";
/// No candidate completed a TCP connection. That is a failed round, not proof
/// that the previous address is dead: keep it until a successful replacement is
/// measured.
const DIAL_FAILED: &str = "本轮无法建连，保留上次地址";
/// One of a row's names belongs to an Agent Tick, which owns the address that
/// name resolves to. The row keeps a record under its other names; only this one
/// is dropped.
const TICKED_NAME: &str = "该名的地址已由 Agent Tick 指定，本轮跳过这个别名";

fn skip(plan: &mut Plan, domain: &str, reason: &str) {
    plan.skipped.push(SkippedPin {
        domain: domain.to_string(),
        reason: reason.to_string(),
    });
}

/// The address this row's **live decision** committed (§4). The stored round is
/// only evidence about what is installed now while both hold:
///
/// - it carries the row's current `selection_rev`. A round whose commit was
///   refused, or that is simply older than the row, must not reach the hosts
///   block: that is how a dropped round leaks an address onto a name;
/// - its family is one the row may use. The exit set is the user's authority,
///   and a forced-family state narrows it further.
///
/// The name check lives in [`plan`], which already drops a round measured
/// against another target. With both guards on, hosts and the persisted pin are
/// the same decision by construction — there is no second ranking here that
/// could disagree with the probe.
fn committed_address(domain: &Domain, probe: &LastProbe, quarantined: &[IpAddr]) -> Option<String> {
    let selected = probe.selected.as_ref()?;
    if probe.selection_rev != domain.selection_rev {
        tracing::debug!(
            "smart hosts: {} has a stored round at rev {}, the row is at {}; using the pin",
            domain.domain,
            probe.selection_rev,
            domain.selection_rev
        );
        return None;
    }
    let family_ok = domain.exit_set().family_enabled(selected.family)
        && match domain.state {
            State::ForceV4 => selected.family == sv_smart::Family::V4,
            State::ForceV6 => selected.family == sv_smart::Family::V6,
            _ => true,
        };
    if !family_ok {
        return None;
    }
    let addr = selected.addr.trim().to_string();
    // §4: a quarantined address is never published, even when a stale round
    // still carries the row's live rev.
    if addr
        .parse::<IpAddr>()
        .ok()
        .is_some_and(|ip| quarantined.contains(&ip))
    {
        return None;
    }
    Some(addr)
}

/// Builds the desired pin set.
///
/// Startup (`probe` returns `None`) rebuilds from the persisted pin, so the
/// managed block exists before the first probe completes. A round that could
/// not confirm an address — a failed dial, a failed method, or an absence on
/// every selected family (§3.2) — keeps the previous pin and is reported as a
/// warning: no measurement outcome withdraws a pinned row's record. What
/// removes a record is the row's own decision: a `Tunnel` state, whose commit
/// withdraws the pin (§4), or an exit set that no longer selects a direct
/// family.
///
/// `tick_pins` is the Agent Tick overlay: an explicitly installed address for
/// one hostname, read at write time so an expired tick is simply absent from the
/// next plan. A tick outranks the row's own decision for that exact name — the
/// row publishes nothing under it — and it never spreads to the row's aliases.
pub(crate) fn plan<F>(
    profile: &str,
    smart: Option<&Smart>,
    probe: F,
    tick_pins: &[(String, IpAddr)],
) -> Plan
where
    F: Fn(&str) -> Option<LastProbe>,
{
    let mut plan = Plan::default();
    let no_rows: Vec<Domain> = Vec::new();
    // A tick is not a smart row: with no rows configured at all the overlay is
    // still the whole desired block.
    let rows = smart.map(|smart| &smart.domains).unwrap_or(&no_rows);
    let ticked: std::collections::HashMap<String, IpAddr> = tick_pins
        .iter()
        .map(|(name, ip)| (crate::tick::canonical_key(name), *ip))
        .collect();
    let mut published: std::collections::HashSet<String> = std::collections::HashSet::new();
    for domain in rows {
        // Only a selected direct exit may be published: a tunnel-only row and
        // a row with no family selected have no hosts record at all.
        if domain.state == State::Tunnel || domain.exit_set().families.is_empty() {
            continue;
        }
        // A tick owns its exact hostname: the row's own decision never stands
        // under that name, and neither do its aliases — a tick names one address
        // for one hostname and says nothing about the row's other names. Nothing
        // is recorded as skipped: the name keeps a record, the tick's, appended
        // after this loop.
        if ticked.contains_key(&crate::tick::canonical_key(&domain.domain)) {
            continue;
        }
        // A round is only evidence about the name it actually measured. The
        // row's target can move while a round is in flight (a custom URL was
        // edited, the row was renamed), and republishing that round would put
        // the old host's address under the new name. An empty `target` is a
        // legacy/test round, which stays trusted.
        let current = crate::probe::resolve_name(
            &domain.domain,
            &crate::probe::target_of(&domain.domain, &domain.request, domain.method),
        );
        let last = probe(&domain.domain).filter(|round| {
            round.target.is_empty() || round.target.eq_ignore_ascii_case(&current)
        });
        let quarantined = crate::probe::bad_pin_ips(profile, &domain.domain);
        if last.is_none() && domain.pin.is_some() && persisted_pin(domain, &quarantined).is_none() {
            // The file holds a pin this row refuses to publish: without a
            // prompt the name would sit unprobed (and unpinned) for a full
            // interval before the first fresh address arrives.
            plan.prompts.push(domain.domain.clone());
        }
        let chosen = choose(domain, last, &mut plan, &quarantined);
        let Some(ip) = chosen else {
            skip(&mut plan, &domain.domain, NO_ADDRESS);
            continue;
        };
        if ip.trim().parse::<IpAddr>().is_err() {
            skip(&mut plan, &domain.domain, INVALID_ADDRESS);
            continue;
        }
        let mut names = Vec::with_capacity(1 + domain.aliases.len());
        names.push(domain.domain.clone());
        names.extend(domain.aliases.iter().cloned());
        // An alias a tick claims is not this row's to publish: the tick's own
        // record for that name is appended after this loop.
        let before_ticked = names.len();
        names.retain(|name| !ticked.contains_key(&crate::tick::canonical_key(name)));
        if names.len() != before_ticked {
            plan.warnings.push(crate::hosts_file::PinWarning {
                domain: domain.domain.clone(),
                reason: TICKED_NAME.to_string(),
            });
        }
        let before = names.len();
        names.retain(|name| published.insert(name.trim_end_matches('.').to_ascii_lowercase()));
        if names.len() != before {
            plan.warnings.push(crate::hosts_file::PinWarning {
                domain: domain.domain.clone(),
                reason: "同名记录已在前面行发布，本轮跳过重复项".to_string(),
            });
        }
        if names.is_empty() {
            skip(&mut plan, &domain.domain, INVALID_NAME);
            continue;
        }
        if sv_smart::validate_names(&names).is_err() {
            skip(&mut plan, &domain.domain, INVALID_NAME);
            continue;
        }
        let names_for_blackhole = names.clone();
        plan.requests.push(PinRequest {
            names,
            ips: vec![ip.trim().to_string()],
        });        // macOS merges /etc/hosts per record type: an A pin beside a DNS AAAA
        // still sends clients over IPv6, where a v4-only row's family gate
        // refuses every flow instead of carrying it. So a row that allows one
        // family also publishes the unspecified address of the other: the
        // kernel refuses it at once and the client falls back to the address
        // the row does allow. Windows hosts take the whole name instead, so the
        // record is written there only by this macOS branch.
        #[cfg(target_os = "macos")]
        {
            let exits = domain.exit_set();
            let families = &exits.families;
            let pin_family = ip.trim().parse::<IpAddr>().ok().map(|address| match address {
                IpAddr::V4(_) => sv_smart::Family::V4,
                IpAddr::V6(_) => sv_smart::Family::V6,
            });
            // A single selected family is what decides this, not whether the
            // row may also tunnel: a v4-only row that allows the tunnel still
            // hands its v6 clients to a family gate that refuses them. Only an
            // empty family set (tunnel-only) and a committed tunnel state leave
            // no address to publish in the first place.
            let single = families.len() == 1;
            if single && domain.state != State::Tunnel && pin_family == Some(families[0]) {
                let hole = match families[0] {
                    sv_smart::Family::V4 => "::",
                    sv_smart::Family::V6 => "0.0.0.0",
                };
                plan.requests.push(PinRequest {
                    names: names_for_blackhole,
                    ips: vec![hole.to_string()],
                });
            }
        }

    }
    // The Agent Tick overlay: one real record per installed tick, in the
    // registry's deterministic domain order. A tick has no aliases, so it
    // publishes exactly the hostname it was installed under.
    for (domain, ip) in tick_pins {
        if sv_smart::validate_names(&[domain.clone()]).is_err() {
            skip(&mut plan, domain, INVALID_NAME);
            continue;
        }
        plan.requests.push(PinRequest {
            names: vec![domain.clone()],
            ips: vec![ip.to_string()],
        });
        // The same macOS-only reason as a single-family row's blackhole: hosts
        // records merge per type, so a lone A record still lets the resolver
        // hand out a DNS AAAA that no row carries — and a tick has no exit set
        // to say which family it means, so its record always forbids the other.
        // Windows hosts take the whole name, so no such record is written there.
        #[cfg(target_os = "macos")]
        plan.requests.push(PinRequest {
            names: vec![domain.clone()],
            ips: vec![match ip {
                IpAddr::V4(_) => "::",
                IpAddr::V6(_) => "0.0.0.0",
            }
            .to_string()],
        });
    }
    plan
}

/// The persisted pin, but only when it belongs to a family the row may use and
/// to the name the row resolves today. A pin records the exact name
/// resolution that measured it (`target`); a row renamed under a surviving
/// pin must not republish the old address. The exit set is the user's
/// authority, and a forced-family state narrows it further: the dialer only
/// uses that family, so a leftover address from the other stack must never be
/// published under it.
fn persisted_pin(domain: &Domain, quarantined: &[IpAddr]) -> Option<String> {
    let pin = domain.pin.as_ref()?;
    let normalize = |value: &str| {
        value
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .to_string()
    };
    let current = normalize(&crate::probe::resolve_name(
        &domain.domain,
        &crate::probe::target_of(&domain.domain, &domain.request, domain.method),
    ));
    // An empty `target` is a legacy pin: it was written before pins recorded
    // their name, and the probe has always resolved the row's own name.
    let stored = if pin.target.is_empty() {
        normalize(&domain.domain)
    } else {
        normalize(&pin.target)
    };
    if stored != current {
        return None;
    }
    let family_matches = domain.exit_set().family_enabled(pin.family)
        && match domain.state {
            State::ForceV4 => pin.family == sv_smart::Family::V4,
            State::ForceV6 => pin.family == sv_smart::Family::V6,
            _ => true,
        };
    if !family_matches {
        return None;
    }
    let ip = pin.ips.first()?.trim().to_string();
    if ip
        .parse::<IpAddr>()
        .ok()
        .is_some_and(|parsed| quarantined.contains(&parsed))
    {
        return None;
    }
    Some(ip)
}

/// Keeps the previous address and records why this round is degraded.
fn keep_previous(
    plan: &mut Plan,
    domain: &Domain,
    quarantined: &[IpAddr],
    reason: &str,
) -> Option<String> {
    let pin = persisted_pin(domain, quarantined)?;
    plan.warnings.push(PinWarning {
        domain: domain.domain.clone(),
        reason: reason.to_string(),
    });
    Some(pin)
}

fn choose(
    domain: &Domain,
    probe: Option<LastProbe>,
    plan: &mut Plan,
    quarantined: &[IpAddr],
) -> Option<String> {
    let Some(probe) = probe else {
        // Startup: rebuild from what the probe persisted last time. The pin
        // must still match a selected family; a mismatch is no address at all.
        return persisted_pin(domain, quarantined);
    };
    let families = domain.exit_set().families;

    // §4: this round *is* the row's decision, so its address is the record.
    if let Some(addr) = committed_address(domain, &probe, quarantined) {
        return Some(addr);
    }

    match domain.state {
        State::Tunnel => None,
        State::Free => {
            // Only a selected family is evidence about this row.
            let sides: Vec<_> = [
                (sv_smart::Family::V4, &probe.v4),
                (sv_smart::Family::V6, &probe.v6),
            ]
            .into_iter()
            .filter(|(family, _)| families.contains(family))
            .map(|(_, side)| side)
            .collect();
            // §3.2/§4: an absence on every selected family is a **failure
            // vote**, the same shape as a round that could not connect. It is
            // not proof the record is wrong — a poisoned system resolver, a
            // custom target whose name has no record in this family, or a
            // resolver outage all answer "no such address" — so the all-fail
            // rule keeps the previous pin and its record, and the round is
            // reported as degraded.
            if sides.iter().all(|side| side.sample == Sample::Absent) {
                return keep_previous(plan, domain, quarantined, MEASURE_FAILED);
            }
            // Nothing connected this round. The candidates are not the
            // persisted pin, so this is not proof the pin is dead: keep it.
            if sides.iter().any(|side| side.dial_failed()) {
                return keep_previous(plan, domain, quarantined, DIAL_FAILED);
            }
            if sides.iter().any(|side| side.method_failed()) {
                return keep_previous(plan, domain, quarantined, MEASURE_FAILED);
            }
            persisted_pin(domain, quarantined)
        }
        State::ForceV4 | State::ForceV6 => {
            let family = if domain.state == State::ForceV4 {
                sv_smart::Family::V4
            } else {
                sv_smart::Family::V6
            };
            if !families.contains(&family) {
                // The row does not allow the family its state forces.
                return None;
            }
            let side = if family == sv_smart::Family::V4 {
                &probe.v4
            } else {
                &probe.v6
            };
            match side.sample {
                // §3.2/§4: the forced family answered "no such address". That
                // is a failure vote, not evidence the pinned address is dead,
                // so the previous pin and its record stay and the round is
                // reported as degraded.
                Sample::Absent => keep_previous(plan, domain, quarantined, MEASURE_FAILED),
                // Nothing completed a TCP connection: the round failed, but
                // the persisted pin was not the address that failed. Keep it.
                Sample::Failed if side.addr.is_none() => {
                    keep_previous(plan, domain, quarantined, DIAL_FAILED)
                }
                // TCP answered but the method failed: keep the previous
                // address, and mark the round degraded.
                Sample::Failed => keep_previous(plan, domain, quarantined, MEASURE_FAILED),
                // Untrustworthy or deliberately skipped: keep the last good
                // address rather than dropping a working record.
                _ => persisted_pin(domain, quarantined),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Serialized application, retries and shutdown
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::hosts_file::{apply as write_hosts, clear as clear_hosts, Outcome};

static GATE: OnceLock<Mutex<()>> = OnceLock::new();
static STOPPED: AtomicBool = AtomicBool::new(false);
static LAST: OnceLock<Mutex<Option<Outcome>>> = OnceLock::new();
/// Milliseconds (since process start of the retry thread) until the next
/// attempt, or 0 when idle.
static RETRY_AT: AtomicU64 = AtomicU64::new(0);
/// Cancellation token: bumped by every schedule and every success. A retry that
/// woke for an older token must do nothing.
static RETRY_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Consecutive failed attempts since the last success. Drives the backoff and is
/// deliberately separate from the generation, which a success also bumps.
static RETRY_ATTEMPT: AtomicU64 = AtomicU64::new(0);

/// Test-only counter of real `sync_now` bodies. Used to prove one probe round
/// reaches the writer exactly once; never touched in release builds.
#[cfg(test)]
pub(crate) static SYNC_CALLS: AtomicU64 = AtomicU64::new(0);

/// Test-only count of retries that reached the gate. Lets a test prove a retry
/// is queued behind a sync that still holds the gate; never touched in release
/// builds.
#[cfg(test)]
static RETRY_WAITS: AtomicU64 = AtomicU64::new(0);

/// Test-only writer. Lets a test inject a failure (or count applications)
/// without touching the real hosts file, and without holding it locked.
#[cfg(test)]
type TestWriter = Box<dyn Fn(&[PinRequest]) -> Outcome + Send>;

#[cfg(test)]
static TEST_WRITER: OnceLock<Mutex<Option<TestWriter>>> = OnceLock::new();

#[cfg(test)]
fn test_writer_slot() -> &'static Mutex<Option<TestWriter>> {
    TEST_WRITER.get_or_init(|| Mutex::new(None))
}

/// Test-only: installs the writer seam. Any test whose path runs a sync — the
/// hosts tests, or an activation that rebuilds the managed block — sets this so
/// the real hosts file is never in reach.
#[cfg(test)]
pub(crate) fn set_writer<W>(writer: W)
where
    W: Fn(&[PinRequest]) -> Outcome + Send + 'static,
{
    *test_writer_slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(writer));
}

/// The writer, the shutdown latch, the retry timer, the stored outcome and
/// `SMARTVPN_HOSTS` are process-wide, so every test that touches them — directly
/// or by calling a sync — takes this lock.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn gate() -> &'static Mutex<()> {
    GATE.get_or_init(|| Mutex::new(()))
}

fn last_slot() -> &'static Mutex<Option<Outcome>> {
    LAST.get_or_init(|| Mutex::new(None))
}

fn epoch_ms() -> u64 {
    crate::probe::now_ms()
}

fn store(outcome: Outcome) {
    if let Some(error) = &outcome.error {
        tracing::warn!("smart hosts: {error}");
    }
    *last_slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
}

pub fn last_outcome() -> Option<Outcome> {
    last_slot().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Records that the managed block was not attempted because this process cannot
/// own the system hosts file.
///
/// Writing `/etc/hosts` needs the account that owns it, and in the product that
/// is the launchd engine running as root. A user-level panel run is not a
/// failure of the block: it is a build that has no engine allowed to write it,
/// so the panel gets a warning with the reason instead of an error that reads
/// like a bug and a retry timer that can never succeed.
pub fn note_unprivileged() {
    let mut outcome = Outcome::default();
    outcome.warnings.push(PinWarning {
        domain: String::new(),
        reason: "需要管理员引擎（launchd）维护 /etc/hosts；当前进程非 root，本次未写入".to_string(),
    });
    *last_slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
}

/// Feeds one outcome's pins to the macOS name tables through the same path the
/// startup seed uses. Only a round that actually wrote the block owns its
/// names: a failed write leaves the tables describing the block still on disk,
/// while an applied round with no pins takes back every name the block dropped.
#[cfg(target_os = "macos")]
pub(crate) fn publish_pins(outcome: &Outcome) {
    if outcome.applied {
        crate::relay_mac::note_pins(&outcome.written_pins);
    }
}

/// Milliseconds until the next retry, or `None` when idle.
pub fn pending_retry() -> Option<u64> {
    let at = RETRY_AT.load(Ordering::Acquire);
    if at == 0 {
        return None;
    }
    Some(at.saturating_sub(epoch_ms()))
}

fn deschedule_retry() {
    // Invalidate the timer before clearing the visible deadline: a retry that
    // already woke checks the generation first, so bumping it first closes the
    // window where it could still run against a finished cycle. A success is
    // the only thing that resets the attempt counter; scheduling never does.
    RETRY_GENERATION.fetch_add(1, Ordering::AcqRel);
    RETRY_ATTEMPT.store(0, Ordering::Release);
    RETRY_AT.store(0, Ordering::Release);
}

/// Writes one plan through the test hook when present, otherwise for real.
fn write_plan(requests: &[PinRequest]) -> Outcome {
    #[cfg(test)]
    if let Some(outcome) = test_writer_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|write| write(requests))
    {
        return outcome;
    }
    write_hosts(requests)
}

/// Applies the current plan. Must be called with the gate held.
fn apply_locked() -> Outcome {
    // Read the registry here, not earlier: a tick that expired since it was
    // installed must be absent from the block this round writes.
    let routing = crate::routing::routing_snapshot();
    let plan = plan(
        &routing.profile,
        Some(routing.smart.as_ref()),
        crate::probe::last_probe,
        &crate::tick::ip_pins(),
    );
    let mut outcome = write_plan(&plan.requests);
    if !plan.skipped.is_empty() {
        outcome.skipped.extend(plan.skipped);
    }
    outcome.warnings.extend(plan.warnings);
    for name in plan.prompts {
        tracing::info!("smart hosts: prompt requested for {name}");
        crate::probe::request_prompt(&name);
    }
    outcome
}

fn after(outcome: &Outcome) {
    // A write can succeed while the resolver-cache flush fails. That is still
    // retryable: the next attempt re-flushes without rewriting the file, so
    // only a clean success resets the attempt and cancels the timer.
    if outcome.applied && outcome.error.is_none() {
        deschedule_retry();
    } else {
        schedule_retry();
    }
}

/// Bounded exponential backoff: 5 s, 30 s, then a 5 min cap.
fn retry_backoff(attempt: u64) -> Duration {
    match attempt {
        1 => Duration::from_secs(5),
        2 => Duration::from_secs(30),
        _ => Duration::from_secs(300),
    }
}

/// Runs one scheduled retry. The body is separate from the timer so tests can
/// drive it deterministically: a shutdown or a newer attempt cancels it before
/// any snapshot is read or any byte is written.
fn run_retry(generation: u64) {
    if STOPPED.load(Ordering::Acquire) {
        return;
    }
    if RETRY_GENERATION.load(Ordering::Acquire) != generation {
        return;
    }
    #[cfg(test)]
    RETRY_WAITS.fetch_add(1, Ordering::SeqCst);
    let Ok(_gate) = gate().lock() else {
        return;
    };
    // Re-check under the gate: while this retry waited, a newer sync may have
    // succeeded (bumping the generation) or shutdown may have latched. A check
    // only before the lock would let a retry that woke first write after that
    // newer success. A stale retry must also leave the deadline alone: a newer
    // failure may already have armed its own.
    if STOPPED.load(Ordering::Acquire) || RETRY_GENERATION.load(Ordering::Acquire) != generation {
        return;
    }
    RETRY_AT.store(0, Ordering::Release);
    sync_locked();
}

fn schedule_retry() {
    let generation = RETRY_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    let attempt = RETRY_ATTEMPT.fetch_add(1, Ordering::AcqRel) + 1;
    let backoff = retry_backoff(attempt);
    RETRY_AT.store(epoch_ms().saturating_add(backoff.as_millis() as u64), Ordering::Release);
    if cfg!(test) {
        // Unit tests call `run_retry` directly so the suite never sleeps and
        // the timer thread cannot race the serialized test environment.
        return;
    }
    std::thread::spawn(move || {
        std::thread::sleep(backoff);
        run_retry(generation);
    });
}

/// Rebuilds the managed section from the live snapshot. Safe to call from any
/// thread; the gate serializes it with probes and shutdown.
///
/// The returned [`Outcome`] is the result of **this** call, which is what makes
/// it usable as a commit receipt (§7): a `last_outcome()` read could belong to a
/// newer sync that raced this one, and a probe that acted on that would be
/// closing flows on a record it never wrote. The two paths that never reach a
/// writer say so instead of pretending to be idle, and they deliberately leave
/// the stored outcome alone — nothing happened to report.
pub fn sync_now() -> Outcome {
    // The probe wraps this call in a timeout, but dropping a blocking task
    // does not cancel it. If the gate is held by a stuck writer, a blocking
    // lock would park every later sync behind it. Acquire with a deadline so
    // the writer reports busy instead of starving all callers.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match gate().try_lock() {
            Ok(_gate) => {
                if STOPPED.load(Ordering::Acquire) {
                    return Outcome {
                        applied: false,
                        error: Some("hosts writer is stopped; not syncing".into()),
                        ..Outcome::default()
                    };
                }
                return sync_locked();
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Outcome {
                    applied: false,
                    error: Some("hosts writer lock is poisoned; not syncing".into()),
                    ..Outcome::default()
                };
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    // The writer holding the gate read the registry before this
                    // caller's change. Arm the bounded retry instead of leaving
                    // the block stale with no re-arm.
                    schedule_retry();
                    return Outcome {
                        applied: false,
                        error: Some("hosts writer busy for 3s; not syncing".into()),
                        ..Outcome::default()
                    };
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// One application of the live snapshot. Callers must hold the gate and have
/// checked the shutdown latch.
fn sync_locked() -> Outcome {
    #[cfg(test)]
    SYNC_CALLS.fetch_add(1, Ordering::SeqCst);
    let outcome = apply_locked();
    after(&outcome);
    store(outcome.clone());
    #[cfg(target_os = "macos")]
    publish_pins(&outcome);
    outcome
}

/// Removes the managed section, bounded so a wedged writer cannot hang exit.
pub fn clear_now() -> Outcome {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match gate().try_lock() {
            Ok(_guard) => {
                let outcome = clear_hosts();
                store(outcome.clone());
                return outcome;
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                drop(poisoned);
                let outcome = clear_hosts();
                store(outcome.clone());
                return outcome;
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    let outcome = Outcome {
                        applied: false,
                        error: Some("hosts writer busy for 2s; not cleared".into()),
                        ..Outcome::default()
                    };
                    store(outcome.clone());
                    return outcome;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// One-way latch used on every engine exit path: stop future writes, cancel a
/// scheduled retry, then clear with the same bound as [`clear_now`].
pub fn shutdown() -> Outcome {
    STOPPED.store(true, Ordering::Release);
    deschedule_retry();
    clear_now()
}

#[cfg(test)]
mod tests {
    /// A run that cannot own `/etc/hosts` must say so as a warning with a
    /// reason, not as an error: nothing is broken and there is nothing to retry.
    #[test]
    fn an_unprivileged_run_reports_why_the_block_is_not_written() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        super::note_unprivileged();
        let outcome = super::last_outcome().expect("an outcome");
        assert!(!outcome.applied);
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(
            outcome.warnings.iter().any(|w| w.reason.contains("管理员引擎")),
            "{outcome:?}"
        );
    }


    use super::*;
    use sv_smart::{Domain, Pin, Smart};

    fn domain(state: State, manual: bool, pin: Option<&str>) -> Domain {
        let mut domain = Domain::new("example.com");
        domain.state = state;
        domain.manual = manual;
        domain.pin = pin.map(|ip| Pin {
            family: sv_smart::Family::V4,
            ips: vec![ip.to_string()],
            source: "test".into(),
            at_ms: 1,
            target: String::new(),
            rev_stamp: 0,
        });
        domain
    }

    fn snapshot(domains: Vec<Domain>) -> Smart {
        let mut smart = Smart::default();
        smart.domains = domains;
        smart
    }

    fn probe(v4: (Sample, Option<&str>, Option<u64>), v6: (Sample, Option<&str>, Option<u64>)) -> LastProbe {
        LastProbe {
            at_ms: 1,
            target: String::new(),
            v4: crate::probe::ProbeFamily {
                sample: v4.0,
                addr: v4.1.map(str::to_string),
                method_ms: v4.2,
                tcp_ms: None,
                ok: matches!(v4.0, Sample::Fast | Sample::Slow) && v4.1.is_some(),
            },
            v6: crate::probe::ProbeFamily {
                sample: v6.0,
                addr: v6.1.map(str::to_string),
                method_ms: v6.2,
                tcp_ms: None,
                ok: matches!(v6.0, Sample::Fast | Sample::Slow) && v6.1.is_some(),
            },
            selected: None,
            selection_rev: 0,
            tunnel: sv_smart::TunnelSample::NotMeasured,
        }
    }

    /// A round whose **commit** installed `addr` for `family` (design §4): the
    /// planner may only use `selected` when the round still carries the row's
    /// live `selection_rev`, which both sides of these fixtures leave at 0.
    fn committed(family: sv_smart::Family, addr: &str, method_ms: u64) -> LastProbe {
        let side = |measured: bool| crate::probe::ProbeFamily {
            sample: if measured { Sample::Fast } else { Sample::NotMeasured },
            addr: if measured { Some(addr.to_string()) } else { None },
            method_ms: if measured { Some(method_ms) } else { None },
            tcp_ms: if measured { Some(method_ms) } else { None },
            ok: measured,
        };
        let v4 = family == sv_smart::Family::V4;
        LastProbe {
            at_ms: 1,
            target: String::new(),
            v4: side(v4),
            v6: side(!v4),
            selected: Some(crate::probe::Selected {
                family,
                addr: addr.to_string(),
                method_ms: Some(method_ms),
                tcp_ms: Some(method_ms),
            }),
            selection_rev: 0,
            tunnel: sv_smart::TunnelSample::NotMeasured,
        }
    }

    /// A method failure: TCP reached the address but the TLS/HTTP probe did
    /// not, so there is a dialed address but it is not publishable.
    fn failed_method_probe(ip: &str) -> LastProbe {
        let mut round = probe((Sample::Failed, Some(ip), None), (Sample::NotMeasured, None, None));
        round.v4.tcp_ms = Some(5);
        round
    }

    /// Windows hosts take the whole name, so a single-family row must not grow
    /// a blackhole there: the writer stays exactly as it was.
    #[cfg(windows)]
    #[test]
    fn windows_publishes_no_blackhole_record() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        let ips: Vec<&str> = plan
            .requests
            .iter()
            .flat_map(|request| request.ips.iter().map(String::as_str))
            .collect();
        assert_eq!(ips, ["203.0.113.9"], "no unspecified-address record");
    }

    /// A row that allows one family also publishes the unspecified address of
    /// the other: on macOS hosts merge per record type, so an A pin alone still
    /// lets the resolver hand out a DNS AAAA the family gate will refuse.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_v4_only_row_publishes_a_blackhole_aaaa() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        let ips: Vec<&str> = plan
            .requests
            .iter()
            .flat_map(|request| request.ips.iter().map(String::as_str))
            .collect();
        assert_eq!(ips, ["203.0.113.9", "::"], "the pin, then the blackhole");
    }

    /// The shape of a v4-only row that also allows the tunnel: one selected
    /// family, a v4 pin, and this round forcing v4. The blackhole is still
    /// needed - otherwise the row's v6 clients are refused by the family gate.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_v4_only_row_that_allows_the_tunnel_still_publishes_a_blackhole() {
        let mut entry = domain(State::ForceV4, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        let ips: Vec<&str> = plan
            .requests
            .iter()
            .flat_map(|request| request.ips.iter().map(String::as_str))
            .collect();
        assert_eq!(ips, ["203.0.113.9", "::"]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_v6_only_row_publishes_a_blackhole_a() {
        let mut entry = domain(State::Free, false, Some("2001:db8::9"));
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V6], false));
        entry.pin.as_mut().unwrap().family = sv_smart::Family::V6;
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        let ips: Vec<&str> = plan
            .requests
            .iter()
            .flat_map(|request| request.ips.iter().map(String::as_str))
            .collect();
        assert_eq!(ips, ["2001:db8::9", "0.0.0.0"]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_dual_family_row_never_publishes_a_blackhole() {
        // Even when the row's state forces v4 for this round, the exit set
        // allows v6: a v6 client is a whole-family decision, not this round's.
        let mut entry = domain(State::ForceV4, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(
            vec![sv_smart::Family::V4, sv_smart::Family::V6],
            false,
        ));
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        let ips: Vec<&str> = plan
            .requests
            .iter()
            .flat_map(|request| request.ips.iter().map(String::as_str))
            .collect();
        assert_eq!(ips, ["203.0.113.9"], "only the pin");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_tunnel_or_unpinned_row_publishes_no_blackhole() {
        let mut tunnel = domain(State::Free, false, Some("203.0.113.9"));
        tunnel.exits = Some(sv_smart::Exits::new(vec![], true));
        assert!(plan("A", Some(&snapshot(vec![tunnel])), |_| None, &[]).requests.is_empty());

        let mut tunnelled = domain(State::Tunnel, false, Some("203.0.113.9"));
        tunnelled.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        assert!(plan("A", Some(&snapshot(vec![tunnelled])), |_| None, &[]).requests.is_empty());

        let mut unpinned = domain(State::Free, false, None);
        unpinned.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        assert!(plan("A", Some(&snapshot(vec![unpinned])), |_| None, &[]).requests.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn every_alias_gets_the_blackhole_too() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        entry.aliases = vec!["alias.example.com".into()];
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        let hole = plan
            .requests
            .iter()
            .find(|request| request.ips == vec!["::".to_string()])
            .expect("a blackhole request");
        assert_eq!(
            hole.names,
            ["example.com".to_string(), "alias.example.com".to_string()]
        );
    }

    #[test]
    fn free_restart_uses_the_persisted_pin() {
        // A legacy pin (empty `target`) was measured for the row's own name,
        // so it still matches and is published.
        let smart = snapshot(vec![domain(State::Free, false, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| None, &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.9".to_string()]);
        assert!(plan.prompts.is_empty(), "an accepted pin needs no prompt");
    }

    #[test]
    fn a_pin_measured_for_another_name_is_refused_at_startup() {
        // The pin records the exact name resolution used when it was
        // measured. A row that now resolves a different name must not
        // republish it: the stored address belongs to the previous target.
        // The row is prompted so the fresh probe does not wait interval_s.
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.method = sv_smart::Method::Http;
        entry.request = "https://other.example.net/".into();
        entry.pin.as_mut().unwrap().target = "old.example.net".into();
        let smart = snapshot(vec![entry]);
        let plan = plan("A", Some(&smart), |_| None, &[]);
        assert!(
            plan.requests.is_empty(),
            "the pin belongs to the old target's address"
        );
        assert_eq!(
            plan.prompts,
            vec!["example.com".to_string()],
            "the refused row must be probed now, not after interval_s"
        );
    }

    #[test]
    fn a_round_measured_for_the_old_target_is_ignored() {
        // The row used to probe `https://old.example.net/`; the user edited the
        // request to `https://other.example.net/` while the round was in
        // flight. The cached round holds the *old* host's address, so plan must
        // not publish it, and the stale pin must prompt a fresh probe.
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.method = sv_smart::Method::Http;
        entry.request = "https://other.example.net/".into();
        entry.pin.as_mut().unwrap().target = "old.example.net".into();
        let smart = snapshot(vec![entry]);
        let mut round = probe(
            (Sample::Fast, Some("203.0.113.9"), Some(9)),
            (Sample::NotMeasured, None, None),
        );
        round.selected = Some(crate::probe::Selected {
            family: sv_smart::Family::V4,
            addr: "203.0.113.9".into(),
            method_ms: Some(9),
            tcp_ms: Some(9),
        });
        round.target = "old.example.net".into();
        let stale = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
        assert!(
            stale.requests.is_empty(),
            "the round measured the old target's address"
        );
        assert_eq!(
            stale.prompts,
            vec!["example.com".to_string()],
            "a round that cannot be used must probe now"
        );

        // The same round recorded for the name the row resolves today is used.
        round.target = "other.example.net".into();
        let fresh = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
        assert_eq!(fresh.requests[0].ips, vec!["203.0.113.9".to_string()]);
        assert!(fresh.prompts.is_empty());
    }

    #[test]
    fn a_v4_only_row_never_publishes_a_v6_pin() {
        let mut entry = domain(State::Free, false, Some("2001:db8::9"));
        entry.pin.as_mut().unwrap().family = sv_smart::Family::V6;
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        let smart = snapshot(vec![entry]);
        let plan = plan("A", Some(&smart), |_| None, &[]);
        assert!(plan.requests.is_empty(), "{plan:?}");
    }

    #[test]
    fn a_tunnel_only_row_publishes_nothing() {
        let mut entry = domain(State::Tunnel, true, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(vec![], true));
        let smart = snapshot(vec![entry]);
        let plan = plan("A", Some(&smart), |_| None, &[]);
        assert!(plan.requests.is_empty(), "{plan:?}");
    }

    /// §4/§14: hosts mirrors the commit. The published record, the persisted
    /// pin and the round's `selected` are one decision, so they agree by
    /// construction — for every family and every direct state.
    #[test]
    fn the_published_record_is_the_committed_address_itself() {
        for (state, family, addr) in [
            (State::Free, sv_smart::Family::V4, "203.0.113.9"),
            (State::Free, sv_smart::Family::V6, "2001:db8::9"),
            (State::ForceV4, sv_smart::Family::V4, "203.0.113.9"),
            (State::ForceV6, sv_smart::Family::V6, "2001:db8::9"),
        ] {
            let mut entry = domain(state, false, Some(addr));
            entry.pin.as_mut().unwrap().family = family;
            entry.exits = Some(sv_smart::Exits::new(vec![family], false));
            let smart = snapshot(vec![entry.clone()]);
            let round = committed(family, addr, 20);
            let plan = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
            assert_eq!(
                plan.requests[0].ips,
                vec![addr.to_string()],
                "{state:?} {family:?}"
            );
            assert_eq!(
                plan.requests[0].ips[0],
                smart.domains[0].pin.as_ref().unwrap().ips[0],
                "hosts and the pin are the same decision ({state:?} {family:?})"
            );
            assert_eq!(
                plan.requests[0].ips[0],
                round.selected.as_ref().unwrap().addr,
                "and so is the round's selected address ({state:?} {family:?})"
            );
        }
    }

    /// §4: a round may speak for the row only while it *is* the row's live
    /// decision. A stored round from before the row moved (a refused commit, a
    /// dropped round, a poll that has not caught up) must not reach hosts; the
    /// persisted pin does.
    #[test]
    fn a_round_with_a_stale_selection_rev_cannot_reach_hosts() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.selection_rev = 4;
        entry.pin.as_mut().unwrap().rev_stamp = 4;
        let smart = snapshot(vec![entry]);
        let mut round = committed(sv_smart::Family::V4, "203.0.113.70", 5);
        round.selection_rev = 3;
        let stale = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
        assert_eq!(
            stale.requests[0].ips,
            vec!["203.0.113.9".to_string()],
            "the row moved without this round, so its address is not the decision"
        );

        // The same round at the row's rev is the live decision, and then its
        // address is what gets published.
        round.selection_rev = 4;
        let live = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
        assert_eq!(
            live.requests[0].ips,
            vec!["203.0.113.70".to_string()],
            "a round carrying the live rev is the commit"
        );
    }

    /// §4: a quarantined address is refused even when a stored round still
    /// carries the row's live rev, and even when the persisted pin names it.
    #[test]
    fn a_quarantined_address_never_reaches_hosts() {
        let name = "quarantine-hosts.example";
        let ip = "203.0.113.61";
        crate::probe::clear_bad_pin("A", name);
        let mut entry = domain(State::Free, false, Some(ip));
        entry.domain = name.to_string();
        entry.pin.as_mut().unwrap().target = String::new();
        let smart = snapshot(vec![entry.clone()]);
        let mut round = committed(sv_smart::Family::V4, ip, 9);
        round.selection_rev = 0;
        crate::probe::mark_address_bad("A", name, ip.parse::<IpAddr>().unwrap());

        // Same-rev committed round and persisted pin both name the quarantined
        // address; hosts publishes nothing for the row.
        let with_round = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
        assert!(
            with_round.requests.iter().all(|request| !request.ips.iter().any(|a| a == ip)),
            "a same-rev round cannot publish a quarantined address: {with_round:?}"
        );
        assert!(
            with_round.requests.is_empty(),
            "the row has no publishable address: {with_round:?}"
        );
        let pin_only = plan("A", Some(&smart), |_| None, &[]);
        assert!(
            pin_only.requests.iter().all(|request| !request.ips.iter().any(|a| a == ip)),
            "the persisted pin cannot publish a quarantined address: {pin_only:?}"
        );
        assert!(pin_only.requests.is_empty(), "{pin_only:?}");
        crate::probe::clear_bad_pin("A", name);
    }

    /// Deleting `best_address_for` is the point: the planner no longer ranks
    /// the round's families, so it cannot publish an address the commit did not
    /// install. A faster side of the same round is not a second choice.
    #[test]
    fn a_faster_side_of_the_round_never_overrides_the_committed_address() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(
            vec![sv_smart::Family::V4, sv_smart::Family::V6],
            false,
        ));
        let smart = snapshot(vec![entry]);
        // The v6 side answered the method faster, but the commit installed the
        // v4 address: hosts follows the commit.
        let mut round = probe(
            (Sample::Fast, Some("203.0.113.9"), Some(90)),
            (Sample::Fast, Some("2001:db8::9"), Some(9)),
        );
        round.selected = Some(crate::probe::Selected {
            family: sv_smart::Family::V4,
            addr: "203.0.113.9".into(),
            method_ms: Some(90),
            tcp_ms: Some(90),
        });
        let plan = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.9".to_string()]);
    }

    /// The exit set stays the user's authority: a committed address whose
    /// family the row no longer allows is refused exactly like a stale pin, and
    /// the row falls back to the pin the family filter accepts.
    #[test]
    fn a_committed_address_for_a_deselected_family_is_refused() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        entry.selection_rev = 2;
        entry.pin.as_mut().unwrap().rev_stamp = 2;
        let smart = snapshot(vec![entry]);
        let mut round = committed(sv_smart::Family::V6, "2001:db8::9", 5);
        round.selection_rev = 2;
        let plan = plan("A", Some(&smart), |_| Some(round.clone()), &[]);
        assert_eq!(
            plan.requests[0].ips,
            vec!["203.0.113.9".to_string()],
            "a v4-only row never publishes the v6 it used to have"
        );
    }

    #[test]
    fn a_direct_round_can_only_use_a_selected_family() {
        let mut entry = domain(State::Free, false, None);
        entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
        let smart = snapshot(vec![entry]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe(
                (Sample::Absent, None, None),
                (Sample::Fast, Some("2001:db8::9"), Some(10)),
            ))
        }, &[]);
        assert!(plan.requests.is_empty(), "{plan:?}");
    }

    /// §3.2/§4: an all-family absence is a **failure vote**, not proof that the
    /// record is wrong. The all-fail rule keeps the previous pin and therefore
    /// the hosts record; the round is reported as degraded.
    #[test]
    fn an_all_absent_round_is_a_failure_vote_that_keeps_the_record() {
        let smart = snapshot(vec![domain(State::Free, false, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Absent, None, None), (Sample::Absent, None, None)))
        }, &[]);
        assert_eq!(
            plan.requests[0].ips,
            vec!["203.0.113.9".to_string()],
            "absence on every family must not hand the name back to the resolver"
        );
        assert!(plan.skipped.is_empty(), "a kept record is not a skip");
        assert_eq!(plan.warnings.len(), 1, "{plan:?}");
        assert!(plan.warnings[0].reason.contains("保留上次地址"));
    }

    /// The forced-family branch follows the same rule: the family the state
    /// forces answered "no such address", and the pinned address stays.
    #[test]
    fn a_force_v4_absent_round_keeps_the_previous_pin() {
        let smart = snapshot(vec![domain(State::ForceV4, true, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Absent, None, None), (Sample::NotMeasured, None, None)))
        }, &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.9".to_string()]);
        assert!(plan.skipped.is_empty(), "{plan:?}");
        assert_eq!(plan.warnings.len(), 1, "{plan:?}");
        assert!(plan.warnings[0].reason.contains("保留上次地址"));
    }

    /// A row with no tunnel escape is exactly where withdrawing the record on
    /// an absence hurts: the name goes straight to the poisoned system
    /// resolver. Both paths agree the committed record stays — the live round
    /// publishes its own committed address, and a round hosts may not use
    /// (measured before the row moved) falls back to the pin instead of
    /// removing the entry.
    #[test]
    fn an_all_absent_round_keeps_the_committed_record_of_a_tunnel_disabled_row() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.exits = Some(sv_smart::Exits::new(
            vec![sv_smart::Family::V4, sv_smart::Family::V6],
            false,
        ));
        entry.selection_rev = 4;
        entry.pin.as_mut().unwrap().rev_stamp = 4;
        let smart = snapshot(vec![entry]);

        // The round that carries the row's live rev: its commit installed the
        // pin it reports, and the record is that address.
        let mut live = probe((Sample::Absent, None, None), (Sample::Absent, None, None));
        live.selected = Some(crate::probe::Selected {
            family: sv_smart::Family::V4,
            addr: "203.0.113.9".into(),
            method_ms: None,
            tcp_ms: None,
        });
        live.selection_rev = 4;
        let kept = plan("A", Some(&smart), |_| Some(live.clone()), &[]);
        assert_eq!(kept.requests[0].ips, vec!["203.0.113.9".to_string()], "{kept:?}");

        // The same round at a rev the row has moved past: hosts falls back to
        // the persisted pin. An all-absent round must not withdraw the entry.
        live.selection_rev = 3;
        let stale = plan("A", Some(&smart), |_| Some(live.clone()), &[]);
        assert_eq!(
            stale.requests[0].ips,
            vec!["203.0.113.9".to_string()],
            "absence is a failure vote; the previous pin and its record stay"
        );
        assert!(stale.skipped.is_empty(), "{stale:?}");
        assert_eq!(stale.warnings.len(), 1, "{stale:?}");
    }

    #[test]
    fn a_force_v4_startup_never_uses_a_v6_pin() {
        let mut entry = domain(State::ForceV4, true, Some("2001:db8::9"));
        entry.pin.as_mut().unwrap().family = sv_smart::Family::V6;
        let smart = snapshot(vec![entry]);
        let plan = plan("A", Some(&smart), |_| None, &[]);
        assert!(plan.requests.is_empty(), "the wrong family is no address");
        assert_eq!(plan.skipped[0].reason, "无可用地址");
    }

    #[test]
    fn a_force_v6_startup_never_uses_a_v4_pin() {
        let smart = snapshot(vec![domain(State::ForceV6, true, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| None, &[]);
        assert!(plan.requests.is_empty(), "the pin is v4, the state forces v6");
        assert_eq!(plan.skipped[0].reason, "无可用地址");
    }

    #[test]
    fn a_force_v4_inconclusive_round_never_falls_back_to_a_v6_pin() {
        let mut entry = domain(State::ForceV4, true, Some("2001:db8::9"));
        entry.pin.as_mut().unwrap().family = sv_smart::Family::V6;
        let smart = snapshot(vec![entry]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Inconclusive, None, None), (Sample::NotMeasured, None, None)))
        }, &[]);
        assert!(plan.requests.is_empty(), "the wrong family is no address");
        assert_eq!(plan.skipped[0].reason, "无可用地址");
    }

    #[test]
    fn a_dial_failed_round_keeps_the_previous_pin() {
        // No candidate connected, but that says nothing about the persisted
        // pin: a transient dial failure must not drop a working record.
        let smart = snapshot(vec![domain(State::ForceV4, true, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Failed, None, None), (Sample::NotMeasured, None, None)))
        }, &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.9".to_string()]);
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.warnings.len(), 1);
        assert!(plan.warnings[0].reason.contains("保留上次地址"));
    }

    #[test]
    fn a_method_failure_keeps_the_pin_and_does_not_publish_the_failed_address() {
        // TCP reached 203.0.113.9 but the TLS/HTTP probe failed. That is not
        // proof the address is dead, and the failed address must not replace
        // the working pin.
        let smart = snapshot(vec![domain(State::ForceV4, true, Some("203.0.113.7"))]);
        let plan = plan("A", Some(&smart), |_| Some(failed_method_probe("203.0.113.9")), &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.7".to_string()]);
        assert!(plan.skipped.is_empty(), "a method failure is not a skip");
        assert_eq!(plan.warnings.len(), 1);
        assert_eq!(plan.warnings[0].domain, "example.com");
        assert!(plan.warnings[0].reason.contains("保留上次地址"));
    }

    #[test]
    fn free_keeps_the_pin_when_a_family_could_not_connect() {
        let smart = snapshot(vec![domain(State::Free, false, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Failed, None, None), (Sample::Inconclusive, None, None)))
        }, &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.9".to_string()]);
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.warnings.len(), 1);
        assert!(plan.warnings[0].reason.contains("保留上次地址"));
    }

    #[test]
    fn a_failed_round_without_a_previous_pin_has_no_address() {
        let smart = snapshot(vec![domain(State::Free, false, None)]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Failed, None, None), (Sample::Inconclusive, None, None)))
        }, &[]);
        assert!(plan.requests.is_empty());
        assert_eq!(plan.skipped[0].reason, "无可用地址");
    }

    #[test]
    fn free_keeps_the_pin_when_one_family_is_absent_and_the_other_inconclusive() {
        let smart = snapshot(vec![domain(State::Free, false, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Inconclusive, None, None), (Sample::Absent, None, None)))
        }, &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.9".to_string()]);
        assert!(plan.warnings.is_empty(), "inconclusive is not a failure");
    }

    #[test]
    fn an_inconclusive_round_keeps_the_previous_address() {
        let smart = snapshot(vec![domain(State::ForceV4, true, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Inconclusive, None, None), (Sample::NotMeasured, None, None)))
        }, &[]);
        assert_eq!(plan.requests[0].ips, vec!["203.0.113.9".to_string()]);
    }

    #[test]
    fn a_tunnel_domain_is_never_written() {
        let smart = snapshot(vec![domain(State::Tunnel, true, Some("203.0.113.9"))]);
        let plan = plan("A", Some(&smart), |_| {
            Some(probe((Sample::Fast, Some("203.0.113.9"), Some(1)), (Sample::Fast, None, None)))
        }, &[]);
        assert!(plan.requests.is_empty());
        assert!(plan.skipped.is_empty());
    }

    #[test]
    fn a_tunnel_state_domain_has_no_hosts_record() {
        let mut entry = domain(State::Tunnel, false, Some("203.0.113.9"));
        entry.aliases = vec!["www.example.com".into()];
        let plan = super::plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        assert!(plan.requests.is_empty());
    }

    #[test]
    fn aliases_are_published_with_the_canonical_name() {
        let mut entry = domain(State::Free, false, Some("203.0.113.9"));
        entry.aliases = vec!["www.example.com".into()];
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &[]);
        assert_eq!(
            plan.requests[0].names,
            vec!["example.com".to_string(), "www.example.com".to_string()]
        );
    }

    #[test]
    fn a_name_claimed_by_an_earlier_row_is_not_published_twice() {
        let mut first = domain(State::Free, false, Some("203.0.113.9"));
        first.aliases = vec!["other.example.com".into()];
        let mut second = domain(State::Free, false, Some("203.0.113.10"));
        second.domain = "other.example.com".into();
        let plan = plan("A", Some(&snapshot(vec![first, second])), |_| None, &[]);
        assert_eq!(plan.requests.len(), 1, "{plan:?}");
        assert_eq!(plan.requests[0].names[1], "other.example.com");
        assert!(plan.warnings.iter().any(|w| w.domain == "other.example.com"));
    }

    // -----------------------------------------------------------------------
    // Agent Tick overlay
    // -----------------------------------------------------------------------

    fn published_ips(plan: &Plan) -> Vec<&str> {
        plan.requests
            .iter()
            .flat_map(|request| request.ips.iter().map(String::as_str))
            .collect()
    }

    fn published_names(plan: &Plan) -> Vec<&str> {
        plan.requests
            .iter()
            .flat_map(|request| request.names.iter().map(String::as_str))
            .collect()
    }

    /// The Tick address is the whole record for its hostname: the row's own
    /// measured address never stands beside it, and on macOS the blackhole that
    /// comes with it is the Tick's, not the row's.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_tick_ip_pin_overrides_the_smart_pin_and_adds_a_blackhole() {
        let pins = vec![("example.com".to_string(), "203.0.113.9".parse::<IpAddr>().unwrap())];
        let plan = plan(
            "A", Some(&snapshot(vec![domain(State::Free, false, Some("203.0.113.7"))])),
            |_| None,
            &pins,
        );
        assert_eq!(published_ips(&plan), ["203.0.113.9", "::"], "{plan:?}");
    }

    /// A v6 Tick record forbids IPv4 for that name, the same way a single-family
    /// row forbids the family it does not use.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_tick_v6_pin_adds_a_v4_blackhole() {
        let pins = vec![("example.com".to_string(), "2001:db8::9".parse::<IpAddr>().unwrap())];
        let plan = plan(
            "A", Some(&snapshot(vec![domain(State::Free, false, Some("203.0.113.7"))])),
            |_| None,
            &pins,
        );
        assert_eq!(published_ips(&plan), ["2001:db8::9", "0.0.0.0"], "{plan:?}");
    }

    /// Windows hosts take the whole name, so a Tick record carries only its own
    /// address there: no unspecified-address record.
    #[cfg(windows)]
    #[test]
    fn a_tick_ip_pin_adds_no_blackhole_on_windows() {
        let v4_pins = vec![("example.com".to_string(), "203.0.113.9".parse::<IpAddr>().unwrap())];
        let v4 = plan(
            "A", Some(&snapshot(vec![domain(State::Free, false, Some("203.0.113.7"))])),
            |_| None,
            &v4_pins,
        );
        assert_eq!(published_ips(&v4), ["203.0.113.9"], "{v4:?}");

        let v6_pins = vec![("example.com".to_string(), "2001:db8::9".parse::<IpAddr>().unwrap())];
        let v6 = plan(
            "A", Some(&snapshot(vec![domain(State::Free, false, Some("203.0.113.7"))])),
            |_| None,
            &v6_pins,
        );
        assert_eq!(published_ips(&v6), ["2001:db8::9"], "{v6:?}");
    }

    /// Without a Tick the writer is byte-for-byte what it was: the row's own
    /// address, and no unspecified-address record beyond the ones a
    /// single-family row already grows.
    #[test]
    fn no_tick_pin_leaves_the_smart_plan_unchanged() {
        let plan = plan(
            "A", Some(&snapshot(vec![domain(State::Free, false, Some("203.0.113.7"))])),
            |_| None,
            &[],
        );
        assert_eq!(published_ips(&plan), ["203.0.113.7"], "{plan:?}");
        assert!(
            plan.requests.iter().all(|request| request.ips != ["::"] && request.ips != ["0.0.0.0"]),
            "{plan:?}"
        );
    }

    /// A Tick says which address one hostname resolves to. It says nothing about
    /// the row's other names, so the aliases stay unpublished.
    #[test]
    fn a_tick_pin_publishes_only_its_own_name() {
        let mut entry = domain(State::Free, false, Some("203.0.113.7"));
        entry.aliases = vec!["www.example.com".into()];
        let pins = vec![("example.com".to_string(), "203.0.113.9".parse::<IpAddr>().unwrap())];
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &pins);
        assert!(
            plan.requests.iter().all(|request| request.names.len() == 1 && request.names[0] == "example.com"),
            "{plan:?}"
        );
        assert!(!published_names(&plan).contains(&"www.example.com"), "{plan:?}");
        assert!(published_ips(&plan).contains(&"203.0.113.9"), "{plan:?}");
        assert!(!published_ips(&plan).contains(&"203.0.113.7"), "{plan:?}");
    }

    /// A Tick for a name no smart row owns still reaches the block: the overlay
    /// does not depend on the row existing.
    #[test]
    fn a_tick_pin_for_an_unlisted_domain_is_still_written() {
        let pins = vec![("tick.example.net".to_string(), "203.0.113.9".parse::<IpAddr>().unwrap())];
        let plan = plan(
            "A", Some(&snapshot(vec![domain(State::Free, false, Some("203.0.113.7"))])),
            |_| None,
            &pins,
        );
        assert!(
            plan.requests
                .iter()
                .any(|request| request.names == ["tick.example.net"] && request.ips == ["203.0.113.9"]),
            "{plan:?}"
        );
        assert!(
            plan.requests
                .iter()
                .any(|request| request.names == ["example.com"] && request.ips == ["203.0.113.7"]),
            "{plan:?}"
        );
    }

    /// The registry keys on the normalized hostname, so a row stored with another
    /// case or a root dot still loses to the Tick for the same name.
    #[test]
    fn a_tick_pin_overrides_a_row_whose_name_differs_in_case() {
        let mut entry = domain(State::Free, false, Some("203.0.113.7"));
        entry.domain = "Example.COM.".into();
        let pins = vec![("example.com".to_string(), "203.0.113.9".parse::<IpAddr>().unwrap())];
        let plan = plan("A", Some(&snapshot(vec![entry])), |_| None, &pins);
        assert!(!published_ips(&plan).contains(&"203.0.113.7"), "{plan:?}");
        assert!(published_ips(&plan).contains(&"203.0.113.9"), "{plan:?}");
    }

    /// Expiry is a plan change, not a delete: the next round simply has no Tick
    /// record, so neither the address nor its blackhole survives.
    #[test]
    fn an_expired_tick_leaves_no_record_and_no_blackhole() {
        let smart = snapshot(vec![domain(State::Free, false, Some("203.0.113.7"))]);
        let pins = vec![("example.com".to_string(), "2001:db8::9".parse::<IpAddr>().unwrap())];
        let with = plan("A", Some(&smart), |_| None, &pins);
        let after = plan("A", Some(&smart), |_| None, &[]);
        assert_ne!(published_ips(&with), published_ips(&after), "the Tick changed the block");
        assert_eq!(published_ips(&after), ["203.0.113.7"], "{after:?}");
        assert!(
            after.requests.iter().all(|request| request.ips != ["::"] && request.ips != ["0.0.0.0"]),
            "{after:?}"
        );
    }

    /// What the one expiry loop relies on, measured against the real registry:
    /// a one-second Tick is present in the first plan and gone from the next
    /// one after `expire_due` has run — expiry is a plan change, and the only
    /// action is a rebuild. The registry is process-wide and shared with
    /// `tick.rs`'s tests, so this test holds both `TEST_LOCK` (the serialized
    /// sync tests below read the registry through `sync_now`) and
    /// `tick::TICK_TEST_LOCK`; hosts_sync's lock is always taken first, and no
    /// test takes the pair in the other order. The wait (1100 ms against a
    /// 1 s TTL) keeps the expiry real rather than racing it.
    #[test]
    fn an_expired_ip_tick_disappears_from_the_next_hosts_plan() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ticks = crate::tick::TICK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::tick::clear();
        crate::tick::install(
            "example.com",
            crate::tick::Mode::Ip,
            Some("8.8.8.8".parse::<IpAddr>().unwrap()),
            1,
        )
        .expect("install the one-second tick");
        let first = plan("A", None, |_| None, &crate::tick::ip_pins());
        assert!(
            first
                .requests
                .iter()
                .any(|request| request.names == ["example.com"]
                    && request.ips == ["8.8.8.8"]),
            "{first:?}"
        );

        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(crate::tick::expire_due(), vec!["example.com".to_string()]);
        let second = plan("A", None, |_| None, &crate::tick::ip_pins());
        assert!(
            second.requests.iter().all(|request| request.ips != ["8.8.8.8"]),
            "{second:?}"
        );
        crate::tick::clear();
    }

    // -----------------------------------------------------------------------
    // Serialized application, retry and shutdown
    // -----------------------------------------------------------------------

    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::mpsc;
    use std::sync::{Arc, MutexGuard};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn reset_globals() {
        STOPPED.store(false, Ordering::Release);
        deschedule_retry();
        SYNC_CALLS.store(0, Ordering::SeqCst);
        RETRY_WAITS.store(0, Ordering::SeqCst);
        *last_slot().lock().unwrap_or_else(|e| e.into_inner()) = None;
        *test_writer_slot().lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn temp_hosts(tag: &str, seed: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sv-hosts-sync-{}-{}-{tag}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("hosts");
        std::fs::write(&path, seed).expect("seed hosts");
        path
    }

    /// Serializes global state and restores it (including the env var) even
    /// when the test panics. `sync_now` reads the Agent Tick registry, so a
    /// serialized test holds `tick::TICK_TEST_LOCK` too — always acquired
    /// after `TEST_LOCK`, never in the opposite order elsewhere.
    struct Serial {
        _guard: MutexGuard<'static, ()>,
        _ticks: MutexGuard<'static, ()>,
        hosts: PathBuf,
        old_env: Option<OsString>,
    }

    impl Serial {
        fn new(tag: &str, seed: &str) -> Self {
            let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let ticks = crate::tick::TICK_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            reset_globals();
            let hosts = temp_hosts(tag, seed);
            let old_env = std::env::var_os("SMARTVPN_HOSTS");
            std::env::set_var("SMARTVPN_HOSTS", &hosts);
            Self {
                _guard: guard,
                _ticks: ticks,
                hosts,
                old_env,
            }
        }
    }

    impl Drop for Serial {
        fn drop(&mut self) {
            reset_globals();
            match &self.old_env {
                Some(value) => std::env::set_var("SMARTVPN_HOSTS", value),
                None => std::env::remove_var("SMARTVPN_HOSTS"),
            }
            if let Some(dir) = self.hosts.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[cfg(debug_assertions)]
    fn request(name: &str, ip: &str) -> PinRequest {
        PinRequest {
            names: vec![name.to_string()],
            ips: vec![ip.to_string()],
        }
    }

    #[cfg(all(debug_assertions, windows))]
    #[test]
    fn a_held_gate_returns_busy_instead_of_parking_forever() {
        // `sync_now` is not a pure read: the busy return still goes through the
        // retry scheduler and the call counters the serialized tests assert on,
        // so this one runs alone, on the same lock order they use.
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("held-gate", "127.0.0.1 localhost\n");
        let guard = gate().lock().unwrap_or_else(|e| e.into_inner());
        let outcome = sync_now();
        assert!(!outcome.applied);
        assert!(
            outcome.error.as_deref().is_some_and(|e| e.contains("busy")),
            "{outcome:?}"
        );
        drop(guard);
    }

    #[test]
    fn shutdown_latches_and_prevents_later_syncs() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let seed = format!(
            "127.0.0.1 localhost\n{}\n203.0.113.9\texample.com\n{}\n",
            sv_smart::START_MARKER,
            sv_smart::END_MARKER
        );
        let serial = Serial::new("shutdown-latch", &seed);
        let before = std::fs::read_to_string(&serial.hosts).expect("read");
        assert!(before.contains(sv_smart::START_MARKER), "{before}");

        let calls = Arc::new(AtomicU64::new(0));
        let seen = calls.clone();
        set_writer(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            // If the latch failed this would add a managed section.
            write_hosts(&[request("example.com", "203.0.113.9")])
        });

        let outcome = shutdown();
        assert!(outcome.applied, "{outcome:?}");
        let after_shutdown = std::fs::read_to_string(&serial.hosts).expect("read");
        assert!(!after_shutdown.contains(sv_smart::START_MARKER), "{after_shutdown}");

        sync_now();

        assert_eq!(calls.load(Ordering::SeqCst), 0, "sync_now ran after shutdown");
        let after_sync = std::fs::read_to_string(&serial.hosts).expect("read");
        assert_eq!(after_sync, after_shutdown, "a latched sync must not touch the file");
        assert!(!after_sync.contains(sv_smart::START_MARKER), "{after_sync}");
        assert_eq!(pending_retry(), None);
    }

    #[cfg(all(debug_assertions, windows))]
    #[test]
    fn a_retry_after_shutdown_cannot_readd_the_block() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let serial = Serial::new("retry-after-shutdown", "127.0.0.1 localhost\n");
        let calls = Arc::new(AtomicU64::new(0));
        let seen = calls.clone();
        set_writer(move |_| {
            let attempt = seen.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                Outcome {
                    applied: false,
                    error: Some("injected write failure".into()),
                    ..Outcome::default()
                }
            } else {
                write_hosts(&[request("example.com", "203.0.113.9")])
            }
        });

        // First apply fails, which arms the retry through the production path.
        sync_now();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "first apply must run");
        let scheduled = RETRY_GENERATION.load(Ordering::Acquire);
        assert!(pending_retry().is_some(), "a failed apply must schedule a retry");

        let outcome = shutdown();
        assert!(outcome.applied, "{outcome:?}");
        assert_eq!(pending_retry(), None, "shutdown must cancel the retry");
        let cleared = std::fs::read_to_string(&serial.hosts).expect("read");
        assert!(!cleared.contains(sv_smart::START_MARKER), "{cleared}");

        // The originally armed generation, and a generation captured after
        // shutdown, must both be refused: one by the generation check, one by
        // the latch itself.
        run_retry(scheduled);
        run_retry(RETRY_GENERATION.load(Ordering::Acquire));

        assert_eq!(calls.load(Ordering::SeqCst), 1, "retry body wrote after shutdown");
        assert_eq!(
            std::fs::read_to_string(&serial.hosts).expect("read"),
            cleared,
            "retry body re-added the block"
        );
    }

    #[test]
    fn retry_backoff_is_bounded() {
        assert_eq!(retry_backoff(1), Duration::from_secs(5));
        assert_eq!(retry_backoff(2), Duration::from_secs(30));
        assert_eq!(retry_backoff(3), Duration::from_secs(300));
        assert_eq!(retry_backoff(4), Duration::from_secs(300));
        assert_eq!(retry_backoff(u64::MAX), Duration::from_secs(300));
    }

    #[test]
    fn pending_retry_units_are_milliseconds_until_next() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("pending-units", "127.0.0.1 localhost\n");
        set_writer(|_| Outcome {
            applied: false,
            error: Some("injected write failure".into()),
            ..Outcome::default()
        });

        sync_now();

        let attempt = RETRY_ATTEMPT.load(Ordering::Acquire);
        assert_eq!(attempt, 1, "the first failure is attempt 1");
        let backoff = retry_backoff(attempt).as_millis() as u64;
        let pending = pending_retry().expect("a failed apply must schedule a retry");
        assert!(pending > 0, "pending must be positive, got {pending}");
        assert!(
            pending <= backoff,
            "pending {pending}ms exceeds the {backoff}ms backoff"
        );
        // Reading back happens immediately, so a millisecond value is close to
        // the full backoff; a seconds value (e.g. 5 instead of 5000) is not.
        assert!(
            pending > backoff / 2,
            "pending {pending} does not look like milliseconds of a {backoff}ms backoff"
        );

        deschedule_retry();
        assert_eq!(pending_retry(), None, "idle must report None");
    }

    /// §7: the value a commit verifies must be the result of **its own** call.
    /// `last_outcome()` is whatever the newest sync stored, so a probe that
    /// trusted it could confirm a record another round wrote.
    #[test]
    fn sync_now_returns_the_outcome_of_its_own_call() {
        let _serial = Serial::new("sync-return", "127.0.0.1 localhost\n");
        set_writer(|_| Outcome {
            applied: false,
            error: Some("injected write failure".into()),
            ..Outcome::default()
        });
        let first = sync_now();
        assert!(!first.applied, "{first:?}");
        assert_eq!(first.error.as_deref(), Some("injected write failure"));

        set_writer(|_| Outcome {
            applied: true,
            written: 1,
            ..Outcome::default()
        });
        let second = sync_now();
        assert!(second.applied, "{second:?}");
        assert!(second.error.is_none(), "{second:?}");
        assert_ne!(
            first, second,
            "the receipt is this call's result, not a stored one"
        );
        assert_eq!(last_outcome().expect("stored").applied, true);

        // The failed first attempt armed a retry; this test is not about it.
        deschedule_retry();
    }

    #[cfg(windows)]
    #[test]
    fn one_probe_round_calls_sync_exactly_once() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("one-round", "127.0.0.1 localhost\n");
        // The seam keeps this test safe in release builds, where SMARTVPN_HOSTS
        // is ignored and a real sync would target the system hosts file.
        set_writer(|_| Outcome {
            applied: true,
            ..Outcome::default()
        });
        SYNC_CALLS.store(0, Ordering::SeqCst);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        runtime.block_on(crate::probe::evaluate_sync_round("one-round.example.com"));
        assert_eq!(
            SYNC_CALLS.load(Ordering::SeqCst),
            1,
            "one evaluate round must call sync exactly once"
        );
    }

    /// Releases a blocking test writer even when an assertion panics, so a
    /// failed test cannot leave the process-wide gate locked for the suite.
    struct Release(mpsc::Sender<()>);

    impl Release {
        fn now(&self) {
            let _ = self.0.send(());
        }
    }

    impl Drop for Release {
        fn drop(&mut self) {
            self.now();
        }
    }

    #[test]
    fn the_first_failure_after_a_success_uses_the_short_backoff() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("retry-attempt-reset", "127.0.0.1 localhost\n");
        set_writer(|_| Outcome {
            applied: true,
            ..Outcome::default()
        });
        sync_now();
        assert_eq!(
            RETRY_ATTEMPT.load(Ordering::Acquire),
            0,
            "a success must reset the attempt"
        );
        assert_eq!(pending_retry(), None);

        set_writer(|_| Outcome {
            applied: false,
            error: Some("injected write failure".into()),
            ..Outcome::default()
        });
        sync_now();

        // The generation also moved (success bumped it), so using it as the
        // attempt number would schedule 30s here instead of 5s.
        assert_eq!(
            RETRY_ATTEMPT.load(Ordering::Acquire),
            1,
            "the first failure after a success must be attempt 1"
        );
        let pending = pending_retry().expect("a failure must schedule a retry");
        assert!(
            pending > 2_500 && pending <= 5_000,
            "first failure retried after {pending}ms, expected ~5000ms"
        );
    }

    #[test]
    fn a_flush_only_error_keeps_the_retry_armed_until_a_clean_sync() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("flush-only-retry", "127.0.0.1 localhost\n");
        set_writer(|_| Outcome {
            applied: true,
            error: Some("hosts written, DNS cache flush failed: injected".into()),
            ..Outcome::default()
        });
        sync_now();
        assert_eq!(
            RETRY_ATTEMPT.load(Ordering::Acquire),
            1,
            "a flush-only error must schedule a retry"
        );
        assert!(
            pending_retry().is_some(),
            "a flush-only error must leave the retry armed"
        );

        set_writer(|_| Outcome {
            applied: true,
            ..Outcome::default()
        });
        sync_now();
        assert_eq!(pending_retry(), None, "a clean sync must cancel the retry");
        assert_eq!(RETRY_ATTEMPT.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_retry_waiting_on_the_gate_does_not_run_after_a_newer_success() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("retry-vs-success", "127.0.0.1 localhost\n");
        set_writer(|_| Outcome {
            applied: false,
            error: Some("injected write failure".into()),
            ..Outcome::default()
        });
        sync_now();
        assert_eq!(SYNC_CALLS.load(Ordering::SeqCst), 1);
        let scheduled = RETRY_GENERATION.load(Ordering::Acquire);
        assert!(pending_retry().is_some(), "the failure must arm a retry");

        // A newer successful sync parks inside the gate while the stale retry
        // queues behind it.
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release = Release(release_tx);
        let first_call = Arc::new(AtomicBool::new(true));
        set_writer(move |_| {
            if first_call.swap(false, Ordering::SeqCst) {
                entered_tx.send(()).ok();
                release_rx.recv().ok();
            }
            Outcome {
                applied: true,
                ..Outcome::default()
            }
        });

        let success = std::thread::spawn(sync_now);
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the newer sync never reached the writer");
        let retry = std::thread::spawn(move || run_retry(scheduled));
        // The retry records that it is about to wait on the gate; the newer
        // success still holds it, so this attempt cannot pass the post-lock
        // generation check once the gate is released.
        let deadline = Instant::now() + Duration::from_secs(5);
        while RETRY_WAITS.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "the retry never reached the gate");
            std::thread::sleep(Duration::from_millis(5));
        }
        // Let it park in lock() while the success is still inside the writer.
        std::thread::sleep(Duration::from_millis(50));

        release.now();
        success.join().expect("the newer sync panicked");
        retry.join().expect("the retry panicked");

        assert_eq!(
            SYNC_CALLS.load(Ordering::SeqCst),
            2,
            "the retry applied after a newer successful sync cancelled it"
        );
        assert_eq!(pending_retry(), None);
    }

    #[test]
    fn a_second_sync_cannot_read_the_snapshot_until_the_gate_is_released() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("reverse-order", "127.0.0.1 localhost\n");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release = Release(release_tx);
        let first_call = Arc::new(AtomicBool::new(true));
        set_writer(move |_| {
            if first_call.swap(false, Ordering::SeqCst) {
                entered_tx.send(()).ok();
                release_rx.recv().ok();
            }
            Outcome {
                applied: true,
                ..Outcome::default()
            }
        });

        let first = std::thread::spawn(sync_now);
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the first sync never reached the writer");

        let second = std::thread::spawn(move || {
            started_tx.send(()).ok();
            sync_now();
        });
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the second sync never started");
        // SYNC_CALLS counts bodies that got past the gate, immediately before
        // the snapshot is read. A second body would mean it read/planned while
        // the first still held the gate.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            SYNC_CALLS.load(Ordering::SeqCst),
            1,
            "the second sync read the snapshot before the first released the gate"
        );

        release.now();
        first.join().expect("the first sync panicked");
        second.join().expect("the second sync panicked");
        assert_eq!(SYNC_CALLS.load(Ordering::SeqCst), 2);
    }
    /// A pin changed while the relay is up must reach the tables the panel
    /// reads, not just the block on disk and the end-of-run seed.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_successful_sync_feeds_its_written_pins_to_the_name_tables() {
        let _state = crate::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _serial = Serial::new("mid-run-re-pin", "127.0.0.1 localhost\n");
        let name = "repinned.example";
        let old = "1.2.3.4";
        let new = "5.6.7.8";

        let first = crate::hosts_file::WrittenPin {
            domain: name.to_string(),
            ip: old.to_string(),
        };
        set_writer(move |_| Outcome {
            applied: true,
            written_pins: vec![first.clone()],
            ..Outcome::default()
        });
        let outcome = sync_now();
        assert!(outcome.applied, "{outcome:?}");
        assert_eq!(crate::learned_name(old).as_deref(), Some(name));
        assert!(crate::names_for_ip(old).iter().any(|n| n == name));

        // The next successful sync moves the same name to a new address. The
        // address the block gave up must stop answering, in both tables.
        let second = crate::hosts_file::WrittenPin {
            domain: name.to_string(),
            ip: new.to_string(),
        };
        set_writer(move |_| Outcome {
            applied: true,
            written_pins: vec![second.clone()],
            ..Outcome::default()
        });
        let re_pinned = sync_now();
        assert!(re_pinned.applied, "{re_pinned:?}");
        assert_eq!(crate::learned_name(new).as_deref(), Some(name));
        assert!(crate::names_for_ip(new).iter().any(|n| n == name));
        assert_eq!(crate::learned_name(old), None, "the old address is forgotten");
        assert!(crate::names_for_ip(old).is_empty(), "the reverse table forgot it too");

        // A round that writes no pins takes back the names the block dropped.
        set_writer(|_| Outcome {
            applied: true,
            ..Outcome::default()
        });
        let cleared = sync_now();
        assert!(cleared.applied, "{cleared:?}");
        assert_eq!(crate::learned_name(new), None);
        assert!(crate::names_for_ip(new).is_empty());
    }
}
