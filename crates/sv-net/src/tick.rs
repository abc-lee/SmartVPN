//! Process-wide, memory-only Agent Tick registry.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ip,
    Tunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveTick {
    pub mode: Mode,
    pub ip: Option<IpAddr>,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickView {
    pub domain: String,
    pub mode: Mode,
    pub ip: Option<IpAddr>,
    pub expires_in_s: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub domain: String,
    pub mode: Mode,
    pub ip: Option<IpAddr>,
    pub expires_in_s: u64,
    pub expires_at_ms: u64,
    pub replaced: bool,
}

struct Entry {
    mode: Mode,
    ip: Option<IpAddr>,
    expires_at: Instant,
    /// Wall-clock deadline persisted so `POST` and every later `GET` return the
    /// same value; `expires_at` remains the monotonic expiry decision.
    expires_at_ms: u64,
}

static TICKS: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();

fn ticks() -> &'static Mutex<HashMap<String, Entry>> {
    TICKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_ticks() -> MutexGuard<'static, HashMap<String, Entry>> {
    ticks().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The one key rule every tick caller shares: the registry, the flow lookup
/// and the hosts overlay all key a hostname through this form — trimmed,
/// case-folded, and without a root dot. A smart row may hold `example.com.`
/// while the registry stores `example.com`; they are the same name here, and
/// nowhere else may the two spellings be treated as two domains.
pub fn canonical_key(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize(domain: &str) -> Result<String, String> {
    let domain = canonical_key(domain);
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.contains('/')
        || domain.contains(':')
    {
        return Err("domain must be a bare hostname".into());
    }
    Ok(domain)
}

/// Rejects addresses that must never be installed as a public Agent Tick IP.
pub fn validate_public_ip(ip: IpAddr) -> Result<(), String> {
    let valid = match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            let shared = octets[0] == 100 && (64..=127).contains(&octets[1]);
            let benchmarking = octets[0] == 198 && (18..=19).contains(&octets[1]);
            let protocol_assignment = octets[0] == 192
                && octets[1] == 0
                && octets[2] == 0
                && !matches!(octets[3], 9 | 10);
            let test_net = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
            octets[0] != 0
                && octets[0] < 240
                && !shared
                && !benchmarking
                && !protocol_assignment
                && !test_net
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_private()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            if ip.to_ipv4_mapped().is_some() {
                false
            } else {
                let first_segment = ip.segments()[0];
                let documentation = first_segment == 0x2001 && ip.segments()[1] == 0x0db8;
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !documentation
                    && (first_segment & 0xffc0) != 0xfe80
                    && (first_segment & 0xfe00) != 0xfc00
            }
        }
    };

    if valid {
        Ok(())
    } else {
        Err("IP must be a public unicast address".into())
    }
}

fn validate_ttl(ttl_s: u64) -> Result<(), String> {
    if (1..=180).contains(&ttl_s) {
        Ok(())
    } else {
        Err("TTL must be between 1 and 180 seconds".into())
    }
}

fn validate_mode(mode: Mode, ip: Option<IpAddr>) -> Result<(), String> {
    match (mode, ip) {
        (Mode::Ip, Some(ip)) => validate_public_ip(ip),
        (Mode::Ip, None) => Err("IP mode requires an IP address".into()),
        (Mode::Tunnel, Some(_)) => Err("tunnel mode requires no IP address".into()),
        (Mode::Tunnel, None) => Ok(()),
    }
}

fn wall_deadline_ms(ttl_s: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
        .saturating_add(ttl_s.saturating_mul(1000))
}

fn install_at_instant(
    domain: &str,
    mode: Mode,
    ip: Option<IpAddr>,
    now: Instant,
    ttl_s: u64,
) -> Result<InstallOutcome, String> {
    let domain = normalize(domain)?;
    // The hosts writer's name rules are an install precondition too: a name it
    // cannot publish — a single-label "myrouter", an underscore-free-by-policy
    // label, a wildcard — must not reach the registry, or flows get pinned to
    // an address the resolver will never carry and only `POST /api/tick`
    // would have caught.
    sv_smart::validate_names(&[domain.clone()])?;
    validate_ttl(ttl_s)?;
    validate_mode(mode, ip)?;
    let expires_at = now
        .checked_add(Duration::from_secs(ttl_s))
        .ok_or_else(|| "tick expiry is out of range".to_string())?;
    let expires_at_ms = wall_deadline_ms(ttl_s);

    let mut registry = lock_ticks();
    let replaced = match registry.get(&domain) {
        Some(entry) if entry.expires_at > now => true,
        _ => {
            registry.remove(&domain);
            false
        }
    };
    registry.insert(
        domain.clone(),
        Entry {
            mode,
            ip,
            expires_at,
            expires_at_ms,
        },
    );

    Ok(InstallOutcome {
        domain,
        mode,
        ip,
        expires_in_s: ttl_s,
        expires_at_ms,
        replaced,
    })
}

/// Installs or replaces one memory-only tick.
pub fn install(
    domain: &str,
    mode: Mode,
    ip: Option<IpAddr>,
    ttl_s: u64,
) -> Result<InstallOutcome, String> {
    install_at_instant(domain, mode, ip, Instant::now(), ttl_s)
}

fn lookup_at_instant(domain: &str, now: Instant) -> Option<ActiveTick> {
    let domain = normalize(domain).ok()?;
    let registry = lock_ticks();
    let entry = registry.get(&domain)?;
    if entry.expires_at <= now {
        // Expired answers "absent" but stays in the map: the expiry sweep is
        // the only reader that deletes, because it is the reader that also
        // rebuilds hosts. A flow lookup that deleted the entry first would
        // leave the sweep with nothing to report and the hosts pin standing.
        return None;
    }
    Some(ActiveTick {
        mode: entry.mode,
        ip: entry.ip,
        expires_at: entry.expires_at,
    })
}

/// Looks up a tick: an expired entry answers absent without being deleted, so
/// the 1 s expiry sweep still sees it and rebuilds hosts. Only [`expire_due`]
/// and the removing calls delete.
pub fn lookup(domain: &str) -> Option<ActiveTick> {
    lookup_at_instant(domain, Instant::now())
}

/// Returns a deterministic snapshot of all unexpired ticks.
pub fn list() -> Vec<TickView> {
    let registry = lock_ticks();
    let now = Instant::now();
    let mut views: Vec<_> = registry
        .iter()
        .filter(|(_, entry)| entry.expires_at > now)
        .map(|(domain, entry)| TickView {
            domain: domain.clone(),
            mode: entry.mode,
            ip: entry.ip,
            expires_in_s: entry.expires_at.saturating_duration_since(now).as_secs(),
            expires_at_ms: entry.expires_at_ms,
        })
        .collect();
    views.sort_by(|a, b| a.domain.cmp(&b.domain));
    views
}

/// Removes a tick by canonical domain and returns what was actually removed.
/// The mode/IP in the answer — not a lookup raced ahead of the removal — is
/// what tells a caller (the `DELETE /api/tick` handler) whether the hosts
/// block has to be rebuilt.
pub fn remove(domain: &str) -> Option<ActiveTick> {
    let Ok(domain) = normalize(domain) else {
        return None;
    };
    lock_ticks()
        .remove(&domain)
        .map(|entry| ActiveTick {
            mode: entry.mode,
            ip: entry.ip,
            expires_at: entry.expires_at,
        })
}

/// Removes a domain only while its live entry is still the one the caller
/// installed. The comparison and the removal share one registry lock: a
/// replacement installed while the caller was writing hosts must not be
/// deleted by that caller's rollback.
pub fn remove_if_matching(domain: &str, mode: Mode, ip: Option<IpAddr>) -> bool {
    let Ok(domain) = normalize(domain) else {
        return false;
    };
    let mut registry = lock_ticks();
    let now = Instant::now();
    if !registry
        .get(&domain)
        .is_some_and(|entry| entry.expires_at > now && entry.mode == mode && entry.ip == ip)
    {
        return false;
    }
    registry.remove(&domain).is_some()
}

/// Whether at least one unexpired tick exists.
pub fn active() -> bool {
    let registry = lock_ticks();
    let now = Instant::now();
    registry.values().any(|entry| entry.expires_at > now)
}

/// Returns unexpired IP pins in deterministic domain order.
pub fn ip_pins() -> Vec<(String, IpAddr)> {
    let registry = lock_ticks();
    let now = Instant::now();
    let mut pins: Vec<_> = registry
        .iter()
        .filter_map(|(domain, entry)| match (entry.mode, entry.ip) {
            (Mode::Ip, Some(ip)) if entry.expires_at > now => Some((domain.clone(), ip)),
            _ => None,
        })
        .collect();
    pins.sort_by(|a, b| a.0.cmp(&b.0));
    pins
}

/// Removes and returns all expired domains in deterministic order.
pub fn expire_due() -> Vec<String> {
    let mut registry = lock_ticks();
    let now = Instant::now();
    let mut due = Vec::new();
    registry.retain(|domain, entry| {
        if entry.expires_at <= now {
            due.push(domain.clone());
            false
        } else {
            true
        }
    });
    due.sort();
    due
}

/// Clears all ticks.
pub fn clear() {
    lock_ticks().clear();
}

/// The registry is process-wide, so every test that touches it — here or in
/// `hosts_sync`'s expiry test — holds this one lock: a default-thread run can
/// never interleave one module's `clear()` with another's installs.
#[cfg(test)]
pub(crate) static TICK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn install_list_replace_and_remove_one_domain() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        let a = install("Example.COM", Mode::Ip, Some("8.8.8.8".parse().unwrap()), 60).unwrap();
        assert_eq!(a.domain, "example.com");
        assert!(!a.replaced);
        assert_eq!(lookup("example.com").unwrap().ip, Some("8.8.8.8".parse().unwrap()));
        let b = install("example.com", Mode::Tunnel, None, 30).unwrap();
        assert!(b.replaced);
        assert_eq!(list().len(), 1);
        assert!(remove("example.com").is_some());
        assert!(lookup("example.com").is_none());
        assert!(remove("example.com").is_none());
    }

    #[test]
    fn ttl_is_bounded_and_expiry_is_lazy() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        assert!(install("a.example", Mode::Tunnel, None, 0).is_err());
        assert!(install("a.example", Mode::Tunnel, None, 181).is_err());
        assert!(install("a.example", Mode::Ip, None, 60).is_err());
        let at = Instant::now();
        install_at("b.example", Mode::Tunnel, None, at, 1).unwrap();
        assert!(lookup_at("b.example", at + Duration::from_secs(2)).is_none());
    }

    #[test]
    fn install_rejects_malformed_domains_and_invalid_mode_data() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        for domain in ["", " .example", ".example", "example.com/path", "example.com:443", "myrouter", "a_b"] {
            assert!(install(domain, Mode::Tunnel, None, 60).is_err(), "accepted {domain:?}");
        }
        assert!(install("tunnel.example", Mode::Tunnel, Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 60).is_err());
        assert!(install("private.example", Mode::Ip, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), 60).is_err());
        assert_eq!(list().len(), 0);
    }

    #[test]
    fn public_ip_validator_accepts_global_unicast_and_rejects_non_public_ranges() {
        for ip in [
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 0, 9)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 0, 10)),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
        ] {
            assert!(validate_public_ip(ip).is_ok(), "rejected {ip}");
        }

        for ip in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("fc00::1".parse().unwrap()),
            IpAddr::V6("fd00::1".parse().unwrap()),
            IpAddr::V6("ff02::1".parse().unwrap()),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6("2001:db8:ffff::1".parse().unwrap()),
            IpAddr::V6("::ffff:203.0.113.9".parse().unwrap()),
        ] {
            assert!(validate_public_ip(ip).is_err(), "accepted {ip}");
        }
    }

    #[test]
    fn views_and_pins_exclude_expired_entries_until_swept() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        let now = Instant::now();
        let live_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        install_at("expired.example", Mode::Ip, Some(live_ip), now - Duration::from_secs(2), 1).unwrap();
        install_at("live.example", Mode::Ip, Some(live_ip), now, 60).unwrap();
        install_at("tunnel.example", Mode::Tunnel, None, now, 60).unwrap();

        let views = list();
        assert_eq!(views.len(), 2);
        assert!(views.iter().all(|view| view.expires_in_s <= 60));
        assert_eq!(ip_pins(), vec![("live.example".into(), live_ip)]);
        assert!(active());
        assert_eq!(expire_due(), vec!["expired.example"]);
        assert!(lookup("expired.example").is_none());
    }

    #[test]
    fn a_rollback_removes_only_the_tick_it_installed() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        let old = install("race.example", Mode::Ip, Some("8.8.8.8".parse().unwrap()), 60).unwrap();
        // A second request replaces the domain while the first is still
        // waiting for its hosts receipt.
        let newer = install("race.example", Mode::Tunnel, None, 60).unwrap();
        assert!(newer.replaced);
        assert!(!remove_if_matching(&old.domain, old.mode, old.ip));
        assert_eq!(lookup("race.example").unwrap().mode, Mode::Tunnel);

        // A different IP under the same mode is not the caller's tick either:
        // here the mode matches, so the IP comparison is the deciding guard.
        let newer_ip = install("race.example", Mode::Ip, Some("1.1.1.1".parse().unwrap()), 60).unwrap();
        assert!(newer_ip.replaced);
        assert!(!remove_if_matching(&old.domain, old.mode, old.ip));
        assert_eq!(lookup("race.example").unwrap().ip, Some("1.1.1.1".parse().unwrap()));

        // The owner's own rollback still works.
        let own = install("solo.example", Mode::Ip, Some("8.8.8.8".parse().unwrap()), 60).unwrap();
        assert!(remove_if_matching(&own.domain, own.mode, own.ip));
        assert!(lookup("solo.example").is_none());
    }

    /// What the one expiry loop depends on: a flow lookup of an expired tick
    /// answers absent but must not delete the entry, or the sweep sees nothing,
    /// rebuilds nothing, and the hosts pin/blackhole of a dead tick survives.
    #[test]
    fn a_lookup_of_an_expired_tick_leaves_it_for_the_sweep() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        let at = Instant::now();
        install_at(
            "sweep.example",
            Mode::Ip,
            Some("8.8.8.8".parse().unwrap()),
            at - Duration::from_secs(2),
            1,
        )
        .unwrap();
        assert!(lookup_at("sweep.example", at).is_none(), "expired answers absent");
        assert!(
            lookup_at("sweep.example", at).is_none(),
            "and stays absent"
        );
        assert_eq!(
            expire_due(),
            vec!["sweep.example"],
            "the sweep still finds what the lookup refused to steal"
        );
    }

    /// `DELETE /api/tick` decides whether to rebuild hosts from what the
    /// removal actually took out — a lookup first is a second lock the POST
    /// can slip between. So the removal itself has to report the mode.
    #[test]
    fn a_removal_reports_the_tick_it_removed() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        install("del.example", Mode::Ip, Some("8.8.8.8".parse().unwrap()), 60).unwrap();
        let removed = remove("del.example").expect("the entry is there");
        assert_eq!(removed.mode, Mode::Ip);
        assert_eq!(removed.ip, Some("8.8.8.8".parse().unwrap()));
        assert!(remove("del.example").is_none(), "gone is gone");
    }

    /// The registry and the hosts overlay key a hostname the same way: a root
    /// dot is the same domain, on the way in and on the way out.
    #[test]
    fn a_root_dot_key_is_the_same_domain_everywhere() {
        let _guard = TICK_TEST_LOCK.lock().unwrap();
        clear();
        let installed = install("Example.COM.", Mode::Tunnel, None, 60).unwrap();
        assert_eq!(installed.domain, "example.com");
        assert!(lookup("example.com.").is_some(), "lookup tolerates the root dot");
        assert!(lookup("EXAMPLE.com").is_some());
        assert_eq!(canonical_key(" Example.COM. "), "example.com");
        assert!(install(".", Mode::Tunnel, None, 60).is_err());
        assert!(lookup(".").is_none());
    }

    fn install_at(
        domain: &str,
        mode: Mode,
        ip: Option<IpAddr>,
        now: Instant,
        ttl_s: u64,
    ) -> Result<InstallOutcome, String> {
        install_at_instant(domain, mode, ip, now, ttl_s)
    }

    fn lookup_at(domain: &str, now: Instant) -> Option<ActiveTick> {
        lookup_at_instant(domain, now)
    }
}
