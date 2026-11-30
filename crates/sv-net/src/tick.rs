//! Process-wide, memory-only Agent Tick registry.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub domain: String,
    pub mode: Mode,
    pub ip: Option<IpAddr>,
    pub expires_in_s: u64,
    pub replaced: bool,
}

struct Entry {
    mode: Mode,
    ip: Option<IpAddr>,
    expires_at: Instant,
}

static TICKS: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();

fn ticks() -> &'static Mutex<HashMap<String, Entry>> {
    TICKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_ticks() -> MutexGuard<'static, HashMap<String, Entry>> {
    ticks().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn normalize(domain: &str) -> Result<String, String> {
    let domain = domain.trim().to_ascii_lowercase();
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.ends_with('.')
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
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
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

fn install_at_instant(
    domain: &str,
    mode: Mode,
    ip: Option<IpAddr>,
    now: Instant,
    ttl_s: u64,
) -> Result<InstallOutcome, String> {
    let domain = normalize(domain)?;
    validate_ttl(ttl_s)?;
    validate_mode(mode, ip)?;
    let expires_at = now
        .checked_add(Duration::from_secs(ttl_s))
        .ok_or_else(|| "tick expiry is out of range".to_string())?;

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
        },
    );

    Ok(InstallOutcome {
        domain,
        mode,
        ip,
        expires_in_s: ttl_s,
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
    let mut registry = lock_ticks();
    let expires_at = registry.get(&domain)?.expires_at;
    if expires_at <= now {
        registry.remove(&domain);
        return None;
    }
    let entry = registry.get(&domain)?;
    Some(ActiveTick {
        mode: entry.mode,
        ip: entry.ip,
        expires_at: entry.expires_at,
    })
}

/// Looks up a tick, lazily removing it if its TTL has elapsed.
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
        })
        .collect();
    views.sort_by(|a, b| a.domain.cmp(&b.domain));
    views
}

/// Removes a tick by normalized domain.
pub fn remove(domain: &str) -> bool {
    let Ok(domain) = normalize(domain) else {
        return false;
    };
    lock_ticks().remove(&domain).is_some()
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
        assert!(remove("example.com"));
        assert!(lookup("example.com").is_none());
        assert!(!remove("example.com"));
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
        for domain in ["", " .example", ".example", "example.", "example.com/path", "example.com:443"] {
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

    #[cfg(test)]
    fn install_at(
        domain: &str,
        mode: Mode,
        ip: Option<IpAddr>,
        now: Instant,
        ttl_s: u64,
    ) -> Result<InstallOutcome, String> {
        install_at_instant(domain, mode, ip, now, ttl_s)
    }

    #[cfg(test)]
    fn lookup_at(domain: &str, now: Instant) -> Option<ActiveTick> {
        lookup_at_instant(domain, now)
    }
}
