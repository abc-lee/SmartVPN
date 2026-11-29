use std::time::{Duration, Instant};
use sv_model::Subscription;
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
            // The cached file is the source of truth for freshness: fetch once
            // at startup only when it is older than an hour, then hourly. The
            // provider answers aggressive clients with an empty profile, so
            // every automatic retry — empty body, network failure, giveup —
            // also waits at least an hour, doubling up to 8 h. Only a user
            // pressing refresh may retry inside that window (see `floor`).
            interval: Duration::from_secs(60 * 60),
            floor: Duration::from_secs(600),
            empty_retry: Duration::from_secs(3600),
            backoff: [3600u64, 7200, 14400, 28800]
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect(),
            after_giveup: Duration::from_secs(3600),
        }
    }
}

#[derive(Debug, Clone, Error)]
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
    cache: Option<std::path::PathBuf>,
}

impl Source {
    pub fn new(policy: RefreshPolicy, now: Instant) -> Self {
        Self {
            next_at: now,
            policy,
            last_attempt: None,
            failures: 0,
            last_good: None,
            last_error: None,
            cache: None,
        }
    }

    /// Enables the on-disk cache in this directory.
    pub fn with_cache(mut self, dir: std::path::PathBuf) -> Self {
        self.cache = Some(dir);
        self
    }

    pub fn cache_dir(&self) -> Option<&std::path::Path> {
        self.cache.as_deref()
    }

    /// Starts from the cached body when it is still fresh enough. A cache that
    /// does not parse is ignored rather than trusted.
    pub fn seed_from_cache(&mut self, now: Instant) {
        let Some(dir) = self.cache.clone() else {
            return;
        };
        let cached = crate::cache::load_from(&dir);
        let attempted = crate::cache::last_attempt_age(&dir);
        if let Some((text, _)) = &cached {
            if let Ok(sub) = crate::parse::parse_subscription(text, "cache") {
                self.last_good = Some(sub);
            }
        }
        // The gate is driven by whichever is newer: the cached body's age or
        // the last attempt. A throttled attempt still counts as a fetch.
        let age = match (cached.map(|(_, a)| a), attempted) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return,
        };
        self.schedule_for_age(now, age);
    }

    /// One place decides when the next fetch is due, so the startup rule and
    /// the running rule cannot drift: a cache older than the interval is due
    /// now, a fresher one waits out the remainder.
    fn schedule_for_age(&mut self, now: Instant, age: Duration) {
        self.next_at = now + self.policy.interval.saturating_sub(age);
    }

    pub fn is_due(&self, now: Instant) -> bool {
        now >= self.next_at
    }

    pub fn next_at(&self) -> Instant {
        self.next_at
    }

    pub fn last_good(&self) -> Option<&Subscription> {
        self.last_good.as_ref()
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// A new subscription URL deserves a fetch now: the old cadence belongs to
    /// the old provider.
    pub fn allow_now(&mut self, now: Instant) {
        self.next_at = now;
        self.last_attempt = None;
        self.failures = 0;
    }

    /// Manual refresh: refused while inside the minimum interval.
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
            // An empty/invalid body only earns one fast retry; consecutive
            // failures fall back to the normal schedule.
            (FetchError::NoNodes | FetchError::NotYaml(_), 1) => self.policy.empty_retry,
            _ => {
                if self.failures <= self.policy.backoff.len() as u32 {
                    self.policy.backoff[(self.failures - 1) as usize]
                } else {
                    self.policy.after_giveup
                }
            }
        };
        // The floor is absolute: no scheduled retry may fire sooner than it.
        self.next_at = now + wait.max(self.policy.floor);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn t0() -> Instant {
        Instant::now()
    }

    fn dummy_sub() -> Subscription {
        Subscription {
            nodes: vec![sv_model::Node::new(
                0,
                "n | 1x".into(),
                "1.1.1.1".into(),
                1,
                "p".into(),
                "s".into(),
                true,
            )],
            groups: vec![],
            meta: Default::default(),
            base_rules: vec![],
            fetched_at: "t".into(),
        }
    }

    #[test]
    fn default_policy_matches_spec() {
        let p = RefreshPolicy::default();
        assert_eq!(p.interval, Duration::from_secs(60 * 60));
        assert_eq!(p.floor, Duration::from_secs(600));
        assert_eq!(p.empty_retry, Duration::from_secs(3600));
        assert_eq!(
            p.backoff,
            [3600u64, 7200, 14400, 28800]
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect::<Vec<_>>()
        );
        assert_eq!(p.after_giveup, Duration::from_secs(3600));
    }

    #[test]
    fn due_after_interval() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        assert!(s.is_due(now), "must fetch once at startup");
        s.on_success(dummy_sub(), now);
        let hour = Duration::from_secs(60 * 60);
        assert!(!s.is_due(now + hour - Duration::from_secs(1)));
        assert!(s.is_due(now + hour));
    }

    #[test]
    fn manual_refresh_respects_floor() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        assert!(s.request_manual(now), "first manual refresh is allowed");
        s.on_success(dummy_sub(), now);
        assert!(
            !s.request_manual(now + Duration::from_secs(60)),
            "inside the floor it must be refused"
        );
        assert!(s.request_manual(now + Duration::from_secs(601)));
    }

    #[test]
    fn empty_body_retries_after_an_hour() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        s.on_failure(FetchError::NoNodes, now);
        assert_eq!(
            s.next_at(),
            now + Duration::from_secs(3600),
            "the first empty body retries no sooner than an hour"
        );
        let t2 = s.next_at();
        s.on_failure(FetchError::NoNodes, t2);
        assert_eq!(
            s.next_at(),
            t2 + Duration::from_secs(7200),
            "second consecutive empty body falls back to the backoff"
        );
    }

    #[test]
    fn backoff_progression_and_cap() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        let mut at = now;
        // Automatic retries never fire faster than the hourly cadence.
        for (i, secs) in [3600u64, 7200, 14400, 28800].iter().enumerate() {
            s.on_failure(FetchError::Network("boom".into()), at);
            assert_eq!(s.next_at(), at + Duration::from_secs(*secs), "failure {}", i + 1);
            at = s.next_at();
        }
        s.on_failure(FetchError::Network("boom".into()), at);
        assert_eq!(
            s.next_at(),
            at + Duration::from_secs(3600),
            "after the backoff cap it retries hourly"
        );
    }

    #[test]
    fn fresh_cache_blocks_the_fetch_for_an_hour() {
        let dir = std::env::temp_dir().join(format!("sv-seed-{}", std::process::id()));
        let yaml = "proxies:\n  - {name: \"cached | 1x\", server: 1.1.1.1, port: 1, \
                    type: trojan, password: p, sni: s, skip-cert-verify: true}\n";
        crate::cache::store_in(&dir, yaml).unwrap();
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now).with_cache(dir.clone());
        s.seed_from_cache(now);
        assert_eq!(s.last_good().map(|x| x.nodes.len()), Some(1), "cache seeds nodes");
        let hour = Duration::from_secs(60 * 60);
        assert!(!s.is_due(now + hour - Duration::from_secs(60)), "a fresh cache is reused");
        assert!(s.is_due(now + hour + Duration::from_secs(60)), "an hour-old cache is refetched");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_cache_older_than_an_hour_is_due_at_startup() {
        let now = t0();
        let hour = Duration::from_secs(60 * 60);
        let mut fresh = Source::new(RefreshPolicy::default(), now);
        fresh.schedule_for_age(now, hour - Duration::from_secs(60));
        assert!(!fresh.is_due(now), "59 minutes old still waits");

        let mut stale = Source::new(RefreshPolicy::default(), now);
        stale.schedule_for_age(now, hour + Duration::from_secs(60));
        assert!(stale.is_due(now), "a 61-minute-old file fetches immediately");
    }

    #[test]
    fn keeps_last_good_on_failure() {
        let now = t0();
        let mut s = Source::new(RefreshPolicy::default(), now);
        s.on_success(dummy_sub(), now);
        s.on_failure(FetchError::NoNodes, now + Duration::from_secs(600));
        assert_eq!(s.last_good().unwrap().nodes.len(), 1);
    }
}
