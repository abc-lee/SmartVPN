use std::time::Instant;

pub const EWMA_ALPHA: f64 = 0.3;
pub const FAULT_AFTER: u32 = 3;
pub const RECOVER_AFTER: u32 = 2;
pub const DEGRADE_STREAK: u32 = 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Health {
    #[default]
    Unknown,
    Healthy,
    Degraded,
    Fault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Ok,
    Timeout,
    Refused,
    AuthSuspect,
    BadPayload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeEvent {
    pub state: Health,
    pub transition: Option<Health>,
    pub request_refresh: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NodeHealth {
    pub state: Health,
    pub ewma_ms: Option<f64>,
    pub fails: u32,
    pub oks: u32,
    pub degrade_streak: u32,
}

impl NodeHealth {
    pub fn record_latency(&mut self, ms: f64) {
        self.ewma_ms = Some(match self.ewma_ms {
            None => ms,
            Some(prev) => EWMA_ALPHA * ms + (1.0 - EWMA_ALPHA) * prev,
        });
    }

    /// `latency_ms` is this probe's measurement. `best_ms` MUST be the best
    /// latency **excluding this node** — if the node is itself the current best,
    /// `ewma > best * 1.5` can never fire and soft switching would silently die.
    pub fn apply(
        &mut self,
        r: ProbeOutcome,
        latency_ms: Option<f64>,
        best_ms: Option<f64>,
        _now: Instant,
    ) -> ProbeEvent {
        let prev = self.state;
        let mut request_refresh = false;
        match r {
            ProbeOutcome::Ok => {
                self.fails = 0;
                self.oks += 1;
                if let Some(ms) = latency_ms {
                    self.record_latency(ms);
                }
                match self.state {
                    Health::Unknown => self.state = Health::Healthy,
                    Health::Fault => {
                        if self.oks >= RECOVER_AFTER {
                            self.state = Health::Healthy;
                        }
                    }
                    _ => {}
                }
                if let (Some(best), Some(ewma)) = (best_ms, self.ewma_ms) {
                    if ewma > best * 1.5 {
                        self.degrade_streak += 1;
                        if self.degrade_streak >= DEGRADE_STREAK && self.state == Health::Healthy {
                            self.state = Health::Degraded;
                        }
                    } else {
                        self.degrade_streak = 0;
                        if self.state == Health::Degraded && ewma <= best * 1.2 {
                            self.state = Health::Healthy;
                        }
                    }
                }
            }
            ProbeOutcome::AuthSuspect => {
                request_refresh = true;
            }
            ProbeOutcome::Timeout | ProbeOutcome::Refused | ProbeOutcome::BadPayload => {
                self.fails += 1;
                self.oks = 0;
                if self.fails >= FAULT_AFTER {
                    self.state = Health::Fault;
                }
            }
        }
        ProbeEvent {
            state: self.state,
            transition: if prev != self.state {
                Some(self.state)
            } else {
                None
            },
            request_refresh,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn three_timeouts_make_fault() {
        let now = Instant::now();
        let mut n = NodeHealth::default();
        assert_eq!(
            n.apply(ProbeOutcome::Ok, None, None, now).state,
            Health::Healthy
        );
        n.apply(ProbeOutcome::Timeout, None, None, now);
        n.apply(ProbeOutcome::Timeout, None, None, now);
        let ev = n.apply(ProbeOutcome::Timeout, None, None, now);
        assert_eq!(ev.state, Health::Fault);
        assert_eq!(ev.transition, Some(Health::Fault));
    }

    #[test]
    fn auth_suspect_does_not_count_as_failure() {
        let now = Instant::now();
        let mut n = NodeHealth::default();
        n.apply(ProbeOutcome::Ok, None, None, now);
        for _ in 0..5 {
            let ev = n.apply(ProbeOutcome::AuthSuspect, None, None, now);
            assert!(ev.request_refresh);
            assert_ne!(ev.state, Health::Fault);
        }
    }

    #[test]
    fn two_successes_recover_from_fault() {
        let now = Instant::now();
        let mut n = NodeHealth::default();
        for _ in 0..3 {
            n.apply(ProbeOutcome::Timeout, None, None, now);
        }
        assert_eq!(n.state, Health::Fault);
        n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        let ev = n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        assert_eq!(ev.state, Health::Healthy);
    }

    #[test]
    fn degraded_when_slower_than_best_by_1_5x() {
        let now = Instant::now();
        let mut n = NodeHealth::default();
        n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        let mut ev = n.apply(ProbeOutcome::Ok, Some(100.0), Some(100.0), now);
        assert_eq!(ev.state, Health::Healthy);

        // 200ms measured against a 100ms best: EWMA crosses 150ms on the 4th
        // sample and stays above the threshold for 3 consecutive samples.
        for i in 0..6 {
            ev = n.apply(
                ProbeOutcome::Ok,
                Some(200.0),
                Some(100.0),
                now + Duration::from_secs(i),
            );
        }
        assert_eq!(ev.state, Health::Degraded);
    }

    #[test]
    fn ewma_is_alpha_03() {
        let now = Instant::now();
        let mut n = NodeHealth::default();
        n.apply(ProbeOutcome::Ok, None, None, now);
        n.record_latency(100.0);
        assert!((n.ewma_ms.unwrap() - 100.0).abs() < 1e-6);
        n.record_latency(200.0);
        assert!((n.ewma_ms.unwrap() - 130.0).abs() < 1e-6);
    }
}
