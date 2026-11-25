// Per-flow watchdog: B (no upstream byte after a client request), C
// (in-flight bytes frozen), and sustained RTT above the mode threshold.

use crate::tcpinfo::{established, TcpSample};
use std::time::{Duration, Instant};

pub const NO_PROGRESS: Duration = Duration::from_secs(60);
pub const RTT_SUSTAIN: Duration = Duration::from_secs(30);
pub const IP_ONLY_RTT_MS: u32 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode { Node, SmartDirect, IpDirect }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger { None, NoResponse, InFlightStall, RttSustained, ResetRequested }

#[derive(Debug, Clone)]
pub struct Watchdog {
    // Read by the reset path (Task 3) to pick the recovery action per mode.
    #[allow(dead_code)]
    mode: Mode,
    threshold_ms: u32,
    last_client_at: Option<Instant>,
    last_upstream_at: Option<Instant>,
    last_from_client: u64,
    last_to_client: u64,
    last_in_flight: u32,
    last_bytes_in: u64,
    last_bytes_out: u64,
    progress_at: Instant,
    rtt_since: Option<Instant>,
}

impl Watchdog {
    pub fn new(mode: Mode, threshold_ms: u32, now: Instant) -> Self {
        Self {
            mode, threshold_ms,
            last_client_at: None, last_upstream_at: None,
            last_from_client: 0, last_to_client: 0,
            last_in_flight: 0, last_bytes_in: 0, last_bytes_out: 0,
            progress_at: now, rtt_since: None,
        }
    }

    pub fn note_bytes(&mut self, from_client: u64, to_client: u64, now: Instant) {
        if from_client > self.last_from_client {
            self.last_client_at = Some(now);
        }
        if to_client > self.last_to_client {
            self.last_upstream_at = Some(now);
        }
        self.last_from_client = from_client;
        self.last_to_client = to_client;
    }

    pub fn observe(&mut self, sample: &TcpSample, now: Instant) -> Trigger {
        if !established(sample) {
            return Trigger::None;
        }
        // B: a request was sent and the client has stopped sending.
        if let Some(c) = self.last_client_at {
            let outstanding = match self.last_upstream_at {
                Some(u) => c > u,
                None => true,
            };
            if outstanding && now.duration_since(c) >= NO_PROGRESS {
                return Trigger::NoResponse;
            }
        }
        // C: in-flight bytes and cumulative bytes are all frozen.
        if sample.bytes_in_flight > 0
            && sample.bytes_in_flight == self.last_in_flight
            && sample.bytes_in == self.last_bytes_in
            && sample.bytes_out == self.last_bytes_out
        {
            if now.duration_since(self.progress_at) >= NO_PROGRESS {
                return Trigger::InFlightStall;
            }
        } else {
            self.progress_at = now;
            self.last_in_flight = sample.bytes_in_flight;
            self.last_bytes_in = sample.bytes_in;
            self.last_bytes_out = sample.bytes_out;
        }
        // RTT: sustained, not one spike.
        if sample.rtt_us > self.threshold_ms.saturating_mul(1000) {
            let since = *self.rtt_since.get_or_insert(now);
            if now.duration_since(since) >= RTT_SUSTAIN {
                return Trigger::RttSustained;
            }
        } else {
            self.rtt_since = None;
        }
        Trigger::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn sample(rtt_us: u32, in_flight: u32, bytes_in: u64, bytes_out: u64) -> TcpSample {
        TcpSample { state: 4, rtt_us, bytes_in_flight: in_flight,
            bytes_retrans: 0, timeout_episodes: 0, bytes_in, bytes_out }
    }

    #[test]
    fn b_triggers_after_sixty_seconds_without_an_upstream_byte() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::IpDirect, 300, t0);
        w.note_bytes(10, 0, t0);
        assert_eq!(w.observe(&sample(1000, 0, 0, 10), t0 + Duration::from_secs(59)), Trigger::None);
        assert_eq!(w.observe(&sample(1000, 0, 0, 10), t0 + Duration::from_secs(60)), Trigger::NoResponse);
    }

    #[test]
    fn b_clears_when_the_upstream_answers() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::IpDirect, 300, t0);
        w.note_bytes(10, 0, t0);
        w.note_bytes(10, 1, t0 + Duration::from_secs(5));
        assert_eq!(w.observe(&sample(1000, 0, 1, 10), t0 + Duration::from_secs(70)), Trigger::None);
    }

    #[test]
    fn idle_flow_does_not_trigger_b() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::SmartDirect, 500, t0);
        w.note_bytes(0, 10, t0);
        assert_eq!(w.observe(&sample(1000, 0, 10, 0), t0 + Duration::from_secs(3600)), Trigger::None);
    }

    #[test]
    fn c_needs_in_flight_and_no_byte_progress_for_sixty_seconds() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        let stuck = sample(10_000, 8192, 100, 200);
        assert_eq!(w.observe(&stuck, t0), Trigger::None);
        assert_eq!(w.observe(&stuck, t0 + Duration::from_secs(59)), Trigger::None);
        assert_eq!(w.observe(&stuck, t0 + Duration::from_secs(60)), Trigger::InFlightStall);
    }

    #[test]
    fn c_clears_when_bytes_progress() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        w.observe(&sample(10_000, 8192, 100, 200), t0);
        w.observe(&sample(10_000, 8192, 101, 200), t0 + Duration::from_secs(30));
        assert_eq!(w.observe(&sample(10_000, 8192, 101, 200), t0 + Duration::from_secs(80)), Trigger::None);
    }

    #[test]
    fn rtt_must_stay_above_the_threshold_for_thirty_seconds() {
        let t0 = Instant::now();
        let mut w = Watchdog::new(Mode::Node, 500, t0);
        assert_eq!(w.observe(&sample(600_000, 0, 0, 0), t0), Trigger::None);
        assert_eq!(w.observe(&sample(600_000, 0, 0, 0), t0 + Duration::from_secs(29)), Trigger::None);
        assert_eq!(w.observe(&sample(600_000, 0, 0, 0), t0 + Duration::from_secs(30)), Trigger::RttSustained);
    }
}
