//! Per-flow timing the panel can show next to a connection.
//!
//! We are the TCP endpoint inside netstack, so the numbers we can honestly
//! report are: how long the dial took, how long the peer took to say anything,
//! and how the flow ended. Both legs we terminate — the direct connection and
//! the tunnel to the node — are real sockets, so the watchdog's TCP_INFO sample
//! adds RTT, retransmits and in-flight bytes to either. A leg that cannot
//! answer TCP_INFO reports none of those numbers, never zeroes: the panel has
//! to be able to tell "not measured" from "measured and fine".

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct FlowStat {
    pub dial_ms: u32,
    /// "direct" or "node": the same millisecond means different things.
    pub via: &'static str,
    pub ttfb_ms: Option<u32>,
    pub outcome: &'static str,
    /// When this record was written. A long-lived flow is re-noted as it ends,
    /// so this says nothing about how long the flow has been alive.
    pub at: Instant,
    /// Smoothed RTT of the real connection, from the last TCP_INFO the watchdog
    /// read. `None` when nothing could be read (a node tunnel, a TLS leg).
    pub rtt_ms: Option<u32>,
    pub retrans: u64,
    pub in_flight: u32,
    /// The last moment the flow moved: what the window above is measured from.
    pub last_activity: Instant,
    /// "open" while the flow runs, "ok" when it ended carrying bytes, "stopped"
    /// when the reset path closed it.
    pub state: &'static str,
    /// Which watchdog trigger asked for the reset that closed this flow.
    pub reset_reason: Option<&'static str>,
}

static TABLE: OnceLock<RwLock<HashMap<String, FlowStat>>> = OnceLock::new();
/// How long a row stays readable after the flow it describes last did
/// anything. Five minutes, not thirty seconds: a flow that has been open for a
/// minute is still a live flow, and a window measured from the write time
/// dropped its latency chips out from under a panel that was still showing the
/// socket. Closed rows age out on the same clock, from their last byte.
const IDLE_SECS: u64 = 300;
const MAX_ROWS: usize = 500;

fn table() -> &'static RwLock<HashMap<String, FlowStat>> {
    TABLE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// `key` is "ip:port" of the destination the client dialled.
pub fn note(key: String, stat: FlowStat) {
    if let Ok(mut m) = table().write() {
        if m.len() >= MAX_ROWS {
            let now = Instant::now();
            m.retain(|_, s| now.duration_since(s.last_activity).as_secs() < IDLE_SECS);
            // The window alone does not bound this: on a busy machine every
            // flow can have been active in the last five minutes. Drop the
            // longest-idle rows until it fits.
            while m.len() >= MAX_ROWS {
                let Some(oldest) = m
                    .iter()
                    .min_by_key(|(_, s)| s.last_activity)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                m.remove(&oldest);
            }
        }
        m.insert(key, stat);
    }
}

pub fn get(key: &str) -> Option<FlowStat> {
    let guard = table().read().ok()?;
    guard.get(key).filter(|s| s.last_activity.elapsed().as_secs() < IDLE_SECS).cloned()
}

pub fn snapshot() -> Vec<(String, FlowStat)> {
    table()
        .read()
        .map(|m| {
            m.iter()
                .filter(|(_, s)| s.last_activity.elapsed().as_secs() < IDLE_SECS)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let at = Instant::now();
        note(
            "1.1.1.1:443".into(),
            FlowStat {
                dial_ms: 12, via: "direct", ttfb_ms: Some(40), outcome: "ok", at,
                rtt_ms: Some(37), retrans: 3, in_flight: 8192,
                last_activity: at, state: "ok", reset_reason: None,
            },
        );
        let s = get("1.1.1.1:443").expect("stored");
        assert_eq!(s.dial_ms, 12);
        assert_eq!(s.ttfb_ms, Some(40));
        // The TCP numbers must survive the table, not just the old four fields.
        assert_eq!((s.rtt_ms, s.retrans, s.in_flight), (Some(37), 3, 8192));
        assert_eq!((s.state, s.reset_reason), ("ok", None));
    }

    /// The window is measured from the flow's last activity, never from the
    /// moment its record was written. A flow that has been open for a minute is
    /// still a flow: the panel is showing its socket and its RTT, and dropping
    /// the record at 30 s made a long-lived connection look healthy but mute.
    #[test]
    fn the_window_measures_last_activity_not_the_write_time() {
        use std::time::Duration;
        let now = Instant::now();
        let written = now - Duration::from_secs(40);

        // Still open, sampled a moment ago, record written 40 s ago.
        note(
            "203.0.113.1:443".into(),
            FlowStat {
                dial_ms: 30, via: "node", ttfb_ms: None, outcome: "open", at: written,
                rtt_ms: Some(41), retrans: 0, in_flight: 1200,
                last_activity: now, state: "open", reset_reason: None,
            },
        );
        assert!(
            get("203.0.113.1:443").is_some(),
            "an active flow must outlive the write-time window"
        );
        assert!(
            snapshot().iter().any(|(k, _)| k == "203.0.113.1:443"),
            "the panel reads snapshot(), so it must see the live flow too: {:?}",
            snapshot().iter().map(|(k, _)| k).collect::<Vec<_>>()
        );

        // Written this instant, but the flow it describes went quiet five
        // minutes ago: a fresh write time must not resurrect a closed row.
        note(
            "203.0.113.2:443".into(),
            FlowStat {
                dial_ms: 30, via: "direct", ttfb_ms: None, outcome: "ok", at: now,
                rtt_ms: Some(9), retrans: 1, in_flight: 0,
                last_activity: now - Duration::from_secs(301), state: "ok", reset_reason: None,
            },
        );
        assert!(get("203.0.113.2:443").is_none(), "a closed row expires after the flow");
        assert!(!snapshot().iter().any(|(k, _)| k == "203.0.113.2:443"));
    }
}
