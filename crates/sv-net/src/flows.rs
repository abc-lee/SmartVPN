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
    /// How long the dial took, or `None` when nothing dialled here: a row the
    /// sampler opened for a leg it never dialled, or a flow the policy rejected
    /// before a socket existed. A zero is a measured fast dial, never a blank.
    pub dial_ms: Option<u32>,
    /// "direct" or "node": the same millisecond means different things.
    pub via: &'static str,
    pub ttfb_ms: Option<u32>,
    /// How the flow ended: `open` while it is still running, then `ok` (it
    /// carried bytes), `closed` (it ended without carrying any, or the copy
    /// broke), `stopped` (the reset path closed it), `dial_failed` or
    /// `rejected` (it never got a socket). Written once, at the end.
    pub outcome: &'static str,
    /// When this record was written. A long-lived flow is re-noted as it ends,
    /// so this says nothing about how long the flow has been alive.
    pub at: Instant,
    /// Smoothed RTT of the real connection, from the last TCP_INFO the watchdog
    /// read. `None` when nothing could be read (a node tunnel, a TLS leg).
    pub rtt_ms: Option<u32>,
    /// Retransmitted bytes, from the same sample and with the same absence:
    /// `None` means nobody measured this link, `Some(0)` means it retransmitted
    /// nothing. A bare zero would read as the clean link the panel wants.
    pub retrans: Option<u64>,
    /// Bytes queued and not yet acked; `None` for the same reason as `retrans`.
    pub in_flight: Option<u32>,
    /// The last moment the flow moved: what the window above is measured from.
    pub last_activity: Instant,
    /// What the flow is doing right now: `open` while it runs, `stalled` while
    /// the watchdog is blaming it, `stopped` when the reset path closed it,
    /// `closed` when the transfer ended on its own. The panel renders this
    /// directly — it is the sampler's and the relay's verdict, never something
    /// the panel infers from `outcome` or from the OS connection table.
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
const MAX_ROWS: usize = 1024;

fn table() -> &'static RwLock<HashMap<String, FlowStat>> {
    TABLE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Drops the rows nobody has refreshed for [`IDLE_SECS`], then the longest-idle
/// ones until the table fits again. The window alone does not bound this: on a
/// busy machine every flow can have been active in the last five minutes.
fn make_room(m: &mut HashMap<String, FlowStat>) {
    let now = Instant::now();
    m.retain(|_, s| now.duration_since(s.last_activity).as_secs() < IDLE_SECS);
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

/// `key` is "ip:port" of the destination the client dialled.
pub fn len() -> usize {
    table()
        .read()
        .map(|m| {
            m.values()
                .filter(|s| s.last_activity.elapsed().as_secs() < IDLE_SECS)
                .count()
        })
        .unwrap_or(0)
}

/// Ages the table from a timer, not from the per-flow copy tick. `refresh`
/// runs once per second per live flow; sweeping there evicted live rows at the
/// cap. The engine's 1 s loop calls this instead.
pub fn sweep() {
    if let Ok(mut m) = table().write() {
        // A timer sweep has nothing to insert, so it must not evict a live row
        // to get under the cap; only the 300 s window belongs here.
        let now = Instant::now();
        m.retain(|_, s| now.duration_since(s.last_activity).as_secs() < IDLE_SECS);
    }
}

pub fn note(key: String, stat: FlowStat) {
    if let Ok(mut m) = table().write() {
        // The TTL is not conditional on the cap: below 500 rows, closed flows
        // used to stay forever because `make_room` only ran at the cap. The
        // sweep is O(rows), and this runs once per flow start/end, not per tick.
        // Only a new key can grow the table; updating one must not evict an
        // unrelated live row at the cap.
        if !m.contains_key(&key) {
            make_room(&mut m);
        }
        m.insert(key, stat);
    }
}

/// The watchdog's per-tick write: this flow is alive, so its row moves back
/// inside the window and carries the numbers from the newest TCP_INFO.
///
/// Nothing here touches `dial_ms`, `outcome`, `ttfb_ms`, `reset_reason` or `at`:
/// the dial cost and the verdict belong to the flow, and a flow the sampler is
/// still ticking has not ended. `via` is written only when this tick opens the
/// row — the dial path already said which leg it used, and a tick has no
/// business overwriting that. A row that has already aged out of the window is
/// revived rather than replaced — it is still in the table, and the flow it
/// describes never stopped, only the record went quiet. If no row exists at all
/// the sampler opens a minimal one, which says honestly that no dial was
/// measured here.
///
/// `rtt_ms`, `retrans` and `in_flight` keep `Some(0)` and `None` apart: a
/// measured zero is a measurement, absence means this leg cannot answer
/// TCP_INFO. A tick that has no sample writes no numbers at all, so a row never
/// claims a clean link nobody looked at.
pub fn refresh(
    key: &str,
    rtt_ms: Option<u32>,
    retrans: Option<u64>,
    in_flight: Option<u32>,
    state: &'static str,
    via: &'static str,
    now: Instant,
) {
    if let Ok(mut m) = table().write() {
        // A flow that is still alive revives its own aged row; a new key makes
        // room first. Aging of unrelated rows belongs to the timer `sweep()`,
        // so a per-second copy tick does not walk the whole table.
        if let Some(s) = m.get_mut(key) {
            s.last_activity = now;
            s.rtt_ms = rtt_ms;
            s.retrans = retrans;
            s.in_flight = in_flight;
            s.state = state;
        } else {
            make_room(&mut m);
            m.insert(
                key.to_string(),
                FlowStat {
                    dial_ms: None, via, ttfb_ms: None, outcome: "open", at: now,
                    rtt_ms, retrans, in_flight, last_activity: now, state, reset_reason: None,
                },
            );
        }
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

    /// The table is process-global; these tests mutate it. Serialize them so a
    /// sweep in one test cannot age out a row another test is still asserting.
    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn round_trip() {
        let _guard = test_lock();
        let at = Instant::now();
        note(
            "1.1.1.1:443".into(),
            FlowStat {
                dial_ms: Some(12), via: "direct", ttfb_ms: Some(40), outcome: "ok", at,
                rtt_ms: Some(37), retrans: Some(3), in_flight: Some(8192),
                last_activity: at, state: "closed", reset_reason: None,
            },
        );
        let s = get("1.1.1.1:443").expect("stored");
        assert_eq!(s.dial_ms, Some(12));
        assert_eq!(s.ttfb_ms, Some(40));
        // The TCP numbers must survive the table, not just the old four fields.
        assert_eq!((s.rtt_ms, s.retrans, s.in_flight), (Some(37), Some(3), Some(8192)));
        assert_eq!((s.state, s.reset_reason), ("closed", None));
    }

    /// The window is measured from the flow's last activity, never from the
    /// moment its record was written. A flow that has been open for a minute is
    /// still a flow: the panel is showing its socket and its RTT, and dropping
    /// the record at 30 s made a long-lived connection look healthy but mute.
    #[test]
    fn the_window_measures_last_activity_not_the_write_time() {
        let _guard = test_lock();
        use std::time::Duration;
        let now = Instant::now();
        let written = now - Duration::from_secs(40);

        // Still open, sampled a moment ago, record written 40 s ago.
        note(
            "203.0.113.1:443".into(),
            FlowStat {
                dial_ms: Some(30), via: "node", ttfb_ms: None, outcome: "open", at: written,
                rtt_ms: Some(41), retrans: Some(0), in_flight: Some(1200),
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
                dial_ms: Some(30), via: "direct", ttfb_ms: None, outcome: "ok", at: now,
                rtt_ms: Some(9), retrans: Some(1), in_flight: Some(0),
                last_activity: now - Duration::from_secs(301), state: "closed", reset_reason: None,
            },
        );
        assert!(get("203.0.113.2:443").is_none(), "a closed row expires after the flow");
        assert!(!snapshot().iter().any(|(k, _)| k == "203.0.113.2:443"));
    }

    /// The sampler is what keeps a long-lived flow on the panel. The relay writes
    /// the record twice, at dial and at the end, so a flow older than the window
    /// had no producer at all and its latency chips vanished while the socket was
    /// still carrying bytes. A refresh has to reach a row that has already aged
    /// out of the window — it is still in the table, and the flow never stopped —
    /// and it must not rewrite what the dial path measured.
    #[test]
    fn a_refresh_brings_a_live_flow_back_inside_the_window() {
        let _guard = test_lock();
        use std::time::Duration;
        let now = Instant::now();
        let key = "203.0.113.10:443";
        note(
            key.into(),
            FlowStat {
                dial_ms: Some(42), via: "node", ttfb_ms: Some(88), outcome: "open", at: now,
                rtt_ms: None, retrans: None, in_flight: None,
                last_activity: now - Duration::from_secs(301), state: "open",
                reset_reason: None,
            },
        );
        assert!(get(key).is_none(), "the row is out of the window before the sampler runs");

        refresh(key, Some(183), Some(4), Some(8192), "open", "direct", now);

        let s = get(key).expect("a refreshed flow is readable again");
        assert_eq!(
            (s.dial_ms, s.via, s.outcome, s.ttfb_ms, s.reset_reason),
            (Some(42), "node", "open", Some(88), None),
            "a tick says nothing about the dial cost, and it never rewrites the \
             leg the dial path recorded — even when the tick names another one",
        );
        assert_eq!(
            (s.rtt_ms, s.retrans, s.in_flight, s.state),
            (Some(183), Some(4), Some(8192), "open"),
        );
        assert!(
            snapshot().iter().any(|(k, _)| k == key),
            "the panel reads snapshot(): {:?}",
            snapshot().iter().map(|(k, _)| k).collect::<Vec<_>>()
        );
    }

    /// A refresh of one key must not resurrect any other row: the window still
    /// expires the flows nobody is sampling. And `now` is the tick's own clock,
    /// not `Instant::now()` — a row whose last tick is five minutes old stays
    /// gone, which is what tells a closed flow from a live one.
    #[test]
    fn a_row_the_sampler_stopped_refreshing_stays_expired() {
        let _guard = test_lock();
        use std::time::Duration;
        let now = Instant::now();
        let live = "203.0.113.11:443";
        let quiet = "203.0.113.12:443";
        refresh(live, Some(20), Some(0), Some(0), "open", "direct", now);
        refresh(quiet, Some(20), Some(0), Some(0), "open", "direct", now - Duration::from_secs(301));

        assert!(get(live).is_some());
        assert!(
            get(quiet).is_none(),
            "a row whose last tick is past the window must not be readable"
        );
        let keys: Vec<String> = snapshot().into_iter().map(|(k, _)| k).collect();
        assert!(keys.iter().any(|k| k == live));
        assert!(!keys.iter().any(|k| k == quiet), "snapshot(): {keys:?}");
    }

    /// A flow the relay never noted (a leg opened before the dial-time write, a
    /// record evicted under table pressure) still gets a row from the sampler.
    /// The minimal shape says so honestly: no dial was measured here, and the
    /// `via` is the leg the tick belongs to, not a blank. `Some(0)` and `None`
    /// must not collapse — a measured zero RTT is a measurement, absence means
    /// the leg cannot answer TCP_INFO.
    #[test]
    fn a_note_sweeps_expired_rows_below_the_cap() {
        let _guard = test_lock();
        use std::time::Duration;
        let now = Instant::now();
        let old = "expired-below-cap.example:443".to_string();
        note(
            old.clone(),
            FlowStat {
                dial_ms: Some(1), via: "direct", ttfb_ms: None, outcome: "closed", at: now,
                rtt_ms: None, retrans: None, in_flight: None,
                last_activity: now - Duration::from_secs(IDLE_SECS + 1), state: "closed",
                reset_reason: None,
            },
        );
        assert!(get(&old).is_none(), "the stale row is invisible before the sweep");
        note(
            "fresh-below-cap.example:443".to_string(),
            FlowStat {
                dial_ms: Some(1), via: "direct", ttfb_ms: None, outcome: "open", at: now,
                rtt_ms: None, retrans: None, in_flight: None,
                last_activity: now, state: "open", reset_reason: None,
            },
        );
        assert!(
            !table().read().unwrap().contains_key(&old),
            "a note must release an expired row below the cap"
        );
        assert!(get("fresh-below-cap.example:443").is_some(), "the fresh row remains");
    }

    #[test]
    fn a_refresh_for_an_unknown_key_inserts_a_minimal_row() {
        let _guard = test_lock();
        let now = Instant::now();
        let key = "203.0.113.13:443";
        assert!(get(key).is_none());

        refresh(key, Some(0), Some(0), Some(0), "stalled", "node", now);

        let s = get(key).expect("the sampler can open a row itself");
        assert_eq!(
            (s.dial_ms, s.via, s.outcome, s.ttfb_ms, s.reset_reason),
            (None, "node", "open", None, None),
            "an invented row must not claim a dial it never measured",
        );
        assert_eq!(s.rtt_ms, Some(0), "a measured zero is not an absent sample");
        assert_eq!(s.state, "stalled");
        assert_eq!(s.at, now, "the row was written by this tick");
    }

    /// The panel renders a dial as a millisecond chip, so a row the sampler
    /// opened must not arrive with a zero in it: `0 ms` reads as a fast
    /// handshake, `None` reads as "we never dialled this".
    #[test]
    fn a_sampler_opened_row_has_no_dial_to_render() {
        let _guard = test_lock();
        let now = Instant::now();
        let key = "203.0.113.16:443";

        refresh(key, Some(9), Some(0), Some(0), "open", "direct", now);

        let s = get(key).expect("the sampler can open a row itself");
        assert_eq!(s.dial_ms, None, "no dial was measured on this path");
        assert_eq!(s.via, "direct", "the tick knows which leg it sampled");
    }

    /// A leg that cannot answer TCP_INFO has no retransmit count and no
    /// in-flight figure to report. A `0` there reads as "clean link, nothing
    /// queued" — the opposite of "nobody measured this link", and the same lie
    /// a `0 ms` dial was. Absence has to survive the table and the tick.
    #[test]
    fn a_refresh_without_a_sample_reports_no_numbers() {
        let _guard = test_lock();
        let now = Instant::now();
        let key = "203.0.113.17:443";

        refresh(key, None, None, None, "open", "node", now);

        let s = get(key).expect("the sampler can open a row itself");
        assert_eq!(
            (s.rtt_ms, s.retrans, s.in_flight),
            (None, None, None),
            "no sample means no numbers, not zeroes",
        );

        // A measured zero is a measurement: the link answered and is idle.
        refresh(key, Some(0), Some(0), Some(0), "open", "node", now);
        let s = get(key).expect("the row is still readable");
        assert_eq!(
            (s.rtt_ms, s.retrans, s.in_flight),
            (Some(0), Some(0), Some(0)),
            "a measured zero must not collapse into absence",
        );
    }
}
