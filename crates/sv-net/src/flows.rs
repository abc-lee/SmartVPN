//! Per-flow timing the panel can show next to a connection.
//!
//! We are the TCP endpoint inside netstack, so the numbers we can honestly
//! report are: how long the dial took, how long the peer took to say anything,
//! and how the flow ended. Kernel RTT/retransmits are not visible from here.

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
    pub at: Instant,
}

static TABLE: OnceLock<RwLock<HashMap<String, FlowStat>>> = OnceLock::new();
const KEEP_SECS: u64 = 30;
const MAX_ROWS: usize = 500;

fn table() -> &'static RwLock<HashMap<String, FlowStat>> {
    TABLE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// `key` is "ip:port" of the destination the client dialled.
pub fn note(key: String, stat: FlowStat) {
    if let Ok(mut m) = table().write() {
        if m.len() >= MAX_ROWS {
            let now = Instant::now();
            m.retain(|_, s| now.duration_since(s.at).as_secs() < KEEP_SECS);
            // The TTL alone does not bound this: on a busy machine every entry
            // can be younger than 30s. Drop the oldest until it fits.
            while m.len() >= MAX_ROWS {
                let Some(oldest) = m.iter().min_by_key(|(_, s)| s.at).map(|(k, _)| k.clone()) else {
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
    guard.get(key).filter(|s| s.at.elapsed().as_secs() < KEEP_SECS).cloned()
}

pub fn snapshot() -> Vec<(String, FlowStat)> {
    table()
        .read()
        .map(|m| {
            m.iter()
                .filter(|(_, s)| s.at.elapsed().as_secs() < KEEP_SECS)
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
        note(
            "1.1.1.1:443".into(),
            FlowStat { dial_ms: 12, via: "direct", ttfb_ms: Some(40), outcome: "ok", at: Instant::now() },
        );
        let s = get("1.1.1.1:443").expect("stored");
        assert_eq!(s.dial_ms, 12);
        assert_eq!(s.ttfb_ms, Some(40));
    }
}
