//! Live accounting for the data path: per-entry counters and a short ring of
//! judged connections, shared between the forwarder and the control plane.

use crate::pipeline::Decision;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub hits: u64,
    pub packets: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl Counters {
    fn add(&mut self, packets: u64, bytes_in: u64, bytes_out: u64) {
        self.hits += 1;
        self.packets += packets;
        self.bytes_in += bytes_in;
        self.bytes_out += bytes_out;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SmartCounters {
    pub total: u64,
    pub direct: u64,
    pub tunnel: u64,
}

/// Agent Tick flows by route. A subset of `total`; disjoint from `unmatched`,
/// from every stage/entry counter and from the smart bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickCounters {
    pub total: u64,
    pub direct: u64,
    pub tunnel: u64,
}

#[derive(Debug, Clone)]
pub struct TraceRow {
    pub at: String,
    /// `(stage, entry)` pairs the flow touched, so the UI can highlight rows.
    pub refs: Vec<(usize, Option<usize>)>,
    pub app: String,
    pub dst: String,
    pub steps: Vec<String>,
    pub decision: Decision,
    /// Smart attribution, when the snapshot decided this flow before the
    /// pipeline. Such rows have empty `refs`.
    pub smart: Option<crate::pipeline::SmartRoute>,
    /// Tick attribution, when a temporary route decided this flow before the
    /// pipeline. Such rows have empty `refs` and `smart: None`.
    pub tick: Option<crate::pipeline::TickRoute>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Default)]
pub struct Runtime {
    /// Keyed by `(stage, entry)`, where stage 0/1 are the gates and 2 the
    /// decide stage.
    counters: Mutex<HashMap<(u8, u32), Counters>>,
    unmatched: Mutex<Counters>,
    traces: Mutex<VecDeque<TraceRow>>,
    total: Mutex<Counters>,
    /// Per stage: how many flows arrived, and how many left there.
    stages: Mutex<[(u64, u64); 3]>,
    /// Flows by final decision: tunnel, direct, block.
    kinds: Mutex<[u64; 3]>,
    /// Flows decided by the smart snapshot, by route. A subset of `total`;
    /// disjoint from `unmatched` and from every stage/entry counter.
    smart: Mutex<SmartCounters>,
    /// Flows decided by an Agent Tick, by route. A subset of `total`;
    /// disjoint from `unmatched`, the smart bucket and every stage counter.
    tick: Mutex<TickCounters>,
}

const TRACE_RING: usize = 200;

impl Runtime {
    pub fn record(
        &self,
        trace: &crate::pipeline::Trace,
        app: &str,
        dst: &str,
        packets: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        // A smart- or tick-decided flow ran no gate or decide stage: attributing
        // it to an entry or to a stage default would be a lie, so both maps are
        // skipped entirely. Its own bucket below is the only attribution.
        if trace.smart.is_none() && trace.tick.is_none() {
            {
                let mut map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
                for (stage, entry) in &trace.visited {
                    if let Some(entry) = entry {
                        map.entry((*stage as u8, *entry as u32))
                            .or_default()
                            .add(packets, bytes_in, bytes_out);
                    }
                }
            }
            {
                let mut stages = self.stages.lock().unwrap_or_else(|e| e.into_inner());
                for (stage, _) in &trace.visited {
                    if *stage < 3 {
                        stages[*stage].0 += 1;
                    }
                }
                if let Some((last, _)) = trace.visited.last() {
                    if *last < 3 {
                        stages[*last].1 += 1;
                    }
                }
            }
        }
        {
            let mut kinds = self.kinds.lock().unwrap_or_else(|e| e.into_inner());
            match trace.decision {
                Decision::Tunnel(_) => kinds[0] += 1,
                Decision::Direct => kinds[1] += 1,
                Decision::Block => kinds[2] += 1,
            }
        }
        if let Some(smart) = &trace.smart {
            let mut bucket = self.smart.lock().unwrap_or_else(|e| e.into_inner());
            bucket.total += 1;
            match smart.decision {
                Decision::Tunnel(_) => bucket.tunnel += 1,
                Decision::Direct => bucket.direct += 1,
                // Smart routing has no block state; count the total only.
                Decision::Block => {}
            }
        }
        if let Some(tick) = &trace.tick {
            let mut bucket = self.tick.lock().unwrap_or_else(|e| e.into_inner());
            bucket.total += 1;
            match tick.decision {
                Decision::Tunnel(_) => bucket.tunnel += 1,
                Decision::Direct => bucket.direct += 1,
                // A blocked tick has no route to attribute; count the total only.
                Decision::Block => {}
            }
        }
        // "Unmatched" means the flow was not decided by an entry; a whitelist
        // that lets a flow fall through to a stage default counts as unmatched.
        // A smart or tick flow is not unmatched: it was decided, just not by a
        // stage.
        if trace.smart.is_none()
            && trace.tick.is_none()
            && trace
                .visited
                .last()
                .map(|(_, e)| e.is_none())
                .unwrap_or(true)
        {
            self.unmatched
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add(packets, bytes_in, bytes_out);
        }
        self.total
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(packets, bytes_in, bytes_out);

        let mut ring = self.traces.lock().unwrap_or_else(|e| e.into_inner());
        ring.push_front(TraceRow {
            at: now_stamp(),
            refs: trace.visited.clone(),
            app: app.to_string(),
            dst: dst.to_string(),
            steps: trace.steps.clone(),
            decision: trace.decision.clone(),
            smart: trace.smart.clone(),
            tick: trace.tick.clone(),
            bytes_in,
            bytes_out,
        });
        while ring.len() > TRACE_RING {
            ring.pop_back();
        }
    }

    pub fn entry(&self, stage: u8, entry: u32) -> Option<Counters> {
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(stage, entry))
            .copied()
    }

    pub fn totals(&self) -> (Counters, Counters) {
        (
            self.total.lock().unwrap_or_else(|e| e.into_inner()).to_owned(),
            self.unmatched.lock().unwrap_or_else(|e| e.into_inner()).to_owned(),
        )
    }

    /// Flows per final decision: `[tunnel, direct, block]`.
    pub fn kinds(&self) -> [u64; 3] {
        *self.kinds.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Smart-decided flows by route. These are also in `totals`, but never in
    /// `unmatched` and never in a stage/entry counter.
    pub fn smart(&self) -> SmartCounters {
        *self.smart.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Agent Tick-decided flows by route. These are also in `totals`, but never
    /// in `unmatched`, the smart bucket or a stage/entry counter.
    pub fn tick_counters(&self) -> TickCounters {
        *self.tick.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `(arrived, left)` per stage.
    pub fn stage_counts(&self) -> [(u64, u64); 3] {
        *self.stages.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn traces(&self, limit: usize) -> Vec<TraceRow> {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .take(limit)
            .cloned()
            .collect()
    }
}

fn now_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::Decision;

    fn trace(visited: Vec<(usize, Option<usize>)>) -> crate::pipeline::Trace {
        crate::pipeline::Trace {
            steps: vec!["x".into()],
            decision: Decision::Direct,
            visited,
            smart: None,
            tick: None,
        }
    }

    #[test]
    fn counts_land_on_the_entry_that_decided() {
        let rt = Runtime::default();
        rt.record(&trace(vec![(0, None), (1, None), (2, Some(1))]), "chrome.exe", "a:443", 3, 100, 200);
        rt.record(&trace(vec![(0, Some(0))]), "git.exe", "b:22", 1, 10, 20);
        let hit = rt.entry(2, 1).expect("decide entry 1");
        assert_eq!(hit.hits, 1);
        assert_eq!(hit.bytes_out, 200);
        let blocked = rt.entry(0, 0).expect("gate entry 0");
        assert_eq!(blocked.hits, 1);
        let (total, unmatched) = rt.totals();
        assert_eq!(total.hits, 2);
        assert_eq!(unmatched.hits, 0);
    }

    #[test]
    fn unmatched_counts_only_when_nothing_matched() {
        let rt = Runtime::default();
        rt.record(&trace(vec![(0, None), (1, None), (2, None)]), "x", "y", 1, 1, 1);
        let (_, unmatched) = rt.totals();
        assert_eq!(unmatched.hits, 1);
        assert_eq!(rt.traces(10).len(), 1);
    }
}

#[cfg(test)]
mod decision_tests {
    use super::*;
    use crate::pipeline::Decision;

    fn t(visited: Vec<(usize, Option<usize>)>, d: Decision) -> crate::pipeline::Trace {
        crate::pipeline::Trace {
            steps: vec![],
            decision: d,
            visited,
            smart: None,
            tick: None,
        }
    }

    #[test]
    fn decision_buckets_do_not_cap_at_the_trace_ring() {
        let rt = Runtime::default();
        for _ in 0..250 {
            rt.record(&t(vec![(0, None), (1, None), (2, Some(0))], Decision::Tunnel(0)), "a", "b", 1, 1, 1);
        }
        assert_eq!(rt.kinds(), [250, 0, 0]);
        assert!(rt.traces(1000).len() <= 200, "the ring stays bounded");
    }

    #[test]
    fn a_flow_left_to_a_stage_default_counts_as_unmatched() {
        let rt = Runtime::default();
        // Whitelist miss at stage 0: no entry matched, so it is "unmatched"
        // even though stage 0 was visited.
        rt.record(&t(vec![(0, None)], Decision::Direct), "a", "b", 1, 1, 1);
        let (_, unmatched) = rt.totals();
        assert_eq!(unmatched.hits, 1);
    }

    #[test]
    fn a_flow_decided_by_an_entry_is_not_unmatched() {
        let rt = Runtime::default();
        rt.record(&t(vec![(0, None), (2, Some(1))], Decision::Tunnel(0)), "a", "b", 1, 1, 1);
        let (_, unmatched) = rt.totals();
        assert_eq!(unmatched.hits, 0);
    }
}

#[cfg(test)]
mod smart_tests {
    use super::*;
    use crate::pipeline::{Decision, SmartRoute};

    fn smart(decision: Decision, entry: usize) -> crate::pipeline::Trace {
        crate::pipeline::Trace {
            steps: vec![format!("智能路由: 命中 example.com → {decision:?}")],
            decision: decision.clone(),
            // No gate or decide stage ran.
            visited: Vec::new(),
            smart: Some(SmartRoute { entry, decision }),
            tick: None,
        }
    }

    #[test]
    fn a_smart_flow_is_in_the_ring_and_its_own_bucket_only() {
        let rt = Runtime::default();
        rt.record(&smart(Decision::Tunnel(1), 0), "chrome.exe", "x:443", 1, 0, 0);
        rt.record(&smart(Decision::Direct, 1), "chrome.exe", "y:443", 1, 0, 0);

        assert_eq!(
            rt.smart(),
            SmartCounters {
                total: 2,
                direct: 1,
                tunnel: 1
            }
        );
        let (total, unmatched) = rt.totals();
        assert_eq!(total.hits, 2, "smart flows are still real connections");
        assert_eq!(unmatched.hits, 0, "a smart flow is decided, not unmatched");

        // Neither the stage arithmetic nor any stage:entry counter moved.
        assert_eq!(rt.stage_counts(), [(0, 0); 3]);
        for stage in 0..3 {
            for entry in 0..4 {
                assert!(rt.entry(stage, entry).is_none(), "stage {stage} entry {entry}");
            }
        }

        // The row is in the ring with its smart attribution and step.
        let rows = rt.traces(10);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].refs.is_empty());
        assert_eq!(rows[0].decision, Decision::Direct);
        assert_eq!(rows[0].smart, Some(SmartRoute { entry: 1, decision: Decision::Direct }));
        assert!(rows[0].steps.iter().any(|s| s.contains("智能路由")));
        assert_eq!(rows[1].decision, Decision::Tunnel(1));
        assert_eq!(
            rows[1].smart,
            Some(SmartRoute {
                entry: 0,
                decision: Decision::Tunnel(1)
            })
        );
        assert_eq!(rt.kinds(), [1, 1, 0], "the decision buckets include smart flows");
    }

    #[test]
    fn a_normal_flow_still_counts_exactly_as_before() {
        let rt = Runtime::default();
        let normal = crate::pipeline::Trace {
            steps: vec!["分流: 命中 x".into()],
            decision: Decision::Tunnel(0),
            visited: vec![(0, None), (1, None), (2, Some(0))],
            smart: None,
            tick: None,
        };
        rt.record(&normal, "a", "b", 1, 10, 20);

        assert_eq!(rt.smart(), SmartCounters::default(), "no smart attribution");
        assert_eq!(rt.entry(2, 0).expect("decide entry").hits, 1);
        assert_eq!(rt.stage_counts(), [(1, 0), (1, 0), (1, 1)]);
        let (total, unmatched) = rt.totals();
        assert_eq!(total.hits, 1);
        assert_eq!(unmatched.hits, 0);
        assert_eq!(rt.kinds(), [1, 0, 0]);
    }

    #[test]
    fn the_feature_being_off_leaves_the_smart_bucket_empty() {
        let rt = Runtime::default();
        for _ in 0..3 {
            let normal = crate::pipeline::Trace {
                steps: vec![],
                decision: Decision::Direct,
                visited: vec![(0, None), (1, None), (2, None)],
                smart: None,
                tick: None,
            };
            rt.record(&normal, "a", "b", 1, 0, 0);
        }
        assert_eq!(rt.smart(), SmartCounters::default());
        assert_eq!(rt.totals().0.hits, 3);
        assert_eq!(rt.totals().1.hits, 3);
    }
}

#[cfg(test)]
mod tick_tests {
    use super::*;
    use crate::pipeline::{Decision, TickRoute};

    fn tick(mode: &str, decision: Decision) -> crate::pipeline::Trace {
        crate::pipeline::Trace {
            steps: vec!["Agent Tick".into()],
            decision: decision.clone(),
            visited: Vec::new(),
            smart: None,
            tick: Some(TickRoute {
                mode: mode.into(),
                decision,
            }),
        }
    }

    #[test]
    fn a_tick_trace_is_not_unmatched_or_smart() {
        let rt = Runtime::default();
        rt.record(
            &tick("ip", Decision::Direct),
            "unknown",
            "203.0.113.9:443",
            1,
            0,
            0,
        );
        assert_eq!(rt.kinds()[1], 1, "the decision bucket still moves");
        assert_eq!(rt.totals().1.hits, 0, "a tick is decided, not unmatched");
        assert_eq!(rt.smart(), SmartCounters::default(), "not a smart hit");
        assert_eq!(
            rt.tick_counters(),
            TickCounters {
                total: 1,
                direct: 1,
                tunnel: 0
            }
        );
        assert_eq!(rt.totals().0.hits, 1, "still a real connection");
        assert_eq!(rt.stage_counts(), [(0, 0); 3], "no stage ran");
        for stage in 0..3 {
            for entry in 0..4 {
                assert!(rt.entry(stage, entry).is_none(), "stage {stage} entry {entry}");
            }
        }
    }

    #[test]
    fn a_tunnel_tick_lands_in_the_tunnel_bucket() {
        let rt = Runtime::default();
        rt.record(
            &tick("tunnel", Decision::Tunnel(2)),
            "unknown",
            "example.com:443",
            1,
            10,
            20,
        );
        assert_eq!(rt.kinds(), [1, 0, 0]);
        assert_eq!(rt.tick_counters().tunnel, 1);
        assert_eq!(rt.tick_counters().direct, 0);
        assert_eq!(rt.totals().0.bytes_out, 20);
    }

    #[test]
    fn a_tick_row_carries_its_route_in_the_ring() {
        let rt = Runtime::default();
        rt.record(
            &tick("ip", Decision::Direct),
            "unknown",
            "203.0.113.9:443",
            1,
            0,
            0,
        );
        let rows = rt.traces(10);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].refs.is_empty());
        assert_eq!(rows[0].smart, None);
        assert_eq!(
            rows[0].tick,
            Some(TickRoute {
                mode: "ip".into(),
                decision: Decision::Direct
            })
        );
    }

    #[test]
    fn a_block_tick_counts_in_total_only() {
        let rt = Runtime::default();
        rt.record(
            &tick("tunnel", Decision::Block),
            "unknown",
            "example.com:443",
            1,
            0,
            0,
        );
        assert_eq!(rt.kinds(), [0, 0, 1]);
        assert_eq!(
            rt.tick_counters(),
            TickCounters {
                total: 1,
                direct: 0,
                tunnel: 0
            }
        );
    }
}
