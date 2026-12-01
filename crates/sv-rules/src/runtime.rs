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

    /// The byte half of [`Counters::add`] on its own: the flow it belongs to has
    /// already been counted, only its traffic was not known yet.
    fn add_bytes(&mut self, bytes_in: u64, bytes_out: u64) {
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
    /// Books one finished flow in one call — the shape the Windows relay uses,
    /// where the byte totals are known the moment the flow ends. It is the
    /// decision half plus the trace-ring row; a data path that decides before it
    /// carries uses [`Runtime::record_decision`] and [`Runtime::record_io`]
    /// instead.
    pub fn record(
        &self,
        trace: &crate::pipeline::Trace,
        app: &str,
        dst: &str,
        packets: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        self.record_decision(trace, packets, bytes_in, bytes_out);
        self.push_trace(trace, app, dst, bytes_in, bytes_out);
    }

    /// Books the flow's decision: the stage arrivals and exits, the hits and
    /// packets on the entries it visited, the kind counters, the smart and tick
    /// buckets, `unmatched` when the pipeline decided nothing, and the grand
    /// total's flow count. It writes no trace-ring row — nothing it books is keyed
    /// by the destination, so it does not ask for one — so the panel's feed list
    /// still comes from [`Runtime::record_io`], with the traffic the flow carried.
    ///
    /// The byte arguments are what the caller already knows at this point: real
    /// totals for a data path that books at the end, zero for the macOS relay,
    /// which books the decision and hands the totals to [`Runtime::record_io`]
    /// when the leg finishes.
    pub fn record_decision(
        &self,
        trace: &crate::pipeline::Trace,
        packets: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        // A smart- or tick-decided flow ran no gate or decide stage: attributing
        // it to a stage default would be a lie, so the stage arithmetic is
        // skipped entirely. Its own bucket below is the only attribution.
        if trace.smart.is_none() && trace.tick.is_none() {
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
        self.charge_decided_rows(trace, true, packets, bytes_in, bytes_out);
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
        self.total
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(packets, bytes_in, bytes_out);
    }

    /// Books the traffic of a flow whose decision was booked earlier by
    /// [`Runtime::record_decision`]: the bytes go to the entry rows that decision
    /// charged, to `unmatched` if that is where it left the flow, and to the grand
    /// total; nothing else is counted twice — no hit, no packet, no stage, no kind,
    /// no bucket. The trace-ring row is written here, as it always was, carrying
    /// the flow's real byte totals; no existing row is ever edited, so the panel's
    /// feed list only ever sees a row appear, never one change.
    ///
    /// `trace` is the decision the flow was booked with: the legs append `steps`
    /// while they run — and those are the steps this row shows — but they never
    /// change `visited`, which is all the attribution reads.
    pub fn record_io(
        &self,
        trace: &crate::pipeline::Trace,
        app: &str,
        dst: &str,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        self.charge_decided_rows(trace, false, 0, bytes_in, bytes_out);
        self.total
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add_bytes(bytes_in, bytes_out);
        self.push_trace(trace, app, dst, bytes_in, bytes_out);
    }

    /// One judged connection into the ring the panel reads: newest first, capped,
    /// with the bytes its data path reported for it.
    fn push_trace(
        &self,
        trace: &crate::pipeline::Trace,
        app: &str,
        dst: &str,
        bytes_in: u64,
        bytes_out: u64,
    ) {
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

    /// The rows a flow's decision pays for: the entries it visited, and
    /// `unmatched` when the pipeline decided nothing. `book_flow` is false for a
    /// byte top-up: the flow is already in those rows, only its traffic was
    /// unknown when the decision booked it.
    fn charge_decided_rows(
        &self,
        trace: &crate::pipeline::Trace,
        book_flow: bool,
        packets: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        // A smart- or tick-decided flow ran no gate or decide stage: attributing
        // it to an entry or to a stage default would be a lie, so both are
        // skipped entirely. Its own bucket is the only attribution, and the
        // grand total still carries its bytes.
        if trace.smart.is_some() || trace.tick.is_some() {
            return;
        }
        {
            let mut map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
            for (stage, entry) in &trace.visited {
                if let Some(entry) = entry {
                    let row = map.entry((*stage as u8, *entry as u32)).or_default();
                    if book_flow {
                        row.add(packets, bytes_in, bytes_out);
                    } else {
                        row.add_bytes(bytes_in, bytes_out);
                    }
                }
            }
        }
        if is_unmatched(trace) {
            let mut row = self.unmatched.lock().unwrap_or_else(|e| e.into_inner());
            if book_flow {
                row.add(packets, bytes_in, bytes_out);
            } else {
                row.add_bytes(bytes_in, bytes_out);
            }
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

/// "Unmatched" means the flow was not decided by an entry; a whitelist that lets
/// a flow fall through to a stage default counts as unmatched. A smart or tick
/// flow is not unmatched: it was decided, just not by a stage.
fn is_unmatched(trace: &crate::pipeline::Trace) -> bool {
    trace.smart.is_none()
        && trace.tick.is_none()
        && trace
            .visited
            .last()
            .map(|(_, e)| e.is_none())
            .unwrap_or(true)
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
mod io_tests {
    use super::*;
    use crate::pipeline::{Decision, SmartRoute};

    fn t(visited: Vec<(usize, Option<usize>)>, d: Decision) -> crate::pipeline::Trace {
        crate::pipeline::Trace {
            steps: vec!["阶段三: 命中 默认".into()],
            decision: d,
            visited,
            smart: None,
            tick: None,
        }
    }

    /// `hits / kinds / stages / buckets` are booked at the decision, `bytes` only
    /// at the end, and each exactly once. This is the macOS relay's pair of calls:
    /// the flow is visible in every counter the decision owns before a byte is
    /// known, the ring row appears with the traffic at the end, and the second call
    /// adds no hit, packet, stage, kind, bucket or row.
    #[test]
    fn hits_are_booked_at_the_decision_and_bytes_at_the_end() {
        let rt = Runtime::default();
        let dst = "142.250.197.14:443";
        let decided = || t(vec![(0, None), (2, Some(1))], Decision::Tunnel(0));
        rt.record_decision(&decided(), 1, 0, 0);

        assert_eq!(
            rt.entry(2, 1).expect("the entry that decided").hits,
            1,
            "the decision is on the panel before a byte is known"
        );
        assert_eq!((rt.entry(2, 1).unwrap().packets, 1), (1, 1), "one packet, as before");
        assert_eq!(rt.kinds(), [1, 0, 0]);
        assert_eq!(rt.stage_counts(), [(1, 0), (0, 0), (1, 1)]);
        let (total, unmatched) = rt.totals();
        assert_eq!((total.hits, total.packets), (1, 1));
        assert_eq!((total.bytes_in, total.bytes_out), (0, 0), "nothing carried yet");
        assert_eq!(unmatched, Counters::default());
        assert!(rt.traces(10).is_empty(), "no feed row before the flow ends");

        rt.record_io(&decided(), "curl", dst, 512, 8_192);

        let hit = rt.entry(2, 1).expect("the entry that decided");
        assert_eq!((hit.hits, hit.packets), (1, 1), "no second flow is booked");
        assert_eq!(
            (hit.bytes_in, hit.bytes_out),
            (512, 8_192),
            "the bytes land on the entry that decided"
        );
        assert_eq!(rt.kinds(), [1, 0, 0], "the decision buckets are untouched");
        assert_eq!(rt.stage_counts(), [(1, 0), (0, 0), (1, 1)], "and so are the stages");
        assert_eq!(rt.smart(), SmartCounters::default());
        assert_eq!(rt.tick_counters(), TickCounters::default());
        let (total, unmatched) = rt.totals();
        assert_eq!((total.hits, total.packets), (1, 1));
        assert_eq!(
            (total.bytes_in, total.bytes_out),
            (512, 8_192),
            "the bytes are counted once in the total too"
        );
        assert_eq!(unmatched, Counters::default(), "an entry decided this flow");
        let rows = rt.traces(10);
        assert_eq!(rows.len(), 1, "the feed row arrives with the flow's end");
        assert_eq!(rows[0].dst, dst);
        assert_eq!(rows[0].app, "curl");
        assert_eq!((rows[0].bytes_in, rows[0].bytes_out), (512, 8_192));
    }

    /// A flow the policy refused never dials a socket and carries nothing: it is
    /// still one flow in every counter, and its feed row still arrives when the
    /// data path finishes with it.
    #[test]
    fn a_blocked_flow_is_counted_once_and_still_gets_its_row() {
        let rt = Runtime::default();
        let dst = "203.0.113.9:443";
        let decided = || t(vec![(1, Some(4))], Decision::Block);
        rt.record_decision(&decided(), 1, 0, 0);

        assert_eq!(rt.kinds(), [0, 0, 1], "blocked, and blocked once");
        assert_eq!(rt.entry(1, 4).expect("the block rule").hits, 1);
        assert!(rt.traces(10).is_empty());

        rt.record_io(&decided(), "curl", dst, 0, 0);

        assert_eq!(rt.kinds(), [0, 0, 1], "the end of the flow books no second one");
        assert_eq!(rt.entry(1, 4).expect("the block rule").hits, 1);
        assert_eq!(rt.totals().0.hits, 1);
        let rows = rt.traces(10);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].decision, Decision::Block);
        assert_eq!((rows[0].bytes_in, rows[0].bytes_out), (0, 0));
    }

    /// A tunnel decision whose dial failed carries nothing: one flow, zero bytes,
    /// one feed row — the same record the single end-of-flow call used to write.
    #[test]
    fn a_failed_dial_books_one_flow_with_zero_bytes() {
        let rt = Runtime::default();
        let dst = "203.0.113.30:443";
        let decided = || t(vec![(0, None), (2, Some(0))], Decision::Tunnel(0));
        rt.record_decision(&decided(), 1, 0, 0);
        rt.record_io(&decided(), "curl", dst, 0, 0);

        assert_eq!(rt.kinds(), [1, 0, 0]);
        assert_eq!(rt.stage_counts(), [(1, 0), (0, 0), (1, 1)]);
        let hit = rt.entry(2, 0).expect("the decide entry");
        assert_eq!((hit.hits, hit.packets, hit.bytes_in, hit.bytes_out), (1, 1, 0, 0));
        let (total, unmatched) = rt.totals();
        assert_eq!((total.hits, total.packets, total.bytes_in, total.bytes_out), (1, 1, 0, 0));
        assert_eq!(unmatched, Counters::default());
        assert_eq!(rt.traces(10).len(), 1);
    }

    /// Two live flows to one destination: nothing is shared between them, because
    /// neither call edits a row another call wrote.
    #[test]
    fn two_flows_to_one_destination_never_share_a_row() {
        let rt = Runtime::default();
        let dst = "10.0.0.1:443";
        let decided = || t(vec![(2, Some(0))], Decision::Tunnel(0));
        rt.record_decision(&decided(), 1, 0, 0);
        rt.record_decision(&decided(), 1, 0, 0);
        assert_eq!(rt.entry(2, 0).expect("the decide entry").hits, 2, "two decisions");
        assert_eq!(rt.kinds(), [2, 0, 0]);
        assert!(rt.traces(10).is_empty(), "and no row yet");

        rt.record_io(&decided(), "curl", dst, 10, 20);
        rt.record_io(&decided(), "curl", dst, 30, 40);

        let rows = rt.traces(10);
        assert_eq!(rows.len(), 2, "one row per flow that ended");
        assert_eq!((rows[0].bytes_in, rows[0].bytes_out), (30, 40));
        assert_eq!((rows[1].bytes_in, rows[1].bytes_out), (10, 20), "the first one kept its own");
        assert_eq!(rt.entry(2, 0).expect("the decide entry").hits, 2, "still two flows");
        assert_eq!(rt.kinds(), [2, 0, 0]);
        let (total, _) = rt.totals();
        assert_eq!((total.hits, total.packets, total.bytes_in, total.bytes_out), (2, 2, 40, 60));
    }

    /// A flow the pipeline left to a stage default has no entry row: its bytes
    /// belong to `unmatched`, and the flow is still not a second flow.
    #[test]
    fn the_bytes_of_a_stage_default_flow_land_on_unmatched() {
        let rt = Runtime::default();
        let dst = "203.0.113.7:443";
        let decided = || t(vec![(0, None)], Decision::Direct);
        rt.record_decision(&decided(), 1, 0, 0);
        assert!(rt.entry(0, 0).is_none(), "a stage default charges no entry row");

        rt.record_io(&decided(), "curl", dst, 40, 90);

        let (total, unmatched) = rt.totals();
        assert_eq!(
            (unmatched.hits, unmatched.packets, unmatched.bytes_in, unmatched.bytes_out),
            (1, 1, 40, 90),
            "one unmatched flow, its bytes once"
        );
        assert_eq!((total.hits, total.bytes_in, total.bytes_out), (1, 40, 90));
        assert_eq!(rt.kinds(), [0, 1, 0]);
        assert_eq!((rt.traces(10)[0].bytes_in, rt.traces(10)[0].bytes_out), (40, 90));
    }

    /// A smart-decided flow ran no stage, so its bytes can only reach the grand
    /// total; its bucket counts flows, not traffic, and its row keeps the smart
    /// attribution whoever wrote it.
    #[test]
    fn the_bytes_of_a_smart_flow_add_no_rows() {
        let rt = Runtime::default();
        let dst = "example.com:443";
        let decided = || crate::pipeline::Trace {
            steps: vec!["智能路由: 命中 example.com → 直连".into()],
            decision: Decision::Direct,
            visited: Vec::new(),
            smart: Some(SmartRoute {
                entry: 3,
                decision: Decision::Direct,
            }),
            tick: None,
        };
        rt.record_decision(&decided(), 1, 0, 0);
        assert_eq!(rt.stage_counts(), [(0, 0); 3], "no stage ran");
        assert!(rt.traces(10).is_empty(), "the smart row waits for the end too");

        rt.record_io(&decided(), "curl", dst, 7, 9);

        assert_eq!(
            rt.smart(),
            SmartCounters {
                total: 1,
                direct: 1,
                tunnel: 0
            },
            "still one smart flow"
        );
        assert_eq!(rt.kinds(), [0, 1, 0]);
        for stage in 0..3 {
            for entry in 0..4 {
                assert!(rt.entry(stage, entry).is_none(), "stage {stage} entry {entry}");
            }
        }
        let (total, unmatched) = rt.totals();
        assert_eq!((total.hits, total.bytes_in, total.bytes_out), (1, 7, 9));
        assert_eq!(unmatched, Counters::default(), "and no unmatched bytes");
        let rows = rt.traces(10);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].smart.is_some(), "the row still says the smart model decided it");
        assert!((rows[0].refs).is_empty());
        assert_eq!((rows[0].bytes_in, rows[0].bytes_out), (7, 9));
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
