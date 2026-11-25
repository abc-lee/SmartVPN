//! The passive five-minute window: finished-flow observations in, one
//! threshold question out.
//!
//! The relay feeds one [`Observation`] per finished flow. Everything here is
//! pure and driven by a caller-chosen clock; the window never reads time, opens
//! a socket or touches a file.
//!
//! A dial is "slow" only relative to a domain's `slow_ms`, so the two entry
//! points differ deliberately:
//!
//! * [`Window::summary`]'s `slow_pct` is the share
//!   of samples that ended badly (rejected, zero-byte, closed without a
//!   response byte), and `median_ms` is the dial median. This is the raw,
//!   comparison-free slice.
//! * [`Window::verdict`] receives `Thresholds`. It additionally counts every
//!   dial above `slow_ms` in the stall share, then applies
//!   [`WindowSummary::looks_slow`](crate::WindowSummary::looks_slow). This is
//!   the decision point; `summary` is not a substitute for it.

use std::collections::VecDeque;

use crate::{Sample, Thresholds, WindowSummary};

/// How long a sample stays in the window, in milliseconds. The boundary is
/// inclusive: a sample exactly this old still counts.
const WINDOW_MS: u64 = 300_000;

/// Hard ring size. The relay can finish flows faster than the window drains, so
/// the oldest entry is dropped when a 65th arrives.
const MAX_ENTRIES: usize = 64;

/// How one flow ended, as far as the passive window cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The flow completed with an ordinary response.
    Ok,
    /// The peer closed the flow. A normal HTTP response also closes, so this
    /// is only a failure when no response byte ever arrived.
    Closed,
    /// The dial succeeded but the peer never sent a response byte.
    ZeroByte,
    /// The connection attempt was rejected (refused/reset).
    Rejected,
}

/// One finished flow. All durations are milliseconds on the relay's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    /// Time to establish the connection.
    pub dial_ms: u32,
    /// Time from dial start to flow end.
    pub total_ms: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub outcome: Outcome,
}

impl Observation {
    /// True when the flow ended badly even if the dial itself succeeded. The
    /// baseline uses the same test for its failure buckets; keeping one method
    /// here is what stops the two windows from disagreeing about a flow.
    pub fn failed(&self) -> bool {
        match self.outcome {
            Outcome::Rejected | Outcome::ZeroByte => true,
            Outcome::Closed => self.bytes_in == 0,
            Outcome::Ok => false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    at_ms: u64,
    obs: Observation,
}

/// A per-domain, five-minute ring of passive samples.
///
/// `Window::default()` is an empty window. `&mut self` is only needed by
/// [`Window::push`]; measurements take `&self`, so a relay can read a verdict
/// without taking a write lock once the push lock is released.
#[derive(Debug, Clone, Default)]
pub struct Window {
    entries: VecDeque<Entry>,
}

impl Window {
    /// Record one finished flow at `now_ms`.
    ///
    /// Samples older than five minutes are dropped first, then the ring cap is
    /// enforced by dropping the oldest sample.
    pub fn push(&mut self, now_ms: u64, obs: Observation) {
        self.prune(now_ms);
        if self.entries.len() >= MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry { at_ms: now_ms, obs });
    }

    /// The window under `thresholds`: `slow_pct` counts a sample as slow when
    /// its dial exceeded `thresholds.slow_ms` or its outcome failed. This is
    /// the same number [`Window::verdict`] decides on, so the panel can never
    /// disagree with the classifier. Stale samples cannot be removed through
    /// `&self`, so they stay in the ring until the next push but are never
    /// measured.
    pub fn summary(&self, thresholds: &Thresholds, now_ms: u64) -> WindowSummary {
        self.measure(now_ms, thresholds.slow_ms)
    }

    /// The window's opinion under `thresholds`.
    ///
    /// Returns `None` while fewer than `min_samples` fresh samples exist:
    /// silence is not evidence. Otherwise returns `Slow` when the summary looks
    /// slow (median dial above `slow_ms`, or stall share above `stall_pct`) and
    /// `Fast` when it does not.
    ///
    pub fn verdict(&self, thresholds: &Thresholds, now_ms: u64) -> Option<Sample> {
        let summary = self.summary(thresholds, now_ms);
        if summary.samples < thresholds.min_samples {
            return None;
        }
        Some(if summary.looks_slow(thresholds) {
            Sample::Slow
        } else {
            Sample::Fast
        })
    }

    /// Number of fresh samples in the window.
    pub fn len(&self, now_ms: u64) -> usize {
        self.entries
            .iter()
            .filter(|entry| fresh(entry.at_ms, now_ms))
            .count()
    }

    fn prune(&mut self, now_ms: u64) {
        while let Some(front) = self.entries.front() {
            if fresh(front.at_ms, now_ms) {
                break;
            }
            self.entries.pop_front();
        }
    }

    fn measure(&self, now_ms: u64, slow_ms: u32) -> WindowSummary {
        let mut dials = [0u32; MAX_ENTRIES];
        let mut samples = 0usize;
        let mut slow = 0u32;

        for entry in &self.entries {
            if !fresh(entry.at_ms, now_ms) {
                continue;
            }
            debug_assert!(samples < MAX_ENTRIES, "push enforces the ring cap");
            dials[samples] = entry.obs.dial_ms;
            samples += 1;

            if entry.obs.dial_ms > slow_ms || entry.obs.failed() {
                slow += 1;
            }
        }

        WindowSummary {
            samples: u32::try_from(samples).unwrap_or(u32::MAX),
            slow_pct: percent(slow, samples),
            median_ms: median(&mut dials[..samples]),
        }
    }
}

/// `now_ms` may move backwards on a clock adjustment; saturating subtraction
/// keeps a future-dated sample alive rather than making it panic or vanish.
fn fresh(at_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(at_ms) <= WINDOW_MS
}

/// Even counts take the lower middle: the window answers "how bad is a typical
/// flow", and averaging two middle dials would invent a duration that was never
/// measured. Empty inputs answer 0.
fn median(dials: &mut [u32]) -> u32 {
    if dials.is_empty() {
        return 0;
    }
    dials.sort_unstable();
    dials[(dials.len() - 1) / 2]
}

/// Integer percent, truncated, capped at 100. Saturating because `part * 100`
/// would otherwise be the one place a large count could overflow.
fn percent(part: u32, whole: usize) -> u8 {
    if whole == 0 {
        return 0;
    }
    let whole = u32::try_from(whole).unwrap_or(u32::MAX);
    let pct = part.saturating_mul(100) / whole;
    u8::try_from(pct.min(100)).unwrap_or(100)
}
