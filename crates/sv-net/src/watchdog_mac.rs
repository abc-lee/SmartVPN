//! Off Windows there is no TCP_INFO sampler and therefore no flow registry.
//! The prober still links against these names; with no flows to watch, every
//! query answers with the truthful empty-registry result.

pub use crate::flow_identity::{FlowMeta, ProbeIdentity, ResetScope, SupersedeReason};

use crate::probe::RoundOutcome;
use crate::smart::RouteId;
use std::time::Instant;
#[cfg(test)]
use std::sync::{LazyLock, Mutex, MutexGuard};

/// Same bound as the Windows watchdog: a published outcome and an unmarked
/// `ProbePending` wait age out on the same clock (§14.4).
pub const PROBE_PENDING_MAX_MS: u64 = 90_000;

/// No registered flows can be woken by a publication.
pub fn publication_wake(_profile: &str, _domain: &str, _slot: &RoundOutcome, _now: Instant) -> usize {
    0
}

/// No waiting flows can be re-armed when a round budget expires.
pub fn rearm_waiting_flows(_profile: &str, _domain: &str, _now: Instant) -> usize {
    0
}

/// A commit on this platform retires no flows: there are none to pool.
pub fn pool_superseded(
    _profile: &str,
    _domain: &str,
    _rev_new: u64,
    _published: RouteId,
    _reason: SupersedeReason,
    _now: Instant,
) -> usize {
    0
}

/// The pool is always empty and has no silence to report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub entries: usize,
    pub oldest_silence_ms: u64,
}

#[allow(dead_code)]
pub fn superseded_pool_stats(_now: Instant) -> PoolStats {
    PoolStats { entries: 0, oldest_silence_ms: 0 }
}

/// Test seam mirroring the Windows binary's pool lock.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn pool_test_lock() -> MutexGuard<'static, ()> {
    static L: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
    L.lock().unwrap_or_else(|e| e.into_inner())
}

/// No pool to drain.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn drain_superseded_pool() -> usize {
    0
}

/// The id of a flow that cannot be registered here is meaningless; hand back
/// the caller's own stamp so tests that only need a guard can still use one.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) struct FlowGuard(u64);

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn register_flow(meta: FlowMeta) -> (FlowGuard, FlowMeta) {
    (FlowGuard(meta.id), meta)
}
