//! The per-domain latency baseline: a piecewise-linear curve over the local
//! day, plus a five-minute burst detector.
//!
//! The curve never stores samples. It starts as one flat 800 ms segment and
//! only adds a control point when three consecutive successful measurements
//! are slower than the curve by more than the tolerance. Faster measurements
//! are folded in with a small EWMA: a night that suddenly gets faster is a
//! calibration problem, not a spike, and the plan expects 60 samples at 100 ms
//! to converge to ~132 ms without inventing a control point per sample.
//!
//! The burst detector answers one question per five-minute bucket: was the
//! direct path worse than `max(150 ms, baseline * 1.5)`, or did a flow fail?
//! Two consecutive breach buckets ask the caller for exactly one real probe,
//! subject to a five-minute cooldown measured from the scheduler's last probe.
//!
//! Everything here is pure. Time and wall-clock milliseconds are passed in by
//! the caller, so the whole state machine is testable without sleeping.
//!
//! Source discipline lives one layer up: only direct measurements (a probe's
//! direct dial, or a real flow the relay sent direct) may be fed. A tunnel
//! dial is a node handshake, not the domain's latency, and would make the
//! curve jump every time the route changed.

use serde::{Deserialize, Serialize};

/// Hard cap on control points per domain. The curve is persisted and cloned,
/// so it must stay a few hundred bytes rather than a sample trace.
pub const MAX_SEGS: usize = 32;
/// Schema version of `smart-baseline.json`. Any other version rebuilds.
pub const FILE_VERSION: u32 = 1;
/// The curve a domain starts with: the plan's no-learning-phase rule.
pub const INITIAL_MS: f32 = 800.0;
/// Floor and ceiling of a stored value. The floor keeps a sub-50 ms loopback
/// measurement from collapsing the relative threshold to zero; the ceiling is
/// the dial budget.
pub const MIN_MS: f32 = 50.0;
pub const MAX_MS: f32 = 4000.0;
/// How far one in-tolerance success moves a segment, per the plan.
pub const ALPHA: f32 = 0.05;
/// Tolerance is `max(50 ms, 20% of the prediction)`.
pub const TOLERANCE_RATIO: f32 = 0.20;
pub const MIN_TOLERANCE_MS: f32 = 50.0;
/// Three consecutive slower-than-tolerance samples make a new control point.
pub const SPLIT_AFTER: u8 = 3;
/// Bucket width and the number of consecutive breach buckets that fire.
pub const BUCKET_MINUTES: u16 = 5;
pub const BURST_BUCKETS: u8 = 2;
/// A trigger may not follow a real probe closer than this.
pub const BURST_COOLDOWN_MS: u64 = 300_000;
/// Relative trigger threshold and its absolute floor.
pub const TRIGGER_RATIO: f32 = 1.5;
pub const MIN_TRIGGER_MS: f32 = 150.0;
/// The short-window EWMA is deliberately more responsive than the curve.
pub const SHORT_ALPHA: f32 = 0.4;
/// The day is a ring: the last segment ends where the first begins.
pub const MINUTES_PER_DAY: f32 = 1440.0;

/// One linear piece: value `v0` at local minute `t0`, changing by `slope` per
/// minute until the next control point (or the end of the day).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Seg {
    pub t0: u16,
    pub v0: f32,
    pub slope: f32,
    /// Successful samples folded into this segment. Informational: a split
    /// starts at zero, and the merge pass sums it so the display can tell an
    /// untouched initial curve from a learned one.
    pub n: u32,
}

impl Seg {
    /// The segment's own value at `minute`; the caller selects the segment.
    pub fn value_at(&self, minute: f32) -> f32 {
        let dt = (minute - self.t0 as f32).max(0.0);
        self.v0 + self.slope * dt
    }
}

/// The just-finished five-minute bucket. Values are for the read-only card.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Short {
    /// `u32::MAX` until the first sample: bucket 0 is a real bucket.
    pub bucket: u32,
    pub samples: u16,
    pub ewma_ms: f32,
    pub failed: bool,
}

impl Default for Short {
    fn default() -> Self {
        Short {
            bucket: u32::MAX,
            samples: 0,
            ewma_ms: 0.0,
            failed: false,
        }
    }
}

/// The three-sample buffer that guards a split against a single spike.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
struct SplitRun {
    t: f32,
    obs: [f32; 3],
    n: u8,
}

/// What one observation did. `burst` is the only field a caller may act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BaselineUpdate {
    /// The observation was non-finite and changed nothing.
    pub ignored: bool,
    /// A five-minute bucket rolled over as part of this sample.
    pub bucket_closed: bool,
    /// A new control point was created.
    pub split: bool,
    /// Ask for one real probe now. The caller still checks `manual` intent.
    pub burst: bool,
}

/// The read-only facts the panel renders for one domain.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BaselineView {
    pub value_ms: f32,
    /// No successful sample has ever been folded into the curve.
    pub initial: bool,
    /// The current bucket's mean, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_ms: Option<f32>,
    /// `sample / value`; the plan's "2.8×".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ratio: Option<f32>,
    /// Breach buckets toward the trigger (0..=2).
    pub burst: u8,
    pub degraded: bool,
    /// Local minute the value belongs to.
    pub minute: u16,
}

/// One domain's adaptive curve and its burst bookkeeping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Baseline {
    pub domain: String,
    /// Exit interface index + default gateway. A change means a new physical
    /// path, so the curve resets rather than blending two networks.
    pub egress_fp: u64,
    /// Sorted by `t0`, first segment at 0, last segment ends at the first
    /// segment's value on the 1440 ring.
    pub segs: Vec<Seg>,
    pub short: Short,
    pub breach_windows: u8,
    pub last_breach_ms: u64,
    /// The scheduler's real last-probe time, mirrored for cooldown.
    pub last_probe_seen_ms: u64,
    pub degraded: bool,
    #[serde(default)]
    split_run: Option<SplitRun>,
    /// Breach buckets since the first trigger; three make `degraded`.
    #[serde(default)]
    post_breach: u8,
}

impl Default for Baseline {
    fn default() -> Self {
        Baseline::new(String::new(), 0)
    }
}

impl Baseline {
    /// A fresh curve: one 800 ms horizontal segment, no samples.
    pub fn new(domain: impl Into<String>, egress_fp: u64) -> Self {
        Baseline {
            domain: domain.into(),
            egress_fp,
            segs: vec![Seg {
                t0: 0,
                v0: INITIAL_MS,
                slope: 0.0,
                n: 0,
            }],
            short: Short::default(),
            breach_windows: 0,
            last_breach_ms: 0,
            last_probe_seen_ms: 0,
            degraded: false,
            split_run: None,
            post_breach: 0,
        }
    }

    /// Curve value at `minute` (local minute of day, 0..1440).
    pub fn value_at(&self, minute: f32) -> f32 {
        if self.segs.is_empty() {
            return INITIAL_MS;
        }
        let m = if minute.is_finite() {
            minute.rem_euclid(MINUTES_PER_DAY)
        } else {
            0.0
        };
        let seg = &self.segs[self.seg_index_at(m)];
        let value = seg.value_at(m);
        if value.is_finite() {
            value.clamp(MIN_MS, MAX_MS)
        } else {
            INITIAL_MS
        }
    }

    /// The burst threshold at `minute`: the plan's one latency threshold.
    pub fn trigger_ms(&self, minute: f32) -> f32 {
        (self.value_at(minute) * TRIGGER_RATIO).max(MIN_TRIGGER_MS)
    }

    /// True while no successful sample has shaped the curve.
    pub fn initial(&self) -> bool {
        self.segs.iter().all(|seg| seg.n == 0)
    }

    /// The read-only facts for the card at `minute`.
    pub fn view(&self, minute: u16) -> BaselineView {
        let minute = minute.min(1439);
        let value_ms = self.value_at(minute as f32);
        let sample_ms = (self.short.samples > 0 && self.short.ewma_ms.is_finite())
            .then_some(self.short.ewma_ms);
        BaselineView {
            value_ms,
            initial: self.initial(),
            sample_ms,
            ratio: sample_ms.map(|sample| sample / value_ms.max(1.0)),
            burst: self.breach_windows,
            degraded: self.degraded,
            minute,
        }
    }

    /// A real network change clears the curve. `0` means the takeover has not
    /// chosen an egress yet, which is not evidence of a new path.
    ///
    /// Returns whether the curve was reset.
    pub fn rebind(&mut self, egress_fp: u64) -> bool {
        if egress_fp == 0 || egress_fp == self.egress_fp {
            return false;
        }
        if self.egress_fp == 0 {
            self.egress_fp = egress_fp;
            return false;
        }
        let mut fresh = Baseline::new(std::mem::take(&mut self.domain), egress_fp);
        fresh.degraded = false;
        *self = fresh;
        true
    }

    /// Feed one observation.
    ///
    /// `ok == false` means the direct path failed: it never enters the curve,
    /// but it marks its five-minute bucket so the burst rule can see it.
    /// `probe_seen_ms` is the scheduler's last real probe time for this domain
    /// (0 when none): the burst trigger is suppressed inside its cooldown.
    pub fn observe(
        &mut self,
        at_ms: u64,
        minute: f32,
        obs_ms: f32,
        ok: bool,
        probe_seen_ms: u64,
    ) -> BaselineUpdate {
        let mut update = BaselineUpdate::default();
        if !minute.is_finite() || (ok && !obs_ms.is_finite()) {
            update.ignored = true;
            return update;
        }
        // A failure still carries a valid clock; only its measurement is junk.
        let minute = minute.rem_euclid(MINUTES_PER_DAY);
        // The caller reads this from the scheduler; it is not our own trigger
        // history. Assignment (not max) is what lets a restart with no probe
        // yet not inherit a stale cooldown from the persisted file.
        self.last_probe_seen_ms = probe_seen_ms;

        let bucket = (minute as u32 / BUCKET_MINUTES as u32).min(287);
        if self.short.bucket != bucket {
            if self.short.bucket != u32::MAX {
                update.bucket_closed = true;
                update.burst = self.close_bucket(minute, at_ms);
            }
            self.short = Short {
                bucket,
                ..Short::default()
            };
        }

        if ok {
            let obs = obs_ms.clamp(MIN_MS, MAX_MS);
            update.split = self.learn(minute, obs);
            self.short.samples = self.short.samples.saturating_add(1);
            self.short.ewma_ms = if self.short.samples == 1 {
                obs
            } else {
                self.short.ewma_ms + SHORT_ALPHA * (obs - self.short.ewma_ms)
            };
        } else {
            self.short.failed = true;
            // A failure has no latency to compare, so it cannot extend a run
            // of three "too slow" measurements.
            self.split_run = None;
        }
        update
    }

    /// Fold a success into the curve. Returns true when a control point was
    /// added.
    ///
    /// Only *slower* readings beyond tolerance start a split run: a persistent
    /// faster reading is learned through the EWMA so a flat night stays one
    /// segment, which is the storage premise of the design.
    fn learn(&mut self, minute: f32, obs: f32) -> bool {
        let pred = self.value_at(minute);
        let tol = tolerance(pred);
        let index = self.seg_index_at(minute);
        if obs - pred <= tol {
            self.split_run = None;
            let seg = &mut self.segs[index];
            seg.v0 = (seg.v0 + ALPHA * (obs - seg.v0)).clamp(MIN_MS, MAX_MS);
            seg.n = seg.n.saturating_add(1);
            self.recalibrate_tail();
            return false;
        }

        // A run must not survive the day ring wrapping: a slowdown observed
        // after midnight belongs to the first segment, not to 23:59.
        if self.split_run.is_some_and(|run| minute < run.t) {
            self.split_run = None;
        }
        let run = self.split_run.get_or_insert(SplitRun {
            t: minute,
            ..SplitRun::default()
        });
        let slot = usize::from(run.n.min(SPLIT_AFTER - 1));
        run.obs[slot] = obs;
        run.n = run.n.saturating_add(1);
        if run.n < SPLIT_AFTER {
            return false;
        }
        let mut three = run.obs;
        three.sort_by(|a, b| a.total_cmp(b));
        let median = three[1];
        let at = run.t;
        self.split_run = None;
        self.split_at(at, median);
        true
    }

    /// Insert (or retarget) a control point at `minute`. The old segment keeps
    /// its slope up to that minute and the new one starts at `value`, so the
    /// curve is a jump at the observed change instead of a smear.
    fn split_at(&mut self, minute: f32, value: f32) {
        let t0 = minute.round().clamp(0.0, 1439.0) as u16;
        let value = value.clamp(MIN_MS, MAX_MS);
        if let Some(pos) = self.segs.iter().position(|seg| seg.t0 == t0) {
            self.segs[pos].v0 = value;
            self.segs[pos].n = 0;
        } else {
            let pos = self.segs.partition_point(|seg| seg.t0 < t0);
            self.segs.insert(
                pos,
                Seg {
                    t0,
                    v0: value,
                    slope: 0.0,
                    n: 0,
                },
            );
        }
        self.enforce_cap();
        self.recalibrate_tail();
    }

    /// Evaluate the bucket that just ended, at `minute` (the first minute of
    /// the new bucket). Returns true when the caller should request a probe.
    fn close_bucket(&mut self, minute: f32, at_ms: u64) -> bool {
        let judged = self.short.failed || self.short.samples >= 2;
        if !judged {
            // "Not enough evidence" is not a normal bucket: it breaks the
            // consecutive-run streak but does not clear a degraded indicator.
            self.breach_windows = 0;
            return false;
        }
        let breach = self.short.failed || self.short.ewma_ms > self.trigger_ms(minute);
        if !breach {
            self.breach_windows = 0;
            self.post_breach = 0;
            self.degraded = false;
            return false;
        }

        self.breach_windows = self
            .breach_windows
            .saturating_add(1)
            .min(BURST_BUCKETS);
        if self.last_breach_ms != 0 {
            // After a trigger, three more breach buckets mean the path stayed
            // bad; the card says so and nothing else changes.
            self.post_breach = self.post_breach.saturating_add(1);
            if self.post_breach >= 3 {
                self.degraded = true;
            }
        }

        let probe_cooled = self.last_probe_seen_ms == 0
            || at_ms.saturating_sub(self.last_probe_seen_ms) >= BURST_COOLDOWN_MS;
        let burst_cooled = at_ms.saturating_sub(self.last_breach_ms) >= BURST_COOLDOWN_MS;
        if self.breach_windows >= BURST_BUCKETS && probe_cooled && burst_cooled {
            self.last_breach_ms = at_ms;
            self.breach_windows = 0;
            return true;
        }
        false
    }

    /// Restore the ring invariant: the last segment reaches the first
    /// segment's value at minute 1440. Called after every curve mutation.
    fn recalibrate_tail(&mut self) {
        if self.segs.is_empty() {
            self.segs.push(Seg {
                t0: 0,
                v0: INITIAL_MS,
                slope: 0.0,
                n: 0,
            });
            return;
        }
        if self.segs.len() == 1 {
            self.segs[0].t0 = 0;
            self.segs[0].slope = 0.0;
            return;
        }
        let first = self.segs[0].v0;
        if let Some(last) = self.segs.last_mut() {
            let dt = MINUTES_PER_DAY - last.t0 as f32;
            if dt >= 1.0 && first.is_finite() && last.v0.is_finite() {
                last.slope = (first - last.v0) / dt;
            } else {
                last.slope = 0.0;
            }
        }
    }

    /// Keep at most [`MAX_SEGS`] control points. Adjacent segments merge into
    /// one line that preserves both outer endpoints; the pair with the
    /// smallest interior error is chosen first, so only a curve that is
    /// genuinely too detailed loses its least useful breakpoint.
    fn enforce_cap(&mut self) {
        while self.segs.len() > MAX_SEGS {
            let mut best: Option<(usize, f32)> = None;
            let mut fallback: Option<(usize, f32)> = None;
            for i in 0..self.segs.len().saturating_sub(1) {
                let Some(error) = self.merge_error(i) else {
                    continue;
                };
                let allowed = error <= tolerance(self.segs[i + 1].v0);
                if allowed {
                    let better = match best {
                        None => true,
                        Some((_, current)) => error < current,
                    };
                    if better {
                        best = Some((i, error));
                    }
                }
                let better = match fallback {
                    None => true,
                    Some((_, current)) => error < current,
                };
                if better {
                    fallback = Some((i, error));
                }
            }
            // Prefer a pair that stays inside the tolerance. A curve that
            // exceeds the storage cap with no such pair still cannot keep all
            // control points; the least-error pair is the documented fallback.
            let Some((i, _)) = best.or(fallback) else {
                self.segs.truncate(MAX_SEGS);
                break;
            };
            self.merge_pair(i);
        }
    }

    /// Interior error if segments `i` and `i+1` were replaced by one line that
    /// keeps both outer endpoints.
    fn merge_error(&self, i: usize) -> Option<f32> {
        let a = *self.segs.get(i)?;
        let b = *self.segs.get(i + 1)?;
        if a.t0 >= b.t0 {
            return None;
        }
        let (end_t, end_v) = match self.segs.get(i + 2) {
            Some(next) => (next.t0 as f32, b.value_at(next.t0 as f32)),
            None => (MINUTES_PER_DAY, self.segs[0].v0),
        };
        let span = end_t - a.t0 as f32;
        if span < 1.0 || !end_v.is_finite() {
            return None;
        }
        let slope = (end_v - a.v0) / span;
        let predicted = a.v0 + slope * (b.t0 as f32 - a.t0 as f32);
        let error = (predicted - b.v0).abs();
        error.is_finite().then_some(error)
    }

    fn merge_pair(&mut self, i: usize) {
        let a = self.segs[i];
        let b = self.segs[i + 1];
        let (end_t, end_v) = match self.segs.get(i + 2) {
            Some(next) => (next.t0 as f32, b.value_at(next.t0 as f32)),
            None => (MINUTES_PER_DAY, self.segs[0].v0),
        };
        let span = (end_t - a.t0 as f32).max(1.0);
        self.segs[i] = Seg {
            t0: a.t0,
            v0: a.v0,
            slope: (end_v - a.v0) / span,
            n: a.n.saturating_add(b.n),
        };
        self.segs.remove(i + 1);
        self.recalibrate_tail();
    }

    fn seg_index_at(&self, minute: f32) -> usize {
        let mut index = 0;
        for (i, seg) in self.segs.iter().enumerate() {
            if seg.t0 as f32 <= minute {
                index = i;
            } else {
                break;
            }
        }
        index
    }

    /// Prepare a persisted curve for a new process. Only the curve itself is
    /// durable: the five-minute bucket and the "consecutive" burst counters
    /// must not cross a restart, or the engine would trigger from a bucket
    /// that ended hours ago. The scheduler's probe history is gone too.
    pub fn resume(&mut self) {
        self.short = Short::default();
        self.breach_windows = 0;
        self.last_breach_ms = 0;
        self.last_probe_seen_ms = 0;
        self.degraded = false;
        self.split_run = None;
        self.post_breach = 0;
    }

    /// Repair a value loaded from disk: finite, sorted, first at zero, capped,
    /// and ring-continuous. Hand-edited files and older versions of this code
    /// must not be able to panic the engine.
    pub fn normalize(&mut self) {
        let mut clean: Vec<Seg> = Vec::with_capacity(self.segs.len().min(MAX_SEGS));
        for mut seg in self.segs.drain(..) {
            if !seg.v0.is_finite() {
                continue;
            }
            seg.t0 = seg.t0.min(1439);
            seg.v0 = seg.v0.clamp(MIN_MS, MAX_MS);
            if !seg.slope.is_finite() {
                seg.slope = 0.0;
            }
            clean.push(seg);
        }
        clean.sort_by_key(|seg| seg.t0);
        if let Some(first) = clean.first_mut() {
            first.t0 = 0;
        }
        let mut deduped: Vec<Seg> = Vec::with_capacity(clean.len());
        for seg in clean {
            match deduped.last_mut() {
                Some(last) if last.t0 == seg.t0 => *last = seg,
                _ => deduped.push(seg),
            }
        }
        if deduped.is_empty() {
            deduped.push(Seg {
                t0: 0,
                v0: INITIAL_MS,
                slope: 0.0,
                n: 0,
            });
        }
        self.segs = deduped;
        if !self.short.ewma_ms.is_finite() {
            self.short.ewma_ms = 0.0;
        }
        self.enforce_cap();
        self.recalibrate_tail();
    }
}

/// `max(50 ms, 20% of the prediction)`, the plan's tolerance.
pub fn tolerance(predicted: f32) -> f32 {
    (predicted * TOLERANCE_RATIO).max(MIN_TOLERANCE_MS)
}

/// The persisted file. `version` is checked before trusting anything else; a
/// newer engine's file is ignored and the domain starts from 800 ms again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    #[serde(default)]
    pub domains: Vec<Baseline>,
}

impl Default for BaselineFile {
    fn default() -> Self {
        BaselineFile {
            version: FILE_VERSION,
            domains: Vec::new(),
        }
    }
}

impl BaselineFile {
    pub fn from_domains(domains: Vec<Baseline>) -> Self {
        let mut file = BaselineFile {
            version: FILE_VERSION,
            domains,
        };
        file.sanitize();
        file
    }

    /// Parse and repair a file. `None` means "cannot be trusted": invalid
    /// JSON, a missing/unknown version, or too many domains. The caller
    /// rebuilds from the initial curve rather than panicking.
    pub fn parse(text: &str) -> Option<Self> {
        let mut file: BaselineFile = serde_json::from_str(text).ok()?;
        if file.version != FILE_VERSION {
            return None;
        }
        file.sanitize();
        Some(file)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Normalize names/curves and drop duplicates. There is deliberately no
    /// domain cap here: the file holds a curve for every profile, while memory
    /// only ever holds the active profile's ([`MAX_DOMAINS`](crate::MAX_DOMAINS)
    /// of them). A cap on the file would throw away the profiles that are not
    /// installed.
    pub fn sanitize(&mut self) {
        for baseline in &mut self.domains {
            baseline.domain = baseline
                .domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            baseline.normalize();
        }
        self.domains.retain(|baseline| !baseline.domain.is_empty());
        let mut kept: Vec<Baseline> = Vec::with_capacity(self.domains.len());
        for baseline in self.domains.drain(..) {
            if kept
                .iter()
                .any(|existing: &Baseline| existing.domain == baseline.domain)
            {
                continue;
            }
            kept.push(baseline);
        }
        self.domains = kept;
    }

    /// Folds the curves the engine holds in memory into a file read from disk.
    ///
    /// Only the domains present in `updates` are replaced; every other stored
    /// curve belongs to a profile that is not installed and stays exactly as it
    /// was. Writing the memory snapshot back verbatim would erase them, which
    /// is why the periodic writer and the watcher's prune both go through here.
    pub fn merge(&mut self, updates: Vec<Baseline>) {
        let mut updates = updates;
        for baseline in &mut updates {
            baseline.domain = baseline
                .domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            baseline.normalize();
        }
        updates.retain(|baseline| !baseline.domain.is_empty());
        for update in updates {
            match self
                .domains
                .iter_mut()
                .find(|existing| existing.domain == update.domain)
            {
                Some(existing) => *existing = update,
                None => self.domains.push(update),
            }
        }
    }

    /// Keep only the domains the current `smart.json` manages.
    pub fn retain_domains(&mut self, names: &[String]) {
        self.domains.retain(|baseline| {
            names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(&baseline.domain))
        });
    }
}
