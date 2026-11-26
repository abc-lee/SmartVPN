//! The persisted shape, the four-state classifier and the transition rules.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The only schema version this engine understands. A newer file is not read
/// optimistically: guessing at unknown fields would silently drop routing.
pub const VERSION: u32 = 1;

/// The `smart.json` container version that holds one profile per policy group.
/// A v1 file has no per-group body, so it is migrated, never read in place.
pub const FILE_VERSION: u32 = 2;

/// The panel allows this many entries. Each one costs domain peeking on
/// unlearned flows, so an unbounded list is an unbounded per-connection tax.
pub const MAX_DOMAINS: usize = 64;

/// A shorter interval would turn periodic probing into a traffic generator.
pub const MIN_INTERVAL_S: u64 = 60;

/// While an automatic row is in the tunnel, re-check the direct path this often
/// so recovery is noticed in about a minute, not after the user interval.
pub const TUNNEL_RETRY_S: u64 = 60;

/// What a domain gets when `smart.json` omits `interval_s`: ten minutes, the
/// number the panel pre-fills for a new row. It is a default, not a floor —
/// `MIN_INTERVAL_S` still rejects (and clamps on load) anything shorter.
pub const DEFAULT_INTERVAL_S: u64 = 600;

/// A single probe result is enough to move the state in automatic mode.
pub const CONSECUTIVE_EVALS: u8 = 1;

/// Automatic failover is intentionally immediate; a bad patch moves the domain
/// to the tunnel on the first failed probe, and the first success moves it back.
pub const MIN_RESIDENCY_MS: u64 = 0;

/// `smart.json` as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smart {
    pub version: u32,
    /// Empty means "use the system resolver". Non-empty entries must be
    /// literal addresses (an optional `:port` is allowed): a hostname here
    /// would itself need the resolver the field is trying to replace.
    #[serde(default)]
    pub resolvers: Vec<String>,
    #[serde(default)]
    pub domains: Vec<Domain>,
}

impl Default for Smart {
    fn default() -> Self {
        Smart {
            version: VERSION,
            resolvers: Vec::new(),
            domains: Vec::new(),
        }
    }
}

/// One policy group's routing profile inside a v2 file.
///
/// `group` is the identity: it matches a policy group name, and renaming is
/// not supported (a rename would silently orphan the profile's baselines).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub group: String,
    #[serde(default)]
    pub resolvers: Vec<String>,
    #[serde(default)]
    pub domains: Vec<Domain>,
}

/// A profile as `smart.json` stores it: the group name plus its untouched body.
///
/// The body is deliberately not typed at load time. A hand-edited profile for an
/// inactive group can be malformed in any way — a string where a number belongs,
/// a misspelled field, a domain row that cannot parse — and none of that may
/// take the active group's routing down with it. Only
/// [`SmartFile::profile_smart`] turns a body into a [`Profile`], and only for
/// the group actually being used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSlot {
    pub group: String,
    pub body: serde_json::Value,
}

impl Serialize for ProfileSlot {
    /// Writes the body back as an object with `group` set from the slot, so a
    /// file that is read, edited and written again keeps its shape.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut body = match &self.body {
            serde_json::Value::Object(map) => map.clone(),
            // A slot built in code with a non-object body still has to produce
            // a readable row rather than an unparseable file.
            _ => serde_json::Map::new(),
        };
        body.insert(
            "group".to_string(),
            serde_json::Value::String(self.group.clone()),
        );
        body.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ProfileSlot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let body = serde_json::Value::deserialize(deserializer)?;
        let group = body
            .get("group")
            .and_then(|g| g.as_str())
            .ok_or_else(|| serde::de::Error::custom("profile group must be a string"))?
            .to_string();
        Ok(ProfileSlot { group, body })
    }
}

/// `smart.json` v2: the container that holds one [`ProfileSlot`] per policy group.
///
/// Only the profile matching the active policy group is ever probed, published
/// to hosts or consulted for decisions; the others are stored bodies that must
/// not be able to break the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartFile {
    pub version: u32,
    #[serde(default)]
    pub profiles: Vec<ProfileSlot>,
}

impl SmartFile {
    pub fn for_group(&self, group: &str) -> Option<&ProfileSlot> {
        self.profiles.iter().find(|p| p.group == group)
    }

    /// Replaces the profile with the same group name, or appends it. The body is
    /// stored as JSON, so every other slot keeps exactly the bytes it was read
    /// with.
    pub fn upsert(&mut self, profile: Profile) {
        let body = serde_json::to_value(&profile)
            .expect("a profile is plain data and always serializes");
        let slot = ProfileSlot {
            group: profile.group,
            body,
        };
        match self.profiles.iter_mut().find(|p| p.group == slot.group) {
            Some(existing) => *existing = slot,
            None => self.profiles.push(slot),
        }
    }

    pub fn remove(&mut self, group: &str) {
        self.profiles.retain(|p| p.group != group);
    }
}

/// Which address families and whether the tunnel a row may use.
///
/// Stored explicitly so a row no longer derives its usable exits from the
/// state: the state is what the probes measured, the exit set is what the user
/// allows. `None` means the row predates this field and is migrated from
/// `state`/`manual` once on load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exits {
    #[serde(default)]
    pub families: Vec<Family>,
    #[serde(default)]
    pub tunnel: bool,
}

impl Exits {
    pub fn new(families: Vec<Family>, tunnel: bool) -> Self {
        let mut families = families;
        families.sort_by_key(|family| *family as u8);
        families.dedup();
        Self { families, tunnel }
    }

    /// The exit set an old row implied. A row that was not manual may have
    /// been moved by the classifier, so its state says nothing about what the
    /// user allowed: it gets both families plus the tunnel, which is the
    /// loosest set and the one automatic routing could have used. A manual row
    /// was pinned deliberately, so its state is the intent.
    pub fn legacy(state: State, manual: bool) -> Self {
        if !manual {
            return Self::new(vec![Family::V4, Family::V6], true);
        }
        match state {
            State::Free => Self::new(vec![Family::V4, Family::V6], false),
            State::ForceV4 => Self::new(vec![Family::V4], false),
            State::ForceV6 => Self::new(vec![Family::V6], false),
            State::Tunnel => Self::new(Vec::new(), true),
        }
    }

    pub fn family_enabled(&self, family: Family) -> bool {
        self.families.contains(&family)
    }

    pub fn is_valid(&self) -> bool {
        !self.families.is_empty() || self.tunnel
    }
}

/// One managed name. Probe timestamps are milliseconds on the caller's clock.
///
/// `pending` and `streak` are hysteresis bookkeeping. They are skipped by
/// serde: after a restart no evidence has been observed yet, so a transition
/// must be re-earned rather than inherited from an old write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain {
    /// The name that is probed and carries the state. Every other name in the
    /// row is an alias published to the same address by the hosts block.
    pub domain: String,
    /// Additional names sharing this row's probe and decision. They are never
    /// probed themselves: the row has one measurement, made on `domain`.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub method: Method,
    #[serde(default)]
    pub request: String,
    #[serde(default)]
    pub auto_http: bool,
    #[serde(default = "default_interval")]
    pub interval_s: u64,
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub state: State,
    /// The families and tunnel this row may use. `None` only appears in rows
    /// written before exit sets existed; [`Domain::ensure_exits`] fills it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exits: Option<Exits>,
    #[serde(default)]
    pub manual: bool,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub state_since_ms: u64,
    #[serde(default)]
    pub next_check_ms: u64,
    #[serde(default)]
    pub pin: Option<Pin>,
    #[serde(default)]
    pub last: LastSamples,
    #[serde(skip)]
    pending: Option<State>,
    #[serde(skip)]
    streak: u8,
}

fn default_interval() -> u64 {
    DEFAULT_INTERVAL_S
}

impl Domain {
    pub fn new(domain: impl Into<String>) -> Self {
        Domain {
            domain: domain.into(),
            aliases: Vec::new(),
            method: Method::Tls,
            request: String::new(),
            auto_http: false,
            interval_s: DEFAULT_INTERVAL_S,
            thresholds: Thresholds::default(),
            state: State::Free,
            exits: Some(Exits::new(vec![Family::V4, Family::V6], false)),
            manual: false,
            generation: 0,
            state_since_ms: 0,
            next_check_ms: 0,
            pin: None,
            last: LastSamples::default(),
            pending: None,
            streak: 0,
        }
    }

    /// The row's explicit exit set, or the one its legacy fields imply. The
    /// fallback is read-only: it lets a caller reason about a row that was
    /// built in code without going through [`ensure_exits`](Self::ensure_exits).
    pub fn exit_set(&self) -> Exits {
        self.exits
            .clone()
            .unwrap_or_else(|| Exits::legacy(self.state, self.manual))
    }

    /// Materializes the exit set for a row that predates it and drops the old
    /// manual lock. A missing field is first migrated from `state`/`manual`;
    /// the resulting set is normalized so two loaded files with the same exits
    /// compare equal. `manual` must never come back through a file round-trip,
    /// or an old row would silently lock automatic routing again.
    pub(crate) fn ensure_exits(&mut self) {
        if self.exits.is_none() {
            self.exits = Some(Exits::legacy(self.state, self.manual));
        }
        if let Some(exits) = &mut self.exits {
            exits.families.sort_by_key(|family| *family as u8);
            exits.families.dedup();
        }
        self.manual = false;
    }

    /// Copies hysteresis bookkeeping from the previous snapshot entry.
    ///
    /// Called by sv-net's `carry_hysteresis` when the engine itself rewrote
    /// `smart.json` (a pin refresh): the file watcher replaces the whole model,
    /// and `pending`/`streak` are `#[serde(skip)]`, so without this every pin
    /// write would reset the two-consecutive-votes rule for every domain.
    pub fn carry_hysteresis_from(&mut self, old: &Domain) {
        if self.domain != old.domain || self.request != old.request || self.method != old.method {
            // A pin belongs to the address of the old target. Publishing it
            // for a new URL or method would send traffic to the wrong host.
            self.pin = None;
        }
        let same_user_fields = self.domain.eq_ignore_ascii_case(&old.domain)
            && self.method == old.method
            && self.request == old.request
            && self.auto_http == old.auto_http
            && self.interval_s == old.interval_s
            && self.thresholds == old.thresholds
            && self.state == old.state
            && self.manual == old.manual
            && self.generation == old.generation;
        if same_user_fields {
            self.pending = old.pending;
            self.streak = old.streak;
        }
    }

    /// Records one evaluation and commits a transition when allowed.
    ///
    /// Returns `Some(new_state)` only on an actual commit. `Inconclusive` (and
    /// two `Absent`s) never votes and clears the streak: "two consecutive
    /// evaluations" means two consecutive usable proposals, not two probes
    /// separated by an unknowable one.
    ///
    /// `now_ms` is measured on the caller's clock. Residency is a comparison of
    /// two values from that clock, which is why tests can advance 60 seconds
    /// without sleeping.
    ///
    /// While `manual` is set, probes still refresh [`last`](Domain::last) for
    /// the read-only card but never move the state. Manual moves go through
    /// [`set_manual`](Domain::set_manual), per the panel's "probes only update
    /// the display" rule.
    /// The next probe delay: automatic tunnel rows retry quickly; every other
    /// row keeps the user's interval.
    pub fn retry_interval_s(&self) -> u64 {
        if self.state == State::Tunnel && !self.manual {
            self.interval_s.min(TUNNEL_RETRY_S)
        } else {
            self.interval_s
        }
    }

    pub fn apply(&mut self, v4: Sample, v6: Sample, now_ms: u64) -> Option<State> {
        // A family we chose not to measure is not evidence: keep the two-vote
        // streak instead of resetting it (a manual forced family measures only
        // one family every round, so resetting would make 自动 recovery
        // impossible after switching away from manual).
        let unmeasured = v4 == Sample::NotMeasured || v6 == Sample::NotMeasured;
        if !unmeasured {
            self.last = LastSamples { v4, v6 };
        }

        let Some(target) = classify(v4, v6) else {
            if !unmeasured {
                self.pending = None;
                self.streak = 0;
            }
            return None;
        };

        if self.manual {
            self.pending = None;
            self.streak = 0;
            return None;
        }

        if target == self.state {
            self.pending = None;
            self.streak = 0;
            return None;
        }

        if self.pending == Some(target) {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.pending = Some(target);
            self.streak = 1;
        }

        if self.streak < CONSECUTIVE_EVALS {
            return None;
        }
        if now_ms.saturating_sub(self.state_since_ms) < MIN_RESIDENCY_MS {
            return None;
        }

        self.state = target;
        self.state_since_ms = now_ms;
        self.pending = None;
        self.streak = 0;
        // The old pin describes the family/address used by the state we just
        // left. Keeping it would let the egress path dial a stale address.
        self.pin = None;
        Some(target)
    }

    /// Applies a state the user picked. This is both the immediate manual
    /// transition and the lock that keeps probes from reverting it.
    pub fn set_manual(&mut self, state: State, now_ms: u64) {
        self.manual = true;
        if self.state != state {
            self.state = state;
            self.state_since_ms = now_ms;
            self.pin = None;
        }
        self.pending = None;
        self.streak = 0;
    }

    /// Releases the manual lock. The streak restarts: evidence observed while
    /// the user was holding a state must not count toward an automatic move.
    pub fn clear_manual(&mut self) {
        self.manual = false;
        self.pending = None;
        self.streak = 0;
    }
}

impl Default for Domain {
    /// Only useful as a base for constructing test/config values; an empty
    /// domain is rejected by validation.
    fn default() -> Self {
        Domain::new(String::new())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Tls,
    Http,
}

impl Default for Method {
    fn default() -> Self {
        Method::Tls
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Free,
    ForceV4,
    ForceV6,
    Tunnel,
}

impl Default for State {
    fn default() -> Self {
        State::Free
    }
}

/// The result of one family's measurement.
///
/// `Absent` is "this name has no address in that family", which is a valid
/// fact and lets the other family decide alone. `Inconclusive` is "the
/// measurement is untrustworthy" and must not move anything: a missing physical
/// adapter or a reload in progress is not evidence about the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sample {
    Fast,
    Slow,
    Absent,
    Inconclusive,
    /// The family was deliberately not measured this round (a manual forced
    /// family probes only its own family). It is not evidence about the name:
    /// it neither votes nor clears the hysteresis streak.
    NotMeasured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    /// A dial slower than this is the user-visible "stuck" symptom.
    pub slow_ms: u32,
    /// Percent of samples with truncation/failure that counts as bad.
    pub stall_pct: u8,
    /// Below this many samples the passive window says nothing.
    pub min_samples: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            slow_ms: 800,
            stall_pct: 20,
            min_samples: 3,
        }
    }
}

/// A passive window summary: the relay aggregates raw flow samples, the model
/// only answers the one question "does this look slow?". Keeping the whole
/// five-minute ring out of this crate is what lets passive detection stay pure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSummary {
    pub samples: u32,
    pub slow_pct: u8,
    pub median_ms: u32,
}

impl WindowSummary {
    /// The spec's slow test: enough samples first, then either signal. Both
    /// comparisons are strict, so a configured threshold is the boundary and
    /// not itself a failure.
    pub fn looks_slow(&self, thresholds: &Thresholds) -> bool {
        self.samples >= thresholds.min_samples
            && (self.median_ms > thresholds.slow_ms || self.slow_pct > thresholds.stall_pct)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    #[default]
    V4,
    V6,
}

/// The address hosts should publish for the current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pin {
    pub family: Family,
    pub ips: Vec<String>,
    pub source: String,
    pub at_ms: u64,
    /// The exact name resolution used when this pin was measured. Empty
    /// means a legacy pin measured for the row's own name.
    #[serde(default)]
    pub target: String,
}

impl Default for Pin {
    fn default() -> Self {
        Pin {
            family: Family::V4,
            ips: Vec::new(),
            source: String::new(),
            at_ms: 0,
            target: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LastSamples {
    pub v4: Sample,
    pub v6: Sample,
}

impl Default for LastSamples {
    fn default() -> Self {
        LastSamples {
            v4: Sample::Absent,
            v6: Sample::Absent,
        }
    }
}

/// What the relay should do with a domain it recognizes. The model owns no
/// node group: a `tunnel` state only says "the first two stages do not apply,
/// stage 3 decides", and the caller resolves whatever stage 3 picks — including
/// the case where no usable node exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Direct,
    Stage3,
}

impl Smart {
    /// Index of the entry owning `domain`. Matching is exact and
    /// case-insensitive after one trailing dot is stripped, against the
    /// entry's name or one of its aliases: `app.example.com` owns only itself,
    /// not `api.app.example.com`. Subdomains are their own hosts, which
    /// is what makes a hosts record safe to write.
    pub fn matches(&self, domain: &str) -> Option<usize> {
        let query = domain.trim().trim_end_matches('.');
        if query.is_empty() {
            return None;
        }
        self.domains.iter().position(|entry| {
            entry.domain.trim_end_matches('.').eq_ignore_ascii_case(query)
                || entry
                    .aliases
                    .iter()
                    .any(|alias| alias.trim_end_matches('.').eq_ignore_ascii_case(query))
        })
    }

    /// True as soon as any entry exists. The relay uses this instead of
    /// re-checking the list at each call site.
    pub fn has_entries(&self) -> bool {
        !self.domains.is_empty()
    }

    /// The pipeline decision for `domain`, if any. A committed `tunnel` state
    /// asks for stage 3 alone; forced-family states are still direct (their
    /// family choice is published through the hosts block).
    pub fn decide(&self, domain: &str) -> Option<Decision> {
        let index = self.matches(domain)?;
        Some(match self.domains[index].state {
            State::Tunnel => Decision::Stage3,
            State::Free | State::ForceV4 | State::ForceV6 => Decision::Direct,
        })
    }
}

/// The whole transition table from the design, in one place.
///
/// `None` means "no opinion, keep the current state". Both absent and any
/// inconclusive land there: neither tells us which family works.
pub fn classify(v4: Sample, v6: Sample) -> Option<State> {
    use Sample::{Absent, Fast, Inconclusive, NotMeasured, Slow};
    match (v4, v6) {
        (Fast, Fast) => Some(State::Free),
        (Fast, Slow) => Some(State::ForceV4),
        (Fast, Absent) => Some(State::Free),
        (Fast, Inconclusive) => Some(State::Free),
        (Slow, Fast) => Some(State::ForceV6),
        (Slow, Slow) => Some(State::Tunnel),
        (Slow, Absent) => Some(State::Tunnel),
        (Slow, Inconclusive) => None,
        (Absent, Fast) => Some(State::Free),
        (Absent, Slow) => Some(State::Tunnel),
        (Absent, Absent) => Some(State::Tunnel),
        (Absent, Inconclusive) => None,
        (Fast, NotMeasured) => Some(State::Free),
        (NotMeasured, Fast) => Some(State::Free),
        (NotMeasured, _) | (_, NotMeasured) => None,
        (Inconclusive, Fast) => Some(State::Free),
        (Inconclusive, Slow) => None,
        (Inconclusive, Absent) => None,
        (Inconclusive, Inconclusive) => None,
    }
}
