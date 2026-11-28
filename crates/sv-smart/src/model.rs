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

/// The one budget a direct candidate gets: TCP connect + TLS + the request and
/// response head, under a single deadline. It is both the eligibility gate and
/// the outer edge of `Sample::Slow`: a candidate that finishes the method
/// inside this budget is a success (and a candidate), whatever its absolute
/// latency, and one that does not is `Sample::Failed`. The probe reads
/// `SMARTVPN_DIAL_MS` to override it for a diagnostic run (floor 500 ms); the
/// constant is what the verdict boundary in this crate is stated against.
pub const METHOD_BUDGET_MS: u64 = 4000;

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
/// not supported (a rename would silently orphan the profile's rows and every
/// learned state they carry).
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
    /// Legacy only. Old rows used this to lock a user-picked state; the state
    /// is now derived from `exits`, so load and write clear this. It stays in
    /// the schema so an old file still parses (and migrates with its value).
    #[serde(default)]
    pub manual: bool,
    #[serde(default)]
    pub generation: u64,
    /// The identity of this row's **committed choice** (design §6). One real
    /// move — a state transition, or a pin family/address change — bumps it; an
    /// `at_ms`-only re-stamp does not. A hosts record, a pin and (later) a flow
    /// carry this number so a decision that is no longer live can be refused
    /// instead of acted on. It is persisted, and it is only ever derived from
    /// the live entry being mutated, never from a caller's older copy.
    #[serde(default)]
    pub selection_rev: u64,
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
            selection_rev: 0,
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

    /// Rewrites a state the exit set no longer allows.
    ///
    /// The state is only a display of what the probes last saw; after the user
    /// edits `exits`, a leftover state would advertise an exit the row cannot
    /// use. Each rule drops to `Free` (the neutral direct state) or `Tunnel`
    /// (the only remaining exit), and a pin is cleared together with the state
    /// it belongs to — or on its own when only its family was removed.
    pub fn reconcile_state(&mut self) {
        let exits = self.exit_set();
        if exits.families.is_empty() {
            if exits.tunnel {
                self.state = State::Tunnel;
                self.pin = None;
            }
            return;
        }
        if !exits.tunnel && self.state == State::Tunnel {
            self.state = State::Free;
            self.pin = None;
        }
        if self.state == State::ForceV4 && !exits.family_enabled(Family::V4) {
            self.state = State::Free;
            self.pin = None;
        }
        if self.state == State::ForceV6 && !exits.family_enabled(Family::V6) {
            self.state = State::Free;
            self.pin = None;
        }
        if let Some(pin) = &self.pin {
            if !exits.family_enabled(pin.family) {
                self.pin = None;
            }
        }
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
        if self
            .pin
            .as_ref()
            .is_some_and(|pin| !self.exit_set().family_enabled(pin.family))
        {
            // The user dropped the family this address belongs to, so the pin
            // no longer names an exit the row may use.
            self.pin = None;
        }
        let same_user_fields = self.domain.eq_ignore_ascii_case(&old.domain)
            && self.method == old.method
            && self.request == old.request
            && self.auto_http == old.auto_http
            && self.interval_s == old.interval_s
            && self.thresholds == old.thresholds
            && self.exit_set() == old.exit_set()
            && self.generation == old.generation;
        if same_user_fields {
            self.pending = old.pending;
            self.streak = old.streak;
        }
    }

    /// Records one evaluation and commits a transition when allowed.
    ///
    /// Returns `Some(new_state)` only on an actual commit. Only the selected
    /// families vote: a method success (`Fast` or `Slow`) on any selected family
    /// is direct, `Failed`/`Absent` on every selected family is the failure vote,
    /// and `NotMeasured`/`Inconclusive` are not evidence at all — they leave the
    /// current state and the hysteresis streak alone. `Slow` is a success: a slow
    /// address still serves the domain, and it never counts against itself.
    ///
    /// `tunnel` is §3.3's fourth vote: what this **same** round's tunnel probe
    /// (`sv_net::probe::tunnel_probe`, §16) made of the tunnel, already narrowed
    /// to `TunnelSample`. It only matters once every selected direct family has
    /// failed, and there it is decisive in the negative direction: `Tunnel` is
    /// committed on `Validated` alone, because stage three is a route the round
    /// proved, not the place a direct failure falls to.
    ///
    /// `now_ms` is measured on the caller's clock. Residency is a comparison of
    /// two values from that clock, which is why tests can advance 60 seconds
    /// without sleeping.
    pub fn apply(
        &mut self,
        v4: Sample,
        v6: Sample,
        tunnel: TunnelSample,
        now_ms: u64,
    ) -> Option<State> {
        // Each selected family updates its own display sample; NotMeasured is
        // "not selected", not a failed measurement.
        if v4 != Sample::NotMeasured {
            self.last.v4 = v4;
        }
        if v6 != Sample::NotMeasured {
            self.last.v6 = v6;
        }

        let target = classify(&self.exit_set(), v4, v6, tunnel)?;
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

    /// The next probe delay: a row that may use the tunnel retries the direct
    /// path quickly while it is in stage 3; every other row keeps the user's
    /// interval. `TUNNEL_RETRY_S` is a ceiling on that wait, nothing more — the
    /// poll is what notices a recovery, and the probe side's own
    /// `probe::MIN_GAP_MS` keeps two probes of one row 60 s apart whatever this
    /// returns.
    pub fn retry_interval_s(&self) -> u64 {
        if self.state == State::Tunnel && self.exit_set().tunnel {
            self.interval_s.min(TUNNEL_RETRY_S)
        } else {
            self.interval_s
        }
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
/// `Fast` and `Slow` are the two shapes of **success**: the configured method
/// completed inside the [`METHOD_BUDGET_MS`] budget, and the row's `slow_ms`
/// only says which side of the user's latency line it landed on. `Failed` is
/// the failure vote: candidates existed and none of them completed the method
/// inside the budget — the probe keeps the address it reached in `addr` when
/// TCP answered but the method did not, and leaves it empty when no candidate
/// connected at all. `Absent` is "this name has no address in that family",
/// which is a valid fact and lets the other family decide alone.
/// `Inconclusive` is "the measurement is untrustworthy" and must not move
/// anything: a missing physical adapter or a reload in progress is not evidence
/// about the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sample {
    Fast,
    Slow,
    Failed,
    Absent,
    Inconclusive,
    /// The family was deliberately not measured this round. It is not evidence
    /// about the name: it neither votes nor clears the hysteresis streak.
    NotMeasured,
}

/// What one round knows about the **tunnel** exit (§3.3). It lives here because
/// `classify`/`Domain::apply` are the only place a tunnel verdict may move the
/// state, and this crate owns the transition table; `sv-net`'s probe owns the
/// richer verdict (group, node, method time) and maps it down to these four
/// values at the `update_live` boundary.
///
/// The probe pass that produces `Validated` is the tunnel validation of §16, so
/// until that pass lands every round reports `NotMeasured`: no direct-only round
/// has any evidence about the tunnel, and `classify` keeps deciding on families
/// alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelSample {
    /// No tunnel measurement was taken this round. Not evidence, never a vote.
    #[default]
    NotMeasured,
    /// A dial through the tunnel reached a node and the method answered: the
    /// only evidence that may commit `State::Tunnel`.
    Validated,
    /// The tunnel was measured and did not answer inside its budget.
    Failed,
    /// The measurement is untrustworthy (no usable node, reload in flight).
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    /// A dial slower than this is the user-visible "stuck" symptom. It is also
    /// the `Fast`/`Slow` line of a successful method: at or below it the sample
    /// is `Fast`, above it `Slow`. Both are successes; only a method that did
    /// not complete inside [`METHOD_BUDGET_MS`] is a failure.
    pub slow_ms: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds { slow_ms: 800 }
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
    /// The row's [`Domain::selection_rev`] **at the moment this pin was
    /// committed** (§6). A pin whose stamp no longer matches the live row is not
    /// the current decision — the row moved without installing a new address —
    /// so it must not override the client's own destination (§8 step 3). An old
    /// pin left in place keeps its old stamp for exactly that reason, and an old
    /// file loads with `0`.
    #[serde(default)]
    pub rev_stamp: u64,
}

impl Default for Pin {
    fn default() -> Self {
        Pin {
            family: Family::V4,
            ips: Vec::new(),
            source: String::new(),
            at_ms: 0,
            target: String::new(),
            rev_stamp: 0,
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

    /// The pipeline decision for `domain`, if any.
    ///
    /// Stage 3 is selected when the row's only exit is the tunnel, or when the
    /// probes moved it to `Tunnel` and the user allows the tunnel. A row that
    /// never selected the tunnel stays direct: a leftover `Tunnel` state from
    /// an older file must not send traffic to a node group the user turned off.
    pub fn decide(&self, domain: &str) -> Option<Decision> {
        let index = self.matches(domain)?;
        let entry = &self.domains[index];
        let exits = entry.exit_set();
        Some(
            if (exits.families.is_empty() && exits.tunnel)
                || (entry.state == State::Tunnel && exits.tunnel)
            {
                Decision::Stage3
            } else {
                Decision::Direct
            },
        )
    }
}

/// The failure half of [`classify`], on its own: every **selected** family
/// answered `Failed` or `Absent`, and none of them is `Inconclusive` or
/// `NotMeasured`. That is the round's answer "nothing direct serves this domain",
/// which is the only situation where a tunnel measurement is worth taking — so
/// `sv_net`'s probe asks it before spending §16's tunnel budget, and both
/// questions have one answer here rather than two implementations that can drift.
///
/// A row with no selected family at all is not a failure vote: the tunnel is its
/// only exit regardless of what this round measured (§3.3).
pub fn direct_failure_vote(exits: &Exits, v4: Sample, v6: Sample) -> bool {
    use Sample::{Absent, Failed, Inconclusive, NotMeasured};
    if exits.families.is_empty() {
        return false;
    }
    let v4_failed = !exits.family_enabled(Family::V4) || matches!(v4, Failed | Absent);
    let v6_failed = !exits.family_enabled(Family::V6) || matches!(v6, Failed | Absent);
    let unknown = (exits.family_enabled(Family::V4)
        && matches!(v4, Inconclusive | NotMeasured))
        || (exits.family_enabled(Family::V6) && matches!(v6, Inconclusive | NotMeasured));
    v4_failed && v6_failed && !unknown
}

/// The transition table, filtered by what the row may use.
///
/// Only selected families are evidence, and the two verdicts of a completed
/// method are both **successes**: `Fast` and `Slow` differ only in the row's
/// own latency line, so a row whose sole working address answers in 900 ms with
/// `slow_ms = 800` stays direct (the pin and the hosts record carry that
/// address). A success on any selected family means direct — `Free` when both
/// selected families answered, `ForceV4`/`ForceV6` when only one did. Every
/// selected family failing (`Failed` or `Absent`) means the tunnel **only when
/// this same round validated the tunnel** (§3.3, §16) — see below. Unselected,
/// `NotMeasured` and `Inconclusive` samples never vote, so `None` means "no
/// opinion, keep the current state".
///
/// The all-failed arm is where `tunnel` decides. A direct failure on its own used
/// to fall through to `State::Tunnel` whenever the user allowed the tunnel, which
/// is how a row ended up on a node that was also broken: the switch was never
/// measured, and the flow that prompted the round was killed on the strength of a
/// guess. `Tunnel` is now committed on `TunnelSample::Validated` alone — the
/// verdict of a dial that reached a node and got the target method to answer, in
/// this round. `Failed`, `Inconclusive` and `NotMeasured` keep the row exactly
/// where it is, pin and hosts record included, and the caller says so to the
/// flows that asked (§15.4).
///
/// A row with **no selected direct family at all** is the exception, and it is not
/// a switch: the tunnel is its only exit, so the row is on stage three whatever
/// this round measured, and `decide` sends it there on the exit set rather than on
/// the state. The tunnel probe for such a row is §17's job.
pub fn classify(exits: &Exits, v4: Sample, v6: Sample, tunnel: TunnelSample) -> Option<State> {
    use Sample::{Fast, Slow};

    let v4_ok = exits.family_enabled(Family::V4) && matches!(v4, Fast | Slow);
    let v6_ok = exits.family_enabled(Family::V6) && matches!(v6, Fast | Slow);
    if v4_ok || v6_ok {
        return Some(match (v4_ok, v6_ok) {
            (true, true) => State::Free,
            (true, false) => State::ForceV4,
            (false, true) => State::ForceV6,
            (false, false) => unreachable!(),
        });
    }

    if exits.families.is_empty() {
        return exits.tunnel.then_some(State::Tunnel);
    }

    if direct_failure_vote(exits, v4, v6) {
        if !exits.tunnel {
            return Some(State::Free);
        }
        return match tunnel {
            TunnelSample::Validated => Some(State::Tunnel),
            TunnelSample::NotMeasured | TunnelSample::Failed | TunnelSample::Inconclusive => None,
        };
    }
    None
}
