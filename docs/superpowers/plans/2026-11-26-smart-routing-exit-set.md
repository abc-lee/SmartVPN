# Smart Routing Exit Set Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the single smart-routing state dropdown (`自动 / IPv4 / IPv6 / 隧道`) with independent `IPv4`, `IPv6`, and `隧道` choices. Probe only the selected address families; use a direct family when one is usable; fall back to stage 3 only when `隧道` is selected and no selected family is usable; otherwise stay direct and never enter the VPN.

**Architecture:** Persist a new per-domain `exits: { families: ["v4"|"v6"], tunnel: bool }` value. `state` becomes a derived runtime label (`free`, `force_v4`, `force_v6`, `tunnel`) and `manual` is a legacy migration input only. The scheduler probes only `exits.families`; the hosts writer publishes only those families; tunnel-only rows (`families:[]`, `tunnel:true`) are never probed. Legacy rows without `exits` migrate by `manual`, not by `state`: every `manual:false` row becomes both families + tunnel; a `manual:true` row maps by its state.

**Tech Stack:** Rust workspace (`sv-smart`, `sv-net`, `sv-control`), static HTML panel (`ui/public/policy.html`), Node build/check scripts.

**Spec:** This plan plus the approved conversation semantics. No separate spec file exists; the migration and no-tunnel behavior are stated in Global Constraints and Task 1.

## Global Constraints

- Selecting `IPv4` + `隧道`: probe IPv4; if IPv4 is usable, go direct; if not, go to stage 3.
- Selecting `IPv4` + `IPv6`: probe both; any usable selected family goes direct.
- Selecting `隧道` alone: no probing; every flow goes to stage 3.
- No `隧道` selection: never enter stage 3, even when every selected family fails. Stay direct, do not write a new hosts pin, and do not block.
- A failed round with no tunnel never clears an existing hosts pin; the existing `hosts_sync` keep-previous rule remains. The only change is that no tunnel is ever selected as a fallback.
- `manual:false` legacy rows migrate to `families:["v4","v6"], tunnel:true` regardless of their current `state` (`free`, `force_v4`, `force_v6`, `tunnel`).
- `manual:true` legacy rows migrate by `state`: `free` → both/no tunnel; `force_v4` → v4/no tunnel; `force_v6` → v6/no tunnel; `tunnel` → no families/tunnel true.
- `manual` is not part of the new UX and never locks a row. New writes force it false.
- `state` remains in the file/API only as a derived runtime/display value. It is never authoritative for selection.
- At least one of `families` or `tunnel` must be selected; `families:[]` plus `tunnel:false` is a 400.
- Smart matching remains exact-hostname; no wildcard/subdomain matching changes.
- No changes to policy rules, node groups, subscription refresh, or stage-3 semantics.
- Do not merge, tag, push, or release while executing this plan.
- TDD per task: write the failing test, run the narrow test, implement minimally, rerun, then commit through the eval `commit` namespace.

---

## File Structure

| File | Responsibility |
|---|---|
| `crates/sv-smart/src/model.rs` | `Exits`, migration, pure decision/transition logic, derived runtime `state` |
| `crates/sv-smart/src/validate.rs` | Accept/normalize `exits`; reject empty exits without tunnel |
| `crates/sv-smart/src/lib.rs` | Export `Exits` |
| `crates/sv-net/src/probe.rs` | Probe only selected families; pick pins only from selected families |
| `crates/sv-net/src/hosts_sync.rs` | Publish only selected families; skip tunnel-only rows |
| `crates/sv-net/src/smart.rs` | Prompt on exit-set edits; update hit labels |
| `crates/sv-control/src/lib.rs` | API round-trip, group-copy behavior, validation tests |
| `ui/public/policy.html` | Three checkboxes, save/load migration, derived state display |
| `README.md`, `skill/SKILL.md`, `docs/STATUS.md` | User/agent contract and migration note |
| `crates/sv-smart/tests/model.rs` | Model/migration/decision regression tests |

---

### Task 1: Persist exit sets and migrate legacy rows

**Files:**
- Modify: `crates/sv-smart/src/model.rs`
- Modify: `crates/sv-smart/src/validate.rs`
- Modify: `crates/sv-smart/src/lib.rs`
- Test: `crates/sv-smart/tests/model.rs`

**Interfaces:**
- Produces:
  ```rust
  pub struct Exits {
      pub families: Vec<Family>,
      pub tunnel: bool,
  }
  impl Exits {
      pub fn new(families: Vec<Family>, tunnel: bool) -> Self;
      pub fn legacy(state: State, manual: bool) -> Self;
      pub fn family_enabled(&self, family: Family) -> bool;
      pub fn is_valid(&self) -> bool;
  }
  impl Domain {
      pub fn exit_set(&self) -> Exits;
      pub(crate) fn ensure_exits(&mut self);
  }
  ```
- `Domain` gains `pub exits: Option<Exits>`. `Domain::new` sets `Some(Exits::new(vec![Family::V4, Family::V6], false))`.
- `manual` stays in the struct for legacy deserialization only; after `ensure_exits` it is false.
- `Smart::normalize` and `prepare_for_write` call `ensure_exits`.
- `DomainProblem` gains `NoExit` with message: `at least one of IPv4, IPv6 or tunnel must be selected`.

- [ ] **Step 1: Write the failing migration tests**

Add to `crates/sv-smart/tests/model.rs`:

```rust
#[test]
fn legacy_auto_rows_become_both_families_plus_tunnel() {
    for state in [State::Free, State::ForceV4, State::ForceV6, State::Tunnel] {
        let mut row = Domain::new("auto.example.com");
        row.exits = None;
        row.manual = false;
        row.state = state;
        let text = serde_json::to_string(&smart_with(vec![row])).unwrap();
        let loaded = Smart::from_json(&text).unwrap();
        assert_eq!(
            loaded.domains[0].exit_set(),
            Exits::new(vec![Family::V4, Family::V6], true),
            "manual:false must not migrate by {state:?}"
        );
        assert!(!loaded.domains[0].manual);
    }
}

#[test]
fn legacy_manual_rows_migrate_by_state() {
    let cases = [
        (State::Free, vec![Family::V4, Family::V6], false),
        (State::ForceV4, vec![Family::V4], false),
        (State::ForceV6, vec![Family::V6], false),
        (State::Tunnel, vec![], true),
    ];
    for (state, families, tunnel) in cases {
        let mut row = Domain::new("manual.example.com");
        row.exits = None;
        row.manual = true;
        row.state = state;
        let text = serde_json::to_string(&smart_with(vec![row])).unwrap();
        let loaded = Smart::from_json(&text).unwrap();
        assert_eq!(
            loaded.domains[0].exit_set(),
            Exits::new(families, tunnel),
            "manual:true with {state:?}"
        );
    }
}

#[test]
fn new_rows_default_to_both_families_without_tunnel() {
    let row = Domain::new("new.example.com");
    assert_eq!(
        row.exit_set(),
        Exits::new(vec![Family::V4, Family::V6], false)
    );
    assert_eq!(row.state, State::Free);
}

#[test]
fn empty_families_without_tunnel_is_rejected() {
    let mut row = Domain::new("bad.example.com");
    row.exits = Some(Exits::new(vec![], false));
    let problems = smart_with(vec![row]).prepare_for_write().unwrap_err();
    assert!(problems.iter().any(|p| p.contains("at least one")), "{problems:?}");
}

#[test]
fn exits_round_trip_and_manual_is_not_serialized_as_a_lock() {
    let mut row = Domain::new("round.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], true));
    row.manual = true; // legacy value must not survive a write
    let out = smart_with(vec![row]).prepare_for_write().unwrap();
    assert_eq!(
        out.domains[0].exit_set(),
        Exits::new(vec![Family::V4], true)
    );
    assert!(!out.domains[0].manual);
    let text = serde_json::to_string(&out).unwrap();
    assert!(text.contains("\"exits\""));
    let back = Smart::from_json(&text).unwrap();
    assert_eq!(back.domains[0].exit_set(), out.domains[0].exit_set());
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run:

```powershell
cargo test -p sv-smart --test model legacy_auto_rows_become_both_families_plus_tunnel
cargo test -p sv-smart --test model legacy_manual_rows_migrate_by_state
```

Expected: compile failure because `Exits` and `Domain::exit_set` do not exist.

- [ ] **Step 3: Implement `Exits` and migration**

In `crates/sv-smart/src/model.rs`, add before `Domain`:

```rust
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
```

Add to `Domain`:

```rust
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exits: Option<Exits>,
```

In `Domain::new`:

```rust
    exits: Some(Exits::new(vec![Family::V4, Family::V6], false)),
    manual: false,
```

Add methods:

```rust
impl Domain {
    pub fn exit_set(&self) -> Exits {
        self.exits.clone().unwrap_or_else(|| Exits::legacy(self.state, self.manual))
    }

    pub(crate) fn ensure_exits(&mut self) {
        if self.exits.is_none() {
            self.exits = Some(Exits::legacy(self.state, self.manual));
        }
        if let Some(exits) = &mut self.exits {
            exits.families.sort_by_key(|family| *family as u8);
            exits.families.dedup();
        }
        // The old lock must not come back through a file round-trip.
        self.manual = false;
    }
}
```

Call `domain.ensure_exits()` in `Smart::normalize` for every domain. In
`prepare_for_write`, call it for every domain before validation.

In `validate.rs`, add:

```rust
#[error("at least one of IPv4, IPv6 or tunnel must be selected")]
NoExit,
```

In `Domain::validate`:

```rust
if !self.exit_set().is_valid() {
    return Err(DomainProblem::NoExit);
}
```

In `prepare_for_write`, after `ensure_exits`:

```rust
if !domain.exit_set().is_valid() {
    problems.push(format!(
        "{prefix}at least one of IPv4, IPv6 or tunnel must be selected"
    ));
}
```

Export `Exits` from `crates/sv-smart/src/lib.rs`:

```rust
pub use model::{
    classify, Decision, Domain, Exits, Family, LastSamples, Method, Pin, Profile,
    ProfileSlot, Sample, Smart, SmartFile, State, Thresholds, WindowSummary,
    CONSECUTIVE_EVALS, DEFAULT_INTERVAL_S, FILE_VERSION, MAX_DOMAINS,
    MIN_INTERVAL_S, MIN_RESIDENCY_MS, TUNNEL_RETRY_S, VERSION,
};
```

- [ ] **Step 4: Run the narrow tests**

Run:

```powershell
cargo test -p sv-smart --test model legacy_auto_rows_become_both_families_plus_tunnel
cargo test -p sv-smart --test model legacy_manual_rows_migrate_by_state
cargo test -p sv-smart --test model empty_families_without_tunnel_is_rejected
cargo test -p sv-smart --test model exits_round_trip_and_manual_is_not_serialized_as_a_lock
```

Expected: PASS.

- [ ] **Step 5: Commit**

Use the eval `commit` namespace:

```python
d = await commit.draft()
await d.take("crates/sv-smart/src/model.rs")
await d.take("crates/sv-smart/src/validate.rs")
await d.take("crates/sv-smart/src/lib.rs")
await d.take("crates/sv-smart/tests/model.rs")
await d.commit("feat(smart): persist exit sets and migrate legacy rows", [
    "- manual:false always becomes both families plus tunnel",
    "- manual:true migrates by state; manual never locks again",
])
```

---

### Task 2: Derive runtime state from the selected exits

**Files:**
- Modify: `crates/sv-smart/src/model.rs`
- Test: `crates/sv-smart/tests/model.rs`

**Interfaces:**
- Produces:
  ```rust
  pub fn classify(exits: &Exits, v4: Sample, v6: Sample) -> Option<State>;
  impl Domain {
      pub fn apply(&mut self, v4: Sample, v6: Sample, now_ms: u64) -> Option<State>;
      pub fn decide(&self, domain: &str) -> Option<Decision>; // existing Smart::decide
  }
  ```
- Runtime state meanings:
  - `Free` = direct, no single-family choice (both fast, or no-tunnel failure).
  - `ForceV4` / `ForceV6` = direct through the selected family; these names stay for compatibility but are no longer user “force” locks.
  - `Tunnel` = stage 3.
- Remove `set_manual` and `clear_manual`; no code calls them after the API/UI updates.

- [ ] **Step 1: Write the failing decision tests**

Replace the old `classify_covers_all_sixteen_combinations` and manual-state
tests with:

```rust
#[test]
fn ipv4_plus_tunnel_falls_back_then_recovers() {
    let mut row = Domain::new("v4-fallback.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], true));
    row.state = State::Free;
    row.state_since_ms = 0;

    assert_eq!(
        row.apply(Sample::Slow, Sample::NotMeasured, 0),
        Some(State::Tunnel)
    );
    assert_eq!(
        row.apply(Sample::Fast, Sample::NotMeasured, 1),
        Some(State::ForceV4)
    );
}

#[test]
fn no_tunnel_never_enters_stage_three() {
    let mut row = Domain::new("no-tunnel.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], false));
    row.state = State::ForceV4;
    row.state_since_ms = 0;

    assert_eq!(
        row.apply(Sample::Slow, Sample::NotMeasured, 0),
        Some(State::Free)
    );
    assert_eq!(row.state, State::Free);
    let smart = smart_with(vec![row]);
    assert_eq!(
        smart.decide("no-tunnel.example.com"),
        Some(Decision::Direct)
    );
}

#[test]
fn tunnel_only_is_always_stage_three() {
    let mut row = Domain::new("tunnel-only.example.com");
    row.exits = Some(Exits::new(vec![], true));
    row.state = State::Tunnel;
    let smart = smart_with(vec![row]);
    assert_eq!(
        smart.decide("tunnel-only.example.com"),
        Some(Decision::Stage3)
    );
}

#[test]
fn unselected_family_is_not_evidence() {
    let mut row = Domain::new("v4-only.example.com");
    row.exits = Some(Exits::new(vec![Family::V4], true));
    row.state = State::Tunnel;
    row.state_since_ms = 0;

    // v6 is not selected: its sample must not force a tunnel or a recovery.
    assert_eq!(row.apply(Sample::Fast, Sample::Inconclusive, 0), Some(State::ForceV4));
}

#[test]
fn both_selected_fast_families_stay_direct() {
    let mut row = Domain::new("dual.example.com");
    row.exits = Some(Exits::new(vec![Family::V4, Family::V6], true));
    row.state = State::Tunnel;
    row.state_since_ms = 0;
    assert_eq!(row.apply(Sample::Fast, Sample::Fast, 0), Some(State::Free));
}
```

Add a classification table test using `Exits::new`:

```rust
#[test]
fn classify_uses_only_selected_families() {
    use Sample::{Absent, Fast, NotMeasured, Slow};
    let v4_only = Exits::new(vec![Family::V4], true);
    let both = Exits::new(vec![Family::V4, Family::V6], true);
    let no_tunnel = Exits::new(vec![Family::V4], false);

    assert_eq!(classify(&v4_only, Fast, NotMeasured), Some(State::ForceV4));
    assert_eq!(classify(&v4_only, Slow, Fast), Some(State::Tunnel));
    assert_eq!(classify(&both, Fast, Fast), Some(State::Free));
    assert_eq!(classify(&both, Fast, Slow), Some(State::ForceV4));
    assert_eq!(classify(&no_tunnel, Slow, Fast), Some(State::Free));
    assert_eq!(classify(&v4_only, Absent, Fast), Some(State::Tunnel));
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run:

```powershell
cargo test -p sv-smart --test model ipv4_plus_tunnel_falls_back_then_recovers
cargo test -p sv-smart --test model classify_uses_only_selected_families
```

Expected: compile failure because `classify` still takes two samples and `Domain::apply` still uses `manual`.

- [ ] **Step 3: Implement classification and apply**

Replace the old `classify` with:

```rust
pub fn classify(exits: &Exits, v4: Sample, v6: Sample) -> Option<State> {
    use Sample::{Absent, Fast, Inconclusive, NotMeasured, Slow};

    let v4_fast = exits.family_enabled(Family::V4) && v4 == Fast;
    let v6_fast = exits.family_enabled(Family::V6) && v6 == Fast;
    if v4_fast || v6_fast {
        return Some(match (v4_fast, v6_fast) {
            (true, true) => State::Free,
            (true, false) => State::ForceV4,
            (false, true) => State::ForceV6,
            (false, false) => unreachable!(),
        });
    }

    if exits.families.is_empty() {
        return exits.tunnel.then_some(State::Tunnel);
    }

    let v4_failed = !exits.family_enabled(Family::V4)
        || matches!(v4, Slow | Absent);
    let v6_failed = !exits.family_enabled(Family::V6)
        || matches!(v6, Slow | Absent);
    let unknown = (exits.family_enabled(Family::V4)
        && matches!(v4, Inconclusive | NotMeasured))
        || (exits.family_enabled(Family::V6)
            && matches!(v6, Inconclusive | NotMeasured));

    if v4_failed && v6_failed && !unknown {
        return Some(if exits.tunnel { State::Tunnel } else { State::Free });
    }
    None
}
```

Update `Domain::apply`:

```rust
pub fn apply(&mut self, v4: Sample, v6: Sample, now_ms: u64) -> Option<State> {
    // Each selected family updates its own display sample; NotMeasured is
    // "not selected", not a failed measurement.
    if v4 != Sample::NotMeasured {
        self.last.v4 = v4;
    }
    if v6 != Sample::NotMeasured {
        self.last.v6 = v6;
    }

    let target = classify(&self.exit_set(), v4, v6)?;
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
    self.pin = None;
    Some(target)
}
```

Update `Domain::retry_interval_s`:

```rust
pub fn retry_interval_s(&self) -> u64 {
    if self.state == State::Tunnel && self.exit_set().tunnel {
        self.interval_s.min(TUNNEL_RETRY_S)
    } else {
        self.interval_s
    }
}
```

Update `Smart::decide`:

```rust
pub fn decide(&self, domain: &str) -> Option<Decision> {
    let index = self.matches(domain)?;
    let entry = &self.domains[index];
    let exits = entry.exit_set();
    Some(if (exits.families.is_empty() && exits.tunnel)
        || (entry.state == State::Tunnel && exits.tunnel)
    {
        Decision::Stage3
    } else {
        Decision::Direct
    })
}
```

Remove `set_manual`/`clear_manual` and the `manual` lock branch from `apply`.
Update `carry_hysteresis_from` to compare `self.exit_set() == old.exit_set()` instead of
`state`/`manual`, and clear a pin whose family is no longer selected.

- [ ] **Step 4: Run the narrow tests and the model suite**

Run:

```powershell
cargo test -p sv-smart --test model
```

Expected: PASS. Update/delete old manual-lock tests that no longer describe the
product.

- [ ] **Step 5: Commit**

```python
d = await commit.draft()
await d.take("crates/sv-smart/src/model.rs")
await d.take("crates/sv-smart/tests/model.rs")
await d.commit("feat(smart): derive direct/tunnel from selected exits", [
    "- no tunnel selection can never enter stage 3",
    "- selected families are the only evidence; manual is gone",
])
```

---

### Task 3: Probe only selected families and pin only selected families

**Files:**
- Modify: `crates/sv-net/src/probe.rs`
- Modify: `crates/sv-net/src/smart.rs` (prompt on exit changes, hit labels)
- Modify: `crates/sv-net/src/routing.rs` (test `ProbeSpec` literals)
- Modify: `crates/sv-net/src/relay.rs` (stage-3 smart-hit test fixture)
- Test: inline `probe.rs`, `smart.rs`, `routing.rs`, and `relay.rs` tests

**Interfaces:**
- Produces:
  ```rust
  pub fn probe_scope(families: &[sv_smart::Family]) -> Scope;
  pub fn probing_enabled(domain: &sv_smart::Domain) -> bool;
  fn chosen_pin(
      state: sv_smart::State,
      families: &[sv_smart::Family],
      v4: &ProbeFamily,
      v6: &ProbeFamily,
      now_ms: u64,
  ) -> Option<sv_smart::Pin>;
  ```
- `ProbeSpec` adds `families: Vec<sv_smart::Family>` and drops `state`/`manual`.
- `Scope` drops `votes`; every scheduled round applies its result.

**Carry-over from Task 2's review (must be green before Task 3 completes):**

- `crates/sv-net/src/smart.rs` tunnel fixture: `Domain::new` defaults to no tunnel;
  set `exits` to both families + tunnel before asserting `Stage3`.
- `crates/sv-net/src/relay.rs::a_stage3_smart_hit_runs_only_the_decide_list`: same
  fixture fix.
- `crates/sv-net/src/probe.rs` `FIXTURE_V2` reload test: a legacy manual tunnel
  migrates tunnel-only and no longer recovers; either give that row a family+tunnel
  exit set when testing recovery, or update the expectation for permanent tunnel.
- `crates/sv-net/src/probe.rs` due-math tunnel row: set `exits` with tunnel true
  before expecting `retry_interval_s() == 60`.
- `crates/sv-net/src/routing.rs` automatic-vote fixture: allow tunnel before
  expecting `Slow,Slow` to transition to `Tunnel`.

- [ ] **Step 1: Write the failing scope/pin tests**

In the `probe::tests` module add:

```rust
#[test]
fn scope_is_the_selected_family_set() {
    let mut row = Domain::new("v4-only.example.com");
    row.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
    assert_eq!(probe_scope(&row.exit_set().families), Scope { v4: true, v6: false });
    assert!(probing_enabled(&row));

    row.exits = Some(sv_smart::Exits::new(vec![], true));
    assert_eq!(probe_scope(&row.exit_set().families), Scope { v4: false, v6: false });
    assert!(!probing_enabled(&row), "tunnel-only must not be probed");
}

#[test]
fn only_selected_families_can_produce_a_pin() {
    let v4 = ProbeFamily { sample: Sample::Fast, addr: Some("203.0.113.9".into()), ms: Some(20), ok: true };
    let v6 = ProbeFamily { sample: Sample::Fast, addr: Some("2001:db8::9".into()), ms: Some(10), ok: true };
    let pin = chosen_pin(State::Free, &[sv_smart::Family::V4], &v4, &v6, 1).unwrap();
    assert_eq!(pin.family, sv_smart::Family::V4);
    assert_eq!(pin.ips, vec!["203.0.113.9".to_string()]);
    assert!(chosen_pin(State::Free, &[], &v4, &v6, 1).is_none());
}
```

In `smart.rs` add:

```rust
#[test]
fn changing_the_exit_set_prompts_a_probe() {
    let make = |exits| {
        let mut model = Smart::default();
        let mut row = Domain::new("exit-change.example.com");
        row.exits = Some(exits);
        model.domains.push(row);
        model
    };
    let old = make(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
    let next = make(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
    let prompted = carry_hysteresis(&old, "A", "A", std::sync::Arc::new(next));
    assert_eq!(prompted.domains[0].next_check_ms, 0);
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```powershell
cargo test -p sv-net probe::tests::scope_is_the_selected_family_set
cargo test -p sv-net probe::tests::only_selected_families_can_produce_a_pin
```

Expected: compile failure from the old `probe_scope(State, bool)` and `chosen_pin(State, ...)` signatures.

- [ ] **Step 3: Implement probe scope and pin filtering**

Replace:

```rust
pub struct Scope {
    pub v4: bool,
    pub v6: bool,
}

pub fn probe_scope(families: &[sv_smart::Family]) -> Scope {
    Scope {
        v4: families.contains(&sv_smart::Family::V4),
        v6: families.contains(&sv_smart::Family::V6),
    }
}

pub fn probing_enabled(domain: &Domain) -> bool {
    !domain.exit_set().families.is_empty()
}
```

`ProbeSpec`:

```rust
pub(crate) families: Vec<sv_smart::Family>,
```

`ProbeSpec::from_domain`:

```rust
families: domain.exit_set().families,
```

`evaluate`:

```rust
let scope = probe_scope(&spec.families);
```

`ProbeSpec` literals in `probe_test` and tests must supply `families:
vec![sv_smart::Family::V4, sv_smart::Family::V6]` when both are intended.

`chosen_pin`:

```rust
pub(crate) fn chosen_pin(
    state: sv_smart::State,
    families: &[sv_smart::Family],
    v4: &ProbeFamily,
    v6: &ProbeFamily,
    now_ms: u64,
) -> Option<sv_smart::Pin> {
    let pin = |family, addr: &str| sv_smart::Pin {
        family,
        ips: vec![addr.to_string()],
        source: "probe".to_string(),
        at_ms: now_ms,
        target: String::new(),
    };
    let allowed = |family| families.contains(&family);
    match state {
        sv_smart::State::Tunnel => None,
        sv_smart::State::ForceV4 if allowed(sv_smart::Family::V4) => {
            v4.measured_addr().map(|addr| pin(sv_smart::Family::V4, addr))
        }
        sv_smart::State::ForceV6 if allowed(sv_smart::Family::V6) => {
            v6.measured_addr().map(|addr| pin(sv_smart::Family::V6, addr))
        }
        sv_smart::State::Free => free_pick(families, v4, v6)
            .map(|(family, addr)| pin(family, addr)),
        _ => None,
    }
}
```

Change `free_pick` to accept `families` and skip unselected families.
In `update_live`, always call `entry.apply(v4, v6, now_ms)`; remove the
`merge_manual_last` branch and the `votes` argument. Pass
`&entry.exit_set().families` to `chosen_pin`.

In `crates/sv-net/src/routing.rs`, update the test-only `spec_for`:

```rust
families: entry
    .map(|entry| entry.exit_set().families)
    .unwrap_or_else(|| vec![sv_smart::Family::V4, sv_smart::Family::V6]),
```

and drop the seventh argument (`true`) from every `update_live(...)` test call.
In `probe.rs`, delete `merge_manual_last` and its two tests; `Domain::apply`
now updates each measured side.

In `smart.rs`, replace the prompt condition:

```rust
if !prompted && old.exit_set() != entry.exit_set() {
    entry.next_check_ms = 0;
    prompt.push(entry.domain.clone());
}
```

Update hit trace labels from “强制 v4/v6” to “直连 v4/v6” and “直连(自动)” to
“直连”.

- [ ] **Step 4: Run probe and smart tests**

```powershell
cargo test -p sv-net probe::tests
cargo test -p sv-net smart::tests
cargo test -p sv-net routing::tests
```

Expected: PASS after updating every test that constructed `ProbeSpec` or called
`chosen_pin` with the old signature.

- [ ] **Step 5: Commit**

```python
d = await commit.draft()
await d.take("crates/sv-net/src/probe.rs")
await d.take("crates/sv-net/src/smart.rs")
await d.commit("feat(net): probe and pin only selected exit families", [
    "- tunnel-only rows never enter the scheduler",
    "- unselected families are neither probed nor pinned",
])
```

---

### Task 4: Publish hosts records only from selected families

**Files:**
- Modify: `crates/sv-net/src/hosts_sync.rs`
- Test: inline `hosts_sync.rs` tests

**Interfaces:**
- `choose(domain, probe, plan)` must use `domain.exit_set().families`.
- `persisted_pin(domain)` returns `None` when the pin family is not selected.
- A `tunnel` row or a row with `families:[]` publishes nothing.

- [ ] **Step 1: Write failing hosts tests**

Add to `hosts_sync.rs` tests:

```rust
#[test]
fn a_v4_only_row_never_publishes_a_v6_pin() {
    let mut entry = domain(State::Free, false, Some("2001:db8::9"));
    entry.pin.as_mut().unwrap().family = sv_smart::Family::V6;
    entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
    let smart = snapshot(vec![entry]);
    let plan = plan(Some(&smart), |_| None);
    assert!(plan.requests.is_empty(), "{plan:?}");
}

#[test]
fn a_tunnel_only_row_publishes_nothing() {
    let mut entry = domain(State::Tunnel, true, Some("203.0.113.9"));
    entry.exits = Some(sv_smart::Exits::new(vec![], true));
    let smart = snapshot(vec![entry]);
    let plan = plan(Some(&smart), |_| None);
    assert!(plan.requests.is_empty(), "{plan:?}");
}

#[test]
fn a_direct_round_can_only_use_a_selected_family() {
    let mut entry = domain(State::Free, false, None);
    entry.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], true));
    let smart = snapshot(vec![entry]);
    let plan = plan(Some(&smart), |_| Some(probe(
        (Sample::Absent, None, None),
        (Sample::Fast, Some("2001:db8::9"), Some(10)),
    )));
    assert!(plan.requests.is_empty(), "{plan:?}");
}
```

- [ ] **Step 2: Run to verify failure**

```powershell
cargo test -p sv-net hosts_sync::tests::a_v4_only_row_never_publishes_a_v6_pin
```

Expected: FAIL because `persisted_pin` currently trusts any family for `Free`.

- [ ] **Step 3: Implement family filtering**

In `plan`:

```rust
let exits = domain.exit_set();
if domain.state == State::Tunnel || exits.families.is_empty() {
    continue;
}
```

Change `best_address` to:

```rust
fn best_address_for<'a>(
    probe: &'a LastProbe,
    families: &[sv_smart::Family],
) -> Option<&'a str>
```

and filter both sides with `families.contains`.

In `choose`:

```rust
let families = domain.exit_set().families;
match domain.state {
    State::Tunnel => None,
    State::Free => {
        if let Some(addr) = best_address_for(&probe, &families) { ... }
        // keep the existing Absent / dial_failed / method_failed rules
    }
    State::ForceV4 if families.contains(&sv_smart::Family::V4) => { ... }
    State::ForceV6 if families.contains(&sv_smart::Family::V6) => { ... }
    _ => None,
}
```

In `persisted_pin`:

```rust
if !domain.exit_set().families.contains(&pin.family) {
    return None;
}
```

Remove the old state-only `family_matches` block or replace it with the
selected-family check.

- [ ] **Step 4: Run hosts tests**

```powershell
cargo test -p sv-net hosts_sync::tests
```

Expected: PASS; update old tests that assumed a `Free` row could publish either family.

- [ ] **Step 5: Commit**

```python
d = await commit.draft()
await d.take("crates/sv-net/src/hosts_sync.rs")
await d.commit("feat(net): publish hosts pins only from selected families", [
    "- tunnel-only rows publish nothing",
    "- a selected v4-only row cannot republish a v6 pin",
])
```

---

### Task 5: API round-trip, group copy, and persisted migration

**Files:**
- Modify: `crates/sv-control/src/lib.rs`
- Test: `crates/sv-control/src/lib.rs` tests
- Test: `crates/sv-smart/tests/model.rs` for prepare behavior

**Interfaces:**
- `PUT /api/smart` accepts `exits` and returns it unchanged after normalization.
- A legacy payload with no `exits` is migrated by `manual`; `manual` is then false.
- `copied_domain` copies `exits`, resets state/pin/last, then calls
  `reconcile_state()` so a tunnel-only copy is `tunnel` immediately.
- Invalid `exits` returns 400 through `prepare_for_write`.

- [ ] **Step 1: Write the failing API tests**

Add near the existing smart API tests. First add this helper inside the same
`mod tests`:

```rust
async fn put_smart_body(tag: &str, body: &Value) -> (StatusCode, Value) {
    let _serial = SMART_ENV.lock().await;
    let dir = smart_temp_dir(tag);
    let path = dir.join("smart.json");
    std::env::set_var("SMARTVPN_SMART", &path);
    install(std::sync::Arc::new(sv_smart::Smart::default()), "A");
    let h = start(Duration::from_secs(30));
    let base = format!("http://{}", h.addr);
    let c = reqwest::Client::new();
    let out = put_smart(&c, &base, None, body).await;
    h.shutdown();
    std::fs::remove_dir_all(&dir).ok();
    out
}

#[tokio::test]
async fn smart_put_round_trips_exit_sets() {
    let body = json!({"domains": [{
        "domain": "exit.example.com",
        "exits": {"families": ["v4"], "tunnel": true}
    }]});
    let (status, out) = put_smart_body("exit-set", &body).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(out["smart"]["domains"][0]["exits"]["families"], json!(["v4"]));
    assert_eq!(out["smart"]["domains"][0]["exits"]["tunnel"], true);
    assert_eq!(out["smart"]["domains"][0]["manual"], false);
}

#[tokio::test]
async fn legacy_auto_payload_migrates_by_manual_not_state() {
    let body = json!({"domains": [{
        "domain": "legacy.example.com",
        "state": "force_v4",
        "manual": false
    }]});
    let (status, out) = put_smart_body("legacy-exits", &body).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(out["smart"]["domains"][0]["exits"]["families"], json!(["v4", "v6"]));
    assert_eq!(out["smart"]["domains"][0]["exits"]["tunnel"], true);
}

#[tokio::test]
async fn invalid_exit_set_is_rejected() {
    let body = json!({"domains": [{
        "domain": "bad.example.com",
        "exits": {"families": [], "tunnel": false}
    }]});
    let (status, out) = put_smart_body("bad-exits", &body).await;
    assert_eq!(status, 400, "{out}");
    assert!(out["problems"].as_array().unwrap().iter()
        .any(|p| p.as_str().unwrap_or("").contains("at least one")));
}
#[test]
fn copied_tunnel_only_row_gets_tunnel_state() {
    let mut source = sv_smart::Domain::new("tunnel-only.example.com");
    source.exits = Some(sv_smart::Exits::new(vec![], true));
    let copy = copied_domain(&source);
    assert_eq!(copy.state, sv_smart::State::Tunnel);
    assert!(copy.pin.is_none());
    assert_eq!(copy.exit_set(), source.exit_set());
}
```

For the existing
`creating_a_group_copies_default_and_smart_config_without_runtime_state` test,
change `PROFILE_WITH_RUNTIME`'s row to include:
```json
"exits":{"families":["v4"],"tunnel":true}
```
and assert on the copied row:
```rust
assert_eq!(copied["domains"][0]["exits"], json!({"families": ["v4"], "tunnel": true}));
assert_eq!(copied["domains"][0]["state"], "free");
assert_eq!(copied["domains"][0]["manual"], false);
```

- [ ] **Step 2: Run to verify failure**

```powershell
cargo test -p sv-control smart_put_round_trips_exit_sets
cargo test -p sv-control legacy_auto_payload_migrates_by_manual_not_state
```

Expected: FAIL because `prepare_for_write` does not yet normalize `exits` and `copied_domain` drops it.

- [ ] **Step 3: Implement control-plane handling**

In `copied_domain`:

```rust
row.exits = Some(source.exit_set());
row.reconcile_state();
```

Do this after `Domain::new`, before returning. A tunnel-only source
(`families:[]`, `tunnel:true`) must end with `state = Tunnel`; a direct source
stays `Free`/`ForceV4`/`ForceV6` only when the copied exits allow it. `pin`
and `last` remain default.

Ensure the model’s `prepare_for_write` (Task 1) sets `manual=false` and
`reconcile_state`:

```rust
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
```

Call `domain.reconcile_state()` in `prepare_for_write` after
`ensure_exits` and before collecting validation problems.

- [ ] **Step 4: Run control tests**

```powershell
cargo test -p sv-control smart_put_round_trips_exit_sets
cargo test -p sv-control legacy_auto_payload_migrates_by_manual_not_state
cargo test -p sv-control invalid_exit_set_is_rejected
cargo test -p sv-control copied_tunnel_only_row_gets_tunnel_state
cargo test -p sv-control creating_a_group_copies_default_and_smart_config_without_runtime_state
```

Expected: PASS.

- [ ] **Step 5: Commit**

```python
d = await commit.draft()
await d.take("crates/sv-control/src/lib.rs")
await d.take("crates/sv-smart/src/model.rs")
await d.commit("feat(api): accept and copy smart exit sets", [
    "- legacy payloads migrate by manual",
    "- group copy keeps configuration but resets runtime state",
])
```

---

### Task 6: Replace the dropdown with IPv4/IPv6/Tunnel checkboxes

**Files:**
- Modify: `ui/public/policy.html`
- Test: `node ui/build.mjs`, `node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html`, real browser

**Interfaces:**
- Each row sends:
  ```json
  "exits": {"families": ["v4", "v6"], "tunnel": true}
  ```
- `manual` is always false; `state` is preserved when compatible, otherwise derived.
- The card renders `direct v4`, `direct v6`, `direct`, or `tunnel` from runtime
  `state`, plus the configured exit labels.
- No `auto` option and no `manual` pill.

- [ ] **Step 1: Write the UI behavior checklist**

Before editing, record these human acceptance checks in the task:

1. Add a domain; the row shows three checkboxes `IPv4`, `IPv6`, `隧道`.
2. Default new row: IPv4 + IPv6 checked, 隧道 unchecked.
3. Uncheck everything and click Save: save is refused with a row-level problem.
4. Check IPv4 + 隧道; save; reload the dialog: exactly those two are checked.
5. Check only 隧道; save; card shows `隧道`; no hosts pin is reported.
6. Check IPv4 only; save; card shows `直连 v4` after a probe, no tunnel fallback.
7. Toggle 隧道 off on a row currently showing `隧道`; save; the card must not keep
   a tunnel state (`state` becomes direct on the next round; if the save keeps
   `tunnel` in the payload, reject it in the UI).

- [ ] **Step 2: Run the page build to establish the baseline**

```powershell
node ui/build.mjs
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
```

Expected: PASS before edits; note the generated file is not edited by hand.

- [ ] **Step 3: Implement the checkbox row**

Replace the `sm-choice` select in `appendSmartRow` with:

```javascript
const exits=document.createElement("span");exits.className="sm-exits";
const exitInputs={};
for(const [family,label] of [["v4","IPv4"],["v6","IPv6"]]){
  const lab=document.createElement("label");lab.className="sm-exit";
  const cb=document.createElement("input");cb.type="checkbox";cb.className="sm-exit-cb";
  cb.dataset.family=family;cb.checked=!!(d.exits&&d.exits.families.includes(family));
  exitInputs[family]=cb;lab.append(cb,document.createTextNode(label));exits.append(lab);
}
const tunnelLab=document.createElement("label");tunnelLab.className="sm-exit";
const tunnelCb=document.createElement("input");tunnelCb.type="checkbox";
tunnelCb.className="sm-exit-cb";tunnelCb.dataset.family="tunnel";
tunnelCb.checked=!!(d.exits&&d.exits.tunnel);
exitInputs.tunnel=tunnelCb;
tunnelLab.append(tunnelCb,document.createTextNode("隧道"));exits.append(tunnelLab);
exits.setAttribute("aria-label","允许的出口：IPv4、IPv6、隧道");
```

Add CSS next to `.smrow` styles:

```css
.sm-exits{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.sm-exit{display:inline-flex;gap:4px;align-items:center;font-size:12px;white-space:nowrap}
```

Update `smartNewDomain`:

```javascript
return {domain:"",aliases:[],method:"tls",request:"",auto_http:false,interval_s:600,
  thresholds:{slow_ms:800,stall_pct:20,min_samples:3},
  exits:{families:["v4","v6"],tunnel:false},
  state:"free",manual:false,generation:0,state_since_ms:0,next_check_ms:0,
  pin:null,last:{v4:"absent",v6:"absent"}};
```

Add a helper for legacy draft migration in the UI:

```javascript
function smartExits(d){
  if(d.exits&&Array.isArray(d.exits.families))
    return {families:d.exits.families.filter(f=>f==="v4"||f==="v6"),
            tunnel:d.exits.tunnel===true};
  // Keep the frontend consistent with the backend migration if an old engine
  // answers without exits: manual:false means both + tunnel.
  if(d.manual!==true)return {families:["v4","v6"],tunnel:true};
  if(d.state==="tunnel")return {families:[],tunnel:true};
  if(d.state==="force_v4")return {families:["v4"],tunnel:false};
  if(d.state==="force_v6")return {families:["v6"],tunnel:false};
  return {families:["v4","v6"],tunnel:false};
}
```

Use `smartExits(d)` in `smartDraftFrom` and card rendering.

In `collectSmartDraft`, replace `choice` handling:

```javascript
const checked=[...row.querySelectorAll(".sm-exit-cb:checked")]
  .map(cb=>cb.dataset.family);
const families=checked.filter(f=>f==="v4"||f==="v6");
const tunnel=checked.includes("tunnel");
if(!families.length&&!tunnel){
  localProblems.push(domain+"：至少选择 IPv4、IPv6 或隧道");
  continue;
}
const exits={families,tunnel};
```

Build `item.exits=exits`, always `manual:false`, and derive/save state:

```javascript
const liveEntry=liveBy.get(norm(domain));
let state=(liveEntry&&typeof liveEntry.state==="string")
  ? liveEntry.state : (extra.state||"free");
let pin=(extra.pin==null?null:extra.pin);
let generation=Math.max(0,Math.trunc(smartPick(
  liveEntry&&liveEntry.generation, smartPick(extra.generation,0))));

// A tunnel-only row is tunnel; a row that no longer allows tunnel must not
// keep a tunnel state. A family that is no longer allowed cannot stay forced.
if(!families.length&&tunnel){ state="tunnel"; pin=null; }
else if(!tunnel&&state==="tunnel"){ state="free"; pin=null; }
else if(state==="force_v4"&&!families.includes("v4")){ state="free"; pin=null; }
else if(state==="force_v6"&&!families.includes("v6")){ state="free"; pin=null; }
```

If the exits changed from the draft's `extra.exits`, also clear `pin` and set
`generation=0`; otherwise preserve the live pin/last. Add `exits` to `item`
before `domains.push(item)`.

Update `SMART_STATE` labels:

```javascript
const SMART_STATE={free:["直连","k-direct"],force_v4:["直连 v4","k-go"],
  force_v6:["直连 v6","k-go"],tunnel:["隧道","k-proxy"]};
```

Update the card's row label to show configured exits, for example:

```javascript
const ex=smartExits(d);
const exitText=[...(ex.families.map(f=>f==="v4"?"IPv4":"IPv6")),
  ...(ex.tunnel?["隧道"]:[])].join(" + ")||"未选择";
```

Render `exitText` beside the domain/status; do not show a `手动` pill.

- [ ] **Step 4: Build and verify the page**

```powershell
node ui/build.mjs
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
```

Expected: build succeeds; page check passes.

Then open the actual panel in the browser and execute the checklist from Step 1.
Take a screenshot/record the live `GET /api/smart` result showing
`exits` and no `manual` lock.

- [ ] **Step 5: Commit**

```python
d = await commit.draft()
await d.take("ui/public/policy.html")
await d.commit("feat(ui): choose IPv4, IPv6 and tunnel as independent exits", [
    "- no auto option or manual lock",
    "- save rejects an empty exit set",
])
```

---

### Task 7: Update README, Skill, and STATUS

**Files:**
- Modify: `README.md`
- Modify: `skill/SKILL.md`
- Modify: `docs/STATUS.md`
- Sync: `~/.agents/skills/smartvpn/SKILL.md`

**Interfaces:**
- Skill version bumps from `0.6.4` to `0.6.5`.
- README’s smart-routing state table becomes an exit-set table.
- Skill’s `State × manual` matrix is replaced by an `exits` matrix.
- The docs explicitly state: no tunnel selection means never VPN; tunnel-only
  means always stage 3; legacy migration keys on `manual`.

- [ ] **Step 1: Find every stale smart-routing statement**

Run:

```powershell
rg -n "自动|manual|force_v4|force_v6|State × manual|状态 ×|four-state|four state|probe_scope" README.md skill/SKILL.md docs/STATUS.md docs/policy-api.md
```

Expected: a list of sections to update. Do not leave "自动" as a user-facing
smart option.

- [ ] **Step 2: Rewrite the README smart table**

Replace the current state table with:

```markdown
| 选择 | 行为 |
| --- | --- |
| IPv4 | 只探测 IPv4；可用就直连 |
| IPv4 + IPv6 | 探测双栈；任一可用就直连 |
| IPv4 + 隧道 | 探测 IPv4；可用直连，不可用才进阶段三 |
| IPv4 + IPv6 + 隧道 | 双栈都不可用才进阶段三 |
| 只选隧道 | 不探测，永远走阶段三 |
| 未选隧道 | 任何情况下都不走 VPN；失败也只直连，不写新的 hosts pin |
```

Add migration text:

```markdown
旧配置没有 `exits` 字段时按 `manual` 迁移：`manual:false` 一律变成
IPv4 + IPv6 + 隧道；`manual:true` 再按旧状态映射。`manual` 不再出现在新界面，
也不会锁住状态。
```

- [ ] **Step 3: Rewrite the Skill contract**

In `skill/SKILL.md`:

- Bump `metadata.version` to `"0.6.5"`.
- Replace the “State × manual” table with:
  ```text
  exits.families = selected direct families (v4/v6)
  exits.tunnel   = allow stage 3 when no selected family is usable
  state          = derived runtime display only; never user authority
  manual         = legacy field; new rows always false
  ```
- Replace `probe_scope`/`manual` descriptions with:
  - only `exits.families` are probed;
  - `families:[] + tunnel:true` is tunnel-only and not probed;
  - no tunnel selection can never enter stage 3;
  - a direct failure with no tunnel keeps the row direct and writes no new pin.
- Update examples to include:
  ```json
  {"domain":"github.com","exits":{"families":["v4","v6"],"tunnel":false}}
  ```
  and
  ```json
  {"domain":"google.com","exits":{"families":[],"tunnel":true}}
  ```
- Update the safe-change workflow: edit `exits`, not `manual`/`state`.
- Update the “VPN vs smart routing” section so blocked sites use a stage-3 rule,
  not a smart `tunnel` checkbox; slow-but-reachable sites use a smart row with
  no tunnel.
- Remove statements that `manual:true` stops probing or locks state.

- [ ] **Step 4: Update STATUS and sync the installed Skill**

Add to `docs/STATUS.md` a short section:

```markdown
## 三十、智能路由出口集合（2026-11-26，未发布）

- 每条智能路由从“自动/强制族/隧道”单选改为 IPv4/IPv6/隧道多选。
- 持久化 `exits:{families,tunnel}`；`state` 只作运行时显示，`manual` 只用于迁移。
- 只探测勾选族；全部不可用且勾选隧道才进阶段三；未勾隧道永远直连。
- 只勾隧道不探测。
```

Sync and verify:

```powershell
cp skill/SKILL.md "$HOME/.agents/skills/smartvpn/SKILL.md"
cmp skill/SKILL.md "$HOME/.agents/skills/smartvpn/SKILL.md"
```

- [ ] **Step 5: Commit**

```python
d = await commit.draft()
await d.take("README.md")
await d.take("skill/SKILL.md")
await d.take("docs/STATUS.md")
await d.commit("docs: document smart-routing exit sets", [
    "- replace auto/manual with IPv4/IPv6/tunnel choices",
    "- state is derived; no tunnel means never VPN",
])
```

---

### Task 8: Full verification and live smoke

**Files:**
- No source changes expected; fix only regressions found.

- [ ] **Step 1: Run the workspace tests**

```powershell
cargo test --workspace
```

Expected: all tests pass. Do not proceed while any test fails.

- [ ] **Step 2: Build the release binary and panel**

```powershell
cargo build --release -p sv-cli
node ui/build.mjs
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
```

Expected: build and page check pass.

- [ ] **Step 3: Restart through install and verify the live surface**

Stop the running engine only through `POST /api/quit`, then run the existing
install/restart path for this checkout. Verify:

```powershell
tasklist /FI "IMAGENAME eq smartvpn.exe" /FO TABLE
$e = Get-Content "$env:ProgramData\SmartVPN\engine.json" | ConvertFrom-Json
$H = @{ Authorization = "Bearer $($e.token)" }
Invoke-RestMethod "http://127.0.0.1:$($e.port)/api/state" -Headers $H
```

Expected: exactly one `smartvpn.exe`, Session 1, `tun:true`, and the new
version. Open the panel and run Task 6’s seven acceptance checks once against
the live engine.

- [ ] **Step 4: Inspect the persisted shape**

After saving one row with `IPv4 + 隧道`, read the profile:

```powershell
Get-Content "$env:ProgramData\SmartVPN\smart.json" -Raw
```

Expected: the row contains `"exits":{"families":["v4"],"tunnel":true}` and
`"manual":false`; no user-facing `manual` lock is present.

- [ ] **Step 5: Report, do not release**

Report the test/build/live results. Do not merge, tag, push, or create a
Release; those remain the user’s decision. If any check fails, fix it and rerun
that check only.
