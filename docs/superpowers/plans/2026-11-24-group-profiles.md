# Group Profiles Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make each policy group own its smart-routing profile, separate viewing from activation, and activate only through a confirmed endpoint that swaps policy and smart routing together.

**Architecture:** `smart.json` v2 holds `profiles[]` keyed by policy group name. The active policy group selects one profile; only that profile is probed and published. The panel keeps a viewed group and a server-owned active group apart. Activation is one control endpoint guarded by a process-wide routing-swap mutex.

**Tech Stack:** Rust workspace (`sv-smart`, `sv-rules`, `sv-net`, `sv-control`, `sv-cli`), serde, axum, static HTML panel, Windows hosts file.

**Spec:** `docs/superpowers/specs/2026-11-24-group-profiles-design.md` (including its “Feasibility review corrections”, which are binding).

## Global constraints

- Group name is the identity. Duplicate or empty group names are rejected at policy parse and save; renaming is not supported.
- Smart profile payload: `{group, group_id, resolvers, domains}`, validated per profile. Empty `group_id` is allowed only when `domains` is empty.
- Inactive profiles are never probed, never write hosts, never provide decisions.
- Baseline curves are global per domain. Only curves for the active profile's domains are installed in memory (at most 64); the file keeps curves for every profile and merges on write. No global curve cap.
- Copying a group copies all three policy stages **including `default:`** and copies smart config (`group_id`, `resolvers`, domains, probe fields), but resets `state` to `free` and clears `manual`, `pin`, `last`, `generation`, `state_since_ms`, `next_check_ms`. Baselines are not copied.
- Subscription and node groups remain global.
- Deleting the active group is refused. Deleting another group removes its smart profile.
- `PUT /api/policy` must preserve the server's current `active:` line; only `POST /api/activate` changes it.
- Every task: TDD, focused tests only; full workspace suite and release build once in Task 9.
- Commits use the `eval` `commit` namespace; never stage unrelated files.

---

### Task 1: Smart file model with profiles and migration

**Files:**
- Modify: `crates/sv-smart/src/model.rs` (`Smart`, add `SmartFile`, `Profile`)
- Modify: `crates/sv-smart/src/validate.rs` (empty profile rule, per-profile validation, migration)
- Modify: `crates/sv-smart/src/lib.rs` (re-exports)
- Test: `crates/sv-smart/tests/model.rs`

**Interfaces:**
- Produces: `SmartFile { version: u32, profiles: Vec<Profile> }`, `Profile { group: String, group_id: String, resolvers: Vec<String>, domains: Vec<Domain> }`; `SmartFile::from_json(&str) -> Result<SmartFile, LoadError>`; `SmartFile::for_group(&self, group: &str) -> Option<&Profile>`; `SmartFile::upsert(&mut self, Profile)`; `SmartFile::remove(&mut self, group: &str)`; `SmartFile::migrate_v1(text: &str, active_group: &str) -> Result<SmartFile, LoadError>`.

- [ ] **Step 1: Write failing tests**

Append to `crates/sv-smart/tests/model.rs`:

```rust
#[test]
fn v2_file_selects_profiles_by_group() {
    let text = r#"{"version":2,"profiles":[
        {"group":"默认","group_id":"A","resolvers":[],"domains":[]},
        {"group":"工作","group_id":"B","resolvers":["1.1.1.1"],
         "domains":[{"domain":"example.com"}]}
    ]}"#;
    let file = sv_smart::SmartFile::from_json(text).unwrap();
    assert_eq!(file.for_group("默认").unwrap().group_id, "A");
    assert_eq!(file.for_group("工作").unwrap().domains[0].domain, "example.com");
    assert!(file.for_group("missing").is_none());
}

#[test]
fn v1_migrates_to_the_named_active_group() {
    let text = r#"{"version":1,"group_id":"A","resolvers":["8.8.8.8"],
        "domains":[{"domain":"example.com"}]}"#;
    let file = sv_smart::SmartFile::migrate_v1(text, "默认").unwrap();
    assert_eq!(file.version, 2);
    let p = file.for_group("默认").unwrap();
    assert_eq!(p.group_id, "A");
    assert_eq!(p.domains.len(), 1);
}

#[test]
fn an_empty_profile_may_have_no_node_group() {
    let text = r#"{"version":2,"profiles":[
        {"group":"空组","group_id":"","resolvers":[],"domains":[]}
    ]}"#;
    let file = sv_smart::SmartFile::from_json(text).unwrap();
    assert!(file.profile_smart("空组").is_ok());

    let bad = r#"{"version":2,"profiles":[
        {"group":"坏组","group_id":"","resolvers":[],
         "domains":[{"domain":"example.com"}]}
    ]}"#;
    let file = sv_smart::SmartFile::from_json(bad).unwrap();
    assert!(file.profile_smart("坏组").is_err());
}

#[test]
fn an_invalid_inactive_profile_does_not_break_the_file() {
    let text = r#"{"version":2,"profiles":[
        {"group":"好组","group_id":"A","resolvers":[],"domains":[]},
        {"group":"坏组","group_id":"","resolvers":[],
         "domains":[{"domain":"example.com"}]}
    ]}"#;
    let file = sv_smart::SmartFile::from_json(text).unwrap();
    assert!(file.profile_smart("好组").is_ok());
    assert!(file.profile_smart("坏组").is_err());
}
```

- [ ] **Step 2: Run tests and see them fail**

```bash
cargo test -p sv-smart --test model v2_file_selects_profiles_by_group
cargo test -p sv-smart --test model v1_migrates_to_the_named_active_group
cargo test -p sv-smart --test model an_empty_profile_may_have_no_node_group
```
Expected: compile errors for missing `SmartFile`/`Profile`.

- [ ] **Step 3: Implement the types and migration**

In `crates/sv-smart/src/model.rs`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub group: String,
    #[serde(default)]
    pub group_id: String,
    #[serde(default)]
    pub resolvers: Vec<String>,
    #[serde(default)]
    pub domains: Vec<Domain>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartFile {
    pub version: u32,
    #[serde(default)]
    pub profiles: Vec<Profile>,
}

pub const FILE_VERSION: u32 = 2;

impl SmartFile {
    pub fn for_group(&self, group: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.group == group)
    }

    pub fn upsert(&mut self, profile: Profile) {
        match self.profiles.iter_mut().find(|p| p.group == profile.group) {
            Some(slot) => *slot = profile,
            None => self.profiles.push(profile),
        }
    }

    pub fn remove(&mut self, group: &str) {
        self.profiles.retain(|p| p.group != group);
    }
}
```

In `validate.rs`, add `SmartFile::from_json`, normalize group names, reject duplicate groups, validate each profile with `Smart { version: VERSION, group_id, resolvers, domains }`, and allow an empty `group_id` only when `domains.is_empty()`:

```rust
impl SmartFile {
    /// Parses structure and group identity only. Individual profiles stay
    /// opaque: an invalid inactive profile must not quarantine the file or
    /// disable the active group. The selected profile is validated by
    /// `profile_smart`.
    pub fn from_json(text: &str) -> Result<Self, LoadError> {
        let mut file: SmartFile = serde_json::from_str(text)?;
        if file.version != FILE_VERSION {
            return Err(LoadError::Version { found: file.version, expected: FILE_VERSION });
        }
        let mut seen = std::collections::HashSet::new();
        for profile in &mut file.profiles {
            profile.group = profile.group.trim().to_string();
            if profile.group.is_empty() || !seen.insert(profile.group.clone()) {
                return Err(LoadError::Group(profile.group.clone()));
            }
            profile.group_id = profile.group_id.trim().to_string();
            profile.resolvers = profile.resolvers.iter().map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty()).collect();
        }
        Ok(file)
    }

    /// Validates and returns one profile as the runtime `Smart` model.
    /// Requires `Smart::validate` to allow an empty `group_id` when
    /// `domains` is empty (see the validation change below).
    pub fn profile_smart(&self, group: &str) -> Result<Smart, LoadError> {
        let profile = self
            .for_group(group)
            .ok_or_else(|| LoadError::Group(group.to_string()))?;
        if profile.group_id.is_empty() && !profile.domains.is_empty() {
            return Err(LoadError::EmptyGroupId);
        }
        let mut smart = Smart {
            version: VERSION,
            group_id: profile.group_id.clone(),
            resolvers: profile.resolvers.clone(),
            domains: profile.domains.clone(),
        };
        smart.normalize();
        smart.validate()?;
        Ok(smart)
    }

    pub fn migrate_v1(text: &str, active_group: &str) -> Result<Self, LoadError> {
        let legacy = Smart::from_json(text)?;
        Ok(SmartFile {
            version: FILE_VERSION,
            profiles: vec![Profile {
                group: active_group.to_string(),
                group_id: legacy.group_id,
                resolvers: legacy.resolvers,
                domains: legacy.domains,
            }],
        })
    }
}
```

Call `normalize()` on each `smart` before `validate()` so case/trailing-dot rules match today.

Add `LoadError::Group(String)` with message `invalid group name: {0}` and use it for empty/duplicate group names.

Also change **both** `Smart::validate` and `Smart::prepare_for_write` in `crates/sv-smart/src/validate.rs`: an empty `group_id` is an error **only when `domains` is non-empty**. The empty-group profile relies on this; resolver and domain validation still run. Update the existing tests that expected an empty `group_id` to fail unconditionally so they cover both sides:

```rust
#[test]
fn an_empty_group_id_is_only_invalid_with_domains() {
    let empty = Smart { version: VERSION, group_id: String::new(), resolvers: Vec::new(), domains: Vec::new() };
    assert!(empty.validate().is_ok());

    let mut with_domain = empty;
    with_domain.domains.push(Domain::new("example.com"));
    assert!(with_domain.validate().is_err());
}
```

- [ ] **Step 4: Run tests to green**

```bash
cargo test -p sv-smart --test model
```
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/sv-smart/src/model.rs crates/sv-smart/src/validate.rs crates/sv-smart/src/lib.rs crates/sv-smart/tests/model.rs
git commit -m "feat(smart): add v2 profile file and v1 migration"
```

---

### Task 2: Reject duplicate group names and add the config write lock

**Files:**
- Modify: `crates/sv-rules/src/policy.rs` (parse/save validation)
- Create: `crates/sv-model/src/config_lock.rs`
- Modify: `crates/sv-model/src/lib.rs`
- Test: `crates/sv-rules/src/policy.rs` tests, `crates/sv-model/src/config_lock.rs` tests

**Interfaces:**
- Produces: `sv_model::config_lock::with_config_lock<T>(f: impl FnOnce() -> T) -> T`; policy parse/save errors on duplicate or empty group names.

- [ ] **Step 1: Failing tests**

In `policy.rs` tests:

```rust
#[test]
fn duplicate_group_names_are_rejected() {
    let text = "active: A\ngroup: A\n[gate]\nmode: whitelist\n[gate]\nmode: whitelist\n[decide]\ndefault: direct\ngroup: A\n[gate]\nmode: whitelist\n[gate]\nmode: whitelist\n[decide]\ndefault: direct\n";
    assert!(Policy::parse(text).is_err());
}
```

In `config_lock.rs`:

```rust
#[test]
fn the_lock_serializes_nested_writers() {
    let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let a = order.clone();
    std::thread::spawn(move || with_config_lock(|| a.lock().unwrap().push(1)));
    std::thread::spawn(move || with_config_lock(|| a.lock().unwrap().push(2)));
    assert_eq!(order.lock().unwrap().len(), 2);
}
```

- [ ] **Step 2: Run and see failure**

```bash
cargo test -p sv-rules duplicate_group_names_are_rejected
cargo test -p sv-model the_lock_serializes_nested_writers
```

- [ ] **Step 3: Implement**

`config_lock.rs`:

```rust
use std::sync::{Mutex, OnceLock};

static LOCK: OnceLock<Mutex<()>> = OnceLock::new();

pub fn with_config_lock<T>(f: impl FnOnce() -> T) -> T {
    let guard = LOCK.get_or_init(|| Mutex::new(())).lock()
        .unwrap_or_else(|e| e.into_inner());
    let result = f();
    drop(guard);
    result
}
```

In `Policy::parse`, after collecting groups, reject empty/duplicate names with the existing error type (or add `PolicyError::DuplicateGroup(String)` and `EmptyGroup`).

In `Policy::save`, validate before writing.

- [ ] **Step 4: Green**

```bash
cargo test -p sv-rules
cargo test -p sv-model
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-rules/src/policy.rs crates/sv-model/src/config_lock.rs crates/sv-model/src/lib.rs
git commit -m "feat(config): single write lock and unique group names"
```

---

### Task 3: v2 smart store, control plane, startup and persistence

**Files:**
- Modify: `crates/sv-net/src/smart.rs`
- Modify: `crates/sv-net/src/probe.rs`
- Modify: `crates/sv-cli/src/main.rs`
- Modify: `crates/sv-control/src/lib.rs`
- Modify: `crates/sv-smart/src/baseline.rs`
- Test: those crates' test modules

**Interfaces:**
- Consumes: `sv_smart::{SmartFile, ProfileSlot, FILE_VERSION}` from Task 1; `sv_model::config_lock::with_config_lock` from Task 2.
- Produces: `install_smart(profile: Arc<Smart>, profile_name: &str) -> u64`; `active_profile_name() -> Option<String>`; control helpers `read_smart_file() -> Result<SmartFile, String>` and `write_smart_file(&SmartFile)`.

- [ ] **Step 1: Write failing tests**

Add to `crates/sv-net/src/probe.rs` tests:

```rust
#[test]
fn probe_persistence_updates_only_the_active_profile() {
    let dir = temp_dir();
    let path = dir.join("smart.json");
    std::fs::write(&path, r#"{"version":2,"profiles":[
        {"group":"A","group_id":"A","resolvers":[],"domains":[{"domain":"a.example.com"}]},
        {"group":"B","group_id":"B","resolvers":[],"domains":[{"domain":"b.example.com"}]}
    ]}"#).unwrap();
    install_smart(Arc::new(profile_with(&["a.example.com"])), "A");
    persist_transition_at(&path, "a.example.com", &domain_with_pin("203.0.113.9"));
    let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(file.profile_smart("A").unwrap().domains[0].pin.is_some());
    assert!(file.profile_smart("B").unwrap().domains[0].pin.is_none());
}

#[test]
fn only_the_active_profiles_curves_are_in_memory() {
    install_smart(Arc::new(profile_with(&["a.example.com"])), "A");
    install_baselines(vec![
        curve("a.example.com", 300),
        curve("b.example.com", 400),
    ]);
    let views = sv_net::smart::baseline_views(0);
    assert!(views.contains_key("a.example.com"));
    assert!(!views.contains_key("b.example.com"));
}
```

Add to `crates/sv-control/src/lib.rs` tests (hold `SMART_ENV`):

```rust
#[tokio::test]
async fn smart_put_is_profile_scoped_and_preserves_the_other_profile() {
    let (status, _) = put_smart(&c, &base, "B", &json!({
        "group":"B","group_id":"B","resolvers":[],"domains":[]
    })).await;
    assert_eq!(status, 200);
    let a = get_smart(&c, &base, "A").await;
    assert_eq!(a["domains"][0]["domain"], "a.example.com");
    assert_eq!(get_smart_status(&c, &base, "missing").await, 400);
}
```

- [ ] **Step 2: Run and see RED**

```bash
cargo test -p sv-net --lib probe::tests::probe_persistence_updates_only_the_active_profile
cargo test -p sv-net --lib probe::tests::only_the_active_profiles_curves_are_in_memory
cargo test -p sv-control smart_put_is_profile_scoped_and_preserves_the_other_profile
```

- [ ] **Step 3: Implement the store and control plane**

- `install_smart(smart, name)` stores `name` in `OnceLock<RwLock<Option<String>>>`; return generation. Update every caller now.
- `load_smart_file_state(path, active_group)`:
  - v2: `SmartFile::from_json`; `profile_smart(active)` or empty `Smart` if missing.
  - v1: `SmartFile::migrate_v1(text, active_group)`, write v2 atomically, return migrated profile.
  - root JSON failure keeps today's `.bad` quarantine.
- Add `persist_transition_at(path: &Path, domain: &str, updated: &Domain) -> bool`: under `with_config_lock`, find the profile named by the current routing identity, deserialize that slot, replace the row whose `domain == domain`, `upsert` it back; never rewrite other slots. `persist_transition` delegates to it.
- Control plane:
  - `read_smart_file` uses `SmartFile`, not `Smart::from_json`.
  - no-query GET returns the active profile in the existing wrapper shape; `?group=X` returns X and `live:false` when X is inactive.
  - no-query PUT upserts the active profile; `?group=X` upserts X; unknown X is 400; all writes under `with_config_lock`.
- Baseline: `install_baselines` filters against the current snapshot domains (≤64 in memory); remove the global 64 prune from `BaselineFile::sanitize`; saving merges disk curves and replaces only domains present in memory.
- Startup (`sv-cli::serve`): resolve/seed policy before smart migration; migrate v1 to the seeded/active group; install active profile; install only its curves.
- Update every existing test/helper signature (`install_smart`, baselines, control smart tests).

- [ ] **Step 4: GREEN**

```bash
cargo test -p sv-net --lib smart::tests
cargo test -p sv-net --lib probe::tests
cargo test -p sv-control
cargo test -p sv-cli
cargo check --workspace --all-targets
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/smart.rs crates/sv-net/src/probe.rs crates/sv-cli/src/main.rs crates/sv-control/src/lib.rs crates/sv-smart/src/baseline.rs
git commit -m "feat(smart): v2 profile store, scoped control API and on-demand baselines"
```

---

### Task 4: One routing snapshot and profile-bound probes

**Files:**
- Create: `crates/sv-net/src/routing.rs`
- Modify: `crates/sv-net/src/lib.rs`, `crates/sv-net/src/relay.rs`, `crates/sv-net/src/probe.rs`, `crates/sv-net/src/smart.rs`
- Modify: `crates/sv-cli/src/main.rs`, `crates/sv-control/src/lib.rs` (remove `install_smart`/`active_profile_name` call sites, active-profile digest in `watch_smart`)
- Test: `crates/sv-net/src/routing.rs`, `crates/sv-net/src/probe.rs`, `crates/sv-cli/src/main.rs`, `crates/sv-control/src/lib.rs`

**Interfaces:**
- Produces: `RoutingSnapshot { epoch: u64, profile: String, smart: Arc<Smart>, pipeline: Arc<Pipeline> }`; `routing_snapshot() -> Arc<RoutingSnapshot>`; `install_routing(RoutingSnapshot) -> u64`; `ProbeSpec.profile: String`, `ProbeSpec.epoch: u64`.

- [ ] **Step 1: Failing test**

```rust
#[test]
fn a_round_from_the_old_snapshot_cannot_move_the_new_profile() {
    install_routing(snapshot("A", "A", 1, vec!["example.com"]));
    let old = spec_for("example.com");
    install_routing(snapshot("B", "B", 2, vec!["example.com"]));
    assert!(update_live(&old, Sample::Fast, Sample::Fast, ok_probes(), 10, 0, true).is_none());
}
```

- [ ] **Step 2: RED**

```bash
cargo test -p sv-net --lib routing::tests::a_round_from_the_old_snapshot_cannot_move_the_new_profile
```

- [ ] **Step 3: Implement**

- `routing.rs`: `OnceLock<RwLock<Arc<RoutingSnapshot>>>`; `install_routing` replaces epoch/profile/smart/pipeline in one write.
- Relay: read the snapshot once per flow; pass its `pipeline` to rule evaluation and its `smart` to `decide`.
- Probe scheduler: capture the snapshot once at round start; fill `ProbeSpec.profile/epoch` from it.
- `update_live`: require `spec.profile == current.profile && spec.epoch == current.epoch` in addition to generation; otherwise return `None`.
- Hysteresis carry only within the same profile.
- Delete `install_smart`/`active_profile_name`; update all callers (sv-net, sv-cli, sv-control) to read `routing_snapshot().profile`. No second profile identity remains.
- `watch_smart`: compute a digest of the active profile (group + serialized body). If it is unchanged, update the stored file and return without installing, bumping the generation/epoch, or syncing hosts.

- [ ] **Step 4: GREEN**

```bash
cargo test -p sv-net --lib routing::tests
cargo test -p sv-net --lib probe::tests
cargo test -p sv-cli
cargo test -p sv-control
cargo check --workspace --all-targets
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/routing.rs crates/sv-net/src/lib.rs crates/sv-net/src/relay.rs crates/sv-net/src/probe.rs crates/sv-net/src/smart.rs
git commit -m "feat(routing): one snapshot for policy and smart decisions"
```

---

### Task 5: Activation service, reload path and policy active preservation

**Files:**
- Modify: `crates/sv-net/src/routing.rs` (activation builder)
- Modify: `crates/sv-cli/src/main.rs` (`reload_json`, startup)
- Modify: `crates/sv-control/src/lib.rs` (`/api/activate`, retire `/api/policy/activate`, `/api/reload`, `PUT /api/policy`)
- Modify: `crates/sv-rules/src/policy.rs` (`with_active`)
- Test: `crates/sv-control/src/lib.rs`, `crates/sv-net/src/routing.rs`, `crates/sv-rules/src/policy.rs`

**Interfaces:**
- Produces: `sv_net::routing::activate(pipeline: Pipeline, profile_file: &SmartFile, group: &str, smart_path: &Path, baseline_path: &Path) -> Result<u64, String>`; `Policy::with_active(&self, group: &str) -> Result<Policy, Error>`.

- [ ] **Step 1: Failing tests**

```rust
#[test]
fn activating_b_loads_b_curves_after_the_snapshot_swap() {
    install_curve("a.example.com", 300);
    let before = sv_net::smart::baseline_views(0).len();
    activate_group("B");
    let b_views = sv_net::smart::baseline_views(0);
    assert!(b_views.contains_key("b.example.com"));
    assert_eq!(b_views.len(), 1, "only B's curves are in memory");
    activate_group("A");
    let a_views = sv_net::smart::baseline_views(0);
    assert!(a_views.contains_key("a.example.com"));
    assert_eq!(a_views.len(), before.max(1), "A's curve survived the round trip");
}

#[test]
fn reload_cannot_change_active_without_activation() {
    let (status, _) = post_reload(&c, &base, &json!({"text": POLICY_WITH_ACTIVE_B})).await;
    assert_eq!(status, 400);
    assert!(get_policy(&c, &base).await.contains("active: A"));
}
```

- [ ] **Step 2: RED**

```bash
cargo test -p sv-net --lib routing::tests::activating_b_loads_b_curves_after_the_snapshot_swap
cargo test -p sv-control reload_cannot_change_active_without_activation
```

- [ ] **Step 3: Implement**

- `activate`: **the caller holds `with_config_lock`** (the lock is not reentrant); merge-save `baselines_snapshot()`; build new snapshot (epoch+1, profile=group, smart from `profile_file.profile_smart(group)`, pipeline); `install_routing`; load only target domains' curves into memory; `install_baselines`; `hosts_sync::sync_now()`.
- `POST /api/activate {group}`: in one `with_config_lock` region validate group and profile, write the new `active:`, call `install_routing`/load curves/`install_baselines`/`hosts_sync::sync_now()`. `activate` itself must not take the lock. Restore the previous `active:` text on any pre-swap failure; after the swap, log baseline/hosts errors and do not roll back.
- `reload_json`: if parsed active != current, return 400 (or call activate only from `/api/activate`); otherwise install the same snapshot with updated stages.
- `PUT /api/policy`: parse, set active to the server's current value, reject any attempted change.
- Retire `POST /api/policy/activate` with 410.

- [ ] **Step 4: GREEN**

```bash
cargo test -p sv-net --lib routing::tests
cargo test -p sv-rules
cargo test -p sv-control
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-net/src/routing.rs crates/sv-cli/src/main.rs crates/sv-control/src/lib.rs crates/sv-rules/src/policy.rs
git commit -m "feat(api): confirmed activation with profile swap and reload guard"
```

---

### Task 6: Group create/delete API

**Files:**
- Modify: `crates/sv-rules/src/policy.rs` (`create_group`, `remove_group`)
- Modify: `crates/sv-control/src/lib.rs` (`POST/DELETE /api/groups`)
- Modify: `crates/sv-cli/src/main.rs` hooks
- Test: `crates/sv-rules/src/policy.rs`, `crates/sv-control/src/lib.rs`

**Interfaces:**
- Produces: `Policy::create_group(name, copy_from: Option<&str>) -> Result<Policy, Error>` copying all three stages including `default`; `Policy::remove_group(name) -> Result<Policy, Error>` refusing the active group.

- [ ] **Step 1: Failing tests**

```rust
#[test]
fn copy_keeps_default_and_empty_resets_all_stages() {
    let policy = Policy::parse(POLICY).unwrap();
    let copied = policy.create_group("B", Some("A")).unwrap();
    let a = policy.groups.iter().find(|g| g.name == "A").unwrap();
    let b = copied.groups.iter().find(|g| g.name == "B").unwrap();
    assert_eq!(b.pipeline.decide.default, a.pipeline.decide.default);
    let empty = policy.create_group("C", None).unwrap();
    let c = empty.groups.iter().find(|g| g.name == "C").unwrap();
    assert!(c.pipeline.first.entries.is_empty());
    assert_eq!(c.pipeline.decide.default, Decision::Direct);
}

#[tokio::test]
async fn a_duplicate_create_writes_nothing() {
    let before_policy = std::fs::read(&policy_path).unwrap();
    let before_smart = std::fs::read(&smart_path).unwrap();
    let (status, _) = post_group(&c, &base, &json!({"name":"A"})).await;
    assert_eq!(status, 400);
    assert_eq!(std::fs::read(&policy_path).unwrap(), before_policy);
    assert_eq!(std::fs::read(&smart_path).unwrap(), before_smart);
}
```

- [ ] **Step 2: RED**

```bash
cargo test -p sv-rules copy_keeps_default_and_empty_resets_all_stages
cargo test -p sv-control a_duplicate_create_writes_nothing
```

- [ ] **Step 3: Implement**

- Build both complete documents in memory first: new policy and new smart profile (empty or copied config with runtime fields reset).
- Reject empty/duplicate names against BOTH `policy.cfg` and `smart.json` before writing; then `candidate.profile_smart(name)?` must validate the new profile. Any failure = 400 and no writes.
- Under `with_config_lock`: write smart first, then policy; on policy failure restore the previous smart file bytes.
- DELETE removes the policy group and its smart profile; active group returns 400.
- Panel copy creates no state/pin/last; use `Domain::new` and copy method/request/interval/thresholds/aliases.

- [ ] **Step 4: GREEN**

```bash
cargo test -p sv-rules
cargo test -p sv-control
```

- [ ] **Step 5: Commit**

```bash
git add crates/sv-rules/src/policy.rs crates/sv-control/src/lib.rs crates/sv-cli/src/main.rs
git commit -m "feat(api): create/copy/delete groups with smart profiles"
```

---

### Task 7: Panel VIEW/ACTIVE split and scoped smart card

**Files:**
- Modify: `ui/public/policy.html`
- Verify: `crates/sv-control/ui-dist/policy.html`

- [ ] **Step 1: Split state**

Add `let VIEW=null;`; `setView(name)` re-renders only. Rail click calls `setView`, never `commit`. `renderPolicy()` writes `active: ACTIVE`. After load, `VIEW=ACTIVE`. Heading shows `查看中：VIEW / 当前激活：ACTIVE`.

- [ ] **Step 2: Scope smart polling/card**

`pollSmart` and `openSmartDialog` use `/api/smart?group=${encodeURIComponent(VIEW)}`. When `VIEW !== ACTIVE`, render stored config only (`live:false`): no live state/pins/hosts overlay. `setView` triggers `pollSmart`.

- [ ] **Step 3: Verify**

```bash
node scripts/check-page.mjs ui/public/policy.html
cd ui && node build.mjs && cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html
```

- [ ] **Step 4: Commit**

```bash
git add ui/public/policy.html crates/sv-control/ui-dist/policy.html
git commit -m "feat(ui): view groups without activating them"
```

---

### Task 8: Panel activation modal, group dialog and delete

**Files:**
- Modify: `ui/public/policy.html`
- Verify: `crates/sv-control/ui-dist/policy.html`

- [ ] **Step 1: Activation modal**

Viewed non-active group header shows `激活`; clicking opens a confirmation with group name and `将同时切换策略与智能路由；现有连接可能中断。`. Confirm calls `POST /api/activate {group}`, then reloads policy/smart and keeps `VIEW`. Cancel does nothing.

- [ ] **Step 2: New-group dialog**

Replace `prompt`: name + radio `建空组` / `复制当前查看组`. Submit awaits `chain`, calls `POST /api/groups {name, copy_from}`, reloads policy, sets `VIEW` to the new group; does not change `ACTIVE`.

- [ ] **Step 3: Delete**

Await `chain`; active group delete shows an error and stops; other deletes call `DELETE /api/groups?name=`, reload, clear `VIEW` if needed.

- [ ] **Step 4: Verify and commit**

```bash
node scripts/check-page.mjs ui/public/policy.html
cd ui && node build.mjs && cd ..
node scripts/check-page.mjs crates/sv-control/ui-dist/policy.html
cmp ui/public/policy.html crates/sv-control/ui-dist/policy.html
git add ui/public/policy.html crates/sv-control/ui-dist/policy.html
git commit -m "feat(ui): confirmed activation and empty/copy group creation"
```

---

### Task 9: README and Skill

**Files:** `README.md`, `skill/SKILL.md`

- [ ] **Step 1: Skill**

Document: group-scoped smart profiles; only active group probes/writes hosts; viewing changes nothing; `POST /api/activate` is the only activation path; `GET/PUT /api/smart?group=`; copy semantics (policy incl `default`, smart config only, state reset); baselines global per domain; delete active refused. Replace all `POST /api/policy/activate` references and the old smart root shape.

- [ ] **Step 2: README**

Update smart-routing table, data files (`smart.json v2` profiles), panel behavior, copy semantics, baseline sharing.

- [ ] **Step 3: Verify**

```bash
rg -n "api/policy/activate" README.md skill/SKILL.md   # expect nothing
rg -n "查看中|激活|profiles|baseline|aliases" README.md skill/SKILL.md
```

- [ ] **Step 4: Commit**

```bash
git add README.md skill/SKILL.md
git commit -m "docs: group-scoped smart routing and confirmed activation"
```

---

### Task 10: Integration and live acceptance

- [ ] **Step 1:** `cargo test --workspace` — all targets pass.
- [ ] **Step 2:** quit engine, `cargo build --release -p sv-cli`, start, `/api/state` `tun=true`.
- [ ] **Step 3:** with v1 smart.json, start once: file becomes v2 with one profile named after the active policy group; domains unchanged.
- [ ] **Step 4:** create B by copying A; verify page opens on A; clicking B changes only the middle column; editing B does not change active; activation requires confirmation; confirm switches decisions/hosts; switching back restores A pins.
- [ ] **Step 5:** A and B share a domain: both use the same baseline; activating B does not delete other curves; A's unflushed curve survives A→B→A.
- [ ] **Step 6:** record evidence in `docs/STATUS.md`, commit.
