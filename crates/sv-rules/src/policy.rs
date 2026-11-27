//! A policy file: several named groups, exactly one of them active.
//!
//! One file holds every group so switching is a single edit and the engine can
//! hot-reload it as a unit. Format:
//!
//! ```text
//! active: 日常办公
//! miss: direct
//!
//! group: 日常办公
//! [gate] 本机应用白名单
//! mode: whitelist
//! PROCESS: chrome.exe
//! [gate] 已知滥用
//! mode: blacklist
//! DOMAIN-SUFFIX: ads.example
//! [decide] 分流
//! GEOIP: CN -> direct
//! ANY:  -> tunnel 0
//! ```

use crate::pipeline::{self, Decision, Pipeline};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedGroup {
    pub name: String,
    pub pipeline: Pipeline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub groups: Vec<NamedGroup>,
    pub active: usize,
}

/// Where the policy file lives: `SMARTVPN_POLICY`, else the per-user
/// `policy.cfg` under the platform's user base, else the machine-wide one.
pub fn default_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("SMARTVPN_POLICY") {
        return std::path::PathBuf::from(p);
    }
    // A machine-wide policy (written by the installed engine) wins over the
    // per-user copy: one file, one truth, whoever is looking.
    if let Some(shared) = shared_path() {
        // macOS seals the machine files to the engine's own account (0600), so a
        // user-level run can stat them but never read them: choosing the
        // machine copy there would fail the whole control plane. Prefer it only
        // when it can actually be opened. Windows keeps the old existence test.
        if prefers_shared(&shared) {
            return shared;
        }
    }
    // Windows answers `%LOCALAPPDATA%` with its shipped `.` fallback, macOS the
    // user's own Library or — without `HOME` — the fixed machine-wide path.
    // Both arms are absolute; nothing here can land in the working directory.
    local_path()
        .or_else(shared_path)
        .unwrap_or_else(|| sv_model::paths::no_base("policy.cfg"))
}

/// True when the machine-wide policy should win over the per-user copy.
#[cfg(target_os = "macos")]
fn prefers_shared(path: &std::path::Path) -> bool {
    std::fs::File::open(path).is_ok()
}

#[cfg(not(target_os = "macos"))]
fn prefers_shared(path: &std::path::Path) -> bool {
    path.exists()
}

/// The machine-wide policy file: `%PROGRAMDATA%\SmartVPN\policy.cfg` on
/// Windows, `/Library/Application Support/SmartVPN/policy.cfg` on macOS.
fn shared_path() -> Option<std::path::PathBuf> {
    sv_model::paths::machine_file("policy.cfg")
}

/// The per-user policy file: `%LOCALAPPDATA%\SmartVPN\policy.cfg` — or the
/// same name under `$HOME/Library/Application Support/SmartVPN` on macOS,
/// where a missing `HOME` (or a root run, which is machine-scoped) answers
/// nothing instead of `.`.
fn local_path() -> Option<std::path::PathBuf> {
    sv_model::paths::user_or_cwd_file("policy.cfg")
}

/// Seeds the machine-wide policy on a fresh install: with no explicit
/// `SMARTVPN_POLICY` and no shared file yet, writes the built-in split
/// (`GEOIP: CN -> direct`, `ANY: -> tunnel 0`, `default: tunnel 0`) to
/// `%ProgramData%\SmartVPN\policy.cfg` and returns that path.
///
/// The installed engine runs as SYSTEM, whose profile carries no policy of its
/// own; with nothing machine-wide it fell back to whatever `policy.cfg` an old
/// per-user run left in `%LOCALAPPDATA%`, and a stale `default: direct` routed
/// the whole machine direct. Seeding first means a fresh install always starts
/// from the built-in split. Never overwrites: an existing shared file is the
/// user's, and an explicit `SMARTVPN_POLICY` is honoured exactly as given. A
/// failed write is not fatal — the caller keeps the `default_path` fall back.
pub fn seed_shared_policy() -> std::io::Result<Option<std::path::PathBuf>> {
    if std::env::var_os("SMARTVPN_POLICY").is_some() {
        return Ok(None);
    }
    let Some(shared) = shared_path() else {
        return Ok(None);
    };
    // Create the machine-wide base on first use, through the resolver that owns
    // its mode: macOS wants `0700` and root here, and the write helper's plain
    // `create_dir_all` would leave it world-readable.
    sv_model::paths::ensure_machine_dir()?;
    // An old install kept its rules in a per-user `policy.txt`, and the seed
    // would have buried them: from here on `default_path` prefers the
    // machine-wide file, so `resolve_path`'s migration only ever looks for a
    // `policy.txt` beside *that* path and the user's rules are never read again.
    // Adopt them first; the seed runs only if nothing arrived.
    if !shared.exists() {
        adopt_local_legacy(&shared)?;
    }
    if seed_file(&shared)? {
        Ok(Some(shared))
    } else {
        Ok(None)
    }
}

/// Copies a legacy `%LOCALAPPDATA%\SmartVPN\policy.txt` to the machine-wide
/// path, so an upgrade keeps its rules instead of getting the built-in split.
/// Only when the per-user `policy.cfg` is absent — beside a `policy.cfg` the
/// `.txt` is stale, and `migrate_legacy` already says the cfg wins. True means
/// the legacy rules are now the shared file, which is also what stops the seed.
///
/// The candidate has to be a policy the engine can run: an empty or corrupt
/// `policy.txt` — a truncated write, some unrelated file that happens to carry
/// that name — would otherwise become the machine-wide file, stop the seed, and
/// leave the engine with no active group at all. It is written through the same
/// temp-and-rename helper every other policy write uses, so the adopted file is
/// never a half-written one either.
fn adopt_local_legacy(shared: &std::path::Path) -> std::io::Result<bool> {
    let Some(local) = local_path() else {
        // No per-user base to adopt from; the seed answers.
        return Ok(false);
    };
    if local.exists() {
        return Ok(false);
    }
    let legacy = local.with_extension("txt");
    let Ok(text) = std::fs::read_to_string(&legacy) else {
        // Missing, or not readable as text: nothing to adopt, the seed answers.
        return Ok(false);
    };
    if Policy::parse(&text).is_err() {
        return Ok(false);
    }
    sv_model::atomic_file::write(shared, text.as_bytes())?;
    Ok(true)
}

/// Writes `Policy::seeded()` to `shared` unless a file is already there; false
/// means the existing file was left alone. `save` writes through a private temp
/// name and renames, so a crash cannot leave a half-written policy and two
/// concurrent seeders cannot both win.
fn seed_file(shared: &std::path::Path) -> std::io::Result<bool> {
    if shared.exists() {
        return Ok(false);
    }
    Policy::seeded().save(shared)?;
    Ok(true)
}

/// Same as `default_path`, but renames a `policy.txt` left by an older build so
/// the user keeps their rules instead of silently getting a seeded file. Only
/// the standard location is migrated: an explicit `SMARTVPN_POLICY` is honoured
/// exactly as given.
pub fn resolve_path() -> std::path::PathBuf {
    let path = default_path();
    if std::env::var_os("SMARTVPN_POLICY").is_none() {
        migrate_legacy(&path);
    }
    path
}

/// Renames a `policy.txt` beside `cfg` when the new file does not exist yet.
/// Never overwrites: an existing `policy.cfg` always wins.
fn migrate_legacy(cfg: &std::path::Path) {
    if cfg.exists() {
        return;
    }
    let legacy = cfg.with_extension("txt");
    if legacy.exists() {
        let _ = std::fs::rename(&legacy, cfg);
    }
}

/// One group name as the file may carry it: not empty, and no control
/// character. The name is written as `group: <name>` and read back line by
/// line, so a name containing a newline is not a longer name — it is a way of
/// writing another policy line (`C\nactive: B` would create group C and move
/// `active:`), and a tab or any other control makes an identity the writer and
/// the parser no longer agree on. `parse` trims the ends of each line, so this
/// is about what is left in the middle.
fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("group name must not be empty".into());
    }
    if let Some(c) = name.chars().find(|c| c.is_control()) {
        return Err(format!(
            "group name {name:?} contains the control character {c:?}"
        ));
    }
    Ok(())
}

/// Group names are the profile identity: `smart.json` keys them and activation
/// selects them by name. An empty or repeated name would silently merge two
/// groups into one profile, so both are rejected before anything is stored.
fn check_names(groups: &[NamedGroup]) -> Result<(), String> {
    let mut seen: Vec<&str> = Vec::with_capacity(groups.len());
    for g in groups {
        check_name(&g.name)?;
        if seen.contains(&g.name.as_str()) {
            return Err(format!("duplicate group name: {}", g.name));
        }
        seen.push(g.name.as_str());
    }
    Ok(())
}

impl Policy {
    /// A working first policy: domestic addresses direct, everything else
    /// through the tunnel. Written on first run so the panel always has a file
    /// to show instead of a 404.
    pub fn seeded() -> Policy {
        use crate::pipeline::{Decision, Gate, Mode, Pipeline};
        let empty_gate = |name: &str| Gate {
            name: name.to_string(),
            mode: Mode::Blacklist,
            entries: Vec::new(),
        };
        let pipeline = Pipeline {
            // Neutral names: the mode (whitelist/blacklist) is the user's choice,
            // so a name like "准入/拦截" would mislabel the stage.
            first: empty_gate(""),
            second: empty_gate(""),
            decide: crate::pipeline::Decide {
                name: "分流".into(),
                entries: vec![
                    (
                        crate::Conditions {
                            geo: Some(crate::Geo::Cn),
                            ..Default::default()
                        },
                        Decision::Direct,
                        "GEOIP: CN -> direct".into(),
                    ),
                    (crate::Conditions::default(), Decision::Tunnel(0), "ANY: -> tunnel 0".into()),
                ],
                default: Decision::Tunnel(0),
            },
            miss: Decision::Direct,
        };
        Policy {
            groups: vec![NamedGroup {
                name: "默认".into(),
                pipeline,
            }],
            active: 0,
        }
    }

    pub fn active_pipeline(&self) -> Option<&Pipeline> {
        self.groups.get(self.active).map(|g| &g.pipeline)
    }

    /// The same policy with `group` made active. Activation names the group it
    /// wants, so no caller has to know its position — and a name the file does
    /// not contain is a refusal, never a silent fall back to group 0.
    pub fn with_active(&self, group: &str) -> Result<Policy, String> {
        let mut next = self.clone();
        next.active = self
            .groups
            .iter()
            .position(|g| g.name == group)
            .ok_or_else(|| format!("no group named {group}"))?;
        Ok(next)
    }

    /// The same policy with a new group added at the end. The new group is
    /// **not** activated: creating one is a draft the user then activates (or
    /// deletes), and moving `active:` here would swap the live routing pair
    /// through a write that never went through `/api/activate`.
    ///
    /// `copy_from` clones that group's three stages whole — both gates with
    /// their modes and entries, and the decide stage including its `default:`,
    /// which is the part a hand-rolled copy loses. Without it the group starts
    /// empty: no gate entries, no decide entries, and a `default:` of direct
    /// (the same answer `pipeline::parse` gives a stage nobody designed yet).
    /// The `miss` answer is the file's, not the group's, so a new group inherits
    /// the active group's; otherwise activating the draft would silently rewrite
    /// the file's `miss:` line.
    pub fn create_group(&self, name: &str, copy_from: Option<&str>) -> Result<Policy, String> {
        let name = name.trim();
        // The name is about to become a line in the file, so it is checked
        // before anything is built or rendered.
        check_name(name)?;
        if self.groups.iter().any(|g| g.name == name) {
            return Err(format!("duplicate group name: {name}"));
        }
        let pipeline = match copy_from {
            Some(source) => self
                .groups
                .iter()
                .find(|g| g.name == source.trim())
                .ok_or_else(|| format!("no group named {source}"))?
                .pipeline
                .clone(),
            None => {
                let empty_gate = |name: &str| crate::pipeline::Gate {
                    name: name.to_string(),
                    mode: crate::pipeline::Mode::Blacklist,
                    entries: Vec::new(),
                };
                Pipeline {
                    first: empty_gate(""),
                    second: empty_gate(""),
                    decide: crate::pipeline::Decide {
                        name: "分流".into(),
                        entries: Vec::new(),
                        default: Decision::Direct,
                    },
                    miss: self
                        .active_pipeline()
                        .map(|p| p.miss.clone())
                        .unwrap_or(Decision::Direct),
                }
            }
        };
        let mut next = self.clone();
        next.groups.push(NamedGroup {
            name: name.to_string(),
            pipeline,
        });
        Ok(next)
    }

    /// The same policy with `group` gone. The active group is refused: the
    /// engine is running its pipeline and its smart profile, so deleting it
    /// would leave the live pair pointing at a group the file no longer names.
    /// Removing any other group keeps `active:` on the same group even though
    /// its index moved.
    pub fn remove_group(&self, name: &str) -> Result<Policy, String> {
        let name = name.trim();
        let index = self
            .groups
            .iter()
            .position(|g| g.name == name)
            .ok_or_else(|| format!("no group named {name}"))?;
        if index == self.active {
            return Err(format!("{name} 是当前活动组：先激活别的组，再删除它"));
        }
        let mut next = self.clone();
        next.groups.remove(index);
        if index < next.active {
            next.active -= 1;
        }
        Ok(next)
    }

    pub fn parse(text: &str) -> Result<Policy, String> {
        let mut groups: Vec<NamedGroup> = Vec::new();
        let mut active_name: Option<String> = None;
        let mut miss = Decision::Direct;

        // Split the file into a header and one chunk per `group:` line.
        let mut chunks: Vec<(Option<String>, Vec<String>)> = vec![(None, Vec::new())];
        for raw in text.lines() {
            let line = raw.trim();
            if let Some(name) = line.strip_prefix("group:") {
                chunks.push((Some(name.trim().to_string()), Vec::new()));
                continue;
            }
            if let Some(rest) = line.strip_prefix("active:") {
                active_name = Some(rest.trim().to_string());
                continue;
            }
            if let Some(rest) = line.strip_prefix("miss:") {
                miss = match rest.trim() {
                    "direct" => Decision::Direct,
                    "block" => Decision::Block,
                    other => match other.strip_prefix("tunnel ") {
                        Some(g) => Decision::Tunnel(
                            g.trim().parse().map_err(|_| "bad tunnel group".to_string())?,
                        ),
                        None => return Err(format!("unknown miss policy: {other}")),
                    },
                };
                continue;
            }
            chunks.last_mut().expect("chunk").1.push(raw.to_string());
        }

        for (name, body) in chunks {
            let Some(name) = name else { continue };
            let mut p = pipeline::parse(&body.join("\n"))?;
            p.miss = miss.clone();
            groups.push(NamedGroup {
                name,
                pipeline: p,
            });
        }
        if groups.is_empty() {
            return Err("no groups defined".into());
        }
        check_names(&groups)?;
        let active = active_name
            .and_then(|n| groups.iter().position(|g| g.name == n))
            .unwrap_or(0);
        Ok(Policy { groups, active })
    }

    pub fn load(path: &std::path::Path) -> Option<Policy> {
        let text = std::fs::read_to_string(path).ok()?;
        Policy::parse(&text).ok()
    }

    /// Writes through a temp file so a crash cannot leave a half-written policy.
    /// A policy with an empty or repeated group name is refused before anything
    /// touches the disk: `InvalidInput`, not a write that would strand the file.
    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Err(e) = check_names(&self.groups) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
        }
        let mut out = String::new();
        if let Some(g) = self.groups.get(self.active) {
            out.push_str(&format!("active: {}\n", g.name));
        }
        let miss = match self.active_pipeline().map(|p| &p.miss) {
            Some(Decision::Block) => "block".to_string(),
            Some(Decision::Tunnel(n)) => format!("tunnel {n}"),
            _ => "direct".to_string(),
        };
        out.push_str(&format!("miss: {miss}\n"));
        for g in &self.groups {
            out.push_str(&format!("\ngroup: {}\n", g.name));
            out.push_str(&pipeline::render(&g.pipeline));
        }
        // Private temp + rename: a fixed `.tmp` in a user-writable directory is
        // a hardlink target for anyone who can write there.
        sv_model::atomic_file::write(path, out.as_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// A machine policy the engine's own account sealed must never be chosen by
    /// a user-level run: it exists, it cannot be read, and picking it fails the
    /// whole control plane instead of falling back to the user's copy.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_unreadable_machine_policy_is_not_preferred() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sv-policy-shared-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("policy.cfg");
        std::fs::write(&file, "GROUP: a\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(!super::prefers_shared(&file), "0600 root-owned policy was chosen");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(super::prefers_shared(&file), "readable policy must still win");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    const TEXT: &str = "\
active: 办公
miss: direct

group: 办公
[gate] 白名单
mode: whitelist
PROCESS: chrome.exe
[gate] 黑名单
mode: blacklist
DOMAIN-SUFFIX: ads.example
[decide] 分流
GEOIP: CN -> direct
ANY:  -> tunnel 0

group: 严格
[gate] 一
mode: whitelist
PROCESS: git.exe
[gate] 二
mode: blacklist
DOMAIN-SUFFIX: tracker.example
[decide] 分流
ANY:  -> tunnel 1
";

    #[test]
    fn parses_groups_and_marks_the_active_one() {
        let p = Policy::parse(TEXT).expect("parses");
        assert_eq!(p.groups.len(), 2);
        assert_eq!(p.groups[p.active].name, "办公");
        assert_eq!(p.groups[0].pipeline.first.entries.len(), 1);
    }

    #[test]
    fn unknown_active_falls_back_to_the_first_group() {
        let text = TEXT.replace("active: 办公", "active: 不存在");
        assert_eq!(Policy::parse(&text).unwrap().active, 0);
    }

    // The group name is the profile identity (smart.json keys, activation
    // target), so two groups sharing one name would silently share a profile.
    #[test]
    fn duplicate_group_names_are_rejected() {
        let text = TEXT.replace("group: 严格", "group: 办公");
        let err = Policy::parse(&text).expect_err("duplicate names must not parse");
        assert!(err.contains("duplicate group name"), "got {err}");
    }

    #[test]
    fn empty_group_names_are_rejected() {
        let err = Policy::parse(&TEXT.replace("group: 严格", "group:"))
            .expect_err("an empty name is not an identity");
        assert!(err.contains("group name"), "got {err}");
    }

    // Activation names the group it wants; the position is the policy's
    // business. A name the file does not contain must be a refusal, not the
    // parse-time fall back to group 0.
    #[test]
    fn with_active_selects_the_named_group_and_refuses_an_unknown_one() {
        let p = Policy::parse(TEXT).expect("parses");
        let switched = p.with_active("严格").expect("the group exists");
        assert_eq!(switched.groups[switched.active].name, "严格");
        assert_eq!(p.groups[p.active].name, "办公", "the original is untouched");

        let err = p.with_active("不存在").expect_err("an unknown name is a refusal");
        assert!(err.contains("不存在"), "got {err}");
    }

    // A policy whose decide stage carries an explicit `default:` that is *not*
    // the parse default, so a copy that dropped the stage's tail would show up.
    const POLICY: &str = "\
active: A
miss: block

group: A
[gate] a1
mode: whitelist
PROCESS: chrome.exe
DOMAIN-SUFFIX: corp.example
[gate] a2
mode: blacklist
DOMAIN-SUFFIX: ads.example
[decide] 分流
GEOIP: CN -> direct
default: tunnel 1
";

    // Three groups with the middle one active, so removing a group can be
    // checked for keeping `active:` on the same group rather than on a number.
    const THREE: &str = "\
active: B
miss: direct

group: A
[gate] a1
mode: whitelist
PROCESS: chrome.exe
[gate] a2
mode: blacklist
DOMAIN-SUFFIX: ads.example
[decide] d
ANY:  -> tunnel 0

group: B
[gate] b1
mode: whitelist
PROCESS: git.exe
[gate] b2
mode: blacklist
DOMAIN-SUFFIX: tracker.example
[decide] d
ANY:  -> tunnel 1

group: C
[gate] c1
mode: whitelist
PROCESS: curl.exe
[gate] c2
mode: blacklist
DOMAIN-SUFFIX: stat.example
[decide] d
ANY:  -> tunnel 2
";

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

    // "Copy the group" means the user gets the rules they were looking at:
    // both gates with their modes and entries, the decide stage with its
    // entries *and* its default, and the same global miss answer.
    #[test]
    fn a_copy_carries_every_stage_and_leaves_the_active_group_alone() {
        let policy = Policy::parse(POLICY).unwrap();
        let a = &policy.groups[0];
        let copied = policy.create_group("B", Some("A")).expect("A exists");
        let b = copied.groups.iter().find(|g| g.name == "B").expect("B was added");
        assert_eq!(b.pipeline.first.mode, a.pipeline.first.mode);
        assert_eq!(b.pipeline.first.entries, a.pipeline.first.entries);
        assert_eq!(b.pipeline.second.mode, a.pipeline.second.mode);
        assert_eq!(b.pipeline.second.entries, a.pipeline.second.entries);
        assert_eq!(b.pipeline.decide.entries, a.pipeline.decide.entries);
        assert_eq!(b.pipeline.decide.default, a.pipeline.decide.default);
        assert_eq!(b.pipeline.miss, a.pipeline.miss, "the miss line is the file's, not the group's");
        assert_eq!(copied.groups[copied.active].name, "A", "creating a group never activates it");
        assert_eq!(policy.groups.len(), 1, "the source policy is untouched");
    }

    // A blank group has to survive the round trip through the file: an empty
    // gate name or an empty decide stage that the writer emitted but the parser
    // refused would strand the new group.
    #[test]
    fn an_empty_group_writes_and_reads_back_empty() {
        let policy = Policy::parse(POLICY).unwrap().create_group("C", None).unwrap();
        let dir = std::env::temp_dir().join(format!("sv-policy-create-{}", std::process::id()));
        let path = dir.join("policy.cfg");
        std::fs::create_dir_all(&dir).unwrap();
        policy.save(&path).expect("a fresh name is a legal policy");
        let back = Policy::load(&path).expect("the written policy parses");
        let c = back.groups.iter().find(|g| g.name == "C").expect("C is in the file");
        assert!(c.pipeline.first.entries.is_empty() && c.pipeline.second.entries.is_empty());
        assert!(c.pipeline.decide.entries.is_empty());
        assert_eq!(c.pipeline.decide.default, Decision::Direct);
        assert_eq!(back.groups[back.active].name, "A", "the file still names the old group");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_group_refuses_a_bad_name_and_an_unknown_source() {
        let policy = Policy::parse(THREE).unwrap();
        for (name, from, wanted) in [
            ("", None, "empty"),
            ("  ", None, "empty"),
            ("A", None, "duplicate"),
            ("D", Some("missing"), "missing"),
        ] {
            let err = policy
                .create_group(name, from.as_deref())
                .expect_err(&format!("{name:?} from {from:?} is not a legal new group"));
            assert!(err.contains(wanted), "{name} from {from:?}: got {err}");
            assert_eq!(policy.groups.len(), 3, "a refusal changes nothing");
        }
    }

    #[test]
    fn remove_group_refuses_the_active_one_and_keeps_active_on_the_same_group() {
        let policy = Policy::parse(THREE).unwrap();
        let err = policy.remove_group("B").expect_err("B is live");
        assert!(err.contains('B'), "the refusal names the group: {err}");

        let next = policy.remove_group("A").expect("A is not active");
        assert_eq!(next.groups.len(), 2);
        assert_eq!(next.groups[next.active].name, "B", "the active group is still B");
        assert_eq!(next.active, 0, "its index moved with the removal");
        assert!(next.groups.iter().all(|g| g.name != "A"));

        let err = next.remove_group("missing").expect_err("no such group");
        assert!(err.contains("missing"), "got {err}");
    }

    // A group name is rendered as `group: <name>` and read back by a
    // line-based parser, so a name that carries a control character is not a
    // name: it is a way of writing another policy line.
    #[test]
    fn a_group_name_may_not_contain_a_control_character() {
        let policy = Policy::parse(POLICY).unwrap();
        for name in [
            "C\nactive: A",
            "C\r\nmiss: direct",
            "C\n\ngroup: D",
            "C\tD",
            "C\u{0}D",
        ] {
            let err = policy
                .create_group(name, None)
                .expect_err(&format!("{name:?} is not one group name"));
            assert!(
                err.contains("control character"),
                "{name:?}: got {err}"
            );
            assert_eq!(policy.groups.len(), 1, "a refusal changes nothing");
        }
    }

    // The same rule on the way in: a hand-edited file cannot smuggle a control
    // character into an identity that the writer would then render as two
    // lines. `parse` already trims the line ends, so this is about the middle.
    #[test]
    fn a_parsed_name_with_a_control_character_is_rejected() {
        let err = Policy::parse(&TEXT.replace("group: 严格", "group: 严格\t影子"))
            .expect_err("a tab is not part of an identity");
        assert!(err.contains("control character"), "got {err}");
    }

    #[test]
    fn save_refuses_a_policy_with_duplicate_names() {
        let mut p = Policy::parse(TEXT).expect("parses");
        p.groups[1].name = p.groups[0].name.clone();
        let dir = std::env::temp_dir().join(format!("sv-policy-save-dup-{}", std::process::id()));
        let path = dir.join("policy.cfg");
        let _ = std::fs::remove_file(&path);
        let err = p.save(&path).expect_err("a duplicate name must not reach disk");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("duplicate group name"), "got {err}");
        assert!(!path.exists(), "the bad policy must not be written");
    }
}

#[cfg(test)]
mod migrate_tests {
    use super::migrate_legacy;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sv-migrate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn an_old_txt_becomes_cfg_with_its_content() {
        let dir = temp_dir("move");
        let txt = dir.join("policy.txt");
        std::fs::write(&txt, "active: 默认\n").unwrap();
        let cfg = dir.join("policy.cfg");
        migrate_legacy(&cfg);
        assert!(cfg.exists(), "the rules must survive the rename");
        assert!(!txt.exists(), "the old name must be gone");
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "active: 默认\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_existing_cfg_is_never_overwritten() {
        let dir = temp_dir("keep");
        std::fs::write(dir.join("policy.cfg"), "keep\n").unwrap();
        std::fs::write(dir.join("policy.txt"), "stale\n").unwrap();
        migrate_legacy(&dir.join("policy.cfg"));
        assert_eq!(std::fs::read_to_string(dir.join("policy.cfg")).unwrap(), "keep\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// `PROGRAMDATA`/`LOCALAPPDATA` shape these tests, and the macOS resolver
/// deliberately does not read either: gated so a macOS run never writes a
/// machine-wide path the test did not mean to touch. The Windows arms are
/// asserted in `sv_model::paths` through its pure seam.
#[cfg(all(test, windows))]
mod seed_tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// `PROGRAMDATA`, `LOCALAPPDATA` and `SMARTVPN_POLICY` are process-wide, so
    /// the tests that point them at a temp tree take turns.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sv-seed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Repoints the policy-location variables for one test and puts the real
    /// values back on the way out, whatever they were.
    struct EnvGuard {
        prev: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvGuard {
        fn point(program_data: &std::path::Path, local: &std::path::Path) -> Self {
            Self::set(program_data, Some(local), None)
        }

        fn set(
            program_data: &std::path::Path,
            local: Option<&std::path::Path>,
            policy: Option<&std::path::Path>,
        ) -> Self {
            let wanted: [(&'static str, Option<OsString>); 3] = [
                ("PROGRAMDATA", Some(program_data.as_os_str().to_os_string())),
                ("LOCALAPPDATA", local.map(|p| p.as_os_str().to_os_string())),
                ("SMARTVPN_POLICY", policy.map(|p| p.as_os_str().to_os_string())),
            ];
            let mut prev = Vec::new();
            for (name, value) in wanted {
                prev.push((name, std::env::var_os(name)));
                match value {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
            EnvGuard { prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (name, value) in self.prev.drain(..) {
                match value {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    /// A stale per-user policy must not decide a fresh install: with
    /// `PROGRAMDATA` set and no machine-wide file, the seeded built-in split is
    /// what every caller resolves to — the engine runs as SYSTEM and its
    /// `%LOCALAPPDATA%` is not the user's anyway.
    #[test]
    fn a_stale_local_policy_cannot_win_a_fresh_install() {
        let dir = temp_dir("stale");
        let program_data = dir.join("ProgramData");
        let local = dir.join("LocalAppData");
        std::fs::create_dir_all(&program_data).unwrap();
        std::fs::create_dir_all(local.join("SmartVPN")).unwrap();
        let stale = local.join("SmartVPN").join("policy.cfg");
        std::fs::write(
            &stale,
            "active: 默认\nmiss: direct\n\ngroup: 默认\n[gate] \nmode: blacklist\n[gate] \nmode: blacklist\n[decide] 分流\ndefault: direct\n",
        )
        .unwrap();
        let shared = program_data.join("SmartVPN").join("policy.cfg");

        {
            let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let _guard = EnvGuard::point(&program_data, &local);
            // What the old code routed by: nothing machine-wide, so the stale
            // per-user file answered, `default: direct` and no CN rule.
            assert_eq!(default_path(), stale, "before seeding, local answers");

            let seeded = seed_shared_policy()
                .unwrap()
                .expect("a fresh install seeds the machine-wide file");
            assert_eq!(seeded, shared, "and it lands in ProgramData");
            let text = std::fs::read_to_string(&seeded).unwrap();
            assert!(text.contains("GEOIP: CN -> direct"), "got {text}");
            assert!(text.contains("ANY: -> tunnel 0"), "got {text}");
            assert!(text.contains("default: tunnel 0"), "got {text}");
            let policy = Policy::load(&seeded).expect("the seeded file parses");
            let pipeline = policy.active_pipeline().expect("one active group");
            assert_eq!(pipeline.decide.default, Decision::Tunnel(0));
            assert_eq!(pipeline.miss, Decision::Direct);

            // The whole point: every later resolution — the active group, the
            // startup pipeline, the smart profile — now reads the seeded file.
            assert_eq!(default_path(), shared, "the stale copy lost");
            assert_eq!(resolve_path(), shared, "and so did the migration path");
            assert!(
                std::fs::read_to_string(&stale)
                    .unwrap()
                    .contains("default: direct"),
                "the user's old file is left where it was"
            );

            // A second seed must not touch what is now the live file.
            std::fs::write(&shared, "active: 我的\n").unwrap();
            assert!(
                seed_shared_policy().unwrap().is_none(),
                "an existing machine-wide file is the user's"
            );
            assert_eq!(std::fs::read_to_string(&shared).unwrap(), "active: 我的\n");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The upgrade path the seed nearly closed: an old install keeps its rules
    /// in `%LOCALAPPDATA%\SmartVPN\policy.txt`, and once a machine-wide file
    /// exists `resolve_path` only migrates a `.txt` beside **that** path. The
    /// legacy file therefore has to be adopted before the seed runs, or the
    /// user's rules are replaced by the built-in split and never read again.
    #[test]
    fn a_legacy_local_txt_is_adopted_instead_of_seeded_over() {
        let dir = temp_dir("legacy");
        let program_data = dir.join("ProgramData");
        let local = dir.join("LocalAppData");
        std::fs::create_dir_all(&program_data).unwrap();
        std::fs::create_dir_all(local.join("SmartVPN")).unwrap();
        let legacy = local.join("SmartVPN").join("policy.txt");
        let rules = "active: 我的\nmiss: direct\n\ngroup: 我的\n[gate] 白名单\nmode: whitelist\nPROCESS: chrome.exe\n[gate] 黑名单\nmode: blacklist\n[decide] 分流\nGEOIP: CN -> direct\nANY:  -> tunnel 0\n";
        std::fs::write(&legacy, rules).unwrap();
        let shared = program_data.join("SmartVPN").join("policy.cfg");

        {
            let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let _guard = EnvGuard::point(&program_data, &local);
            assert!(!shared.exists(), "a fresh machine has no shared policy");
            assert!(
                seed_shared_policy().unwrap().is_none(),
                "the legacy rules stop the seed"
            );
            assert_eq!(
                std::fs::read_to_string(&shared).unwrap(),
                rules,
                "the machine-wide file is the user's rules, not the built-in split"
            );
            assert!(legacy.exists(), "the per-user file stays where it was");
            // Every later reader — the active group, the startup pipeline, the
            // smart profile — resolves to the adopted file.
            assert_eq!(default_path(), shared);
            assert_eq!(resolve_path(), shared);
            let policy = Policy::load(&shared).expect("the adopted file parses");
            assert_eq!(policy.groups[policy.active].name, "我的");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `policy.txt` beside a per-user `policy.cfg` is the stale one — the cfg
    /// is what the old build actually ran — so it is not adopted, and a fresh
    /// install still gets the built-in split rather than a superseded file.
    #[test]
    fn a_stale_txt_beside_a_local_cfg_is_never_adopted() {
        let dir = temp_dir("legacy-stale");
        let program_data = dir.join("ProgramData");
        let local = dir.join("LocalAppData");
        std::fs::create_dir_all(&program_data).unwrap();
        std::fs::create_dir_all(local.join("SmartVPN")).unwrap();
        std::fs::write(local.join("SmartVPN").join("policy.cfg"), "active: 现行\n").unwrap();
        std::fs::write(local.join("SmartVPN").join("policy.txt"), "active: 过时\n").unwrap();
        let shared = program_data.join("SmartVPN").join("policy.cfg");

        {
            let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let _guard = EnvGuard::point(&program_data, &local);
            let seeded = seed_shared_policy()
                .unwrap()
                .expect("nothing legacy to adopt, so the seed runs");
            assert_eq!(seeded, shared);
            let text = std::fs::read_to_string(&shared).unwrap();
            assert!(text.contains("GEOIP: CN -> direct"), "got {text}");
            assert!(!text.contains("过时"), "the stale txt stayed put");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// A `policy.txt` that is not a policy — empty, truncated mid-stage, plain
    /// garbage, or bytes that are not text — must not be adopted: it would
    /// become the machine-wide file, stop the seed, and leave the engine with no
    /// active group to route by. The seed answers instead.
    #[test]
    fn an_empty_or_corrupt_legacy_txt_is_never_adopted() {
        let cases: [(&str, Vec<u8>); 4] = [
            ("empty", b"".to_vec()),
            (
                "truncated",
                b"active: \xe6\x88\x91\xe7\x9a\x84\nmiss: direct\n\ngroup: \xe6\x88\x91\xe7\x9a\x84\n[gate] \xe7\x99\xbd\xe5\x90\x8d\xe5\x8d\x95\n"
                    .to_vec(),
            ),
            ("garbage", b"not a policy at all\n".to_vec()),
            ("binary", vec![0xff, 0xfe, b'x', 0x00]),
        ];
        for (tag, body) in cases {
            let dir = temp_dir(&format!("legacy-{tag}"));
            let program_data = dir.join("ProgramData");
            let local = dir.join("LocalAppData");
            std::fs::create_dir_all(&program_data).unwrap();
            std::fs::create_dir_all(local.join("SmartVPN")).unwrap();
            std::fs::write(local.join("SmartVPN").join("policy.txt"), &body).unwrap();
            let shared = program_data.join("SmartVPN").join("policy.cfg");

            {
                let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let _guard = EnvGuard::point(&program_data, &local);
                let seeded = seed_shared_policy()
                    .unwrap()
                    .expect("a broken legacy file does not stop the seed");
                assert_eq!(seeded, shared, "{tag}: the seed wrote the machine-wide file");
                let text = std::fs::read_to_string(&shared).unwrap();
                assert!(text.contains("GEOIP: CN -> direct"), "{tag}: got {text}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// An explicit `SMARTVPN_POLICY` is honoured exactly as given: no seed, no
    /// machine-wide file, no surprise for a test or a hand-run that set it.
    #[test]
    fn an_explicit_policy_path_is_never_seeded_over() {
        let dir = temp_dir("explicit");
        let program_data = dir.join("ProgramData");
        let local = dir.join("LocalAppData");
        std::fs::create_dir_all(&program_data).unwrap();
        let explicit = dir.join("my-policy.cfg");
        std::fs::write(&explicit, "active: 我的\n").unwrap();

        {
            let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let _guard = EnvGuard::set(&program_data, Some(&local), Some(&explicit));
            assert!(seed_shared_policy().unwrap().is_none(), "the env wins");
            assert!(
                !program_data.join("SmartVPN").join("policy.cfg").exists(),
                "nothing is written machine-wide"
            );
            assert_eq!(default_path(), explicit);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The macOS half of the resolver: a fixed machine-wide file and a per-user one
/// under `HOME`. Nothing here may be relative — that was the bug: with no
/// `%LOCALAPPDATA%` the old `local_path` answered `.`, so a root engine dropped
/// a `SmartVPN/` directory into whatever directory started it.
#[cfg(all(test, target_os = "macos"))]
mod macos_path_tests {
    use super::*;

    /// `HOME` is process-wide; tests that repoint it take turns.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct HomeGuard {
        previous: Option<std::ffi::OsString>,
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
        }
    }

    #[test]
    fn the_machine_policy_lives_under_library() {
        assert_eq!(
            shared_path(),
            Some(std::path::PathBuf::from(
                "/Library/Application Support/SmartVPN/policy.cfg"
            )),
        );
        assert!(shared_path().unwrap().is_absolute());
    }

    #[test]
    fn the_user_policy_follows_home_and_is_never_relative() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("sv-policy-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let previous = std::env::var_os("HOME");
        std::env::set_var("HOME", &home);
        let guard = HomeGuard { previous };

        if sv_model::paths::is_root() {
            // `sudo` keeps the caller's HOME; a root run is machine-scoped and
            // must not resolve that user's Library for engine state.
            assert_eq!(local_path(), None, "root has no per-user policy file");
        } else {
            let local = local_path().expect("HOME answers a per-user policy file");
            assert_eq!(
                local,
                home.join("Library")
                    .join("Application Support")
                    .join("SmartVPN")
                    .join("policy.cfg"),
            );
            assert!(local.is_absolute());

            // With no machine-wide file the per-user one answers; whichever
            // wins, the answer is absolute.
            let resolved = default_path();
            assert!(resolved.is_absolute(), "{} is relative", resolved.display());
            if !shared_path().unwrap().exists() {
                assert_eq!(
                    resolved,
                    local,
                    "the per-user file answers when the machine has none"
                );
            }

            std::env::remove_var("HOME");
            assert_eq!(
                local_path(),
                None,
                "no HOME is no per-user base, not the working directory"
            );
        }
        assert!(
            default_path().is_absolute(),
            "the machine-wide path still answers absolutely",
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&home);
    }
}
