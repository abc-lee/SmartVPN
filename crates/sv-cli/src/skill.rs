use std::path::{Path, PathBuf};

use tracing::{info, warn};

/// Compiled into the binary so an upgrade carries the Skill, not just the exe.
const EMBEDDED: &str = include_str!("../../../skill/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Installed,
    Updated,
    Current,
}

/// Copy the embedded Skill into the current user's Agent directory.
///
/// This is a copy, not a link: moving or deleting the portable program folder
/// must not leave a broken Skill behind. There is deliberately no backup file;
/// an Agent would treat `SKILL.md.bak` as readable content.
pub fn sync_current_user() {
    if is_system() {
        info!("skill: skipped for SYSTEM; no interactive profile to update");
        return;
    }
    // A setuid launch is root by a bit, for whoever pressed the button. The
    // Skill it would write belongs to that account — and `atomic_file` writes
    // `0600`, so a root writer would leave a file the account's own agent
    // cannot read, in a home it cannot fix. The account's unprivileged run is
    // the one that installs it (see the no-argument launch in `main`).
    #[cfg(target_os = "macos")]
    if crate::platform_mac::privilege() == crate::platform_mac::Privilege::Setuid {
        info!("skill: skipped for a setuid launch; the calling account installs its own");
        return;
    }
    let Some(home) = home_dir() else {
        warn!("skill: no home directory for this account; skipped");
        return;
    };
    // Only the outcome: a log line is readable by people who are not this
    // account, and the path it would name is the account's own directory.
    match sync_at(&home, EMBEDDED) {
        Ok(Outcome::Installed) => info!("skill: installed"),
        Ok(Outcome::Updated) => info!("skill: updated"),
        Ok(Outcome::Current) => {}
        Err(e) => warn!("skill: cannot sync: {e}"),
    }
}

/// Windows' service account, and the profile folder it logs on with, have no
/// interactive user to update a Skill for. On unix there is no such account: the
/// home lookup below answers from the uid that ran us, so there is nothing here
/// to second-guess from the environment.
fn is_system() -> bool {
    #[cfg(windows)]
    {
        if std::env::var("USERNAME")
            .map(|u| u.eq_ignore_ascii_case("SYSTEM"))
            .unwrap_or(false)
        {
            return true;
        }
        std::env::var("USERPROFILE")
            .map(|p| p.to_ascii_lowercase().contains("systemprofile"))
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    false
}

/// The account whose Skill directory this is.
///
/// macOS answers from the password entry, never from `$HOME` or `$USERPROFILE`:
/// an elevated engine — root by `sudo`, or root by the helper's setuid bit —
/// then writes where the *invoking account* lives, not into whatever directory
/// the caller exported. `USERPROFILE` is a Windows name and is not consulted
/// here at all; reading it on unix is what let a setuid run write through a
/// caller-chosen path.
///
/// Windows keeps the environment: the logon session's profile is what
/// `%USERPROFILE%` names, and there is no setuid hand-off to distrust.
fn home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `getuid` takes no arguments and touches no memory we own.
        let uid = unsafe { libc::getuid() };
        crate::platform_mac::account_home(uid).map(PathBuf::from)
    }
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
    }
}

fn target(home: &Path) -> PathBuf {
    home.join(".agents")
        .join("skills")
        .join("smartvpn")
        .join("SKILL.md")
}

/// The last component of a path, for a message that has to say what it refused
/// without printing which account's directory this is.
fn name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "the Skill directory".to_string())
}

fn sync_at(home: &Path, embedded: &str) -> std::io::Result<Outcome> {
    let path = target(home);
    let Some(new_version) = embedded_version(embedded) else {
        return Err(std::io::Error::other(
            "embedded SKILL.md has no metadata.version",
        ));
    };

    let existing = std::fs::read_to_string(&path).ok();
    if let Some(text) = &existing {
        if let Some(old_version) = embedded_version(text) {
            if old_version >= new_version {
                return Ok(Outcome::Current);
            }
        }
    }

    // The old link design could have left a symlink here. Following it would
    // let an elevated engine write outside the user's Skill directory.
    for candidate in [path.parent().unwrap_or(&path), path.as_path()] {
        if let Ok(meta) = std::fs::symlink_metadata(candidate) {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::other(format!(
                    "refusing to write through a symlink: {}",
                    name_of(candidate)
                )));
            }
        }
    }

    sv_model::atomic_file::write(&path, embedded.as_bytes())?;
    Ok(if existing.is_some() {
        Outcome::Updated
    } else {
        Outcome::Installed
    })
}

/// Read `metadata.version` from the YAML front matter. The Skill is not a
/// general YAML document; only this one field matters for the copy decision.
fn embedded_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut lines = text.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    let mut in_metadata = false;
    for line in lines {
        if line.trim() == "---" {
            break;
        }
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indent == 0 {
            in_metadata = trimmed == "metadata:";
            continue;
        }
        if in_metadata {
            if let Some(value) = trimmed.strip_prefix("version:") {
                return parse_version(value.trim().trim_matches(['"', '\'']));
            }
        }
    }
    None
}

fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sv-skill-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn skill(version: &str, body: &str) -> String {
        format!("---\nname: smartvpn\nmetadata:\n  version: \"{version}\"\n---\n\n{body}\n")
    }

    #[test]
    fn the_embedded_skill_version_is_read_from_metadata() {
        assert_eq!(parse_version("0.4.0"), Some((0, 4, 0)));
        assert_eq!(parse_version("12.3.4"), Some((12, 3, 4)));
        assert_eq!(parse_version("v0.4.0"), None);
        assert_eq!(parse_version("0.4"), None);
    }

    #[test]
    fn a_missing_skill_is_installed() {
        let home = temp_home("missing");
        let embedded = skill("0.4.0", "new");

        assert_eq!(sync_at(&home, &embedded).unwrap(), Outcome::Installed);
        let installed = std::fs::read_to_string(target(&home)).unwrap();
        assert_eq!(installed, embedded);
        std::fs::remove_dir_all(home).ok();
    }

    #[test]
    fn an_older_skill_is_replaced_without_a_backup() {
        let home = temp_home("older");
        let old = skill("0.3.9", "old");
        std::fs::create_dir_all(target(&home).parent().unwrap()).unwrap();
        std::fs::write(target(&home), &old).unwrap();
        let embedded = skill("0.4.0", "new");

        assert_eq!(sync_at(&home, &embedded).unwrap(), Outcome::Updated);
        assert_eq!(std::fs::read_to_string(target(&home)).unwrap(), embedded);
        assert!(!target(&home).with_extension("md.bak").exists());
        std::fs::remove_dir_all(home).ok();
    }

    #[test]
    fn an_equal_or_newer_skill_is_left_alone() {
        let home = temp_home("same");
        let custom = skill("0.4.0", "custom");
        std::fs::create_dir_all(target(&home).parent().unwrap()).unwrap();
        std::fs::write(target(&home), &custom).unwrap();

        assert_eq!(sync_at(&home, &skill("0.4.0", "new")).unwrap(), Outcome::Current);
        assert_eq!(std::fs::read_to_string(target(&home)).unwrap(), custom);

        let newer = skill("0.9.0", "custom-newer");
        std::fs::write(target(&home), &newer).unwrap();
        assert_eq!(sync_at(&home, &skill("0.4.0", "new")).unwrap(), Outcome::Current);
        assert_eq!(std::fs::read_to_string(target(&home)).unwrap(), newer);
        std::fs::remove_dir_all(home).ok();
    }

    #[test]
    fn an_existing_skill_without_a_version_is_replaced() {
        let home = temp_home("nover");
        std::fs::create_dir_all(target(&home).parent().unwrap()).unwrap();
        std::fs::write(target(&home), "---\nname: smartvpn\n---\nold\n").unwrap();
        let embedded = skill("0.4.0", "new");

        assert_eq!(sync_at(&home, &embedded).unwrap(), Outcome::Updated);
        assert_eq!(std::fs::read_to_string(target(&home)).unwrap(), embedded);
        std::fs::remove_dir_all(home).ok();
    }

    /// What a refusal says names the file it refused, never the directory it
    /// lives in: the engine log carries these lines, and the path would name the
    /// account on this machine.
    #[test]
    fn a_refusal_names_the_file_not_the_account() {
        let home = temp_home("names");
        let path = target(&home);
        assert_eq!(name_of(&path), "SKILL.md");
        assert_eq!(name_of(path.parent().unwrap()), "smartvpn");
        let message = format!(
            "refusing to write through a symlink: {}",
            name_of(path.parent().unwrap())
        );
        assert_eq!(message, "refusing to write through a symlink: smartvpn");
        assert!(
            !message.contains(&home.display().to_string()),
            "the message does not carry the home directory: {message}"
        );
        std::fs::remove_dir_all(home).ok();
    }
}
