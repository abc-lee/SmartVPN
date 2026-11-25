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
    let Some(home) = home_dir() else {
        warn!("skill: no USERPROFILE/HOME; skipped");
        return;
    };
    match sync_at(&home, EMBEDDED) {
        Ok(Outcome::Installed) => info!("skill: installed at {}", target(&home).display()),
        Ok(Outcome::Updated) => info!("skill: updated at {}", target(&home).display()),
        Ok(Outcome::Current) => {}
        Err(e) => warn!("skill: cannot sync {}: {e}", target(&home).display()),
    }
}

fn is_system() -> bool {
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

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

fn target(home: &Path) -> PathBuf {
    home.join(".agents")
        .join("skills")
        .join("smartvpn")
        .join("SKILL.md")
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
                    candidate.display()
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
}
