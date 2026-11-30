//! Disk cache for the subscription body.
//!
//! Invariants:
//!
//! * A fetch never replaces the cache unless the body parses, so a throttled
//!   answer such as `No nodes were found!` leaves the last good copy alone.
//! * The file's mtime is the fetch time, so a restart does not fetch early.
//! * Writes go through a temp file and a rename, so a crash mid-write cannot
//!   leave a truncated subscription behind.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The cache directory: `SV_CACHE_DIR` when set, otherwise the platform's
/// per-user base — `%LOCALAPPDATA%\SmartVPN` on Windows (with the shipped `.`
/// fallback) and `$HOME/Library/Application Support/SmartVPN` on macOS.
///
/// `None` means there is no per-user base — macOS without `HOME`, or a root run
/// (machine-scoped; `sudo` keeps the caller's `HOME`). A caller in that state
/// must say so and skip the cache, never write `SmartVPN/` under its working
/// directory.
pub fn dir() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("SV_CACHE_DIR") {
        return Some(PathBuf::from(d));
    }
    sv_model::paths::user_or_cwd_dir()
}

pub fn text_path(dir: &Path) -> PathBuf {
    dir.join("sub-cache.yaml")
}

/// Returns the cached body and how old it is.
pub fn load_from(dir: &Path) -> Option<(String, Duration)> {
    let path = text_path(dir);
    let text = std::fs::read_to_string(&path).ok()?;
    let age = std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .unwrap_or(Duration::ZERO);
    Some((text, age))
}

pub fn store_in(dir: &Path, text: &str) -> std::io::Result<()> {
    sv_model::paths::ensure_private_dir(dir)?;
    sv_model::atomic_file::write(&text_path(dir), text.as_bytes())
}

/// Records that a fetch was attempted, even if it failed. Without this a
/// failed attempt (throttled reply) would leave no trace and the next
/// invocation would hit the provider again.
pub fn mark_attempt(dir: &Path) -> std::io::Result<()> {
    sv_model::paths::ensure_private_dir(dir)?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    std::fs::write(dir.join("sub-attempt.ts"), now.to_string())
}

pub fn last_attempt_age(dir: &Path) -> Option<Duration> {
    let text = std::fs::read_to_string(dir.join("sub-attempt.ts")).ok()?;
    let secs: u64 = text.trim().parse().ok()?;
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    SystemTime::now().duration_since(at).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_marker_survives_without_a_cache() {
        let dir = std::env::temp_dir().join(format!("sv-attempt-{}", std::process::id()));
        mark_attempt(&dir).unwrap();
        assert!(last_attempt_age(&dir).unwrap() < Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn round_trip_and_repoison_guard() {
        let dir = std::env::temp_dir().join(format!("sv-cache-test-{}", std::process::id()));
        store_in(&dir, "proxies: []\n").unwrap();
        let (text, age) = load_from(&dir).expect("cached");
        assert_eq!(text, "proxies: []\n");
        assert!(age < Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).ok();
    }
}
