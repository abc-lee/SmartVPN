//! China IPv4 and IPv6 ranges, loaded from a file next to the executable.
//!
//! Deliberately *not* compiled in: the list changes as allocations move, so it
//! is shipped as a data file that can be replaced without rebuilding. See
//! `scripts/gen-cn-ranges.py` for regeneration.
//!
//! When the file is absent the table stays empty and `contains` returns `None`;
//! a `GEOIP,CN` rule then never matches rather than matching everything.

use ipnet::IpNet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

static TABLE: RwLock<Option<Arc<Vec<IpNet>>>> = RwLock::new(None);

/// The loaded table (and `SMARTVPN_CN_TABLE`) are process-wide, so every test
/// that loads one or reads the answer takes turns.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub const FILE_NAME: &str = "cn-cidr.txt";

/// Shipped as a seed only: the file on disk always wins, so the table can be
/// refreshed without a rebuild, but a fresh install still gets `GEOIP: CN`
/// working instead of silently sending every domestic address into the tunnel.
const SEED: &[u8] = include_bytes!("../data/cn-cidr.txt");

/// Where the table is looked for, in order: `%SMARTVPN_CN_TABLE%`, next to the
/// executable, the machine-wide base, then the per-user one. Both bases come
/// from [`sv_model::paths`], so a macOS run looks under `/Library` and `$HOME`
/// instead of building `%PROGRAMDATA%` paths that cannot exist there.
pub fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(p) = std::env::var("SMARTVPN_CN_TABLE") {
        out.push(PathBuf::from(p));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join(FILE_NAME));
        }
    }
    // The engine runs as root: the machine-wide copy is the one `install`
    // refreshes on every run, so it must be read before the per-user path.
    if let Some(path) = sv_model::paths::machine_file(FILE_NAME) {
        out.push(path);
    }
    if let Some(path) = sv_model::paths::user_file(FILE_NAME) {
        out.push(path);
    }
    out
}

/// Loads the first existing candidate. Returns how many ranges were read.
/// When no file exists the embedded seed is used and written out, so the next
/// run reads a real file the user can replace.
pub fn load_default() -> Option<usize> {
    for path in candidates() {
        if path.exists() {
            if let Ok(n) = load_file(&path) {
                return Some(n);
            }
        }
    }
    let nets: Vec<IpNet> = std::str::from_utf8(SEED)
        .ok()?
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .filter_map(|l| l.trim().parse().ok())
        .collect();
    if nets.is_empty() {
        return None;
    }
    let n = nets.len();
    *TABLE.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(nets));
    publish_seed();
    Some(n)
}

/// Publishes the embedded table where the next run will read it.
///
/// Windows keeps the shipped rule: only `%LOCALAPPDATA%`. macOS writes the
/// machine-wide copy when this process may (the root engine) and the user's own
/// copy otherwise, so a hand run as a normal user still leaves a file behind —
/// but never one relative to the working directory.
fn publish_seed() {
    // The load-default tests force the "no candidate exists" path on purpose;
    // without this the suite would write engine state into the host — a root
    // run would create `/Library/Application Support/SmartVPN` for real.
    if cfg!(test) {
        return;
    }
    #[cfg(windows)]
    {
        if let Some(dir) = sv_model::paths::user_dir() {
            let _ = sv_model::paths::ensure_private_dir(&dir);
            let _ = std::fs::write(dir.join(FILE_NAME), SEED);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(Some(dir)) = sv_model::paths::ensure_machine_dir() {
            if std::fs::write(dir.join(FILE_NAME), SEED).is_ok() {
                return;
            }
        }
        if let Some(dir) = sv_model::paths::user_dir() {
            let _ = sv_model::paths::ensure_private_dir(&dir);
            let _ = std::fs::write(dir.join(FILE_NAME), SEED);
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = SEED;
    }
}

/// The shipped table, for `install` to refresh the managed copy.
pub fn seed_text() -> &'static str {
    std::str::from_utf8(SEED).unwrap_or("")
}

pub fn load_file(path: &Path) -> std::io::Result<usize> {
    let text = std::fs::read_to_string(path)?;
    let nets: Vec<IpNet> = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .filter_map(|l| l.trim().parse().ok())
        .collect();
    if nets.is_empty() {
        // A file with no range in it is not a table. It parses, loads and turns
        // every `GEOIP: CN -> direct` rule into a never-match — the exact silent
        // failure the seed exists to prevent. Refusing it leaves the live table
        // alone and lets `load_default` fall through to the embedded seed.
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} contains no CIDR range", path.display()),
        ));
    }
    let n = nets.len();
    *TABLE.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(nets));
    Ok(n)
}

pub fn loaded() -> Option<usize> {
    TABLE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|t| t.len())
}

/// `None` means the table is not loaded, so the caller must not decide.
pub fn contains(ip: IpAddr) -> Option<bool> {
    let guard = TABLE.read().unwrap_or_else(|e| e.into_inner());
    let table = guard.as_ref()?;
    Some(table.iter().any(|net| net.contains(&ip)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_tmp(name: &str, body: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("{}-{}", name, std::process::id()));
        std::fs::write(&p, body).unwrap();
        p
    }

    /// `contains` may only answer from a table that is actually loaded. An
    /// unloaded table answering `false` would send every domestic address into
    /// the tunnel by way of a `GEOIP: CN` rule that never matches.
    #[test]
    fn an_unloaded_table_leaves_geoip_undecided() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();
        assert_eq!(
            loaded().is_some(),
            contains(ip).is_some(),
            "the answer and the table have to agree: loaded={:?} answer={:?}",
            loaded(),
            contains(ip)
        );
    }

    /// A zero-byte, blank or comment-only file used to load as a table of zero
    /// ranges, which silently turns every `GEOIP: CN -> direct` rule into a
    /// never-match. It is refused, and the refusal leaves the live table alone.
    #[test]
    fn a_table_with_no_range_is_refused() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let shipped = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/cn-cidr.txt");
        let live = load_file(&shipped).expect("the shipped table loads");
        assert!(live > 1000);
        for body in ["", "\n\n", "# only a comment\n", "not, a, cidr\n"] {
            let p = write_tmp("cn-zero", body);
            let err = load_file(&p).expect_err("no range is no table");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "got {err}");
            std::fs::remove_file(&p).ok();
        }
        assert_eq!(loaded(), Some(live), "a refusal changes nothing");
        assert_eq!(
            contains("223.5.5.5".parse().unwrap()),
            Some(true),
            "the table that was live is still live"
        );
    }

    #[test]
    fn the_shipped_table_contains_domestic_ipv6() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/cn-cidr.txt");
        assert!(load_file(&path).unwrap() > 5500, "dual-stack table has extra v6 rows");
        assert_eq!(contains("240e::1".parse().unwrap()), Some(true));
        assert_eq!(contains("2400:3200::1".parse().unwrap()), Some(true));
        assert_eq!(contains("2408:80f1::1".parse().unwrap()), Some(true));
        assert_eq!(contains("2606:4700:4700::1111".parse().unwrap()), Some(false));
    }

    #[test]
    fn loads_and_matches() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let p = write_tmp("cn-test", "# comment\n223.0.0.0/8\n1.0.1.0/24\n240e::/18\n");
        assert_eq!(load_file(&p).unwrap(), 3);
        assert_eq!(contains("223.5.5.5".parse().unwrap()), Some(true));
        assert_eq!(contains("1.1.1.1".parse().unwrap()), Some(false));
        assert_eq!(contains("240e::1".parse().unwrap()), Some(true));
        assert_eq!(contains("2400:3200::1".parse().unwrap()), Some(false));
        std::fs::remove_file(&p).ok();
    }
}

#[cfg(test)]
mod seed_tests {
    #[test]
    fn the_embedded_table_is_not_empty() {
        let text = std::str::from_utf8(super::SEED).expect("seed is utf-8");
        let nets = text
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .count();
        assert!(nets > 1000, "shipped table looks truncated: {nets} lines");
    }

    #[test]
    fn a_missing_override_still_yields_a_table() {
        // Point the override at a path that cannot exist; the seed must answer.
        let _env = super::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SMARTVPN_CN_TABLE", "Z:/definitely/not/here.txt");
        let n = super::load_default();
        std::env::remove_var("SMARTVPN_CN_TABLE");
        assert!(n.unwrap_or(0) > 1000);
    }

    /// The fall-through the refusal buys: an override that exists but holds no
    /// range — a truncated or hand-cleared `cn-cidr.txt` — must not become the
    /// live table. The seed answers instead, so `GEOIP: CN` keeps matching.
    #[test]
    fn an_empty_override_falls_back_to_the_seed() {
        let _env = super::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = std::env::temp_dir().join(format!("cn-zero-override-{}", std::process::id()));
        std::fs::write(&path, "").unwrap();
        std::env::set_var("SMARTVPN_CN_TABLE", &path);
        let n = super::load_default();
        std::env::remove_var("SMARTVPN_CN_TABLE");
        std::fs::remove_file(&path).ok();
        assert!(n.unwrap_or(0) > 1000, "the seed answers for an empty file: {n:?}");
    }
}
