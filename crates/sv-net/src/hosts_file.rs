//! The only place that writes the system hosts file.
//!
//! Writing exists on Windows and macOS, each with its own atomic swap and
//! resolver-cache flush; the remaining platforms report that instead of
//! rewriting a file nobody asked them to.
//!
//! Invariants:
//! - the target is never opened for writing; a sibling temp file is swapped in;
//! - every failure leaves the original bytes untouched;
//! - non-UTF-8 user bytes are preserved byte-for-byte (one byte <-> one char);
//! - identical content is not rewritten (no timestamp churn, no lock fights);
//! - a target the caller may not write (the system file without root) is
//!   refused before a single byte is touched.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use sv_smart::{block, clear as clear_text, conflicts, merge, validate_names, Entry};

use imp::replace_file;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRequest {
    /// First name is the probed one; the rest are aliases of the same row.
    pub names: Vec<String>,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPin {
    pub domain: String,
    pub reason: String,
}

/// A record kept from the previous round because this round could not confirm
/// it. Unlike [`SkippedPin`], the domain still has a working hosts record; the
/// warning is how the panel marks the round as degraded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinWarning {
    pub domain: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenPin {
    pub domain: String,
    pub ip: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub applied: bool,
    pub written: usize,
    pub conflicts: Vec<String>,
    pub skipped: Vec<SkippedPin>,
    pub warnings: Vec<PinWarning>,
    pub written_pins: Vec<WrittenPin>,
    /// The "do not dial this family" records of a single-family row. macOS only:
    /// Windows hosts take the whole name, so it never writes one.
    #[cfg(target_os = "macos")]
    pub blackholes: Vec<Blackhole>,
    pub error: Option<String>,
}

/// One unspecified-address record: the family the row forbids.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blackhole {
    pub domain: String,
    pub ip: String,
    /// `v4` for a `0.0.0.0` record (the name may not use IPv4), `v6` for `::`.
    pub family: String,
}

/// Applies the full desired pin set. Empty `requests` removes our section.
pub fn apply(requests: &[PinRequest]) -> Outcome {
    let path = default_path();
    apply_at(&path, requests, flush_resolver_cache)
}

/// Removes our section. Idempotent: no section is a success.
pub fn clear() -> Outcome {
    let path = default_path();
    apply_at(&path, &[], flush_resolver_cache)
}

fn default_path() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Ok(path) = std::env::var("SMARTVPN_HOSTS") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    system_hosts()
}

/// The hosts file this platform's resolver reads.
///
/// Windows builds the path from `SystemRoot`, because a profile-scoped copy
/// would be invisible to the system resolver. Every other platform keeps one
/// file at `/etc/hosts`; macOS writes the same managed block into it, and the
/// platforms with no writer refuse instead of rewriting it.
#[cfg(windows)]
fn system_hosts() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    PathBuf::from(root).join("System32\\drivers\\etc\\hosts")
}

#[cfg(not(windows))]
fn system_hosts() -> PathBuf {
    PathBuf::from("/etc/hosts")
}

/// Paths whose bytes were written but whose resolver-cache flush failed. The
/// next sync must retry the flush even when the content already matches, so the
/// flush is tracked by path rather than inferred from the file.
static FLUSH_PENDING: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn flush_pending_slot() -> &'static Mutex<HashSet<PathBuf>> {
    FLUSH_PENDING.get_or_init(|| Mutex::new(HashSet::new()))
}

fn set_flush_pending(path: &Path, pending: bool) {
    let mut paths = flush_pending_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if pending {
        paths.insert(path.to_path_buf());
    } else {
        paths.remove(path);
    }
}

fn is_flush_pending(path: &Path) -> bool {
    flush_pending_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(path)
}

/// Records that bytes landed while the resolver-cache flush is still owed.
///
/// The macOS writer can fail after the rename (the directory fsync), and a
/// later sync then sees bytes that already match and takes the no-op path. The
/// pending flag is what keeps the flush alive in that round, so the file never
/// ends up correct-but-never-flushed.
#[cfg(target_os = "macos")]
fn note_flush_pending(path: &Path) {
    set_flush_pending(path, true);
}

/// Retries a flush that an earlier successful write left pending. The bytes
/// already match, so this never rewrites the file; a repeated failure keeps the
/// flag set and stays visible in the outcome.
fn retry_pending_flush<F>(path: &Path, mut outcome: Outcome, flush: &F) -> Outcome
where
    F: Fn() -> Result<(), String>,
{
    if !is_flush_pending(path) {
        return outcome;
    }
    match flush() {
        Ok(()) => {
            set_flush_pending(path, false);
            outcome.error = None;
        }
        Err(why) => {
            outcome.error = Some(format!("hosts unchanged, DNS cache flush failed: {why}"));
        }
    }
    outcome
}

#[cfg(windows)]
fn flush_resolver_cache() -> Result<(), String> {
    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }
    let ok = unsafe { DnsFlushResolverCache() };
    if ok != 0 {
        Ok(())
    } else {
        Err("DnsFlushResolverCache returned 0".to_string())
    }
}

/// Both steps, in this order: `dscacheutil -flushcache` empties the Directory
/// Service cache, and the `HUP` makes mDNSResponder re-read `/etc/hosts`. A run
/// that did only one kept answering from the old block. Absolute paths because
/// this runs as root, where `PATH` is not the caller's.
///
/// Best effort like the Windows call: a failed step is reported, the bytes stay
/// written, and `commit` leaves the flush pending so the next sync retries it.
#[cfg(target_os = "macos")]
fn flush_resolver_cache() -> Result<(), String> {
    // `dscacheutil` is the flush that matters: it empties the Directory Service
    // cache the machine answers from. The HUP only makes mDNSResponder re-read
    // /etc/hosts, and on current macOS that process is not addressable by name -
    // killall exits 1 with "no matching processes". Treating that as a failure
    // armed a retry every few minutes for a write that had already landed, so
    // only dscacheutil can fail this step.
    let mut failures: Vec<String> = Vec::new();
    match std::process::Command::new("/usr/bin/dscacheutil")
        .args(["-flushcache"])
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => failures.push(format!("/usr/bin/dscacheutil -flushcache exited {status}")),
        Err(err) => failures.push(format!("/usr/bin/dscacheutil could not run: {err}")),
    }
    if let Err(err) = std::process::Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .status()
    {
        tracing::debug!("hosts: mDNSResponder HUP skipped: {err}");
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn flush_resolver_cache() -> Result<(), String> {
    Err("hosts management is not implemented on this platform".to_string())
}

/// One byte -> one char, and back. Keeps ANSI/GBK bytes intact.
fn decode_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn encode_bytes(text: &str) -> Result<Vec<u8>, String> {
    text.chars()
        .map(|c| {
            let value = c as u32;
            if value > 0xFF {
                Err(format!("unexpected non-byte character U+{value:04X}"))
            } else {
                Ok(value as u8)
            }
        })
        .collect()
}

fn looks_like_utf16(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) || bytes.contains(&0)
}

fn apply_at<F>(path: &Path, requests: &[PinRequest], flush: F) -> Outcome
where
    F: Fn() -> Result<(), String>,
{
    let original = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => return failed(format!("read {}: {err}", path.display())),
    };
    if looks_like_utf16(&original) {
        return failed(format!(
            "{} looks like UTF-16; refusing to rewrite it",
            path.display()
        ));
    }
    let existing = decode_bytes(&original);

    if requests.is_empty() {
        let desired = clear_text(&existing);
        if desired == existing {
            return retry_pending_flush(
                path,
                Outcome {
                    applied: true,
                    ..Outcome::default()
                },
                &flush,
            );
        }
        return commit(path, &desired, 0, Vec::new(), Vec::new(), &flush);
    }

    let names: Vec<String> = requests.iter().flat_map(|r| r.names.iter().cloned()).collect();
    if let Err(problem) = validate_names(&names) {
        return failed(problem);
    }
    let conflicts = conflicts(&existing, &names);

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for request in requests {
        let Some(domain) = request.names.first().cloned() else {
            continue;
        };
        let mut usable = Vec::with_capacity(request.names.len());
        for name in &request.names {
            if conflicts.iter().any(|c| c.eq_ignore_ascii_case(name)) {
                skipped.push(SkippedPin {
                    domain: name.clone(),
                    reason: "用户 hosts 已有同名记录".to_string(),
                });
            } else {
                usable.push(name.clone());
            }
        }
        if usable.is_empty() {
            continue;
        }
        for text in &request.ips {
            match text.trim().parse::<IpAddr>() {
                Ok(ip) => {
                    entries.push(Entry {
                        ip,
                        names: usable.clone(),
                    });
                }
                Err(_) => skipped.push(SkippedPin {
                    domain: domain.clone(),
                    reason: format!("地址无效: {text}"),
                }),
            }
        }
    }

    let desired_block = block(&entries);
    let desired = if desired_block.is_empty() {
        clear_text(&existing)
    } else {
        merge(&existing, &desired_block)
    };
    let written = desired_block
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count();

    if desired == existing {
        // The request list is not the section: multiple IPs per name and
        // duplicate requests collapse into one record each. Report what the
        // managed section actually holds, exactly as a real write does.
        let written_pins = scan_written_pins(&desired);
        return retry_pending_flush(
            path,
            Outcome {
                applied: true,
                written: written_pins.len(),
                conflicts,
                skipped,
                warnings: Vec::new(),
                written_pins,
                #[cfg(target_os = "macos")]
                blackholes: scan_blackholes(&desired),
                error: None,
            },
            &flush,
        );
    }
    commit(path, &desired, written, conflicts, skipped, &flush)
}

fn failed(error: String) -> Outcome {
    Outcome {
        applied: false,
        error: Some(error),
        ..Outcome::default()
    }
}

fn commit<F>(
    path: &Path,
    desired: &str,
    written: usize,
    conflicts: Vec<String>,
    skipped: Vec<SkippedPin>,
    flush: &F,
) -> Outcome
where
    F: Fn() -> Result<(), String>,
{
    let bytes = match encode_bytes(desired) {
        Ok(bytes) => bytes,
        Err(error) => return failed(error),
    };
    if let Err(error) = replace_file(path, &bytes) {
        return failed(error);
    }
    let written_pins = scan_written_pins(desired);
    let flush_error = flush().err();
    set_flush_pending(path, flush_error.is_some());
    Outcome {
        applied: true,
        written,
        conflicts,
        skipped,
        warnings: Vec::new(),
        written_pins,
        #[cfg(target_os = "macos")]
        blackholes: scan_blackholes(desired),
        error: flush_error.map(|why| format!("hosts written, DNS cache flush failed: {why}")),
    }
}

/// The unspecified-address records in the managed section. macOS only: no other
/// platform writes one.
#[cfg(target_os = "macos")]
fn scan_blackholes(text: &str) -> Vec<Blackhole> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line == sv_smart::START_MARKER {
            inside = true;
            continue;
        }
        if line == sv_smart::END_MARKER {
            break;
        }
        if !inside {
            continue;
        }
        let mut parts = line.splitn(2, '\t');
        if let (Some(ip), Some(name)) = (parts.next(), parts.next()) {
            let family = match ip.trim() {
                "::" => "v6",
                "0.0.0.0" => "v4",
                _ => continue,
            };
            if !name.is_empty() {
                out.push(Blackhole {
                    domain: name.to_string(),
                    ip: ip.trim().to_string(),
                    family: family.to_string(),
                });
            }
        }
    }
    out
}

/// The records present in the managed section after a successful write,
/// including the case where the bytes did not change.
fn scan_written_pins(text: &str) -> Vec<WrittenPin> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line == sv_smart::START_MARKER {
            inside = true;
            continue;
        }
        if line == sv_smart::END_MARKER {
            break;
        }
        if !inside {
            continue;
        }
        let mut parts = line.splitn(2, '\t');
        if let (Some(ip), Some(name)) = (parts.next(), parts.next()) {
            // The unspecified address is a deliberate "do not dial" record, not
            // an address the row chose.
            let blackhole = matches!(ip.trim(), "::" | "0.0.0.0");
            if !ip.is_empty() && !name.is_empty() && !blackhole {
                out.push(WrittenPin {
                    domain: name.to_string(),
                    ip: ip.to_string(),
                });
            }
        }
    }
    out
}

#[cfg(windows)]
mod imp {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, ReplaceFileW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    /// Test-only count of replace attempts per target. A byte-equal rewrite is
    /// indistinguishable from a no-op by content, so the flush-retry test needs
    /// to see that the writer was never entered.
    #[cfg(test)]
    fn replace_counts() -> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, u64>> {
        static COUNTS: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashMap<PathBuf, u64>>,
        > = std::sync::OnceLock::new();
        COUNTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
    }

    #[cfg(test)]
    pub(crate) fn replace_count(path: &Path) -> u64 {
        replace_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    pub fn replace_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
        #[cfg(test)]
        {
            *replace_counts()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(path.to_path_buf())
                .or_insert(0) += 1;
        }
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let temp = dir.join(format!(
            ".smartvpn-hosts-{}-{}.tmp",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let backup = temp.with_extension("bak");

        let result = write_temp(&temp, bytes).and_then(|()| swap_in(path, &temp, &backup));
        if result.is_err() && path.exists() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }

    fn write_temp(path: &Path, bytes: &[u8]) -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| format!("create {}: {err}", path.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("write {}: {err}", path.display()))?;
        file.sync_all()
            .map_err(|err| format!("flush {}: {err}", path.display()))?;
        Ok(())
    }

    /// What to do when `ReplaceFileW` failed. Pure so the recovery policy is
    /// testable without inducing a real Windows failure.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum AfterFailure {
        /// The target survived: our replacement is the only surplus copy.
        DiscardBackup,
        /// The target is gone and the backup holds the original: restore it.
        RestoreBackup,
        /// The target is gone and there is no backup: nothing to restore.
        NothingToRestore,
    }

    pub(crate) fn after_failure(target_exists: bool, backup_exists: bool) -> AfterFailure {
        match (target_exists, backup_exists) {
            (true, _) => AfterFailure::DiscardBackup,
            (false, true) => AfterFailure::RestoreBackup,
            (false, false) => AfterFailure::NothingToRestore,
        }
    }

    fn swap_in(target: &Path, temp: &Path, backup: &Path) -> Result<(), String> {
        let target_w = wide(target);
        let temp_w = wide(temp);
        let backup_w = wide(backup);
        let mut replace_error = String::new();

        for attempt in 0..2 {
            let ok = unsafe {
                ReplaceFileW(
                    target_w.as_ptr(),
                    temp_w.as_ptr(),
                    backup_w.as_ptr(),
                    0,
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok != 0 {
                let _ = std::fs::remove_file(backup);
                return Ok(());
            }
            // Capture the error before `exists` clobbers the last-error value.
            replace_error = failure("ReplaceFileW", target);
            match after_failure(target.exists(), backup.exists()) {
                AfterFailure::RestoreBackup => {
                    // Restore WITHOUT REPLACE: if another program recreated the
                    // target in the meantime, its file wins and we keep ours.
                    let restored = unsafe {
                        MoveFileExW(
                            backup_w.as_ptr(),
                            target_w.as_ptr(),
                            MOVEFILE_WRITE_THROUGH,
                        )
                    };
                    if restored == 0 {
                        let restore_error = failure("MoveFileExW", backup);
                        return Err(format!(
                            "{replace_error}; target missing and restoring {} failed: {restore_error}; original kept at {} and replacement at {}",
                            backup.display(),
                            backup.display(),
                            temp.display()
                        ));
                    }
                    return Err(format!(
                        "{replace_error}; original restored from {}",
                        backup.display()
                    ));
                }
                AfterFailure::DiscardBackup => {}
                // Nothing to restore and no target to retry against: a second
                // ReplaceFileW cannot help, go straight to the MoveFileExW
                // fallback below.
                AfterFailure::NothingToRestore => break,
            }
            if attempt == 0 {
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        let ok = unsafe {
            MoveFileExW(
                temp_w.as_ptr(),
                target_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            let _ = std::fs::remove_file(backup);
            return Ok(());
        }
        // Capture the error before `exists`/`remove_file` clobber it.
        let move_error = failure("MoveFileExW", target);
        // Only discard the backup when the original is still on disk. If the
        // target vanished, the backup is the only complete copy of it.
        let target_exists = target.exists();
        if target_exists {
            let _ = std::fs::remove_file(backup);
        }
        let backup_exists = backup.exists();
        Err(move_failure(
            &replace_error,
            &move_error,
            target_exists,
            backup_exists,
            backup,
            temp,
        ))
    }

    /// The message for a failed fallback swap. Pure so the "target and backup
    /// both missing" case is pinned by a test instead of a real failure.
    pub(crate) fn move_failure(
        replace_error: &str,
        move_error: &str,
        target_exists: bool,
        backup_exists: bool,
        backup: &Path,
        temp: &Path,
    ) -> String {
        if target_exists {
            format!("{replace_error}; {move_error}")
        } else if backup_exists {
            format!(
                "{replace_error}; {move_error}; target missing; original kept at {} and replacement at {}",
                backup.display(),
                temp.display()
            )
        } else {
            // Nothing was kept: never claim an original is at the backup.
            format!(
                "{replace_error}; {move_error}; target missing and no backup to restore; replacement kept at {}",
                temp.display()
            )
        }
    }

    fn wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn failure(call: &str, path: &Path) -> String {
        let code = unsafe { GetLastError() };
        format!("{call} on {} failed with Win32 error {code}", path.display())
    }
}

/// The macOS writer. `/etc/hosts` is root's and the resolver caches it, so the
/// swap and the flush are one operation: bytes that land without the flush are
/// a block the machine goes on ignoring.
#[cfg(target_os = "macos")]
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    /// Test-only count of replace attempts per target. A byte-equal rewrite is
    /// indistinguishable from a no-op by content, so the flush-retry test needs
    /// to see that the writer was never entered.
    #[cfg(test)]
    static REPLACE_COUNTS: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<PathBuf, u64>>,
    > = std::sync::LazyLock::new(|| {
        std::sync::Mutex::new(std::collections::HashMap::new())
    });

    #[cfg(test)]
    pub(crate) fn replace_count(path: &Path) -> u64 {
        REPLACE_COUNTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    /// Whether writing `path` is the privileged step that needs root: the
    /// platform's own hosts file. The `SMARTVPN_HOSTS` override and every test
    /// path name a file the caller already owns.
    pub(crate) fn privileged_target(path: &Path) -> bool {
        path == super::system_hosts().as_path()
    }

    /// Swaps `bytes` into `path` without ever opening the target for writing.
    ///
    /// In order: refuse a privileged target without root (before a byte is
    /// touched), write a sibling temp file at `0600`, give it the target's own
    /// mode and owner, fsync it, rename it over the target, fsync the
    /// directory. Anything that fails before the rename leaves the target's
    /// bytes and inode exactly as they were; there is no partially written
    /// hosts file to recover from.
    pub fn replace_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
        #[cfg(test)]
        {
            *REPLACE_COUNTS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(path.to_path_buf())
                .or_insert(0) += 1;
        }
        if privileged_target(path) && !crate::os::is_admin() {
            return Err(format!(
                "{} is root-owned; re-run with sudo (nothing was written)",
                path.display()
            ));
        }
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let temp = dir.join(format!(
            ".smartvpn-hosts-{}-{}.tmp",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let swapped = write_temp(&temp, bytes, path).and_then(|()| {
            fs::rename(&temp, path)
                .map_err(|err| format!("rename {} -> {}: {err}", temp.display(), path.display()))
        });
        let result = match swapped {
            Ok(()) => sync_dir(&dir).map_err(|err| {
                // The bytes are already living under the target's name, so the
                // resolver is still owed its flush even though this round
                // reports a failure. Without the flag the next sync would see
                // matching bytes, take the no-op path and never flush.
                super::note_flush_pending(path);
                err
            }),
            Err(err) => Err(err),
        };
        if result.is_err() {
            // Before the rename this removes the only file the failure
            // created; after it the temp name is already gone and this is a
            // no-op.
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn write_temp(temp: &Path, bytes: &[u8], target: &Path) -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(temp)
            .map_err(|err| format!("create {}: {err}", temp.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("write {}: {err}", temp.display()))?;
        adopt_metadata(&file, target);
        file.sync_all()
            .map_err(|err| format!("flush {}: {err}", temp.display()))
    }

    /// `0600` is right while the new bytes are being written and wrong the
    /// moment they become `/etc/hosts`: that file is `0644 root:wheel` and is
    /// read directly by processes that are not root. Best effort by design —
    /// the rename does not depend on it, and an unprivileged caller can only
    /// keep the mode and owner it already had.
    fn adopt_metadata(file: &File, target: &Path) {
        let Ok(meta) = fs::metadata(target) else {
            return;
        };
        let _ = file.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o7777));
        // SAFETY: `fchown` takes the fd of the temp file this module owns and
        // the two ids read back from the target's metadata; it touches nothing
        // else.
        let _ = unsafe { libc::fchown(file.as_raw_fd(), meta.uid(), meta.gid()) };
    }

    /// The rename lives in the directory entry, not in the file: without this a
    /// crash could leave the old name pointing at the old inode. A failure here
    /// is reported rather than swallowed, and the flush is marked pending
    /// because the bytes did land — the next sync owes the resolver a flush
    /// even when the content already matches.
    fn sync_dir(dir: &Path) -> Result<(), String> {
        let handle = File::open(dir).map_err(|err| format!("open {}: {err}", dir.display()))?;
        handle
            .sync_all()
            .map(|_| ())
            .map_err(|err| format!("hosts written but fsync {} failed: {err}", dir.display()))
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
mod imp {
    use std::path::Path;

    pub fn replace_file(_path: &Path, _bytes: &[u8]) -> Result<(), String> {
        Err("hosts management is not implemented on this platform".to_string())
    }
}

#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sv-hosts-{tag}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn temp_path(tag: &str) -> PathBuf {
        temp_dir(tag).join("hosts")
    }

    fn pin(name: &str, ip: &str) -> PinRequest {
        PinRequest {
            names: vec![name.to_string()],
            ips: vec![ip.to_string()],
        }
    }

    fn no_flush() -> Result<(), String> {
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn the_replace_recovery_policy_is_total() {
        use imp::{after_failure, AfterFailure};
        assert_eq!(after_failure(true, true), AfterFailure::DiscardBackup);
        assert_eq!(after_failure(true, false), AfterFailure::DiscardBackup);
        assert_eq!(after_failure(false, true), AfterFailure::RestoreBackup);
        assert_eq!(after_failure(false, false), AfterFailure::NothingToRestore);
    }

    #[test]
    fn non_utf8_user_bytes_survive_apply_and_clear() {
        let path = temp_path("non-utf8");
        std::fs::write(&path, b"# \xD6\xD0\xCE\xC4\r\n127.0.0.1 localhost\r\n").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush).applied);
        assert!(apply_at(&path, &[], no_flush).applied);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_noop_apply_still_reports_written_pins() {
        let path = temp_path("noop");
        std::fs::write(&path, "").unwrap();
        let first = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        let again = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        assert_eq!(first.written_pins, again.written_pins);
        assert_eq!(again.written_pins[0].ip, "203.0.113.9");
    }

    /// macOS publishes a "do not dial this family" record beside a single-family
    /// pin. It is written into the same managed section, reported on its own, and
    /// gone as soon as the row allows both families again.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_blackhole_is_written_reported_and_removed_with_its_row() {
        let path = temp_path("blackhole");
        std::fs::write(&path, "127.0.0.1 localhost\n10.0.0.9 keep.example\n").unwrap();
        let v4 = pin("a.example.com", "203.0.113.9");
        let hole = pin("a.example.com", "::");

        let first = apply_at(&path, &[v4.clone(), hole], no_flush);
        assert!(first.applied, "{first:?}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("203.0.113.9\ta.example.com"), "{text}");
        assert!(text.contains("::\ta.example.com"), "{text}");
        assert!(text.contains("10.0.0.9 keep.example"), "user lines stay: {text}");
        assert_eq!(first.written_pins.len(), 1, "the pin only: {first:?}");
        assert_eq!(first.blackholes.len(), 1, "{first:?}");
        assert_eq!(first.blackholes[0].domain, "a.example.com");
        assert_eq!(first.blackholes[0].ip, "::");
        assert_eq!(first.blackholes[0].family, "v6");

        // The row allows both families now: the record has to disappear.
        let second = apply_at(&path, &[v4], no_flush);
        assert!(second.applied, "{second:?}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("::\ta.example.com"), "blackhole removed: {text}");
        assert!(text.contains("203.0.113.9\ta.example.com"), "{text}");
        assert!(text.contains("10.0.0.9 keep.example"), "{text}");
        assert!(second.blackholes.is_empty(), "{second:?}");
    }

    #[test]
    fn a_noop_multi_ip_apply_reports_the_section_not_the_requests() {
        let path = temp_path("noop-multi");
        std::fs::write(&path, "").unwrap();
        let request = PinRequest {
            names: vec!["a.example.com".to_string()],
            ips: vec!["203.0.113.9".to_string(), "203.0.113.10".to_string()],
        };
        assert!(
            apply_at(&path, std::slice::from_ref(&request), no_flush).applied,
            "the first apply writes the section"
        );
        // A duplicate request produces no new record; the no-op must report
        // the section's two records, not one entry per request.
        let again = apply_at(&path, &[request.clone(), request], no_flush);
        assert!(again.applied, "{again:?}");
        assert_eq!(again.written, 2);
        assert_eq!(again.written_pins.len(), 2);
        let mut ips: Vec<&str> = again
            .written_pins
            .iter()
            .map(|pin| pin.ip.as_str())
            .collect();
        ips.sort_unstable();
        assert_eq!(ips, vec!["203.0.113.10", "203.0.113.9"]);
    }

    #[test]
    fn ipv6_is_written_without_brackets() {
        let path = temp_path("v6");
        std::fs::write(&path, "").unwrap();
        let outcome = apply_at(&path, &[pin("v6.example.com", "2606:4700::1")], no_flush);
        assert!(outcome.applied, "{outcome:?}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("2606:4700::1\tv6.example.com"), "{text}");
    }

    #[test]
    fn a_user_conflict_is_skipped_and_reported() {
        let path = temp_path("conflict");
        std::fs::write(&path, "203.0.113.9 a.example.com\r\n").unwrap();
        let outcome = apply_at(
            &path,
            &[pin("a.example.com", "203.0.113.10"), pin("b.example.com", "203.0.113.11")],
            no_flush,
        );
        assert!(outcome.applied, "{outcome:?}");
        assert_eq!(outcome.conflicts, vec!["a.example.com".to_string()]);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("b.example.com"), "{text}");
        assert!(!text.contains("203.0.113.10"), "{text}");
    }

    #[test]
    fn one_request_publishes_every_name() {
        let path = temp_path("aliases");
        std::fs::write(&path, "").unwrap();
        let request = PinRequest {
            names: vec!["example.com".to_string(), "www.example.com".to_string()],
            ips: vec!["203.0.113.9".to_string()],
        };
        let outcome = apply_at(&path, &[request], no_flush);
        assert!(outcome.applied, "{outcome:?}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("203.0.113.9\texample.com"), "{text}");
        assert!(text.contains("203.0.113.9\twww.example.com"), "{text}");
        assert_eq!(outcome.written_pins.len(), 2);
    }

    #[test]
    fn a_conflicting_alias_does_not_drop_the_primary_name() {
        let path = temp_path("alias-conflict");
        std::fs::write(&path, "203.0.113.5 www.example.com\n").unwrap();
        let request = PinRequest {
            names: vec!["example.com".to_string(), "www.example.com".to_string()],
            ips: vec!["203.0.113.9".to_string()],
        };
        let outcome = apply_at(&path, &[request], no_flush);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("203.0.113.9\texample.com"), "{text}");
        assert!(!text.contains("203.0.113.9\twww.example.com"), "{text}");
        assert!(outcome.skipped.iter().any(|s| s.domain == "www.example.com"));
    }

    #[test]
    fn clearing_without_a_section_is_a_quiet_success() {
        let path = temp_path("nothing");
        let before = b"127.0.0.1 localhost\r\n";
        std::fs::write(&path, before).unwrap();
        let outcome = apply_at(&path, &[], no_flush);
        assert!(outcome.applied, "{outcome:?}");
        assert_eq!(outcome.error, None);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            imp::replace_count(&path),
            0,
            "no marker means the writer is never entered"
        );
    }

    #[test]
    fn a_utf16_file_is_refused() {
        let path = temp_path("utf16");
        std::fs::write(&path, [0xFF, 0xFE, b'a', 0, b'\r', 0, b'\n', 0]).unwrap();
        let outcome = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        assert!(!outcome.applied, "{outcome:?}");
        assert!(outcome.error.unwrap_or_default().contains("UTF-16"));
    }

    #[test]
    fn a_missing_directory_reports_an_error() {
        let dir = temp_dir("missing");
        let path = dir.join("no-such").join("hosts");
        let outcome = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        assert!(!outcome.applied, "{outcome:?}");
    }

    #[test]
    fn invalid_names_are_rejected_before_writing() {
        let path = temp_path("bad-name");
        std::fs::write(&path, "").unwrap();
        let outcome = apply_at(&path, &[pin("a#b.example", "203.0.113.9")], no_flush);
        assert!(!outcome.applied, "{outcome:?}");
    }

    #[test]
    fn a_failed_flush_is_retried_without_rewriting_the_file() {
        let path = temp_path("flush-retry");
        std::fs::write(&path, "").unwrap();
        let flush_calls = AtomicU64::new(0);
        let flush = || {
            if flush_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err("injected flush failure".to_string())
            } else {
                Ok(())
            }
        };

        let first = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], &flush);
        assert!(first.applied, "{first:?}");
        assert!(
            first
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("DNS cache flush failed"),
            "the failed flush must stay visible: {first:?}"
        );
        assert_eq!(
            imp::replace_count(&path),
            1,
            "the first apply writes once"
        );
        let written = std::fs::read(&path).unwrap();

        // The bytes already match, so only the pending flush may run.
        let second = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], &flush);
        assert!(second.applied, "{second:?}");
        assert_eq!(
            second.error, None,
            "a succeeding flush must clear the error: {second:?}"
        );
        assert_eq!(
            flush_calls.load(Ordering::SeqCst),
            2,
            "the second apply must retry the flush"
        );
        assert_eq!(
            imp::replace_count(&path),
            1,
            "the flush retry must not rewrite the file"
        );
        assert_eq!(std::fs::read(&path).unwrap(), written);
    }

    #[cfg(windows)]
    #[test]
    fn a_missing_target_and_backup_never_claim_an_original_was_kept() {
        use imp::move_failure;

        let backup = Path::new("hosts.bak");
        let temp = Path::new("hosts.tmp");
        let nothing = move_failure(
            "ReplaceFileW failed",
            "MoveFileExW failed",
            false,
            false,
            backup,
            temp,
        );
        assert!(!nothing.contains("original kept"), "{nothing}");
        assert!(nothing.contains("no backup to restore"), "{nothing}");
        assert!(
            nothing.contains("replacement kept at hosts.tmp"),
            "{nothing}"
        );

        let with_backup = move_failure(
            "ReplaceFileW failed",
            "MoveFileExW failed",
            false,
            true,
            backup,
            temp,
        );
        assert!(
            with_backup.contains("original kept at hosts.bak"),
            "{with_backup}"
        );
    }

    /// The whole point of the swap: our block arrives, and everything that was
    /// already there — lines, comments and the file's own line endings — is
    /// byte-for-byte what it was.
    #[test]
    fn the_block_is_inserted_once_and_the_user_lines_keep_their_endings() {
        let path = temp_path("surround");
        let before = "# 用户注释\r\n127.0.0.1 localhost\r\n::1 ip6-localhost\r\n";
        std::fs::write(&path, before).unwrap();
        let outcome = apply_at(
            &path,
            &[
                pin("a.example.com", "203.0.113.9"),
                pin("b.example.com", "203.0.113.10"),
            ],
            no_flush,
        );
        assert!(outcome.applied, "{outcome:?}");
        let expected = format!(
            "{before}\r\n{}\r\n203.0.113.9\ta.example.com\r\n203.0.113.10\tb.example.com\r\n{}\r\n",
            sv_smart::START_MARKER,
            sv_smart::END_MARKER
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        assert_eq!(outcome.written_pins.len(), 2);
    }

    /// A later round replaces our old block rather than appending a second
    /// one, while the user's own line survives exactly.
    #[test]
    fn a_replaced_block_keeps_the_user_lines_and_only_the_new_pins() {
        let path = temp_path("replace");
        let before = "127.0.0.1 localhost\n";
        std::fs::write(&path, before).unwrap();
        assert!(
            apply_at(&path, &[pin("old.example.com", "203.0.113.9")], no_flush).applied,
            "the first round must write"
        );
        let outcome = apply_at(
            &path,
            &[pin("new.example.com", "203.0.113.10")],
            no_flush,
        );
        assert!(outcome.applied, "{outcome:?}");
        let expected = format!(
            "{before}\n{}\n203.0.113.10\tnew.example.com\n{}\n",
            sv_smart::START_MARKER,
            sv_smart::END_MARKER
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        assert_eq!(outcome.written_pins.len(), 1);
        assert_eq!(outcome.written_pins[0].domain, "new.example.com");
    }

    #[test]
    fn a_second_apply_with_the_same_pins_is_byte_identical() {
        let path = temp_path("idempotent");
        std::fs::write(&path, "127.0.0.1 localhost\r\n").unwrap();
        let request = pin("a.example.com", "203.0.113.9");
        let first = apply_at(&path, std::slice::from_ref(&request), no_flush);
        assert!(first.applied, "{first:?}");
        let once = std::fs::read(&path).unwrap();
        let again = apply_at(&path, std::slice::from_ref(&request), no_flush);
        assert!(again.applied, "{again:?}");
        assert_eq!(std::fs::read(&path).unwrap(), once);
        assert_eq!(again.written_pins.len(), 1);
        assert_eq!(
            imp::replace_count(&path),
            1,
            "identical content must not be rewritten"
        );
    }

    /// Quit must not leave a trace: the bytes that were on disk before the
    /// engine started are the bytes that must be on disk after `clear`.
    #[test]
    fn clear_restores_the_bytes_from_before_the_first_apply() {
        let path = temp_path("restore");
        let before = "# 用户注释\r\n127.0.0.1 localhost\r\n";
        std::fs::write(&path, before).unwrap();
        let applied = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        assert!(applied.applied, "{applied:?}");
        assert_ne!(
            std::fs::read(&path).unwrap(),
            before.as_bytes(),
            "the managed block must have landed"
        );
        let cleared = apply_at(&path, &[], no_flush);
        assert!(cleared.applied, "{cleared:?}");
        assert_eq!(std::fs::read(&path).unwrap(), before.as_bytes());
    }

    #[test]
    fn a_file_without_a_block_gains_exactly_one() {
        let path = temp_path("one-block");
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let outcome = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        assert!(outcome.applied, "{outcome:?}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches(sv_smart::START_MARKER).count(), 1, "{text}");
        assert_eq!(text.matches(sv_smart::END_MARKER).count(), 1, "{text}");
    }

    /// The publish is a rename, not a rewrite: the target's inode changes, and
    /// the file comes back with its own mode. An in-place write of the same
    /// bytes passes every other test here, so this is the one that proves the
    /// swap happened.
    #[cfg(unix)]
    #[test]
    fn the_swap_publishes_a_new_inode() {
        use std::os::unix::fs::MetadataExt;
        let path = temp_path("inode");
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let before = std::fs::metadata(&path).unwrap();
        assert!(
            apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush).applied,
            "the first apply must write"
        );
        let after = std::fs::metadata(&path).unwrap();
        assert_ne!(before.ino(), after.ino(), "the bytes arrive as a new inode");
        assert_eq!(
            before.mode() & 0o7777,
            after.mode() & 0o7777,
            "and the target keeps the mode it had"
        );

        // The identical second round must not churn the file at all.
        assert!(
            apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush).applied,
            "the second apply is a no-op, not a failure"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            after.ino(),
            "matching content leaves the inode alone"
        );
    }

    /// `0600` protects the temp while it is being written; the published
    /// target must instead keep both the mode and ownership it already had.
    #[cfg(unix)]
    #[test]
    fn the_swap_keeps_the_target_mode_and_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path = temp_path("metadata");
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = std::fs::metadata(&path).unwrap();
        let outcome = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        assert!(outcome.applied, "{outcome:?}");
        let after = std::fs::metadata(&path).unwrap();
        assert_eq!(after.mode() & 0o7777, 0o640);
        assert_eq!(after.mode() & 0o7777, before.mode() & 0o7777);
        assert_eq!(after.uid(), before.uid(), "the owner id must survive");
        assert_eq!(after.gid(), before.gid(), "the group id must survive");
    }

    /// A refused swap has to leave the target exactly as it was: same inode, same
    /// bytes, no leftover sibling. The immutable flag stands in for a write the
    /// caller may not make, because it stops the rename for root too, which a
    /// mode bit would not.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_refused_rename_leaves_the_target_untouched() {
        use std::os::unix::fs::MetadataExt;
        let path = temp_path("locked");
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let dir = path.parent().expect("a temp path has a parent");
        let before_bytes = std::fs::read(&path).unwrap();
        let before_ino = std::fs::metadata(&path).unwrap().ino();

        chflags(&path, "uchg");
        let outcome = apply_at(&path, &[pin("a.example.com", "203.0.113.9")], no_flush);
        chflags(&path, "nouchg");

        assert!(
            !outcome.applied,
            "the swap must report a failure, not a silent success: {outcome:?}"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before_bytes,
            "not one byte of the target changed: {outcome:?}"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            before_ino,
            "and the inode is the one the reader already had"
        );
        let left: Vec<String> = std::fs::read_dir(dir)
            .expect("the directory is readable")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".smartvpn-hosts-"))
            .collect();
        assert!(left.is_empty(), "a failed swap removes its temp file: {left:?}");
    }

    #[cfg(target_os = "macos")]
    fn chflags(path: &Path, flag: &str) {
        let status = std::process::Command::new("/usr/bin/chflags")
            .arg(flag)
            .arg(path)
            .status()
            .expect("chflags is part of the system");
        assert!(
            status.success(),
            "chflags {flag} on {} failed",
            path.display()
        );
    }
}

/// Off Windows the read path is the platform's one hosts file. It is also the
/// file whose absence logged three warnings per macOS start, so the assertion is
/// about the path that is actually opened, not a helper's shape.
#[cfg(all(test, not(windows)))]
mod platform_tests {
    use super::*;

    #[test]
    fn the_hosts_path_is_the_platform_file() {
        // `default_path` answers this behind the debug-only `SMARTVPN_HOSTS`
        // override, so the assertion is about the platform file itself: what a
        // caller has exported must not change what the engine reads.
        assert_eq!(system_hosts(), PathBuf::from("/etc/hosts"));
        assert!(
            system_hosts().exists(),
            "every unix keeps one; a missing one is a broken machine, not a path to guess"
        );
    }

    /// The root gate is about the target, not the caller's mood: only the
    /// platform's own hosts file needs root, so the `SMARTVPN_HOSTS` override
    /// and every test path stay writable without it.
    #[cfg(target_os = "macos")]
    #[test]
    fn only_the_system_hosts_file_needs_root() {
        assert!(imp::privileged_target(&system_hosts()));
        assert!(!imp::privileged_target(Path::new("/tmp/hosts")));
    }

    #[cfg(target_os = "macos")]
    fn md5(path: &Path) -> String {
        let output = std::process::Command::new("/sbin/md5")
            .arg("-q")
            .arg(path)
            .output()
            .expect("/sbin/md5 is part of macOS");
        assert!(
            output.status.success(),
            "md5 {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("md5 prints ASCII")
            .trim()
            .to_string()
    }

    /// The machine-level proof the temp-file tests cannot give: add our block
    /// to the resolver's real `/etc/hosts`, remove it, and come back to the
    /// exact md5 we started with. The first clear normalises away a stale
    /// section from an interrupted earlier run, so the recorded baseline is
    /// the user's current hosts file rather than an old copy of ours.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes the real /etc/hosts; run this test binary with sudo"]
    fn the_real_hosts_file_round_trip_is_byte_exact() {
        assert!(
            crate::os::is_admin(),
            "run this ignored test's binary with sudo"
        );
        let path = system_hosts();
        let normalized = apply_at(&path, &[], flush_resolver_cache);
        assert!(normalized.applied, "{normalized:?}");
        let before = md5(&path);

        let applied = apply_at(
            &path,
            &[PinRequest {
                names: vec!["smartvpn-hosts-selftest.invalid".to_string()],
                ips: vec!["203.0.113.9".to_string()],
            }],
            flush_resolver_cache,
        );
        assert!(applied.applied, "{applied:?}");
        assert_eq!(applied.written_pins.len(), 1, "{applied:?}");
        let with_block = std::fs::read_to_string(&path).unwrap();
        assert!(
            with_block.contains(sv_smart::START_MARKER),
            "the managed block must land: {with_block}"
        );
        assert!(
            with_block.contains("203.0.113.9\tsmartvpn-hosts-selftest.invalid"),
            "the self-test pin must land: {with_block}"
        );

        let cleared = apply_at(&path, &[], flush_resolver_cache);
        assert!(cleared.applied, "{cleared:?}");
        let after = md5(&path);
        assert_eq!(before, after, "clear must restore /etc/hosts byte-for-byte");
        println!("/etc/hosts md5 before: {before}");
        println!("/etc/hosts md5 after:  {after}");
    }
}
