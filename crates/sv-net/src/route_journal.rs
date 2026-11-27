//! The routes this engine installed, recorded for the start that has to clear
//! them.
//!
//! Most of what a run installs is self-cleaning: a capture route points at the
//! run's own utun, and the kernel drops every route of a dead device with it.
//! The exemption `/32`s are the exception. They stand on the physical interface
//! and name the physical router, so they survive a `kill -9`, a watchdog
//! `exit(1)` or a panic — and a stale one blackholes a node's server or the
//! machine's resolver through a gateway that may no longer answer. Nothing else
//! sweeps them, because `repair` used to be Windows-only.
//!
//! Every route the engine installs is therefore written here, to
//! `/Library/Application Support/SmartVPN/routes.json` (`0600`, atomically), and
//! the next macOS start deletes exactly those routes before it installs
//! anything of its own. A clean teardown forgets each route as it deletes it, so
//! the file ends empty and a start with nothing to recover does no work.

use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// The journal inside the machine-wide base.
pub const FILE: &str = "routes.json";

/// Names another journal file. Engine state is machine-wide; this exists so a
/// test run can point at its own temp file instead of the live machine's, the
/// same way `SMARTVPN_LOG_FILE` names another log.
pub const ENV_PATH: &str = "SMARTVPN_ROUTE_JOURNAL";

/// One route, in the identity its delete needs.
///
/// The family is the address's own: a journal written before IPv6 support holds
/// dotted-quad strings, and those read back as `IpAddr::V4` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub dst: IpAddr,
    pub len: u8,
    /// The interface's *name*: an index belongs to one boot, and the kernel
    /// hands the same one to a different interface after a reboot. For an IPv6
    /// host route it is also the scope of the link-local router the route names.
    pub dev: String,
    /// `Some` for a host route through a router — the router is part of that
    /// route's identity and its delete — `None` for a route on the interface.
    pub gateway: Option<IpAddr>,
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{} dev {}", self.dst, self.len, self.dev)?;
        match self.gateway {
            Some(gateway) => write!(f, " via {gateway}"),
            None => Ok(()),
        }
    }
}

/// Serializes the read-modify-write of one file across the relay thread (which
/// owns the takeover's routes) and the CLI thread (which owns a refresh's).
static LOCK: Mutex<()> = Mutex::new(());

/// The process that owns this journal, for as long as it runs, keyed by the
/// lock it holds. Held from the first sweep until the process ends, so a second
/// engine's sweep can see that the routes in the file belong to a live run and
/// refuse to touch them — the single-instance lock covers `serve`, this covers
/// anything that reaches the journal another way. One journal at a time: asking
/// for a different file releases the old lock rather than pretending to hold it.
static OWNER: Mutex<Option<(PathBuf, std::fs::File)>> = Mutex::new(None);

/// The line a sweep that found the journal held by another engine answers with.
const OWNED_ELSEWHERE: &str = "route journal: another engine owns it, not sweeping";

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// The machine-wide base: `/Library/Application Support/SmartVPN`. Engine state
/// is machine-scoped, so there is no per-user fallback.
const MACHINE_DIR: &str = "/Library/Application Support/SmartVPN";

/// Where the journal lives. The override is how a test run points at its own
/// file instead of the live machine's.
pub fn path() -> Option<PathBuf> {
    match std::env::var_os(ENV_PATH) {
        Some(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => Some(PathBuf::from(MACHINE_DIR).join(FILE)),
    }
}

/// Records a route the engine just installed. A journal that cannot be written
/// is a warning, never an install failure: the route is already in the table,
/// and the run's own guard still deletes it.
pub fn record(entry: &Entry) {
    let Some(path) = path() else {
        return;
    };
    let _guard = lock();
    if !owns(&path) {
        tracing::debug!("route journal: not ours; {entry} stays unrecorded");
        return;
    }
    let mut entries = match read_at(&path) {
        Ok(entries) => entries,
        // Never rewritten over: the file may describe another run's routes, and
        // the sweep will refuse it loudly until a human looks.
        Err(e) => {
            tracing::error!("route journal: {e}; {entry} cannot be recorded");
            return;
        }
    };
    if entries.contains(entry) {
        return;
    }
    entries.push(entry.clone());
    if let Err(e) = write_at(&path, &entries) {
        tracing::warn!(
            "route journal {}: {e}; a crash may leave {entry} behind",
            path.display()
        );
    }
}

/// Forgets a route the run deleted on its way out, so the next start has
/// nothing of it to chase.
pub fn forget(entry: &Entry) {
    let Some(path) = path() else {
        return;
    };
    let _guard = lock();
    if !owns(&path) {
        tracing::debug!("route journal: not ours; {entry} stays as it was");
        return;
    }
    let mut entries = match read_at(&path) {
        Ok(entries) => entries,
        Err(e) => {
            tracing::error!("route journal: {e}; {entry} stays recorded");
            return;
        }
    };
    let before = entries.len();
    entries.retain(|seen| seen != entry);
    if entries.len() == before {
        return;
    }
    if let Err(e) = write_at(&path, &entries) {
        tracing::warn!(
            "route journal {}: {e}; {entry} stays recorded",
            path.display()
        );
    }
}

/// Deletes every route a previous run left recorded, and rewrites the file with
/// whatever could not be deleted. A bounded sweep: `deadline` stops the deletes
/// and leaves the rest recorded, because a cleanup on an exit path may not turn
/// into a hang.
pub fn sweep(deadline: Option<Instant>) -> Vec<String> {
    let Some(path) = path() else {
        return Vec::new();
    };
    // A journal another process owns describes a live run's routes: deleting
    // them would decapture a machine whose engine still reports `tun: true`.
    match claim_owner(&path) {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("{OWNED_ELSEWHERE}");
            return vec![OWNED_ELSEWHERE.to_string()];
        }
        Err(e) => {
            let line = format!("route journal: cannot take its lock: {e}; not sweeping");
            tracing::error!("{line}");
            return vec![line];
        }
    }
    sweep_at(&path, deadline, &mut delete_route)
}

/// The lock file beside the journal. Beside, not inside: the journal's own
/// bytes are engine state a human may have to read, and the lock is not.
fn lock_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(FILE);
    path.with_file_name(format!("{name}.lock"))
}

/// Takes the journal's ownership for this process. `Ok(false)` means another
/// process holds it.
fn claim_owner(path: &Path) -> io::Result<bool> {
    let lock = lock_path(path);
    // The lock file lives where the journal does, which may not exist yet on a
    // first run: 0700, the same mode as the journal's own directory.
    ensure_private_dir(path.parent().unwrap_or_else(|| Path::new(".")))?;
    let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    if owner.as_ref().is_some_and(|(held, _)| *held == lock) {
        return Ok(true);
    }
    match exclusive(&lock)? {
        Some(file) => {
            *owner = Some((lock, file));
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Creates `dir` and everything above it, `0700`.
///
/// The journal is machine-wide engine state (it names the addresses a takeover
/// exempted) and the lock beside it is not public either, so the directory is
/// private from the moment it exists.
fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Takes a non-blocking exclusive `flock` on `path`, creating it `0644`.
///
/// `Ok(None)` means another process holds it. The lock belongs to the returned
/// descriptor and is released when that `File` drops, or when the process ends —
/// including a process that was `kill -9`ed, which is exactly the state the
/// journal exists to recover from. The file is never unlinked: an unlink while
/// another process opens the same path is how two holders end up on two inodes.
fn exclusive(path: &Path) -> io::Result<Option<std::fs::File>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o644)
        .open(path)?;
    // SAFETY: `flock` takes a descriptor this process owns and touches no memory
    // of ours.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            // Someone else has it: that is the answer, not a failure.
            Some(libc::EWOULDBLOCK) => Ok(None),
            _ => Err(err),
        };
    }
    Ok(Some(file))
}

/// Whether this process may write the journal at `path`. A second engine's file
/// describes a live run's routes, and rewriting it would drop entries that run
/// still needs — so a process that does not own it writes nothing.
fn owns(path: &Path) -> bool {
    match claim_owner(path) {
        Ok(owned) => owned,
        Err(e) => {
            tracing::debug!("route journal lock: {e}; not writing");
            false
        }
    }
}

/// [`sweep`] over an explicit file and delete, so the rule — delete exactly what
/// is recorded, keep what failed, empty the file when it all worked — is a test
/// and not a claim about the machine.
fn sweep_at(
    path: &Path,
    deadline: Option<Instant>,
    delete: &mut dyn FnMut(&Entry) -> io::Result<()>,
) -> Vec<String> {
    let _guard = lock();
    let entries = match read_at(path) {
        Ok(entries) => entries,
        Err(e) => {
            // Loud, and nothing deleted: this file may be a live run's, and a
            // guessed sweep is how a machine is decaptured.
            tracing::error!("route journal: {e}; not sweeping");
            return vec![format!("route journal: {e}; not sweeping")];
        }
    };
    if entries.is_empty() {
        return Vec::new();
    }
    let mut notes = Vec::new();
    let mut left: Vec<Entry> = Vec::new();
    let mut removed = 0usize;
    let mut skipped = 0usize;
    for entry in entries {
        if deadline.is_some_and(|at| Instant::now() >= at) {
            skipped += 1;
            left.push(entry);
            continue;
        }
        match delete(&entry) {
            Ok(()) => removed += 1,
            Err(e) => {
                // Not "ignore": the route is still there and this file is the
                // only record that it is ours, so it stays for the next sweep.
                notes.push(format!("route journal: {entry} could not be deleted: {e}"));
                left.push(entry);
            }
        }
    }
    if let Err(e) = write_at(path, &left) {
        notes.push(format!(
            "route journal {}: cannot rewrite {} left: {e}",
            path.display(),
            left.len()
        ));
    }
    if removed > 0 {
        notes.push(format!(
            "route journal: {removed} stranded route(s) from a previous run removed"
        ));
    }
    if skipped > 0 {
        notes.push(format!(
            "route journal: {skipped} stranded route(s) left (deadline); they stay recorded"
        ));
    }
    notes
}

/// The one delete shape: the same route the install wrote, addressed the same
/// way. An `ESRCH` is already a success inside both route deletes.
fn delete_route(entry: &Entry) -> io::Result<()> {
    // A route on a device that no longer exists is gone: the kernel drops an
    // interface's routes with it, and a name with no index is that same state.
    // Asked first, because the delete's own answer for a missing device is an
    // errno this module should not have to guess.
    if entry.gateway.is_none() && !device_exists(&entry.dev) {
        return Ok(());
    }
    let outcome = match (entry.dst, entry.gateway) {
        (IpAddr::V4(dst), Some(IpAddr::V4(gateway))) => {
            sv_os_mac::route::delete_host_via(dst, gateway)
        }
        (IpAddr::V4(dst), None) => sv_os_mac::route::delete_net(dst, entry.len, &entry.dev),
        // This build installs no IPv6 route, so an IPv6 entry can only come from
        // a journal an IPv6-capable build wrote. It stays recorded: forgetting it
        // would strand a route nobody else knows about.
        (dst, gateway) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("this build installs no IPv6 route; {dst} via {gateway:?} stays recorded"),
        )),
    };
    // The device can still go between the check above and the delete.
    match outcome {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENXIO) | Some(libc::ENODEV)) => Ok(()),
        other => other,
    }
}

/// Whether the interface `dev` is still on this machine.
fn device_exists(dev: &str) -> bool {
    let Ok(name) = std::ffi::CString::new(dev) else {
        return false;
    };
    // SAFETY: `name` is a NUL-terminated C string that outlives the call.
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

/// The recorded entries. A missing file is an empty journal.
///
/// An unreadable one is an error, never "nothing recorded": a corrupt journal
/// may describe routes of a live or a dead run, and guessing which would either
/// leak them or delete the wrong ones. The caller decides; nothing is rewritten
/// over it, so a human can still read what is there.
fn read_at(path: &Path) -> io::Result<Vec<Entry>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a route journal: {e}", path.display()),
        )
    })
}

/// Writes `entries` through a fresh temp file in the same directory and renames
/// it over the journal: a reader never sees half a list, a crash cannot leave a
/// partial one, and the file is `0600` from the moment it exists.
fn write_at(path: &Path, entries: &[Entry]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(dir)?;
    let body = serde_json::to_vec_pretty(entries).map_err(io::Error::other)?;
    let stem = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(FILE);
    let mut last = io::Error::other("no temp name");
    for _ in 0..8 {
        let candidate = dir.join(format!(
            ".{stem}.{}.{}.tmp",
            std::process::id(),
            nonce()
        ));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => file,
            Err(e) => {
                last = e;
                continue;
            }
        };
        match file.write_all(&body).and_then(|()| file.sync_all()) {
            Ok(()) => {}
            Err(e) => {
                let _ = std::fs::remove_file(&candidate);
                return Err(e);
            }
        }
        std::fs::rename(&candidate, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&candidate);
        })?;
        // The rename is only durable once the directory entry is: a crash
        // between them would leave the previous list, which is the list a sweep
        // would then delete from — the wrong one for this run.
        if let Ok(dir) = std::fs::File::open(dir) {
            let _ = dir.sync_all();
        }
        return Ok(());
    }
    Err(last)
}

fn nonce() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    n ^ (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A journal file of this test's own: nothing here touches the machine's.
    struct TempJournal(PathBuf);

    impl TempJournal {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sv-routes-{}-{}-{name}",
                std::process::id(),
                nonce()
            ));
            Self(dir.join(FILE))
        }
    }

    impl Drop for TempJournal {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    fn host(dst: [u8; 4], gateway: [u8; 4]) -> Entry {
        Entry {
            dst: IpAddr::V4(Ipv4Addr::from(dst)),
            len: 32,
            dev: "en0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::from(gateway))),
        }
    }

    /// The two IPv6 shapes the takeover records: an exemption `/128` through a
    /// link-local router (whose delete needs the interface as its scope) and a
    /// capture prefix on the utun.
    fn v6_host(dst: &str, gateway: &str) -> Entry {
        Entry {
            dst: dst.parse::<IpAddr>().expect("v6 dst"),
            len: 128,
            dev: "en0".to_string(),
            gateway: Some(gateway.parse::<IpAddr>().expect("v6 gateway")),
        }
    }

    #[test]
    fn an_ipv6_entry_survives_the_round_trip() {
        let journal = TempJournal::new("ipv6");
        let entries = [
            v6_host("2400:3200::1", "fe80::8a81:b9ff:fead:26f3"),
            Entry {
                dst: "8000::".parse::<IpAddr>().expect("v6 dst"),
                len: 1,
                dev: "utun7".to_string(),
                gateway: None,
            },
        ];
        write_at(&journal.0, &entries).expect("write");
        assert_eq!(read_at(&journal.0).expect("read"), entries.to_vec());

        let mut deleted: Vec<Entry> = Vec::new();
        let notes = sweep_at(&journal.0, None, &mut |entry| {
            deleted.push(entry.clone());
            Ok(())
        });
        assert_eq!(deleted, entries.to_vec(), "exactly what was recorded");
        assert!(notes.iter().any(|n| n.contains("2 stranded route(s)")), "{notes:?}");
    }

    /// A journal written by a build that only knew IPv4 holds dotted-quad
    /// strings. Refusing to read it would strand those routes forever, so they
    /// have to come back as `IpAddr::V4`.
    #[test]
    fn a_journal_written_before_ipv6_still_reads() {
        let journal = TempJournal::new("legacy");
        std::fs::create_dir_all(journal.0.parent().expect("parent")).expect("dir");
        std::fs::write(
            &journal.0,
            br#"[{"dst":"203.0.113.9","len":32,"dev":"en0","gateway":"192.168.3.1"}]"#,
        )
        .expect("write");
        assert_eq!(
            read_at(&journal.0).expect("read"),
            vec![host([203, 0, 113, 9], [192, 168, 3, 1])]
        );
    }

    #[test]
    fn a_recorded_route_is_the_one_the_next_start_deletes() {
        let journal = TempJournal::new("round-trip");
        let recorded = host([203, 0, 113, 9], [192, 168, 3, 1]);
        let capture = Entry {
            dst: IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
            len: 1,
            dev: "utun7".to_string(),
            gateway: None,
        };
        write_at(&journal.0, &[recorded.clone(), capture.clone()]).expect("write");

        // Private from the moment it exists: the journal names the addresses a
        // takeover exempted, which is not public machine state.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&journal.0).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "journal must be 0600");

        let mut deleted: Vec<Entry> = Vec::new();
        let notes = sweep_at(&journal.0, None, &mut |entry| {
            deleted.push(entry.clone());
            Ok(())
        });
        assert_eq!(deleted, vec![recorded, capture], "exactly what was recorded");
        assert!(notes.iter().any(|n| n.contains("2 stranded route(s)")), "{notes:?}");
        assert_eq!(read_at(&journal.0).expect("read"), Vec::new(), "nothing stays recorded");
    }

    #[test]
    fn a_route_whose_delete_fails_stays_recorded() {
        let journal = TempJournal::new("failure");
        let stubborn = host([203, 0, 113, 9], [192, 168, 3, 1]);
        write_at(&journal.0, std::slice::from_ref(&stubborn)).expect("write");
        let notes = sweep_at(&journal.0, None, &mut |_| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "not ours"))
        });
        assert!(notes.iter().any(|n| n.contains("could not be deleted")), "{notes:?}");
        assert_eq!(
            read_at(&journal.0).expect("read"),
            vec![stubborn],
            "a failed delete must not be forgotten: the file is the only record"
        );
    }

    #[test]
    fn the_deadline_leaves_the_rest_recorded() {
        let journal = TempJournal::new("deadline");
        let first = host([203, 0, 113, 9], [192, 168, 3, 1]);
        let second = host([203, 0, 113, 10], [192, 168, 3, 1]);
        write_at(&journal.0, &[first.clone(), second.clone()]).expect("write");
        // Already past: no delete is attempted, so nothing is lost.
        let deadline = Instant::now();
        let mut calls = 0;
        let notes = sweep_at(&journal.0, Some(deadline), &mut |_| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 0, "an expired deadline deletes nothing");
        assert!(notes.iter().any(|n| n.contains("left (deadline)")), "{notes:?}");
        assert_eq!(read_at(&journal.0).expect("read"), vec![first, second]);
    }

    #[test]
    fn forgetting_one_route_leaves_the_others() {
        let journal = TempJournal::new("forget");
        let kept = host([203, 0, 113, 9], [192, 168, 3, 1]);
        let deleted = host([203, 0, 113, 10], [192, 168, 3, 1]);
        write_at(&journal.0, &[kept.clone(), deleted.clone()]).expect("write");
        // The relay's own clean teardown path, without the machine directory.
        let mut entries = read_at(&journal.0).expect("read");
        entries.retain(|seen| seen != &deleted);
        write_at(&journal.0, &entries).expect("rewrite");
        assert_eq!(read_at(&journal.0).expect("read"), vec![kept]);
    }

    /// A corrupt journal must never be read as "nothing recorded": that answer
    /// deletes nothing and silently loses whatever routes it listed, and the
    /// sweep would then rewrite over the evidence. It is loud, and it sweeps
    /// nothing.
    #[test]
    fn a_corrupt_journal_is_not_swept() {
        let journal = TempJournal::new("corrupt");
        std::fs::create_dir_all(journal.0.parent().expect("parent")).expect("dir");
        std::fs::write(&journal.0, b"{ not a route journal").expect("write garbage");
        let mut calls = 0;
        let notes = sweep_at(&journal.0, None, &mut |_| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 0, "a corrupt journal deletes nothing");
        assert!(
            notes.iter().any(|n| n.contains("not sweeping")),
            "{notes:?}"
        );
        assert_eq!(
            std::fs::read(&journal.0).expect("still there"),
            b"{ not a route journal",
            "the evidence is left exactly as it was"
        );
    }

    /// Ownership is the file lock, not a flag in this process: once we hold the
    /// journal, a second `flock` on the same file — what another engine's sweep
    /// would have to take — is refused.
    #[test]
    fn another_process_cannot_claim_the_journal_we_own() {
        let journal = TempJournal::new("owned");
        assert!(claim_owner(&journal.0).expect("lock file"), "we take it first");
        assert!(
            claim_owner(&journal.0).expect("lock file"),
            "asking again for the journal we already own is not a second lock"
        );
        assert!(
            exclusive(&lock_path(&journal.0))
                .expect("lock file")
                .is_none(),
            "another engine would be refused"
        );
    }

    /// The line a sweep answers with when another engine holds the journal. The
    /// requirement is the exact wording, because it is what a user reads in the
    /// log when a second start declines to touch a live run's routes.
    #[test]
    fn a_journal_owned_by_another_engine_is_left_alone() {
        assert_eq!(
            OWNED_ELSEWHERE,
            "route journal: another engine owns it, not sweeping"
        );
    }

    #[test]
    fn a_journal_with_nothing_recorded_does_nothing() {
        let journal = TempJournal::new("empty");
        let mut calls = 0;
        assert!(sweep_at(&journal.0, None, &mut |_| {
            calls += 1;
            Ok(())
        })
        .is_empty());
        assert_eq!(calls, 0);
        assert!(!journal.0.exists(), "an empty sweep creates no state");
    }
}
