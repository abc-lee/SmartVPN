//! The machine's one engine, enforced with a file lock.
//!
//! Windows takes a named mutex. macOS had nothing, so a second `serve` started
//! over a live takeover: `repair` on its way in swept the first engine's eight
//! capture routes and every exemption while that engine still reported
//! `tun: true` — IPv4 then left the physical NIC in the clear with both panels
//! claiming it was captured.
//!
//! `flock(LOCK_EX | LOCK_NB)` on a file nobody deletes is the portable answer:
//! the kernel drops the lock when the owning process ends, however it ends
//! (`kill -9` included), so there is no stale-lock rule to get wrong. The pid is
//! written into the file only so the refusal can name the engine that holds it.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The lock file's name. `/var/run` is where a machine-wide runtime file
/// belongs; the fallback keeps an unelevated run working.
const NAME: &str = "com.smartvpn.engine.lock";

/// Held for the life of the process: `flock` is released when this descriptor
/// closes, which is why nothing here deletes the file — and must not: an unlink
/// while another process is opening the same path is how two engines end up
/// believing they hold "the" lock.
static HELD: OnceLock<File> = OnceLock::new();

/// True when this process is the machine's engine, false when another one is.
///
/// Asks twice per process by design: the takeover dispatch claims before
/// `serve` does, and a second `flock` over a second open description of the
/// same file would be refused by our own lock.
pub fn claim() -> bool {
    if HELD.get().is_some() {
        return true;
    }
    let primary = PathBuf::from("/var/run").join(NAME);
    match claim_at(&primary) {
        Ok(Some(file)) => {
            let _ = HELD.set(file);
            true
        }
        Ok(None) => false,
        Err(e) if is_unwritable(&e) => {
            let fallback = fallback_path();
            // Said once: a successful claim is held above, a refusal ends the run.
            eprintln!(
                "macOS: /var/run is not writable ({e}); the engine lock is at {}",
                fallback.display()
            );
            match claim_at(&fallback) {
                Ok(Some(file)) => {
                    let _ = HELD.set(file);
                    true
                }
                Ok(None) => false,
                Err(e) => {
                    eprintln!("macOS: cannot lock {}: {e}", fallback.display());
                    false
                }
            }
        }
        Err(e) => {
            eprintln!("macOS: cannot lock {}: {e}", primary.display());
            false
        }
    }
}

/// The pid the current holder recorded, for the refusal message. `None` when
/// the holder could not write one (the lock is still the answer).
pub fn owner_pid() -> Option<String> {
    [PathBuf::from("/var/run").join(NAME), fallback_path()]
        .iter()
        .find_map(|path| {
            std::fs::read_to_string(path)
                .ok()
                .map(|text| text.trim().to_string())
                .filter(|pid| !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()))
        })
}

/// `$TMPDIR` (a directory a plain run can write), else `/tmp`.
fn fallback_path() -> PathBuf {
    std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(NAME)
}

/// The one lock attempt. `Ok(Some(lock))` is the held lock, `Ok(None)` means
/// another process has it, `Err` means the file could not be used at all.
fn claim_at(path: &Path) -> std::io::Result<Option<File>> {
    let Some(file) = sv_model::file_lock::exclusive(path)? else {
        return Ok(None);
    };
    // The machine is ours: record the pid the refusal will name. A failed write
    // costs the message its number, never the lock.
    let record = file
        .set_len(0)
        .and_then(|()| (&file).write_all(format!("{}\n", std::process::id()).as_bytes()));
    if let Err(e) = record {
        tracing::warn!(
            "macOS: cannot record the engine pid in {}: {e}",
            path.display()
        );
    }
    Ok(Some(file))
}

/// Whether the path could not be written at all, the one condition that sends
/// the lock somewhere else.
fn is_unwritable(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EACCES) | Some(libc::EPERM) | Some(libc::EROFS) | Some(libc::ENOENT)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lock file of this test's own: nothing here touches `/var/run`.
    struct TempLock(PathBuf);

    impl TempLock {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sv-engine-lock-{}-{name}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir.join(NAME))
        }
    }

    impl Drop for TempLock {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// The lock is exclusive across open file descriptions: the second attempt
    /// is refused even by the process that holds the first one, so two engines
    /// cannot both believe they own the machine.
    #[test]
    fn a_second_lock_on_the_same_file_is_refused() {
        let lock = TempLock::new("exclusive");
        let held = claim_at(&lock.0).expect("lock file").expect("first claim");
        assert_eq!(
            std::fs::read_to_string(&lock.0).expect("pid file").trim(),
            std::process::id().to_string(),
            "the holder records the pid the refusal names"
        );
        assert!(
            claim_at(&lock.0).expect("lock file").is_none(),
            "a second claim must be refused while the first is alive"
        );
        drop(held);
        // Any test in this binary may fork between that claim and this one: the
        // child inherits the descriptor, and with it the lock, until its `exec`
        // closes it. The kernel does release the lock — this waits out that
        // window instead of asserting on a race the test process itself created.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            if claim_at(&lock.0).expect("lock file").is_some() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the kernel releases the lock when the holder goes"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
