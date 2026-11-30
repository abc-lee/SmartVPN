//! An exclusive `flock` on a file, for "only one of these per machine".
//!
//! Two processes have to agree on a lock without trusting a pid file: a stale
//! pid is indistinguishable from a live one. `flock` lives in the kernel and is
//! released when the holder's descriptor closes — including the descriptor of a
//! process that was `kill -9`ed — so there is no stale state to age out.
//!
//! Nothing here deletes the file. An unlink while another process is opening the
//! same path is how two holders end up believing they hold "the" lock on two
//! different inodes; leaving the file behind is what makes the lock reliable.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// `0644`: a lock file names its owner, never a secret.
const MODE: u32 = 0o644;

/// Takes a non-blocking exclusive lock on `path`, creating it `0644`.
///
/// `Ok(None)` means another process holds it; `Err` means the file could not be
/// used at all. The lock belongs to the returned descriptor and is released
/// when that `File` drops, or when the process ends.
pub fn exclusive(path: &Path) -> io::Result<Option<File>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(MODE)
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

#[cfg(test)]
mod tests {
    use super::*;

    struct TempLock(std::path::PathBuf);

    impl TempLock {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sv-file-lock-{}-{name}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir.join("test.lock"))
        }
    }

    impl Drop for TempLock {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// Exclusive across open file descriptions: the second attempt is refused
    /// even by the process holding the first one, so two callers cannot both
    /// believe they own the file.
    #[test]
    fn a_second_exclusive_lock_is_refused_until_the_first_is_dropped() {
        let lock = TempLock::new("exclusive");
        let held = exclusive(&lock.0).expect("lock file").expect("first lock");
        assert!(
            exclusive(&lock.0).expect("lock file").is_none(),
            "a second lock must be refused while the first is alive"
        );
        drop(held);
        assert!(
            exclusive(&lock.0).expect("lock file").is_some(),
            "the kernel releases the lock when its holder goes"
        );
    }
}
