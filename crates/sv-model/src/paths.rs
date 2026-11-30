//! Where SmartVPN keeps its state: one resolver per level, no path invented by
//! a call site.
//!
//! * machine-wide — Windows: `%PROGRAMDATA%\SmartVPN`; macOS:
//!   `/Library/Application Support/SmartVPN` (`0700`, root).
//! * per-user — Windows: `%LOCALAPPDATA%\SmartVPN`; macOS:
//!   `$HOME/Library/Application Support/SmartVPN` for a user run, and nothing
//!   at all for root (machine-scoped; `sudo` keeps the caller's `HOME`).
//! * log — Windows: `%PROGRAMDATA%\SmartVPN\run.log`; macOS:
//!   `/Library/Logs/SmartVPN/run.log` for root, the same folder under `$HOME`
//!   otherwise.
//!
//! The Windows arms reproduce the paths the shipped build used, including the
//! fallbacks it had: `C:\ProgramData` where a caller had one, and `.` in the
//! policy and cache readers. macOS has no such fallback. A base it cannot
//! resolve is `None`, so the caller reports that instead of writing a
//! `SmartVPN/` directory into whatever directory started the process.

use std::path::PathBuf;

/// The directory name every path below hangs off.
pub const DIR_NAME: &str = "SmartVPN";

/// The machine-wide base: what an installed engine reads and writes.
///
/// `None` means this platform has no machine-wide store; macOS always has one.
#[cfg(windows)]
pub fn machine_dir() -> Option<PathBuf> {
    windows::machine_dir(std::env::var_os("PROGRAMDATA").as_deref())
}

/// The machine-wide base: `/Library/Application Support/SmartVPN`.
#[cfg(target_os = "macos")]
pub fn machine_dir() -> Option<PathBuf> {
    Some(PathBuf::from("/Library/Application Support").join(DIR_NAME))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn machine_dir() -> Option<PathBuf> {
    None
}

/// The machine-wide base with the `C:\ProgramData` literal the shipped Windows
/// code used when `%PROGRAMDATA%` was absent. Every other platform answers
/// exactly what [`machine_dir`] does.
#[cfg(windows)]
pub fn machine_dir_or_default() -> Option<PathBuf> {
    Some(windows::machine_dir_with_default(
        std::env::var_os("PROGRAMDATA").as_deref(),
    ))
}

#[cfg(not(windows))]
pub fn machine_dir_or_default() -> Option<PathBuf> {
    machine_dir()
}

/// The per-user base: what a non-elevated process reads and writes.
///
/// `None` means there is none — macOS without `HOME`, or Windows without
/// `%LOCALAPPDATA%`. Callers that shipped with the old `.` fallback must use
/// [`user_or_cwd_dir`] instead.
#[cfg(windows)]
pub fn user_dir() -> Option<PathBuf> {
    windows::user_dir(std::env::var_os("LOCALAPPDATA").as_deref())
}

/// The per-user base: `$HOME/Library/Application Support/SmartVPN`. `HOME` is
/// the only source; the working directory is never consulted.
///
/// A root run has no per-user base at all. `sudo` preserves the invoking user's
/// `HOME`, so resolving it would write engine state into that user's home, and
/// the engine's adoption paths would import unprivileged content into the
/// machine store the panel consumes. Root is machine-scoped here.
#[cfg(target_os = "macos")]
pub fn user_dir() -> Option<PathBuf> {
    if is_root() {
        return None;
    }
    Some(
        home()?
            .join("Library")
            .join("Application Support")
            .join(DIR_NAME),
    )
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn user_dir() -> Option<PathBuf> {
    None
}

/// The per-user base, with the fallback the Windows build shipped: a missing
/// `%LOCALAPPDATA%` used `.`. Nothing off Windows ever answers a relative
/// path; macOS without `HOME` — or as root — answers `None`.
#[cfg(windows)]
pub fn user_or_cwd_dir() -> Option<PathBuf> {
    Some(windows::user_or_cwd_dir(
        std::env::var_os("LOCALAPPDATA").as_deref(),
    ))
}

#[cfg(not(windows))]
pub fn user_or_cwd_dir() -> Option<PathBuf> {
    user_dir()
}

/// The log file. Windows keeps its shipped location; macOS uses the system log
/// directory as root and the user's own `Library/Logs` otherwise.
#[cfg(windows)]
pub fn log_file() -> Option<PathBuf> {
    Some(windows::log_file(
        std::env::var_os("PROGRAMDATA").as_deref(),
    ))
}

#[cfg(target_os = "macos")]
pub fn log_file() -> Option<PathBuf> {
    // Root's log is the file support reads: same path launchd sends stdout to,
    // so a crash and its own log lines end up together. It carries no secret -
    // the panel URL is logged without its token. A user run keeps its own log.
    if is_root() {
        return Some(PathBuf::from(engine_log()));
    }
    let dir = home()?.join("Library").join("Logs").join(DIR_NAME);
    Some(dir.join("run.log"))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn log_file() -> Option<PathBuf> {
    None
}

/// The privileged macOS engine's log. The app shell and the root log resolver
/// use this one path; an unelevated engine still uses its per-user `run.log`.
#[cfg(target_os = "macos")]
pub fn engine_log() -> &'static str {
    "/var/log/smartvpn-engine.log"
}

/// The engine's lock file under `dir`. Keeping the name here prevents the lock
/// owner, its pid reader and the fallback from inventing different files.
pub fn engine_lock_file(dir: &std::path::Path) -> PathBuf {
    dir.join("com.smartvpn.engine.lock")
}

/// `name` under the machine-wide base.
pub fn machine_file(name: &str) -> Option<PathBuf> {
    machine_dir().map(|dir| dir.join(name))
}

/// `name` under [`machine_dir_or_default`].
pub fn machine_file_or_default(name: &str) -> Option<PathBuf> {
    machine_dir_or_default().map(|dir| dir.join(name))
}

/// Whether a directory accepts a file right now.
///
/// Existence is not enough: `/Library/Application Support/SmartVPN` can exist
/// and belong to root, and a user-level run that picked it could neither read
/// nor save. The probe is created and removed; a directory that refuses it is
/// not this process's store.
pub fn dir_accepts_writes(dir: &std::path::Path) -> bool {
    // Born 0700: the machine-wide store holds the policy, the node groups and
    // the token, and a `create_dir_all` would leave it world-readable.
    if ensure_private_dir(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".write-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// The store this process owns.
///
/// macOS: the machine directory only when this process can write it - the
/// engine runs as root and owns `/Library/Application Support/SmartVPN`, while
/// a user-level panel run must use its own directory instead of being pointed
/// at a store it can never save to. (Both are the platform's convention: the
/// per-user Application Support directory, not a dotfile in `$HOME`.)
///
/// Windows keeps exactly what it had: the machine store, chosen the same way.
#[cfg(target_os = "macos")]
pub fn state_dir() -> Option<PathBuf> {
    if let Some(dir) = machine_dir_or_default() {
        if dir_accepts_writes(&dir) {
            return Some(dir);
        }
    }
    user_dir()
}

#[cfg(not(target_os = "macos"))]
pub fn state_dir() -> Option<PathBuf> {
    machine_dir_or_default()
}

/// `name` under [`state_dir`].
pub fn state_file(name: &str) -> Option<PathBuf> {
    state_dir().map(|dir| dir.join(name))
}

/// `name` under [`user_dir`].
pub fn user_file(name: &str) -> Option<PathBuf> {
    user_dir().map(|dir| dir.join(name))
}

/// `name` under [`user_or_cwd_dir`].
pub fn user_or_cwd_file(name: &str) -> Option<PathBuf> {
    user_or_cwd_dir().map(|dir| dir.join(name))
}

/// A file with one truth for every process on the machine: the machine-wide
/// copy when it exists, otherwise the per-user one.
///
/// macOS always answers the machine-wide path: the engine is root and must not
/// write into a user's home, and the panel it serves resolves this same file.
/// Windows keeps its shipped rule, `.` fallback included.
#[cfg(windows)]
pub fn shared_file(name: &str) -> Option<PathBuf> {
    match machine_file(name) {
        Some(shared) if shared.exists() => Some(shared),
        _ => user_or_cwd_file(name),
    }
}

#[cfg(target_os = "macos")]
pub fn shared_file(name: &str) -> Option<PathBuf> {
    machine_file(name).or_else(|| user_file(name))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn shared_file(name: &str) -> Option<PathBuf> {
    None
}

/// Creates the machine-wide base if it is missing and answers it.
///
/// On macOS this is the directory's owner and mode: `0700`, so no other user
/// can read the policy, the store or the token the engine keeps there. `Ok(None)`
/// means the platform has no machine-wide base at all.
pub fn ensure_machine_dir() -> std::io::Result<Option<PathBuf>> {
    let Some(dir) = machine_dir_or_default() else {
        return Ok(None);
    };
    ensure_private_dir(&dir)?;
    Ok(Some(dir))
}

/// Creates `dir` with the mode engine state gets: `0700` on unix, because what
/// lives inside is not public — the policy, the smart store, and `run.log`,
/// which prints the panel URL with its token. Multi-level, so a missing parent
/// is created too. An existing directory is left exactly as it is.
pub fn ensure_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// A path no write can land on, for the sole case where a caller needs a
/// `PathBuf` and the platform has no base at all. `/dev/null` is a device, so
/// even an open for writing fails with `ENOTDIR` where it stands instead of
/// creating `SmartVPN/` under the process's working directory.
///
/// No build this repository ships reaches it: Windows always has a per-user
/// base and macOS always has the machine-wide one.
pub fn no_base(name: &str) -> PathBuf {
    PathBuf::from("/dev/null").join(DIR_NAME).join(name)
}

/// `$HOME`, but only when it is an absolute directory: a relative one would
/// turn every per-user path relative again.
#[cfg(target_os = "macos")]
fn home() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    home.is_absolute().then_some(home)
}

/// Effective user id 0. macOS has no filtered token: root is the whole test.
#[cfg(unix)]
pub fn is_root() -> bool {
    // SAFETY: `geteuid` takes no arguments and touches no memory we own.
    unsafe { libc::geteuid() == 0 }
}

/// Windows elevation is a token test, done by the caller (`fltmc`); there is
/// no uid to read here.
#[cfg(not(unix))]
pub fn is_root() -> bool {
    false
}

/// The Windows arms as pure functions, so the paths they build can be asserted
/// on a machine whose environment has no `%PROGRAMDATA%` to point at a tree.
#[cfg(any(windows, test))]
mod windows {
    use super::DIR_NAME;
    use std::ffi::OsStr;
    use std::path::PathBuf;

    pub fn machine_dir(program_data: Option<&OsStr>) -> Option<PathBuf> {
        Some(PathBuf::from(program_data?).join(DIR_NAME))
    }

    pub fn machine_dir_with_default(program_data: Option<&OsStr>) -> PathBuf {
        match program_data {
            Some(base) => PathBuf::from(base).join(DIR_NAME),
            None => PathBuf::from("C:\\ProgramData").join(DIR_NAME),
        }
    }

    pub fn user_dir(local_app_data: Option<&OsStr>) -> Option<PathBuf> {
        Some(PathBuf::from(local_app_data?).join(DIR_NAME))
    }

    pub fn user_or_cwd_dir(local_app_data: Option<&OsStr>) -> PathBuf {
        match local_app_data {
            Some(base) => PathBuf::from(base).join(DIR_NAME),
            None => PathBuf::from(".").join(DIR_NAME),
        }
    }

    /// The shipped Windows answer, `.` fallback included: a `%PROGRAMDATA%`-less
    /// run wrote `SmartVPN\run.log` beside the process, and that is kept.
    pub fn log_file(program_data: Option<&OsStr>) -> PathBuf {
        PathBuf::from(program_data.unwrap_or_else(|| OsStr::new(".")))
            .join(DIR_NAME)
            .join("run.log")
    }
}

#[cfg(test)]
mod tests {
    /// A directory this process cannot write must never be chosen as its store.
    /// The check is a real write, not an existence test: root-owned state
    /// directories exist and are readable by name.
    #[cfg(unix)]
    #[test]
    fn a_read_only_directory_is_not_a_store_this_process_owns() {
        use std::os::unix::fs::PermissionsExt;
        // Root ignores the mode, so the assertion only means something for a
        // normal user; skip instead of lying.
        if super::is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("sv-paths-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(super::dir_accepts_writes(&dir), "a fresh directory accepts writes");
        let mut perms = std::fs::metadata(&dir).unwrap().permissions();
        perms.set_mode(0o500);
        std::fs::set_permissions(&dir, perms).unwrap();
        assert!(!super::dir_accepts_writes(&dir), "0500 must be refused");
        let mut perms = std::fs::metadata(&dir).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&dir, perms).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }


    use super::*;
    use std::ffi::OsStr;
    use std::path::Path;

    /// `HOME` is process-wide, so the test that repoints it takes turns.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Puts `HOME` back on the way out, even when an assertion panics.
    struct HomeGuard {
        previous: Option<std::ffi::OsString>,
    }

    impl HomeGuard {
        fn point_at(dir: &Path) -> Self {
            let previous = std::env::var_os("HOME");
            std::env::set_var("HOME", dir);
            Self { previous }
        }
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
        }
    }

    /// The Windows arms have to build exactly what the shipped code built:
    /// those strings are quoted in the docs, the logon task and every upgrade
    /// path. Asserted through the pure seam because `%PROGRAMDATA%` cannot be
    /// set from a test on macOS.
    #[test]
    fn the_windows_arms_build_the_shipped_paths() {
        let program_data = OsStr::new("C:\\ProgramData");
        let local = OsStr::new("C:\\Users\\tester\\AppData\\Local");

        assert_eq!(
            windows::machine_dir(Some(program_data)),
            Some(PathBuf::from(program_data).join("SmartVPN")),
        );
        assert_eq!(windows::machine_dir(None), None, "no PROGRAMDATA, no base");
        assert_eq!(
            windows::machine_dir_with_default(Some(program_data)),
            windows::machine_dir(Some(program_data)).unwrap(),
        );
        assert_eq!(
            windows::machine_dir_with_default(None),
            PathBuf::from("C:\\ProgramData").join("SmartVPN"),
            "the shipped literal when the variable is missing",
        );

        assert_eq!(
            windows::user_dir(Some(local)),
            Some(PathBuf::from(local).join("SmartVPN")),
        );
        assert_eq!(windows::user_dir(None), None);
        assert_eq!(
            windows::user_or_cwd_dir(None),
            PathBuf::from(".").join("SmartVPN"),
            "the Windows per-user fallback is unchanged",
        );
        assert_eq!(
            windows::user_or_cwd_dir(Some(local)),
            windows::user_dir(Some(local)).unwrap(),
        );
        assert_eq!(
            windows::log_file(Some(program_data)),
            PathBuf::from(program_data)
                .join("SmartVPN")
                .join("run.log"),
        );
        assert_eq!(
            windows::log_file(None),
            PathBuf::from(".").join("SmartVPN").join("run.log"),
            "the shipped `.` fallback when the variable is missing",
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_machine_base_is_library_application_support() {
        let dir = PathBuf::from("/Library/Application Support/SmartVPN");
        assert_eq!(machine_dir(), Some(dir.clone()), "one fixed path");
        assert_eq!(
            machine_file("policy.cfg"),
            Some(dir.join("policy.cfg")),
            "everything machine-wide hangs off the resolver",
        );
        assert_eq!(
            shared_file("nodegroups.json"),
            Some(dir.join("nodegroups.json")),
            "macOS answers the machine-wide copy whether or not it exists",
        );
        assert!(dir.is_absolute());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_user_base_follows_home_and_never_the_working_directory() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("sv-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let guard = HomeGuard::point_at(&dir);

        if is_root() {
            // `sudo` preserves the caller's HOME; a root run is machine-scoped
            // and must not resolve that user's Library at all.
            assert_eq!(user_dir(), None, "root has no per-user base");
            assert_eq!(user_or_cwd_dir(), None);
            assert_eq!(user_file("policy.cfg"), None);
            assert_eq!(
                log_file(),
                Some(PathBuf::from("/Library/Logs/SmartVPN/run.log")),
                "root logs beside the machine-wide state",
            );
        } else {
            let user = user_dir().expect("HOME answers a per-user base");
            assert_eq!(
                user,
                dir.join("Library")
                    .join("Application Support")
                    .join("SmartVPN"),
            );
            assert!(user.is_absolute());
            assert_eq!(user_or_cwd_dir(), Some(user.clone()), "macOS has no `.` arm");
            assert_eq!(
                log_file(),
                Some(
                    dir.join("Library")
                        .join("Logs")
                        .join("SmartVPN")
                        .join("run.log")
                ),
                "a non-root run writes its own log",
            );

            // An unset HOME is no base at all: the caller must report that,
            // not write beside the process.
            std::env::remove_var("HOME");
            assert_eq!(user_dir(), None);
            assert_eq!(user_file("policy.cfg"), None);
            assert_eq!(log_file(), None, "no HOME, no log path to guess");
        }

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn private_directories_are_created_0700() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("sv-paths-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("SmartVPN");
        ensure_private_dir(&dir).expect("a fresh private directory");
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "state must not be readable by other users");
        // A second call on an existing directory is a no-op, not an error.
        ensure_private_dir(&dir).expect("an existing directory is fine");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn no_macos_path_is_relative() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("sv-paths-abs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = HomeGuard::point_at(&dir);

        let paths = [
            machine_dir(),
            machine_dir_or_default(),
            user_dir(),
            user_or_cwd_dir(),
            log_file(),
            machine_file("policy.cfg"),
            user_file("policy.cfg"),
            user_or_cwd_file("policy.cfg"),
            shared_file("nodegroups.json"),
        ];
        for path in paths.into_iter().flatten() {
            assert!(
                path.is_absolute(),
                "{} is relative; every macOS state path must be absolute",
                path.display(),
            );
        }
    }
}
