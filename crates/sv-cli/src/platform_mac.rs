//! The small set of machine-facing operations the CLI needs on macOS.
//!
//! Windows answers these with Win32 (`ShellExecuteW` "runas", `CreateMutexW`,
//! `taskkill`). The calls that *use* them are shared; only these bodies differ.

use std::io;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::OnceLock;

/// Starts this executable again with administrator rights. macOS raises the
/// standard authorization dialog; there is no per-request elevation API, so the
/// command line is handed to `osascript` quoted for `sh`.
pub fn relaunch_elevated(args: &str) -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let line = if args.trim().is_empty() {
        exe.display().to_string()
    } else {
        format!("{} {}", exe.display(), args)
    };
    // Escape for the AppleScript string literal, then for `sh -c`.
    let for_sh = line.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        for_sh.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let status = std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("osascript: {e}"))?;
    Ok(status.success())
}

/// Ends a stalled engine by its verified pid, then waits (bounded) for the pid
/// to really go. Errors are reported as errors: no sweep follows a failed kill,
/// because sweeping under a live engine would take down routes it still owns.
pub fn kill_stalled_engine(pid: u32, wait: std::time::Duration) -> Result<(), String> {
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    if rc != 0 {
        return Err(format!("kill({pid}): {}", io::Error::last_os_error()));
    }
    let deadline = std::time::Instant::now() + wait;
    while std::time::Instant::now() < deadline {
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
        if !alive {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(format!("pid {pid} still alive after {}s", wait.as_secs()))
}

/// One engine per machine. A second `serve` would capture nothing while still
/// serving a panel whose counters never move. `flock` on a per-user lock file is
/// released by the kernel when the owner exits, so a crash leaves no stale lock.
pub fn claim_single_instance() -> bool {
    static LOCK: OnceLock<std::fs::File> = OnceLock::new();
    if LOCK.get().is_some() {
        return true;
    }
    let path = lock_path();
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(&path)
    {
        Ok(f) => f,
        Err(_) => return false,
    };
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return false;
    }
    let _ = std::fs::write(&path, std::process::id().to_string());
    LOCK.set(file).is_ok()
}

fn lock_path() -> PathBuf {
    let uid = unsafe { libc::getuid() };
    std::env::temp_dir().join(format!("smartvpn-serve-{uid}.lock"))
}

/// The bounded Wintun→netstack queue counters. The macOS engine reports its own
/// queue pressure through its own counters; until it exists there is nothing to
/// drop, so the panel reads zero rather than a made-up number.
pub fn relay_counters() -> (u32, u32) {
    (0, 0)
}
