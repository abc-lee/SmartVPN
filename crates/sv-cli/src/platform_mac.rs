//! The small set of machine-facing operations the CLI needs on macOS.
//!
//! Windows answers these with Win32 (`ShellExecuteW` "runas", `CreateMutexW`,
//! `taskkill`). The calls that *use* them are shared; only these bodies differ.

use std::io;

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

/// The live queue counters of the macOS engine in this process. `sv-net`
/// updates them at the drop site and clears them when the run ends, so the
/// panel reads pressure while it exists and zero once it stops.
pub fn relay_counters() -> (u32, u32) {
    sv_net::relay_counters()
}
