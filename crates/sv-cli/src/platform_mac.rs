//! The small set of machine-facing operations the CLI needs on macOS.
//!
//! Windows answers these with Win32 (`ShellExecuteW` "runas", `CreateMutexW`,
//! `taskkill`). The calls that *use* them are shared; only these bodies differ.

use std::io;

/// The reason the authorization dialog states, in the line where macOS would
/// otherwise say only that some process "想要进行更改". The name in that dialog
/// is the asking process (`osascript`), which is nobody's idea of an
/// explanation; this is the one sentence a first run gets to say about why root
/// is being asked for. Nothing is installed and no service is registered, so
/// the sentence says what actually happens: this run takes over traffic.
const ELEVATION_PROMPT: &str = "SmartVPN 需要管理员权限来接管本机流量，请输入管理员密码。";

/// The `osascript` program that runs `line` as root: escape once for the `sh -c`
/// string AppleScript builds, then again for the AppleScript literal around it.
fn elevation_script(line: &str) -> String {
    let for_sh = line.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "do shell script \"{}\" with administrator privileges with prompt \"{}\"",
        for_sh.replace('\\', "\\\\").replace('"', "\\\""),
        ELEVATION_PROMPT.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// The three answers to one authorization. `Ok(true)` means the authorized
/// command finished cleanly, `Ok(false)` that the human dismissed the dialog,
/// `Err` that the dialog was answered and the command itself failed. They are
/// different news and the caller must not treat a decline as a machine failure.
fn run_privileged(line: &str) -> Result<bool, String> {
    let script = elevation_script(line);
    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|e| format!("osascript: {e}"))?;
    if output.status.success() {
        return Ok(true);
    }
    // A dismissed dialog is AppleScript's own error -128, reported by
    // `osascript`; anything else is the elevated command refusing to finish.
    let said = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if said.contains("-128") || said.to_ascii_lowercase().contains("cancel") {
        return Ok(false);
    }
    let first = said.lines().next().unwrap_or("").trim().to_string();
    Err(if first.is_empty() {
        format!(
            "the elevated command exited with {}",
            output.status.code().unwrap_or(-1)
        )
    } else {
        first
    })
}

/// Starts this executable again with administrator rights and waits for the
/// command to finish: the operator's one-shot elevation. macOS keeps it for the
/// non-app paths in this module; a double-click never installs anything and
/// never uses this — it uses [`start_engine_elevated`].
#[cfg(not(target_os = "macos"))]
pub fn relaunch_elevated(args: &str) -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let line = if args.trim().is_empty() {
        exe.display().to_string()
    } else {
        format!("{} {}", exe.display(), args)
    };
    run_privileged(&line)
}

/// The app's one authorization: this same executable in engine mode, started as
/// root and *left running*. `do shell script` waits for the command it runs, so
/// the line is backgrounded and its output detached — otherwise the dialog's
/// shell would never return and the launcher could never get out of the way.
///
/// The elevated copy is the engine, the panel and the menu-bar item in one
/// process. No install, no daemon and no login item are involved: when `退出`
/// ends that process, the routes, hosts block and engine lock go with it.
#[cfg(target_os = "macos")]
pub fn start_engine_elevated(args: &str) -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Both halves are quoted: a bundle someone renamed to contain a space must
    // still be one command, and the engine's own arguments carry a path with
    // spaces in it.
    run_privileged(&detached_line(&sh_quote(&exe.display().to_string()), args))
}

/// The shell-quoted form of one argument, for the line `osascript` runs through
/// `sh -c`. The publish path lives under `/Library/Application Support`, so it
/// always needs quoting; a quote inside it must not end the argument.
pub fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r#"'\''"#))
}

/// The shell line an elevated app start runs: a detached group, with no pipe
/// left open for `do shell script` to wait on. Pure so its exact shape is
/// pinned without raising a dialog.
fn detached_line(exe: &str, args: &str) -> String {
    let line = if args.trim().is_empty() {
        exe.to_string()
    } else {
        format!("{exe} {args}")
    };
    // `nohup` so the engine outlives the dialog's shell, and a real log instead
    // of /dev/null: a start that dies has to leave the reason somewhere, or the
    // only symptom is a greyed menu item.
    format!(
        "nohup env SMARTVPN_LOG=info {line} >>/var/log/smartvpn-engine.log 2>&1 &"
    )
}

/// How this process came to be privileged. The effective uid alone cannot tell
/// an operator-root run from a binary whose setuid bit handed root to any local
/// user, and everything that trusts the environment or the home directory has
/// to know which one it is looking at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Privilege {
    /// The invoking user really is root: `sudo`, launchd, a root login.
    Root,
    /// Root only through the setuid bit: effective uid 0, real uid not 0.
    Setuid,
    /// An ordinary user process. Its app launch asks for the one authorization.
    Unprivileged,
}

/// The classification itself, pure so the setuid case can be pinned on a
/// machine where no test should ever run as root.
fn classify(euid: u32, uid: u32) -> Privilege {
    if euid != 0 {
        return Privilege::Unprivileged;
    }
    if uid == 0 {
        Privilege::Root
    } else {
        Privilege::Setuid
    }
}

/// Which of the three privilege cases this process is in.
pub fn privilege() -> Privilege {
    // SAFETY: both calls take no arguments and touch no memory we own.
    classify(
        unsafe { libc::geteuid() },
        unsafe { libc::getuid() },
    )
}

/// The invoking user's real home directory, from the password entry rather than
/// `$HOME`, which a caller of a setuid binary controls.
pub fn account_home(uid: u32) -> Option<String> {
    // SAFETY: `getpwuid` returns either null or a pointer to static storage;
    // `pw_dir` is a NUL-terminated C string there, copied before any other
    // passwd call can invalidate it.
    let entry = unsafe { libc::getpwuid(uid as libc::uid_t) };
    if entry.is_null() {
        return None;
    }
    let dir = unsafe { std::ffi::CStr::from_ptr((*entry).pw_dir) };
    dir.to_str().ok().map(str::to_owned)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The one dialog this product raises has to explain itself. macOS fills the
    /// subject line with the asking process — `osascript` — so the reason a
    /// password is wanted has to ride the prompt.
    #[test]
    fn the_elevation_ask_states_why_root_is_needed() {
        let script = elevation_script("/Applications/SmartVPN.app/Contents/MacOS/smartvpn --boot");
        assert!(
            script.starts_with(
                "do shell script \"/Applications/SmartVPN.app/Contents/MacOS/smartvpn --boot\""
            ),
            "{script}"
        );
        assert!(script.contains("with administrator privileges"), "{script}");
        assert!(script.contains(ELEVATION_PROMPT), "{script}");
        assert!(
            !ELEVATION_PROMPT.contains("安装"),
            "nothing is installed on an app launch: {ELEVATION_PROMPT}"
        );
    }

    /// The command is escaped for the `sh -c` string and then again for the
    /// AppleScript literal around it. That double layer is what keeps a path
    /// with a quote in it from becoming a second command, so the exact shape is
    /// pinned rather than assumed.
    #[test]
    fn an_odd_executable_path_survives_both_escape_layers() {
        let script = elevation_script(r#"/tmp/Smart"VPN"X --boot"#);
        assert!(
            script.contains(r#"do shell script "/tmp/Smart\\\"VPN\\\"X --boot""#),
            "{script}"
        );
    }

    /// The authorized engine outlives the shell that started it, so the line
    /// has to detach and close the pipe `do shell script` reads; otherwise the
    /// launcher would block for the whole life of the engine.
    #[test]
    fn the_app_elevation_leaves_the_engine_running() {
        let exe = sh_quote("/Applications/SmartVPN.app/Contents/MacOS/smartvpn");
        let args = format!(
            "serve --tun --idle 0 --publish {} --watch-parent 4242",
            sh_quote("/Library/Application Support/SmartVPN/engine.json")
        );
        let line = detached_line(&exe, &args);
        assert!(
            line.starts_with(
                "{ '/Applications/SmartVPN.app/Contents/MacOS/smartvpn' serve --tun --idle 0 --publish '/Library/Application Support/SmartVPN/engine.json' --watch-parent 4242 ; }"
            ),
            "{line}"
        );
        assert!(line.ends_with(">/dev/null 2>&1 &"), "{line}");
        assert!(!line.contains("--boot"), "{line}");
        assert!(!line.contains("--tray"), "the menu bar stays in the user's process: {line}");
        // The whole line survives both escaping layers, quotes included, so the
        // path with a space reaches the engine as one argument.
        let script = elevation_script(&line);
        assert!(script.contains("--watch-parent 4242"), "{script}");
        assert!(
            script.contains("2>&1 &\" with administrator privileges"),
            "the detach must be inside the authorized line: {script}"
        );
    }

    /// Two escapes stack here: `sh` sees the single-quoted path, and the
    /// AppleScript literal sees the sh string.
    #[test]
    fn the_engine_command_survives_both_escape_layers() {
        let line = detached_line(
            &sh_quote("/tmp/Smart VPN.app/smartvpn"),
            "serve --tun --idle 0",
        );
        assert_eq!(line, "{ '/tmp/Smart VPN.app/smartvpn' serve --tun --idle 0 ; } >/dev/null 2>&1 &");
        let script = elevation_script(&line);
        assert!(script.starts_with("do shell script \"{ '/tmp/Smart VPN.app/smartvpn'"), "{script}");
    }

    /// A setuid binary is privileged by its bit, not by its caller: confusing
    /// the two is what turns `chmod 4755` into a local escalation hole.
    #[test]
    fn privilege_is_classified_by_both_ids() {
        assert_eq!(classify(0, 0), Privilege::Root);
        assert_eq!(classify(0, 501), Privilege::Setuid);
        assert_eq!(classify(501, 501), Privilege::Unprivileged);
        assert_eq!(classify(501, 0), Privilege::Unprivileged);
    }
}
