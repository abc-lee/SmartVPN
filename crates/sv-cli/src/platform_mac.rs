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
///
/// The line belongs to the caller — the app's engine start, or a one-shot
/// relaunch. This function's only job is that it arrives as one command.
pub(crate) fn authorization_script(line: &str) -> String {
    let for_sh = line.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "do shell script \"{}\" with administrator privileges with prompt \"{}\"",
        for_sh.replace('\\', "\\\\").replace('"', "\\\""),
        ELEVATION_PROMPT.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// The two answers a caller has to tell apart. A dismissed dialog is not a
/// machine failure: nothing ran, and there is nothing to clean up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    /// The line ran with administrator rights and finished cleanly.
    Authorized,
    /// The human dismissed the dialog. Nothing ran.
    Dismissed,
}

/// The one authorization: run `line` as root, with the reason in the prompt.
///
/// Both the app's engine start and the operator's one-shot relaunch go through
/// here, so the build has one dialog implementation and one place that decides
/// what "declined" means.
pub fn ask_for_admin(line: &str) -> Result<Ask, String> {
    let script = authorization_script(line);
    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|e| format!("osascript: {e}"))?;
    classify_answer(
        output.status.success(),
        &String::from_utf8_lossy(&output.stderr),
        output.status.code(),
    )
}

/// Which of the three answers the dialog gave, as a pure decision: "you said
/// no" and "the machine refused" are different news, and the menu says
/// different things about them.
fn classify_answer(success: bool, said: &str, code: Option<i32>) -> Result<Ask, String> {
    if success {
        return Ok(Ask::Authorized);
    }
    // A dismissed dialog is AppleScript's own error -128, reported by
    // `osascript`; anything else is the elevated command refusing to finish.
    let said = said.trim();
    if said.contains("-128") || said.to_ascii_lowercase().contains("cancel") {
        return Ok(Ask::Dismissed);
    }
    let first = said.lines().next().unwrap_or("").trim();
    Err(if first.is_empty() {
        format!("the elevated command exited with {}", code.unwrap_or(-1))
    } else {
        first.to_string()
    })
}

/// The shell-quoted form of one argument, for the line `osascript` runs through
/// `sh -c`. The publish path lives under `/Library/Application Support`, so it
/// always needs quoting; a quote inside it must not end the argument.
pub fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r#"'\''"#))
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
pub fn relay_counters() -> (u64, u64) {
    let (rx_dropped, syn_dropped) = sv_net::relay_counters();
    (u64::from(rx_dropped), u64::from(syn_dropped))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one dialog this product raises has to explain itself. macOS fills the
    /// subject line with the asking process — `osascript` — so the reason a
    /// password is wanted has to ride the prompt.
    #[test]
    fn the_elevation_ask_states_why_root_is_needed() {
        let script = authorization_script("/Applications/SmartVPN.app/Contents/MacOS/smartvpn --boot");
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
        let script = authorization_script(r#"/tmp/Smart"VPN"X --boot"#);
        assert!(
            script.contains(r#"do shell script "/tmp/Smart\\\"VPN\\\"X --boot""#),
            "{script}"
        );
    }

    /// "You said no" and "the machine refused" are different news. The app keeps
    /// the menu-bar item up for both, but only the second is a failure with a
    /// reason; reading a dismissed dialog as a failure is how a refusal gets
    /// blamed on the engine.
    #[test]
    fn a_dismissed_dialog_is_not_a_failure() {
        assert_eq!(classify_answer(true, "", Some(0)), Ok(Ask::Authorized));
        assert_eq!(
            classify_answer(false, "execution error: User canceled. (-128)", Some(1)),
            Ok(Ask::Dismissed)
        );
        assert_eq!(
            classify_answer(false, "0:25: execution error: The user name or password is incorrect. (-60007)", Some(1)),
            Err("0:25: execution error: The user name or password is incorrect. (-60007)".to_string())
        );
        assert_eq!(
            classify_answer(false, "", Some(3)),
            Err("the elevated command exited with 3".to_string())
        );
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

    /// The helper may skip the authorization only when root is the only account
    /// that can change it. Owner-root with the bit set is necessary but not
    /// enough: a group-writable helper, or one whose group is an ordinary
    /// account, is a file that account can swap, and the skipped dialog would
    /// run the swap as root.
    #[test]
    fn only_a_helper_that_only_root_can_change_skips_authorization() {
        // This machine's own groups, for the assertions that must not depend on
        // which account runs the suite.
        let admin: Option<u32> = Some(80);
        let staff: Option<u32> = Some(20);
        let secure = |uid: u32, gid: u32, mode: u32, is_file: bool, admin_gid| {
            helper_secure_with(uid, gid, mode, is_file, admin_gid)
        };
        // The shape the README installs: root:admin, group-executable only, so
        // the console user can start it and nobody else can.
        assert!(secure(0, 80, 0o4750, true, admin));
        assert!(secure(0, 0, 0o4750, true, admin));
        // `staff` is every ordinary account; it must never be trusted.
        assert!(!secure(0, 20, 0o4750, true, admin));
        assert!(!secure(0, 20, 0o4750, true, None));
        // Other-execute: every account on the machine could run this as root.
        assert!(!secure(0, 80, 0o4755, true, admin));
        assert!(!secure(0, 0, 0o4755, true, admin));
        // Other-execute with other-read off is still the same hole.
        assert!(!secure(0, 80, 0o4751, true, admin));
        // Group- or world-writable.
        assert!(!secure(0, 0, 0o4775, true, admin));
        assert!(!secure(0, 0, 0o4757, true, admin));
        assert!(!secure(0, 80, 0o4770, true, admin));
        assert!(!secure(0, 80, 0o4752, true, admin));
        // Group-execute is required: a helper only root can run is useless.
        assert!(!secure(0, 80, 0o4700, true, admin));
        // Not root-owned, or not a regular file (a symlink, a device).
        assert!(!secure(501, 0, 0o4750, true, admin));
        assert!(!secure(0, 0, 0o4750, false, admin));
        // No bit: an ordinary helper, so the launch asks.
        assert!(!secure(0, 0, 0o0755, true, admin));
        // A setgid bit beside the setuid one hands a foreign group over too.
        assert!(!secure(0, 0, 0o6750, true, admin));
        // The bit without an execute bit is not an executable.
        assert!(!secure(0, 0, 0o4644, true, admin));
        // The advertised policy on this machine: admin resolves to a gid.
        assert!(secure(0, 80, 0o4750, true, admin));
    }
}

/// The engine helper shipped beside the app: the same binary, but the one file
/// that may carry the setuid bit. macOS refuses AppKit inside a setugid process
/// ("running setugid(), which is not allowed"), so the privilege cannot live on
/// the app's own executable - only on this helper.
pub fn engine_helper() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    // Contents/MacOS/smartvpn -> Contents/Helpers/smartvpn-engine
    let contents = exe.parent()?.parent()?;
    let helper = contents.join("Helpers").join("smartvpn-engine");
    helper.is_file().then_some(helper)
}

/// The permission shape that makes a setuid helper safe to start without
/// asking: root owns the file, root's own group is the group on it, the setuid
/// bit is what grants the privilege, and nobody outside the owner may write it.
///
/// "Root-owned with the bit set" on its own is not that shape. A group-writable
/// helper, or one whose group belongs to some other account, is a file that
/// account can replace - and the authorization skipped here would then run
/// whoever's code it became, as root, with no dialog in the way.
fn helper_is_secure(uid: u32, gid: u32, mode: u32, is_file: bool) -> bool {
    helper_secure_with(uid, gid, mode, is_file, admin_group_gid())
}

/// The gid of `admin`, resolved from the group database rather than compared
/// with a magic number: the console user is an admin, and that is the one group
/// outside root that may execute the helper. When the group cannot be resolved,
/// only root's own group is trusted.
fn admin_group_gid() -> Option<u32> {
    static ADMIN: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *ADMIN.get_or_init(|| {
        let name = std::ffi::CString::new("admin").ok()?;
        // SAFETY: `getgrnam` takes a NUL-terminated name and returns a borrowed
        // record owned by libc; it is read immediately and never stored.
        let group = unsafe { libc::getgrnam(name.as_ptr()) };
        if group.is_null() {
            return None;
        }
        // SAFETY: a non-null result from `getgrnam` points at a `struct group`.
        Some(unsafe { (*group).gr_gid })
    })
}

/// The rule itself, with the admin gid supplied: a test states which group it
/// means instead of inheriting this machine's.
fn helper_secure_with(
    uid: u32,
    gid: u32,
    mode: u32,
    is_file: bool,
    admin_gid: Option<u32>,
) -> bool {
    // The helper runs as root, so the only accounts that may start it are root
    // and the admins who installed it. `staff` is every ordinary account on
    // macOS - `root:staff 4750` would hand root to the whole machine.
    let trusted_group = gid == 0 || admin_gid == Some(gid);
    is_file
        && uid == 0
        && trusted_group
        // The setuid bit carries the privilege; no setgid bit sits beside it.
        && mode & 0o4000 != 0
        && mode & 0o2000 == 0
        // Group or other writable: the group (or anyone) could swap the file.
        && mode & 0o022 == 0
        // Owner executes it, the group may too, and nobody outside that pair.
        && mode & 0o100 != 0
        && mode & 0o010 != 0
        && mode & 0o001 == 0
}

/// Whether that helper is a root-owned setuid executable only root can change:
/// the one condition under which a launch needs no authorization dialog.
pub fn helper_is_privileged() -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(path) = engine_helper() else { return false; };
    // `symlink_metadata`, not `metadata`: a helper that is a link to a file
    // someone else can edit is not the helper this bundle shipped.
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => helper_is_secure(
            meta.uid(),
            meta.gid(),
            meta.mode(),
            meta.file_type().is_file(),
        ),
        Err(_) => false,
    }
}
