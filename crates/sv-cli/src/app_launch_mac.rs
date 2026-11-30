//! The macOS app controller: one authorization, endpoint polling and verified stop.
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use serde_json::Value;
use crate::app_state::{Action, App, Event, LaunchMode, Phase};
use crate::platform_mac;
static STATE: Mutex<App> = Mutex::new(App::new());
static DETACHED_LOG: Mutex<Option<File>> = Mutex::new(None);
static DETACHED: AtomicBool = AtomicBool::new(false);
const START_BUDGET: Duration = Duration::from_secs(20);
const START_POLL: Duration = Duration::from_millis(300);
const STATUS_POLL: Duration = Duration::from_secs(1);
/// Called by the pure launch adapter before the first AppKit call. The same
/// setuid executable is executed again as the engine, so that child is root.
///
/// The drop is permanent, and it happens before any AppKit call. `seteuid` alone
/// only moves the *effective* id: the saved set-user-ID stays 0, so the process
/// that has just drawn a menu and read the caller's environment is one
/// `seteuid(0)` away from root again. `setgid`, `setgroups` and `setuid` run
/// while this process is still root, and `setuid(getuid())` clears the saved ids
/// on the way. A step that fails ends the launch instead of continuing: a
/// process that is still privileged must never reach the UI.
pub fn prepare_setuid() {
    // No log preopen: the engine log belongs to root, and the helper - which is
    // root by its setuid bit - opens it itself. A user process only reads it.
    if let Err(why) = drop_to_caller() {
        eprintln!("setuid: {why}; refusing to start an app that is still privileged");
        std::process::exit(1);
    }
    DETACHED.store(true, Ordering::Release);
}

/// The three answers the id pair gives, as data so the cases a launch can
/// arrive in are pinned rather than assumed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DropPlan {
    /// Nothing was handed over by a bit: this is the caller's own privilege.
    Nothing,
    /// Root by the setuid bit, caller by real id: give the root up for good.
    Permanent,
    /// Neither of the above. Not a launch this code understands.
    Refuse,
}

fn drop_plan(euid: u32, uid: u32) -> DropPlan {
    match (euid, uid) {
        // The caller's own privileges: the usual app launch, or the one where
        // the bundled helper carries the bit and this process never had it.
        (euid, uid) if euid == uid && uid != 0 => DropPlan::Nothing,
        // Root by login (`sudo`), not by a bit. `app_state::decide` sends that
        // launch to `InProcess`, so it should not come here at all; there is
        // nothing to give up either way.
        (0, 0) => DropPlan::Nothing,
        // The setuid hand-off.
        (0, uid) if uid != 0 => DropPlan::Permanent,
        // An effective id that is neither root nor the caller's: say so.
        _ => DropPlan::Refuse,
    }
}

/// The drop itself, and the proof that it took.
fn drop_to_caller() -> Result<(), String> {
    // SAFETY: getuid/geteuid/getgid take no arguments and touch no memory we own.
    let (uid, euid, gid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getgid()) };
    let failed = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    match drop_plan(euid, uid) {
        DropPlan::Nothing => return Ok(()),
        DropPlan::Refuse => {
            return Err(format!("effective uid {euid} is neither root nor the caller's uid {uid}"))
        }
        DropPlan::Permanent => {}
    }
    // Real group first, then the supplementary groups the caller inherited from
    // root's, then the uid - which is the step that clears the saved ids. The
    // null list for `setgroups` is the empty set: no supplementary groups at all.
    // SAFETY: each call takes only ids this process already holds or the empty
    // group list, and none of them touch memory we own.
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(failed("setgid"));
    }
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(failed("setgroups"));
    }
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(failed("setuid"));
    }
    // The ids as they must now stand...
    // SAFETY: the three getters above again, after the syscalls.
    let (now_uid, now_euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if now_euid != uid {
        return Err(format!("geteuid is {now_euid}, not the caller's uid {uid}"));
    }
    if now_uid == 0 {
        return Err("getuid is still 0 after setuid".to_string());
    }
    // ...and the capability that must be gone: a saved uid of 0 would answer to
    // `seteuid(0)`, which is the whole reason this is not just `seteuid`.
    // SAFETY: `seteuid(0)` takes one constant; EPERM is the expected answer, and
    // a success means this process can still become root, so the caller exits.
    if unsafe { libc::seteuid(0) } == 0 {
        return Err("seteuid(0) still succeeds: root is reachable after the drop".to_string());
    }
    Ok(())
}
fn app_endpoint() -> Option<PathBuf> { sv_model::paths::machine_file("engine.json") }
fn engine_endpoints() -> Vec<PathBuf> {
    let mut paths = app_endpoint().into_iter().collect::<Vec<_>>();
    if let Some(user) = sv_model::paths::user_file("engine.json") {
        if !paths.contains(&user) { paths.push(user); }
    }
    paths
}
fn live_engine() -> Option<crate::PublishedEngine> {
    engine_endpoints().iter().find_map(|path| crate::engine_at_endpoint(path))
}
pub fn engine_seen() -> bool { live_engine().is_some() }
fn probe() -> (Option<String>, Option<String>) {
    match live_engine() {
        Some(engine) => (engine.panel_url(), capture_gap(&engine)),
        None => (None, None),
    }
}
fn capture_gap(engine: &crate::PublishedEngine) -> Option<String> {
    let token = engine.token.as_deref()?;
    let report = crate::update::engine_report(engine.port, token).ok()?;
    if report.tun { return None; }
    let note = report.note.trim(); (!note.is_empty()).then(|| one_line(note))
}
pub fn snapshot() -> App { STATE.lock().unwrap_or_else(|e| e.into_inner()).clone() }
fn store(app: App) { *STATE.lock().unwrap_or_else(|e| e.into_inner()) = app; }
fn dispatch(event: Event) -> Option<Action> { STATE.lock().unwrap_or_else(|e| e.into_inner()).apply(event) }
pub fn engine_running(panel_url: String) { store(App::attached(Some(panel_url))); }
pub fn begin(mode: LaunchMode) {
    if DETACHED.load(Ordering::Acquire) { start_detached(Event::Launch); }
    else {
        match mode {
            LaunchMode::InProcess => {}
            LaunchMode::Attach if engine_seen() => store(App::attached(live_engine().and_then(|e| e.panel_url()))),
            LaunchMode::Attach | LaunchMode::Ask => start_attempt(Event::Launch),
        }
    }
    spawn_monitor();
}
pub fn retry() {
    if !snapshot().retry_allowed() { return; }
    if DETACHED.load(Ordering::Acquire) { start_detached(Event::Retry); } else { start_attempt(Event::Retry); }
}
pub fn quit() { if dispatch(Event::Quit) == Some(Action::StopEngine) { std::thread::spawn(stop_worker); } }
fn start_attempt(event: Event) { if dispatch(event) == Some(Action::Ask) { std::thread::spawn(attempt_worker); } }
fn start_detached(event: Event) {
    dispatch(event); dispatch(Event::Authorized); std::thread::spawn(detached_worker);
}
fn attempt_worker() {
    let Some(endpoint) = app_endpoint() else {
        dispatch(Event::AskFailed { line: "this machine has no machine-wide state directory".into() }); return;
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => { dispatch(Event::AskFailed { line: format!("current_exe: {e}") }); return; }
    };
    let offset = log_len();
    let line = engine_start_line(&platform_mac::sh_quote(&exe.display().to_string()), &engine_args(&endpoint, std::process::id()));
    eprintln!("app: asking for the one authorization");
    match platform_mac::ask_for_admin(&line) {
        Ok(platform_mac::Ask::Dismissed) => { dispatch(Event::Dismissed); }
        Err(e) => { dispatch(Event::AskFailed { line: e }); }
        Ok(platform_mac::Ask::Authorized) => { dispatch(Event::Authorized); watch_start(offset, None); }
    }
}
fn detached_worker() {
    let Some(endpoint) = app_endpoint() else {
        dispatch(Event::AskFailed { line: "this machine has no machine-wide state directory".into() }); return;
    };
    let exe = match engine_program() {
        Some(exe) => exe,
        None => { dispatch(Event::AskFailed { line: "no engine program in this bundle".into() }); return; }
    };
    let offset = log_len();
    let mut command = engine_command(&exe, &endpoint, std::process::id());
    // The helper is root: it opens the engine log itself, so the user process
    // never needs write access to a root file.
    command.env("SMARTVPN_LOG", "info").env("SMARTVPN_LOG_FILE", sv_model::paths::engine_log());
    match command.spawn() {
        Ok(mut child) => {
            let pid = child.id();
            std::thread::spawn(move || { let _ = child.wait(); });
            watch_start(offset, Some(pid));
        }
        Err(e) => { dispatch(Event::AskFailed { line: format!("engine spawn: {e}") }); }
    }
}
fn watch_start(offset: u64, spawned: Option<u32>) {
    let deadline = Instant::now() + START_BUDGET;
    loop {
        if engine_seen() { let (url, gap) = probe(); dispatch(Event::EngineUp { url, gap }); return; }
        if snapshot().phase() == Phase::Stopping { return; }
        let log = read_log_since(offset);
        if let Some(line) = fatal_line(&log) { dispatch(Event::StartupFailed { line }); return; }
        if let Some(pid) = spawned.or_else(|| attempt_pid(&log)) {
            if !crate::pid_alive(pid) { dispatch(Event::StartupFailed { line: failure_line(&log) }); return; }
        }
        if Instant::now() >= deadline {
            dispatch(Event::StartupTimeout { line: format!("{} 秒内没有发布控制端口；{}", START_BUDGET.as_secs(), failure_line(&log)) }); return;
        }
        std::thread::sleep(START_POLL);
    }
}
fn spawn_monitor() {
    std::thread::spawn(|| loop {
        if snapshot().phase() == Phase::Exiting { return; }
        if engine_seen() { let (url, gap) = probe(); dispatch(Event::EngineUp { url, gap }); }
        else { dispatch(Event::ProbeMiss); }
        std::thread::sleep(STATUS_POLL);
    });
}
fn stop_worker() {
    match stop_engine() {
        Ok(()) => { dispatch(Event::Stopped); }
        Err(e) => { eprintln!("app: the engine did not stop cleanly: {e}"); dispatch(Event::StopFailed { line: e }); }
    }
}
fn stop_engine() -> Result<(), String> {
    let mut error = None;
    for endpoint in engine_endpoints() { if let Err(e) = stop_endpoint(&endpoint) { error.get_or_insert(e); } }
    error.map_or(Ok(()), Err)
}
fn stop_endpoint(endpoint: &Path) -> Result<(), String> {
    let Ok(text) = std::fs::read_to_string(endpoint) else { return Ok(()); };
    let Ok(value) = serde_json::from_str::<Value>(&text) else { return Ok(()); };
    let Some(pid) = value["pid"].as_u64().map(|pid| pid as u32) else { return Ok(()); };
    if !crate::pid_alive(pid) { return Ok(()); }
    if let Some(engine) = crate::engine_at_endpoint(endpoint) { return crate::stop_external_engine(&engine); }
    let engine = crate::PublishedEngine { pid, port: value["port"].as_u64().unwrap_or(0) as u16, token: crate::panel_token(endpoint) };
    let proven = crate::stalled_engine_pid(&engine)?; crate::kill_stalled_engine(proven)?;
    let cleared = sv_net::hosts_sync::clear_now();
    if !cleared.applied { eprintln!("app: forced stop left the managed hosts block{}", cleared.error.map(|e| format!(" ({e})")).unwrap_or_default()); }
    Ok(())
}
fn engine_args(publish: &Path, parent: u32) -> String {
    format!("serve --tun --idle 0 --publish {} --watch-parent {parent}", platform_mac::sh_quote(&publish.display().to_string()))
}
/// The file to execute as the engine: the privileged helper when the bundle has
/// one, otherwise this executable (which an operator may have elevated).
fn engine_program() -> Option<PathBuf> {
    platform_mac::engine_helper().or_else(|| std::env::current_exe().ok())
}

fn engine_command(exe: &Path, publish: &Path, parent: u32) -> Command {
    let mut command = Command::new(exe);
    command.args(["serve", "--tun", "--idle", "0", "--publish"]).arg(publish).arg("--watch-parent").arg(parent.to_string())
        .stdin(Stdio::null()).stdout(Stdio::null()).process_group(0);
    command
}
fn engine_start_line(exe: &str, args: &str) -> String {
    let log = sv_model::paths::engine_log();
    format!("/bin/echo \"== smartvpn engine start $(/bin/date -u +%Y-%m-%dT%H:%M:%SZ) ==\" >>{log}; env SMARTVPN_LOG=info {exe} {args} </dev/null >/dev/null 2>>{log} & /bin/echo \"== smartvpn engine pid=$! ==\" >>{log}")
}
fn log_len() -> u64 { std::fs::metadata(sv_model::paths::engine_log()).map(|m| m.len()).unwrap_or(0) }
fn read_log_since(offset: u64) -> String {
    std::fs::read(sv_model::paths::engine_log()).map(|bytes| String::from_utf8_lossy(&bytes[(offset.min(bytes.len() as u64)) as usize..]).into_owned()).unwrap_or_default()
}
fn one_line(line: &str) -> String {
    let flat = line.split_whitespace().collect::<Vec<_>>().join(" "); let mut chars = flat.chars(); let mut out: String = chars.by_ref().take(120).collect();
    if chars.next().is_some() { out.push('…'); } out
}
fn marker(line: &str) -> bool { line.starts_with("== smartvpn ") }
fn fatal_line(log: &str) -> Option<String> {
    log.lines().map(str::trim).find(|line| !line.is_empty() && !marker(line) && {
        let lower = line.to_ascii_lowercase(); lower.contains("panicked") || lower.starts_with("error: ") || lower.contains("fatal error") || lower.contains("abort")
    }).map(one_line)
}
fn attempt_pid(log: &str) -> Option<u32> {
    log.lines().find_map(|raw| raw.trim().strip_prefix("== smartvpn engine pid=")?.strip_suffix("==")?.trim().parse().ok())
}
fn failure_line(log: &str) -> String {
    let mut last = None;
    for raw in log.lines() {
        let line = raw.trim(); if line.is_empty() || marker(line) { continue; }
        let lower = line.to_ascii_lowercase();
        if ["panic", "error", "fatal", "failed", "failure", "cannot", "unable", "refus", "denied", "not permitted", "no such file", "unavailable"].iter().any(|mark| lower.contains(mark)) { return one_line(line); }
        last = Some(one_line(line));
    }
    last.unwrap_or_else(|| format!("{} 是空的", sv_model::paths::engine_log()))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser as _;

    /// Which id pairs mean "give the root up", which mean "nothing was handed
    /// over", and which mean "this is not a launch I understand". The middle row
    /// is the one that must not abort: a plain app launch whose *helper* carries
    /// the bit is unprivileged here, and dropping is a no-op for it.
    #[test]
    fn the_drop_is_planned_from_both_ids() {
        // The setuid hand-off: root by bit, caller by real id.
        assert_eq!(drop_plan(0, 501), DropPlan::Permanent);
        // The caller's own run, with or without a privileged helper beside it.
        assert_eq!(drop_plan(501, 501), DropPlan::Nothing);
        // Login root: no bit involved, and `decide` runs that launch in-process.
        assert_eq!(drop_plan(0, 0), DropPlan::Nothing);
        // Anything else is a state this code will not guess its way through.
        assert_eq!(drop_plan(501, 0), DropPlan::Refuse);
        assert_eq!(drop_plan(502, 501), DropPlan::Refuse);
    }

    /// The one authorization runs the engine, not an installer, and hands it
    /// this process's pid to watch. The token set is the CLI's own: the same
    /// tokens parse, so a flag this code invented would be caught here.
    #[test]
    fn the_authorized_command_is_the_engine_and_watches_this_app() {
        let publish = std::path::Path::new("/Library/Application Support/SmartVPN/engine.json");
        let args = engine_args(publish, 4242);
        assert_eq!(
            args,
            "serve --tun --idle 0 --publish '/Library/Application Support/SmartVPN/engine.json' --watch-parent 4242"
        );
        for forbidden in ["--boot", "--tray", "--install", "--url"] {
            assert!(!args.contains(forbidden), "{args}");
        }
        let parsed = Cli::try_parse_from([
            "smartvpn",
            "serve",
            "--tun",
            "--idle",
            "0",
            "--publish",
            "/Library/Application Support/SmartVPN/engine.json",
            "--watch-parent",
            "4242",
        ])
        .expect("the app's engine command line parses");
        assert!(matches!(
            parsed.cmd,
            Some(Cmd::Serve {
                tun: true,
                idle: 0,
                tray: false,
                watch_parent: Some(4242),
                ..
            })
        ));
        let helper = Path::new("/Applications/SmartVPN.app/Contents/Helpers/smartvpn-engine");
        let command = engine_command(helper, publish, 4242);
        assert_eq!(command.get_program(), helper.as_os_str());
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            vec![
                std::ffi::OsStr::new("serve"),
                std::ffi::OsStr::new("--tun"),
                std::ffi::OsStr::new("--idle"),
                std::ffi::OsStr::new("0"),
                std::ffi::OsStr::new("--publish"),
                publish.as_os_str(),
                std::ffi::OsStr::new("--watch-parent"),
                std::ffi::OsStr::new("4242"),
            ]
        );
    }

    /// The line detaches, logs, and records the child's pid. Each of the three
    /// is a failure mode this rewrite was written for: a dialog that never
    /// returns, a start that leaves nothing behind, a wait with no reason.
    #[test]
    fn the_start_line_detaches_the_engine_and_names_its_log() {
        let exe = platform_mac::sh_quote("/Applications/SmartVPN.app/Contents/MacOS/smartvpn");
        let args = engine_args(
            std::path::Path::new("/Library/Application Support/SmartVPN/engine.json"),
            4242,
        );
        let line = engine_start_line(&exe, &args);
        let log = sv_model::paths::engine_log();
        assert_eq!(
            line,
            format!("/bin/echo \"== smartvpn engine start $(/bin/date -u +%Y-%m-%dT%H:%M:%SZ) ==\" \
             >>{log}; env SMARTVPN_LOG=info \
             '/Applications/SmartVPN.app/Contents/MacOS/smartvpn' serve --tun --idle 0 \
             --publish '/Library/Application Support/SmartVPN/engine.json' --watch-parent 4242 \
             </dev/null >/dev/null 2>>{log} & /bin/echo \
             \"== smartvpn engine pid=$! ==\" >>{log}")
        );
        // The engine is backgrounded, so the dialog's shell returns at once.
        assert!(line.contains("& /bin/echo"), "{line}");
        // The child's stderr lands in the log the menu names; its verbose
        // stdout stream does not (that one is the root-only run.log).
        assert!(line.contains(&format!("2>>{log} &")), "{line}");
        assert!(line.contains(">/dev/null"), "{line}");
        assert_eq!(
            line.matches(log).count(),
            3,
            "start marker, engine output and pid all name the log: {line}"
        );
        assert!(!line.contains("--tray"), "{line}");
    }

    /// A path with a quote in it must stay one argument through both escaping
    /// layers the authorization adds.
    #[test]
    fn an_odd_path_survives_the_authorization_escaping() {
        let exe = platform_mac::sh_quote("/tmp/Smart\"VPN\" X");
        let line = engine_start_line(&exe, "serve --tun");
        assert!(line.contains(r#"'"'"'"#) || line.contains("/tmp/Smart\"VPN\" X"), "{line}");
        let script = platform_mac::authorization_script(&line);
        assert!(script.starts_with("do shell script \""), "{script}");
        assert!(script.contains("with administrator privileges"), "{script}");
        assert!(script.ends_with('"'), "{script}");
    }

    #[test]
    fn engine_arguments_are_the_detached_engine_not_the_tray() {
        let path = Path::new("/Library/Application Support/SmartVPN/engine.json");
        assert_eq!(engine_args(path, 4242), "serve --tun --idle 0 --publish '/Library/Application Support/SmartVPN/engine.json' --watch-parent 4242");
        let line = engine_start_line("smartvpn", &engine_args(path, 4242));
        assert!(line.contains("& /bin/echo") && line.contains("2>>/var/log/smartvpn-engine.log"));
        assert!(!line.contains("--tray"));
    }
    #[test]
    fn log_reason_ignores_markers_and_keeps_the_first_failure() {
        let log = "== smartvpn engine start ==\nengine: ready\nError: utun refused\n";
        assert_eq!(attempt_pid(log), None); assert_eq!(fatal_line(log).as_deref(), Some("Error: utun refused"));
        assert_eq!(failure_line(log), "Error: utun refused");
    }
    /// The first failing line, not the loudest one: a panic after two progress
    /// lines, an anyhow error, and a plain refusal all read as failures.
    #[test]
    fn the_first_failing_line_is_the_one_reported() {
        let log = "tun: thread start (fake=false)\n\
                   tuning: capturing 203.0.113.0/24\n\
                   thread 'main' panicked at crates/sv-cli/src/main.rs:1:1:\n\
                   called `Result::unwrap()` on an `Err` value\n\
                   note: run with RUST_BACKTRACE=1\n";
        let line = failure_line(log);
        assert!(line.starts_with("thread 'main' panicked"), "{line}");

        assert_eq!(
            failure_line("relay-mac: utun0: Operation not permitted\n"),
            "relay-mac: utun0: Operation not permitted"
        );
        assert_eq!(
            failure_line("engine: single-instance lock refused\n"),
            "engine: single-instance lock refused"
        );
    }

    /// A log with nothing to blame still names its last line, and a log that
    /// holds only our marker yields the sentence that says the log is empty —
    /// never a blank row.
    #[test]
    fn no_failing_line_still_gives_the_menu_a_sentence() {
        assert_eq!(
            failure_line("engine: start pid=1 tun=true tray=true\n"),
            "engine: start pid=1 tun=true tray=true"
        );
        let empty = format!("{} 是空的", sv_model::paths::engine_log());
        assert_eq!(failure_line(""), empty);
        assert_eq!(failure_line("== smartvpn engine start ==\n"), empty);
    }

    /// Only a line that means the process is ending fails a start early; an
    /// engine that merely logs a warning keeps its full budget.
    #[test]
    fn only_a_fatal_line_fails_a_start_early() {
        assert_eq!(
            fatal_line("panicked at src/main.rs:1:1").as_deref(),
            Some("panicked at src/main.rs:1:1")
        );
        assert_eq!(
            fatal_line("Error: cannot claim the engine lock").as_deref(),
            Some("Error: cannot claim the engine lock")
        );
        assert_eq!(
            fatal_line("2026-11-29T00:00:00Z ERROR sv_net: one probe round failed"),
            None,
            "a routine tracing error is not a dead process"
        );
        assert_eq!(
            fatal_line("control: port 0 unavailable, picking a fresh one"),
            None
        );
    }


    /// The pid marker is read exactly, and it never counts as a reason: it is
    /// our own line, so `failure_line` skips it like the start marker.
    #[test]
    fn the_attempt_pid_is_read_from_its_own_marker() {
        let log = "== smartvpn engine start 2026-11-29T00:00:00Z ==\n\
                   == smartvpn engine pid=4242 ==\n\
                   engine: start pid=4242 tun=true tray=true\n";
        assert_eq!(attempt_pid(log), Some(4242));
        assert_eq!(attempt_pid("== smartvpn engine start ==\n"), None);
        assert_eq!(attempt_pid("== smartvpn engine pid=not-a-pid ==\n"), None);
        assert_eq!(
            failure_line(log),
            "engine: start pid=4242 tun=true tray=true",
            "the pid marker is ours, not a failing line"
        );
    }

    /// One row, not a paragraph: a long or multi-line reason is flattened and
    /// cut, and the cut is visible.
    #[test]
    fn a_reason_is_one_readable_line() {
        assert_eq!(
            one_line("relay-mac:  utun0:\n\tOperation    not permitted"),
            "relay-mac: utun0: Operation not permitted"
        );
        let long = "x".repeat(140);
        let cut = one_line(&long);
        assert_eq!(cut.chars().count(), 121, "the ellipsis is counted");
        assert!(cut.ends_with('…'));
    }
}

