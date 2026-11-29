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
use crate::app_state::{self, Action, App, Event, LaunchMode, Phase};
use crate::platform_mac;
static STATE: Mutex<App> = Mutex::new(App::new());
static DETACHED_LOG: Mutex<Option<File>> = Mutex::new(None);
static DETACHED: AtomicBool = AtomicBool::new(false);
const START_BUDGET: Duration = Duration::from_secs(20);
const START_POLL: Duration = Duration::from_millis(300);
const STATUS_POLL: Duration = Duration::from_secs(1);
/// Called by the pure launch adapter before the first AppKit call. The same
/// setuid executable is executed again as the engine, so that child is root.
pub fn prepare_setuid() {
    let opened = OpenOptions::new().create(true).append(true).open(app_state::ENGINE_LOG);
    if let Err(e) = &opened { eprintln!("setuid: engine log: {e}"); }
    *DETACHED_LOG.lock().unwrap_or_else(|e| e.into_inner()) = opened.ok();
    // SAFETY: both calls take no arguments and touch no memory we own.
    if unsafe { libc::seteuid(libc::getuid()) } != 0 { eprintln!("setuid: drop to caller failed: {}", std::io::Error::last_os_error()); }
    DETACHED.store(true, Ordering::Release);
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
        Ok(platform_mac::Ask::Authorized) => { dispatch(Event::Authorized); watch_start(offset); }
    }
}
fn detached_worker() {
    let Some(endpoint) = app_endpoint() else {
        dispatch(Event::AskFailed { line: "this machine has no machine-wide state directory".into() }); return;
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => { dispatch(Event::AskFailed { line: format!("current_exe: {e}") }); return; }
    };
    let offset = log_len();
    let saved = DETACHED_LOG.lock().unwrap_or_else(|e| e.into_inner());
    let mut log = match saved.as_ref().and_then(|file| file.try_clone().ok()) {
        Some(log) => log,
        None => { dispatch(Event::AskFailed { line: "engine log was not opened before privilege drop".into() }); return; }
    };
    if writeln!(log, "== smartvpn engine start ==").is_err() { return; }
    let mut command = engine_command(&exe, &endpoint, std::process::id());
    command.stderr(Stdio::from(match log.try_clone() { Ok(log) => log, Err(e) => { dispatch(Event::AskFailed { line: format!("engine log: {e}") }); return; } }));
    match command.spawn() {
        Ok(mut child) => {
            let pid = child.id(); let _ = writeln!(log, "== smartvpn engine pid={pid} ==");
            std::thread::spawn(move || { let _ = child.wait(); }); watch_start(offset);
        }
        Err(e) => { dispatch(Event::AskFailed { line: format!("setuid engine spawn: {e}") }); }
    }
}
fn watch_start(offset: u64) {
    let deadline = Instant::now() + START_BUDGET;
    loop {
        if engine_seen() { let (url, gap) = probe(); dispatch(Event::EngineUp { url, gap }); return; }
        if snapshot().phase() == Phase::Stopping { return; }
        let log = read_log_since(offset);
        if let Some(line) = fatal_line(&log) { dispatch(Event::StartupFailed { line }); return; }
        if let Some(pid) = attempt_pid(&log) {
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
fn engine_command(exe: &Path, publish: &Path, parent: u32) -> Command {
    let mut command = Command::new(exe);
    command.args(["serve", "--tun", "--idle", "0", "--publish"]).arg(publish).arg("--watch-parent").arg(parent.to_string())
        .stdin(Stdio::null()).stdout(Stdio::null()).process_group(0);
    command
}
fn engine_start_line(exe: &str, args: &str) -> String {
    let log = app_state::ENGINE_LOG;
    format!("/bin/echo \"== smartvpn engine start $(/bin/date -u +%Y-%m-%dT%H:%M:%SZ) ==\" >>{log}; env SMARTVPN_LOG=info {exe} {args} </dev/null >/dev/null 2>>{log} & /bin/echo \"== smartvpn engine pid=$! ==\" >>{log}")
}
fn log_len() -> u64 { std::fs::metadata(app_state::ENGINE_LOG).map(|m| m.len()).unwrap_or(0) }
fn read_log_since(offset: u64) -> String {
    std::fs::read(app_state::ENGINE_LOG).map(|bytes| String::from_utf8_lossy(&bytes[(offset.min(bytes.len() as u64)) as usize..]).into_owned()).unwrap_or_default()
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
    last.unwrap_or_else(|| format!("{} 是空的", app_state::ENGINE_LOG))
}
#[cfg(test)]
mod tests {
    use super::*;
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
}

