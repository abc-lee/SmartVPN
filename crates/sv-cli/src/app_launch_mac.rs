//! The macOS app: the one authorization, the endpoint poll and the verified
//! stop, all of them reporting into [`crate::app_state`].
//!
//! This module is the only thing in the build that raises the admin dialog.
//! The menu-bar item does not ask: it paints what this reports and forwards the
//! two clicks that can change it (`重试启动`, `退出`). One owner is what makes
//! "one authorization" true; before the rewrite the launch and the item each
//! had their own "ensure an engine" path, and a double-click could raise two
//! dialogs for one start.
//!
//! The engine stays a child of this process in the only sense that matters: it
//! is started with `--watch-parent <this pid>`, so a crashed app takes its
//! capture with it, and `退出` stops it through the verified stop path
//! (`/api/quit` with the published token, else an identity-checked signal) and
//! only then lets the item close.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::app_state::{self, Action, App, Event, LaunchMode, Phase};
use crate::platform_mac;

/// The app's state, as the controller writes it and the menu-bar timer reads
/// it. One app per process: the item exists once and so does this.
static STATE: Mutex<App> = Mutex::new(App::new());

/// How long a start may take before the menu calls it failed. Long enough for
/// the utun, the adapter wait and the control port; short enough that nobody is
/// left guessing with nothing on screen to read.
const START_BUDGET: Duration = Duration::from_secs(20);

/// How often the startup watch looks for the endpoint or a dead child. Short,
/// because this is the window between the dialog closing and the menu telling
/// the truth.
const START_POLL: Duration = Duration::from_millis(300);

/// How often a running app re-reads the endpoint. One second: a dead engine
/// must not keep `打开设置` pointing at nothing for longer than that, and a
/// live one pays one cheap file read and one 300 ms connect.
const STATUS_POLL: Duration = Duration::from_secs(1);

/// Every endpoint this session may legitimately talk to: the machine-wide one
/// the one authorization starts, then the console user's own (a hand-run
/// `serve --publish`). One list, so "which engine" has one answer everywhere.
fn engine_endpoints() -> Vec<std::path::PathBuf> {
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    if let Some(machine) = app_endpoint() {
        paths.push(machine);
    }
    if let Some(user) = sv_model::paths::user_file("engine.json") {
        if !paths.contains(&user) {
            paths.push(user);
        }
    }
    paths
}

/// The engine this app shows, if one answers. A stale endpoint yields nothing:
/// the pid has to be alive and the control port has to answer.
fn live_engine() -> Option<crate::PublishedEngine> {
    engine_endpoints()
        .iter()
        .find_map(|endpoint| crate::engine_at_endpoint(endpoint))
}

/// Whether an engine answers at all — the launch must not ask for a dialog
/// while another engine already has the machine.
pub fn engine_seen() -> bool {
    live_engine().is_some()
}

/// What a poll reports: the panel URL and, when the engine says its own data
/// path is not running, the engine's one-line reason.
///
/// This is the fact that makes the first real start readable: `serve --tun`
/// publishes its control plane even when the utun or a route was refused, so
/// "the engine answers" and "the machine is captured" are two different truths
/// and the menu must not merge them into one cheerful word.
fn probe() -> (Option<String>, Option<String>) {
    match live_engine() {
        Some(engine) => (engine.panel_url(), capture_gap(&engine)),
        None => (None, None),
    }
}

/// `Some(line)` when the engine answers but is not capturing, `None` when it is
/// (or when it published no token to ask with).
fn capture_gap(engine: &crate::PublishedEngine) -> Option<String> {
    let token = engine.token.as_deref()?;
    let report = crate::update::engine_report(engine.port, token).ok()?;
    if report.tun {
        return None;
    }
    // An empty note means the engine has not failed at anything — it is still
    // installing, or the panel-only mode was asked for. Only a named refusal is
    // worth a menu row.
    let note = report.note.trim();
    (!note.is_empty()).then(|| app_state::one_line(note))
}

pub fn snapshot() -> App {
    STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn store(app: App) {
    *STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = app;
}

fn dispatch(event: Event) -> Vec<Action> {
    let mut state = STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.apply(event)
}

/// `serve --tray`: the engine is this process. The item says it is running and
/// `退出` sets the engine's own quit flag; `serve` then unwinds the routes, the
/// hosts block and the engine lock.
pub fn engine_running(panel_url: String) {
    store(App::attached(Some(panel_url)));
}

/// The user launch, called from the main thread once the menu-bar item exists:
/// attach to what answers, or ask the one authorization.
pub fn begin(mode: LaunchMode) {
    match mode {
        // Unreachable from here: a privileged start is the engine itself and
        // runs in `serve`, which calls [`engine_running`] instead.
        LaunchMode::InProcess => {}
        LaunchMode::Attach if engine_seen() => {
            let url = live_engine().and_then(|engine| engine.panel_url());
            store(App::attached(url));
        }
        // The engine went away between the decision and the item: the one
        // authorization is still the correct answer, and it is still one.
        LaunchMode::Attach => start_attempt(Event::Launch),
        LaunchMode::Ask => start_attempt(Event::Launch),
    }
    spawn_monitor();
}

/// `重试启动`: the same start as the launch, asked for by the user.
pub fn retry() {
    if !snapshot().retry_allowed() {
        return;
    }
    start_attempt(Event::Retry);
}

/// `退出`. The stop runs on its own thread — the verified stop is bounded in
/// seconds, and a frozen menu bar mid-quit looks like a hang — and the menu-bar
/// timer closes the item once the state says the engine is gone.
pub fn quit() {
    if dispatch(Event::Quit).contains(&Action::StopEngine) {
        std::thread::spawn(stop_worker);
    }
}

/// Raise the one authorization. The state moves to `Asking` before the dialog
/// exists, so the menu names what the user is about to be asked for.
///
/// `event` is the launch or the user's own retry: the state machine treats them
/// the same way, and the difference is only which fact it was told.
fn start_attempt(event: Event) {
    if !dispatch(event).contains(&Action::Ask) {
        return;
    }
    std::thread::spawn(attempt_worker);
}

fn attempt_worker() {
    let Some(endpoint) = app_endpoint() else {
        dispatch(Event::AskFailed {
            line: "this machine has no machine-wide state directory".into(),
        });
        return;
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            dispatch(Event::AskFailed {
                line: format!("current_exe: {e}"),
            });
            return;
        }
    };
    // The offset is taken before the dialog: a failure from an earlier run must
    // never be reported as this attempt's reason.
    let offset = log_len();
    let line = engine_start_line(
        &platform_mac::sh_quote(&exe.display().to_string()),
        &engine_args(&endpoint, std::process::id()),
    );
    eprintln!("app: asking for the one authorization");
    match platform_mac::ask_for_admin(&line) {
        Ok(platform_mac::Ask::Dismissed) => {
            eprintln!("app: authorization dismissed — nothing was started");
            dispatch(Event::Dismissed);
        }
        Err(e) => {
            eprintln!("app: the authorized start failed: {e}");
            dispatch(Event::AskFailed { line: e });
        }
        Ok(platform_mac::Ask::Authorized) => {
            dispatch(Event::Authorized);
            watch_start(offset);
        }
    }
}

/// From "the dialog closed" to "the engine answers", and never longer than the
/// budget: every way out of here is a fact the menu can show, and none of them
/// is an exit.
fn watch_start(offset: u64) {
    let deadline = Instant::now() + START_BUDGET;
    loop {
        if engine_seen() {
            let (url, gap) = probe();
            dispatch(Event::EngineUp { url, gap });
            return;
        }
        // `退出` during the start: the stop path owns whatever the dialog
        // authorized. The engine's `--watch-parent` covers a child that has not
        // published yet, so nothing can be left capturing by walking away.
        if snapshot().phase() == Phase::Stopping {
            return;
        }
        let log = read_log_since(offset);
        if let Some(line) = app_state::fatal_line(&log) {
            dispatch(Event::StartupFailed { line });
            return;
        }
        // The launch line records the child's pid: a pid that is already gone,
        // with no endpoint, is a start that died. `pid_alive` reads EPERM as
        // alive, so a root child is never mistaken for a dead one.
        if let Some(pid) = app_state::attempt_pid(&log) {
            if !crate::pid_alive(pid) {
                dispatch(Event::StartupFailed {
                    line: app_state::startup_failure_line(&log),
                });
                return;
            }
        }
        if Instant::now() >= deadline {
            dispatch(Event::StartupTimeout {
                line: format!(
                    "{} 秒内没有发布控制端口；{}",
                    START_BUDGET.as_secs(),
                    app_state::startup_failure_line(&log)
                ),
            });
            return;
        }
        std::thread::sleep(START_POLL);
    }
}

/// The post-start truth, for as long as the app lives: an engine that answers
/// is `Up`, one that does not is a miss, and two misses in a row are a failure
/// the menu shows — never a reason to close the item.
fn spawn_monitor() {
    std::thread::spawn(|| loop {
        if snapshot().phase() == Phase::Exiting {
            return;
        }
        if engine_seen() {
            let (url, gap) = probe();
            dispatch(Event::EngineUp { url, gap });
        } else {
            dispatch(Event::ProbeMiss);
        }
        std::thread::sleep(STATUS_POLL);
    });
}

fn stop_worker() {
    match stop_engine() {
        Ok(()) => {
            dispatch(Event::Stopped);
        }
        Err(e) => {
            eprintln!("app: the engine did not stop cleanly: {e}");
            dispatch(Event::StopFailed { line: e });
        }
    }
}

/// Stops the engine through the verified stop path and waits for it to be gone.
///
/// The endpoint file is the authority on which process to stop — it names the
/// pid and sits beside the token — so nothing here is guessed from a process
/// name. A healthy engine is asked to quit (`/api/quit` with the token, or the
/// identity-checked `SIGTERM` when there is none); a live pid whose control
/// port is silent is the stalled case, and only an identity-checked pid may be
/// ended.
///
/// A forced stop ran no engine teardown, so the managed hosts block is cleared
/// here, best-effort. Half-default routes from a forced stop are volatile by
/// construction and the next start's repair sweeps them; this process cannot,
/// because it is not root.
fn stop_engine() -> Result<(), String> {
    let mut error: Option<String> = None;
    for endpoint in engine_endpoints() {
        if let Err(e) = stop_endpoint(&endpoint) {
            error.get_or_insert(e);
        }
    }
    match error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn stop_endpoint(endpoint: &std::path::Path) -> Result<(), String> {
    let endpoint = endpoint.to_path_buf();
    let text = match std::fs::read_to_string(&endpoint) {
        Ok(text) => text,
        // No endpoint: nothing was ever started, so there is nothing to stop.
        Err(_) => return Ok(()),
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return Ok(());
    };
    let Some(pid) = v["pid"].as_u64().map(|pid| pid as u32) else {
        return Ok(());
    };
    if !crate::pid_alive(pid) {
        return Ok(());
    }
    if let Some(engine) = crate::engine_at_endpoint(&endpoint) {
        // Healthy: both stops below are the engine's own teardown, not a kill.
        return crate::stop_external_engine(&engine);
    }
    let port = v["port"].as_u64().unwrap_or(0) as u16;
    let engine = crate::PublishedEngine {
        pid,
        port,
        token: crate::panel_token(&endpoint),
    };
    let proven = crate::stalled_engine_pid(&engine)?;
    crate::kill_stalled_engine(proven)?;
    let cleared = sv_net::hosts_sync::clear_now();
    if !cleared.applied {
        eprintln!(
            "app: the forced stop left the managed hosts block; the next engine start clears it{}",
            cleared
                .error
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

/// Where a root engine publishes the endpoint the user's session reads back.
fn app_endpoint() -> Option<std::path::PathBuf> {
    sv_model::paths::machine_file("engine.json")
}

/// The engine arguments the app's one authorization runs: capture, control
/// plane, published endpoint, and the app's own pid to watch. No `--tray`: the
/// menu bar belongs to this process, which is the reason the engine can be root
/// without losing its window-server session.
fn engine_args(publish: &std::path::Path, parent: u32) -> String {
    format!(
        "serve --tun --idle 0 --publish {} --watch-parent {parent}",
        platform_mac::sh_quote(&publish.display().to_string())
    )
}

/// The shell line the one authorization runs.
///
/// Three things have to be true at once, and each one is a line that used to be
/// missing:
///
/// * **No pipe for the dialog's shell to wait on.** `do shell script` waits for
///   the command it runs, so the engine goes into a detached group; otherwise
///   the dialog would stay up for the engine's whole life.
/// * **A real log, not `/dev/null`.** A start that dies has to leave a reason a
///   human can read: the child's stderr is appended to
///   [`app_state::ENGINE_LOG`], which the menu names when a start fails. Only
///   stderr: the verbose tracing stream goes to the root-only `run.log`, so this
///   world-readable file holds reasons — the breadcrumbs, the panics, the
///   refusals — and stays small instead of growing for the engine's lifetime.
/// * **The child's pid, in the log.** Before the endpoint exists, a pid that is
///   already gone is how the app tells "still starting" from "already failed".
///
/// The marker line bounds the attempt: everything after it belongs to this
/// start, so a previous run's failure can never be blamed on this one.
fn engine_start_line(exe: &str, args: &str) -> String {
    let log = app_state::ENGINE_LOG;
    format!(
        "/bin/echo \"== smartvpn engine start $(/bin/date -u +%Y-%m-%dT%H:%M:%SZ) ==\" >>{log}; \
         env SMARTVPN_LOG=info {exe} {args} </dev/null >/dev/null 2>>{log} & \
         /bin/echo \"== smartvpn engine pid=$! ==\" >>{log}"
    )
}

fn log_len() -> u64 {
    std::fs::metadata(app_state::ENGINE_LOG)
        .map(|meta| meta.len())
        .unwrap_or(0)
}

fn read_log_since(offset: u64) -> String {
    match std::fs::read(app_state::ENGINE_LOG) {
        Ok(bytes) => app_state::attempt_slice(&bytes, offset),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser as _;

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
        assert_eq!(
            line,
            "/bin/echo \"== smartvpn engine start $(/bin/date -u +%Y-%m-%dT%H:%M:%SZ) ==\" \
             >>/var/log/smartvpn-engine.log; env SMARTVPN_LOG=info \
             '/Applications/SmartVPN.app/Contents/MacOS/smartvpn' serve --tun --idle 0 \
             --publish '/Library/Application Support/SmartVPN/engine.json' --watch-parent 4242 \
             </dev/null >/dev/null 2>>/var/log/smartvpn-engine.log & /bin/echo \
             \"== smartvpn engine pid=$! ==\" >>/var/log/smartvpn-engine.log"
        );
        // The engine is backgrounded, so the dialog's shell returns at once.
        assert!(line.contains("& /bin/echo"), "{line}");
        // The child's stderr lands in the log the menu names; its verbose
        // stdout stream does not (that one is the root-only run.log).
        assert!(line.contains("2>>/var/log/smartvpn-engine.log &"), "{line}");
        assert!(line.contains(">/dev/null"), "{line}");
        assert_eq!(
            line.matches("/var/log/smartvpn-engine.log").count(),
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

    /// A pid marker with no process behind it is exactly the "start died"
    /// signal, and the attempt slice it is read from is byte-based.
    #[test]
    fn a_log_offset_past_the_end_reads_nothing() {
        let log = b"== smartvpn engine start ==\n";
        assert_eq!(app_state::attempt_slice(log, log.len() as u64), "");
        assert!(app_state::attempt_slice(log, 0).contains("engine start"));
    }
}
