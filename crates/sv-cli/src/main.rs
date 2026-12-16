// One exe, double-clicked or started by the logon task: no console window of
// its own. A CLI run launched from a terminal attaches to that terminal's
// console instead (see `attach_parent_console`), which is why nothing here
// ever calls `AllocConsole`.
#![cfg_attr(windows, windows_subsystem = "windows")]
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sv_control::{ControlConfig, ControlHost, Dashboard};
use sv_model::Subscription;
use sv_out::{Endpoint, Target};
use sv_probe::{NodeHealth, ProbeOutcome};
mod skill;
mod tray;
mod update;

#[global_allocator]
static ARENA_ALLOC: sv_net::alloc::ArenaAlloc = sv_net::alloc::ArenaAlloc;

/// The one-engine-per-machine lock. macOS only: Windows takes a named mutex.
#[cfg(target_os = "macos")]
mod engine_lock;

/// The macOS menu-bar item. `serve --tray` shows it inside the engine; a
/// no-argument launch shows it as the app, with an engine behind it.
#[cfg(target_os = "macos")]
mod tray_mac;
#[cfg(target_os = "macos")]
mod update_notice;

/// The macOS app's launch, as data: one state per truth, one owner of the
/// one authorization, and a menu that always says what is happening.
#[cfg(target_os = "macos")]
mod app_state;

/// The macOS app: the one authorization, the startup watch and the verified
/// stop, all of them reporting into [`app_state`].
#[cfg(target_os = "macos")]
mod app_launch_mac;

#[cfg(target_os = "macos")]
mod platform_mac;

use sv_sub::http::{refresh, HttpFetcher, RefreshOutcome};
use sv_sub::source::{RefreshPolicy, Source};

#[derive(Parser)]
#[command(name = "smartvpn", version, about = "SmartVPN core tools")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// Start the single logon-task process. The task XML and the elevation
    /// relaunch both pass `--boot`; `boot` as a subcommand is the same command.
    #[arg(long)]
    boot: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Parse a subscription file and list nodes/account info; --live probes each node.
    Probe {
        #[arg(long)]
        sub: String,
        #[arg(long, default_value_t = false)]
        live: bool,
    },
    /// Fetch a subscription URL once and print it.
    Sub {
        #[arg(long)]
        url: String,
    },
    /// Put the machine back: remove stranded routes, adapter and loopback state.
    Repair,
    /// Snapshot the machine's TCP/UDP table.
    Conns {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run the refresh loop and expose the on-demand control plane.
    Serve {
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value_t = 300)]
        idle: u64,
        /// Take over traffic and forward it while the panel is open.
        #[arg(long, default_value_t = false)]
        tun: bool,
        /// Use the in-process fake trojan node instead of a real one.
        #[arg(long, default_value_t = false)]
        fake_node: bool,
        /// Stay in the system tray: right-click for settings and quit.
        #[arg(long, default_value_t = false)]
        tray: bool,
        /// Fixed port for the control plane (0 lets the OS choose).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Write {url, port, token, pid} here so a plain `smartvpn` can find us.
        #[arg(long)]
        publish: Option<std::path::PathBuf>,
        /// macOS: stop when this pid (the app that started the engine) is gone.
        /// A killed app must not leave a capture running, and the app is not
        /// there to stop it. One poll every couple of seconds, then the
        /// ordinary teardown.
        #[arg(long)]
        watch_parent: Option<u32>,
    },
    /// The one logon-task process: engine, control plane and tray in it.
    Boot,
    /// Ask a running engine to stop (it removes its routes and adapter).
    Quit,
    /// Register the single logon task that runs `--boot`, so nothing here ever
    /// needs UAC again.
    Install {
        #[arg(long, default_value_t = false)]
        uninstall: bool,
    },
    /// Scoped TUN smoke test: capture only 203.0.113.0/24, never the default route.
    TunSmoke {
        #[arg(long, default_value = "203.0.113.9")]
        dest: String,
        /// Run window in seconds, capped at 30: a smoke run is always bounded, so
        /// it can never leave the machine captured.
        #[arg(long, default_value_t = 6)]
        seconds: u64,
        #[arg(long)]
        report: Option<std::path::PathBuf>,
    },
    /// TUN -> netstack -> trojan relay on 203.0.113.0/24.
    TunRelay {
        /// Profile path or URL. Ignored with `--fake-node`.
        #[arg(long, default_value = "")]
        sub: String,
        #[arg(long, default_value = "hk-example-1")]
        node: String,
        /// Run window in seconds, re-checked on every accept-loop iteration, so a
        /// busy machine cannot carry the run past it. `0` = no window: the run
        /// then ends only on a real event — `--max-mb`, a dead data plane, the
        /// accept stream closing, or a setup failure (this is what the resident
        /// engine runs). A hand-run has no quit path, so stopping it means
        /// killing the process, and a killed process cannot undo the routing —
        /// run `smartvpn repair` afterwards.
        #[arg(long, default_value_t = 20)]
        seconds: u64,
        #[arg(long, default_value_t = false)]
        k1_probe: bool,
        #[arg(long, default_value_t = false)]
        exempt_probe: bool,
        #[arg(long, default_value_t = false)]
        exempt_probe_any: bool,
        /// Permit this executable (instead of ourselves) in the exemption probe.
        #[arg(long)]
        exempt_app: Option<String>,
        /// Permit this source port (engine binds it for its direct dial).
        #[arg(long)]
        exempt_port: Option<u16>,
        /// Permit our own executable via a dedicated sublayer.
        #[arg(long, default_value_t = false)]
        permit_self: bool,
        /// Block everything *except* our own executable (negated app-id).
        #[arg(long, default_value_t = false)]
        block_not_self: bool,
        /// Answer the proxy leg from an in-process fake trojan node. No
        /// provider, no subscription, no quota: a temporary profile points at
        /// 127.0.0.1 and the real `--sub` is ignored.
        #[arg(long, default_value_t = false)]
        fake_node: bool,
        /// Exit without cleanup after N seconds, to test crash behaviour.
        #[arg(long)]
        suicide_after: Option<u64>,
        /// Hard traffic ceiling for this run, in MiB.
        #[arg(long)]
        max_mb: Option<u64>,
        #[arg(long)]
        report: Option<std::path::PathBuf>,
    },
}

/// A windows-subsystem exe starts with no console, so a CLI run launched from a
/// terminal would write into nothing. Attach to the parent's console when there
/// is one and the output lands in that terminal. `AllocConsole` is never called:
/// the double-clicked exe and the logon task must not pop a window, and every
/// log already goes to `run.log`. False means there was no parent console.
#[cfg(windows)]
fn attach_parent_console() -> bool {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}

#[cfg(not(windows))]
fn attach_parent_console() -> bool {
    true
}

#[cfg(windows)]
fn redirect_output_to_nul() -> Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_ALWAYS,
    };
    use windows_sys::Win32::System::Console::{
        SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    let nul: Vec<u16> = "NUL".encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            nul.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        anyhow::bail!("cannot open NUL: {}", std::io::Error::last_os_error());
    }
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, handle) } == 0
        || unsafe { SetStdHandle(STD_OUTPUT_HANDLE, handle) } == 0
    {
        anyhow::bail!("SetStdHandle(NUL): {}", std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn redirect_output_to_nul() -> Result<()> {
    Ok(())
}

/// With no parent console, stderr (and the panic hook's write) would go to a
/// handle this process was never given. Point that handle at the same `run.log`
/// the tracing file layer writes. This runs before anything prints, because std
/// caches the handle it finds on the first use. The log is opened through
/// `OPEN_ALWAYS` and positioned at its end, so an existing log survives and
/// every line lands whole next to the file layer's own writes; the handle stays
/// open for the life of the process, since closing it would leave stderr
/// pointing at a closed handle.
#[cfg(windows)]
fn redirect_stderr_to_log(path: &std::path::Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_ALWAYS,
    };
    use windows_sys::Win32::System::Console::{
        SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        anyhow::bail!(
            "cannot open {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    // FILE_APPEND_DATA only: every write lands at EOF, so a panic after the
    // tracing file layer has appended cannot overwrite its lines.
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, handle) } == 0 {
        anyhow::bail!("SetStdHandle(STD_ERROR_HANDLE): {}", std::io::Error::last_os_error());
    }
    // `println!` panics when stdout is a null handle. Point stdout at NUL;
    // tracing's console layer goes there too, while the file layer keeps run.log.
    let nul: Vec<u16> = "NUL\0".encode_utf16().collect();
    let nul_handle = unsafe {
        CreateFileW(
            nul.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if nul_handle == INVALID_HANDLE_VALUE {
        anyhow::bail!("cannot open NUL: {}", std::io::Error::last_os_error());
    }
    if unsafe { SetStdHandle(STD_OUTPUT_HANDLE, nul_handle) } == 0 {
        anyhow::bail!("SetStdHandle(STD_OUTPUT_HANDLE): {}", std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn redirect_stderr_to_log(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

/// The rule `main` follows: a process that found no parent console and has a log
/// path at all gives stderr to that log; a CLI run in a terminal keeps stderr.
fn stderr_should_redirect(attach_ok: bool, log_path: &Option<std::path::PathBuf>) -> bool {
    !attach_ok && log_path.is_some()
}

/// What a no-argument start does on Windows, decided from what the machine
/// already has. The logon-task process owns the engine, panel and tray, so a
/// double-click opens the panel and gets out of the way. macOS has no separate
/// task: there the launch is [`app_state::decide`], and one of its answers is
/// the app itself.
#[cfg(not(target_os = "macos"))]
enum StartAction {
    OpenPanel(String),
    Boot,
    Elevate,
}

#[cfg(not(target_os = "macos"))]
fn decide_no_arg_start(published: Option<String>, admin: bool) -> StartAction {
    match published {
        Some(url) => StartAction::OpenPanel(url),
        None if admin => StartAction::Boot,
        None => StartAction::Elevate,
    }
}

/// Point the default browser at a published panel. Nothing else happens in this
/// process: the engine keeps the tray, the routes and the panel.
#[cfg(windows)]
fn open_panel(url: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let verb = wide("open");
    let target = wide(url);
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

/// A build with neither Win32 nor AppKit has no handler to hand the URL to, so
/// the address is printed and the engine keeps the panel. macOS is not here on
/// purpose: its panel is opened only by the menu-bar item's `打开设置`, which
/// hands the tokened address to `NSWorkspace` in-process (`tray_mac`).
#[cfg(all(not(windows), not(target_os = "macos")))]
fn open_panel(url: &str) {
    // The fragment is the control token. It belongs in SmartVPN's private
    // `panel.url`, not on a line that reaches a readable log when there is no
    // terminal to print to.
    println!(
        "panel: {} (the full address is in SmartVPN's panel.url)",
        panel_address(url)
    );
}

/// The macOS double-click, end to end: no daemon, no install step, no login
/// item, one binary.
///
/// * Already privileged (`sudo`, or a setuid install): this process is the app
///   and the engine both — menu bar, panel and capture in one, and no dialog at
///   all.
/// * Unprivileged, with an engine already answering: the item attaches to it and
///   asks for nothing, so a second double-click cannot take the first one's
///   engine down.
/// * Otherwise: the one authorization, raised by [`app_launch_mac`], which also
///   owns the startup watch and the verified stop. The item is on screen before
///   the dialog is, and it stays there whatever the answer.
#[cfg(target_os = "macos")]
async fn start_app() -> Result<()> {
    let mode = app_state::decide(
        platform_mac::privilege(),
        app_launch_mac::engine_seen(),
        platform_mac::helper_is_privileged(),
    );
    match mode {
        // The engine is this process: `serve` publishes, and its own exit path is
        // the only shutdown there is.
        app_state::LaunchMode::InProcess => run_app().await,
        // The menu bar is this process: AppKit takes the main thread for the life
        // of the item, and the controller does the rest.
        app_state::LaunchMode::Attach | app_state::LaunchMode::Ask => {
            tray_mac::run_app(mode);
            Ok(())
        }
    }
}

/// The app itself, in this process: engine, panel and menu-bar item. `serve`
/// publishes the endpoint because this run is root, and its own exit path —
/// routes, hosts block and engine lock — is the only shutdown there is.
#[cfg(target_os = "macos")]
async fn run_app() -> Result<()> {
    serve(None, 0, true, false, true, 0, None, None).await
}

/// How often the engine asks whether the app that started it is still there.
/// Two seconds: a crash costs at most one poll of capture, and an idle engine
/// pays two cheap syscalls for it.
#[cfg(target_os = "macos")]
const PARENT_POLL: Duration = Duration::from_secs(2);

/// Whether the app that started this engine is gone: its pid is dead, or a
/// different program has taken the number.
#[cfg(target_os = "macos")]
fn parent_watch_decision(alive: bool, same_image: bool) -> bool {
    !alive || !same_image
}

/// macOS: the engine's side of "do not outlive the app". A killed app is not
/// there to stop its child, so the child watches: once the pid it was told to
/// watch is gone — or belongs to another program — it asks itself to stop, and
/// the ordinary teardown (`/api/quit`, SIGTERM and the watchdog all reach the
/// same flag) removes the routes and the hosts block.
#[cfg(target_os = "macos")]
/// The image the watched pid should be running: the app. When this process is
/// the bundle's helper, that is the sibling `Contents/MacOS/smartvpn`.
#[cfg(target_os = "macos")]
fn app_image_for_parent_watch() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let macos = exe.parent()?;
    if macos.file_name().and_then(|n| n.to_str()) == Some("Helpers") {
        if let Some(contents) = macos.parent() {
            let app = contents.join("MacOS").join("smartvpn");
            return app.is_file().then_some(app);
        }
    }
    Some(exe)
}

#[cfg(target_os = "macos")]
fn spawn_parent_watch(parent: u32) {
    tokio::spawn(async move {
        // The engine may be the bundled helper, whose own path differs from the
        // app that started it: the pid we watch is the app, so compare against
        // the app's image, not ours.
        let ours = app_image_for_parent_watch();
        loop {
            let alive = pid_alive(parent);
            let same = match (&ours, process_image_path(parent)) {
                (Some(exe), Some(image)) => same_path(&image, exe),
                // Alive but unreadable is not proof of anything: a recycled
                // pid would have to be alive *and* readable to fool this.
                _ => true,
            };
            if parent_watch_decision(alive, same) {
                eprintln!("engine: the app that started this engine is gone; stopping");
                request_quit();
                return;
            }
            tokio::time::sleep(PARENT_POLL).await;
        }
    });
}

/// The environment a setuid caller controls. Every `SMARTVPN_*` is one: they
/// pick the hosts file, the policy, the node groups, the capture scope and the
/// log destination, which is exactly the set of decisions a local user must not
/// be able to make for a process that runs as root. The account variables are
/// the same kind of decision one level up: they name whose files a root process
/// reads and writes.
#[cfg(target_os = "macos")]
fn caller_controlled_var(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    // `SMARTVPN_*` picks the hosts file, policy, node groups and log; `SV_*`
    // picks the subscription cache directory. Both are path decisions a local
    // user must not make for a process that runs as root, and `TMPDIR` reaches
    // the engine lock's fallback location for the same reason. `HOME` and
    // `USERPROFILE` name an account's home directory: `HOME` is answered from
    // the password entry after the scrub, and no macOS code has any business
    // reading `USERPROFILE` at all — the Skill sync's home lookup used to, and
    // that is how a setuid run came to write into a caller-chosen directory.
    name.starts_with("SMARTVPN_")
        || name.starts_with("SV_")
        || matches!(&*name, "TMPDIR" | "HOME" | "USERPROFILE")
}

#[cfg(target_os = "macos")]
fn caller_controlled_names(names: impl Iterator<Item = std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    names.filter(|name| caller_controlled_var(name)).collect()
}

#[cfg(target_os = "macos")]
fn scrub_caller_env() {
    let names = caller_controlled_names(std::env::vars_os().map(|(name, _)| name));
    for name in names {
        std::env::remove_var(name);
    }
}

/// What a setuid launch must settle before anything reads a path: drop the
/// caller's `SMARTVPN_*`, `SV_*`, `TMPDIR`, `HOME` and `USERPROFILE` overrides,
/// and point `HOME` at the invoking user's real account — from the password
/// entry, never from the environment. Nothing on this platform resolves a home
/// through `USERPROFILE` any more, so leaving the caller's there would only be
/// a pointer a caller chose for a root process to write through. Root already
/// resolves the machine-wide state, policy and log paths, so nothing else needs
/// forcing.
///
/// Everything this reads happens before the first environment or path lookup in
/// `main`; a guard that ran later would be decoration.
#[cfg(target_os = "macos")]
fn guard_setuid_launch() -> platform_mac::Privilege {
    let privilege = platform_mac::privilege();
    if privilege == platform_mac::Privilege::Setuid {
        scrub_caller_env();
        // SAFETY: `getuid` takes no arguments and touches no memory we own.
        let uid = unsafe { libc::getuid() };
        match platform_mac::account_home(uid) {
            Some(home) => std::env::set_var("HOME", home),
            None => std::env::remove_var("HOME"),
        }
        eprintln!("setuid: caller's path-selecting environment cleared; machine-scoped paths only");
    }
    // Persistent logging is opt-in on every platform, including a privileged
    // launch. A support log can be enabled through the machine-wide log.cfg;
    // installing the VPN must not start filling the user's disk by default.
    privilege
}

/// The CLI verbs as one flat list, so the setuid refusal is a table instead of
/// a `match` sprinkled through the dispatcher.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg(target_os = "macos")]
enum Verb {
    Probe,
    Sub,
    Repair,
    Conns,
    Serve,
    Boot,
    Quit,
    Install,
    TunSmoke,
    TunRelay,
}

#[cfg(target_os = "macos")]
fn verb_of(cmd: &Cmd) -> Verb {
    match cmd {
        Cmd::Probe { .. } => Verb::Probe,
        Cmd::Sub { .. } => Verb::Sub,
        Cmd::Repair => Verb::Repair,
        Cmd::Conns { .. } => Verb::Conns,
        Cmd::Serve { .. } => Verb::Serve,
        Cmd::Boot => Verb::Boot,
        Cmd::Quit => Verb::Quit,
        Cmd::Install { .. } => Verb::Install,
        Cmd::TunSmoke { .. } => Verb::TunSmoke,
        Cmd::TunRelay { .. } => Verb::TunRelay,
    }
}

#[cfg(target_os = "macos")]
fn verb_name(verb: Verb) -> &'static str {
    match verb {
        Verb::Probe => "probe",
        Verb::Sub => "sub",
        Verb::Repair => "repair",
        Verb::Conns => "conns",
        Verb::Serve => "serve",
        Verb::Boot => "boot",
        Verb::Quit => "quit",
        Verb::Install => "install",
        Verb::TunSmoke => "tun-smoke",
        Verb::TunRelay => "tun-relay",
    }
}

/// Whether a setuid launch must refuse this verb. These rewrite routing or
/// state, or signal a root process, on behalf of whoever happened to execute
/// the file. A setuid launch keeps exactly one privilege path worth having —
/// the app, i.e. the no-argument launch and its `serve` — and an operator who
/// means the rest runs them as real root (`sudo`), where `getuid()` is 0.
#[cfg(target_os = "macos")]
fn verb_refused_by_setuid(verb: Verb) -> bool {
    matches!(
        verb,
        Verb::Repair | Verb::Boot | Verb::Quit | Verb::Install | Verb::TunSmoke | Verb::TunRelay
    )
}

/// The wintun driver, compiled into the exe: a release is one executable, and
/// Wintun insists on loading from a file on disk. [`stage_wintun`] puts this
/// copy where the loader looks, before anything can reach TUN.
#[cfg(windows)]
const WINTUN_DLL: &[u8] = include_bytes!("../../../vendor/wintun/wintun.dll");

/// SHA256 of that vendored build (wintun 0.14.1, amd64) — the number
/// `THIRD-PARTY-NOTICES.txt` carries. The copy inside the exe has to be this
/// file before it is trusted enough to write out.
#[cfg(windows)]
const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

#[cfg(windows)]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The machine-wide directory the wintun loader scans, which is also where the
/// engine's other data files live.
#[cfg(windows)]
fn wintun_dir() -> std::path::PathBuf {
    let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| "C:\\ProgramData".into());
    std::path::PathBuf::from(base).join("SmartVPN")
}

/// Extract the embedded driver into `dir`; `Some(path)` means this start is the
/// one that wrote it.
///
/// A copy that already hashes to the embedded one is left alone — renaming over
/// a driver some other process has mapped would fail, and there is nothing to
/// gain. Anything else goes through the temp-and-rename helper and is read back
/// and hashed, so a half-written driver never becomes the one the engine loads.
#[cfg(windows)]
fn stage_wintun(dir: &std::path::Path) -> Result<Option<std::path::PathBuf>, String> {
    let embedded = sha256_hex(WINTUN_DLL);
    if embedded != WINTUN_SHA256 {
        return Err(format!(
            "the wintun.dll inside this exe is {embedded}, not the vendored {WINTUN_SHA256}"
        ));
    }
    let target = dir.join("wintun.dll");
    if std::fs::read(&target)
        .map(|on_disk| sha256_hex(&on_disk) == embedded)
        .unwrap_or(false)
    {
        return Ok(None);
    }
    sv_model::atomic_file::write(&target, WINTUN_DLL)
        .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
    let on_disk =
        std::fs::read(&target).map_err(|e| format!("cannot read {} back: {e}", target.display()))?;
    let written = sha256_hex(&on_disk);
    if written != embedded {
        return Err(format!("{} reads back as {written}, not {embedded}", target.display()));
    }
    Ok(Some(target))
}

/// Put the driver in place once per process, before the command dispatch, so
/// `serve`, `repair`, the two `tun` commands and an install all find it —
/// whatever the profile of the account that happens to start us.
#[cfg(windows)]
fn stage_wintun_at_startup() {
    let dir = wintun_dir();
    match stage_wintun(&dir) {
        Ok(Some(path)) => {
            tracing::info!("wintun: the embedded driver was extracted to {}", path.display())
        }
        Ok(None) => tracing::debug!(
            "wintun: {} is already the embedded driver",
            dir.join("wintun.dll").display()
        ),
        Err(e) => tracing::warn!("wintun: {e}"),
    }
}

/// The one long-running process: the relay, the control plane and the tray.
/// It publishes `%PROGRAMDATA%\SmartVPN\engine.json` (serve does that for an
/// elevated run), so a later no-argument start can find the panel instead of
/// starting a second engine.
#[cfg(not(target_os = "macos"))]
async fn boot() -> Result<()> {
    // The task has no shell to set the scope, and the takeover is
    // machine-wide by intent: every process the user starts goes through the
    // tunnel.
    std::env::set_var("SMARTVPN_SCOPE", "all");
    serve(None, 0, true, false, true, 0, None, None).await
}

/// `off` (the default) means no persistent log. A user who needs support can
/// put `info` in the machine-wide `log.cfg`; the env var wins.
fn configured_log_mode() -> Option<String> {
    if let Ok(v) = std::env::var("SMARTVPN_LOG") {
        let v = v.trim();
        if !v.is_empty() {
            return Some(v.to_ascii_lowercase());
        }
    }
    let path = sv_model::paths::machine_file("log.cfg")?;
    std::fs::read_to_string(path)
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
}

fn valid_log_level(mode: Option<&str>) -> Option<&str> {
    mode.filter(|m| matches!(*m, "error" | "warn" | "info" | "debug" | "trace"))
}

fn log_enabled(mode: Option<&str>) -> bool {
    valid_log_level(mode).is_some()
}

fn log_filter(mode: Option<&str>) -> String {
    match valid_log_level(mode) {
        Some(level) => format!("{level},wintun=off,wintun::log=off"),
        // No config file or an invalid value: release default is no persistent
        // log and no sampler.
        None => "off".into(),
    }
}

fn memory_log_enabled(mode: Option<&str>) -> bool {
    matches!(mode, Some("info") | Some("debug") | Some("trace"))
}

const LOG_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Truncate an oversized run log without waiting for the next process start.
/// The file layer keeps an append handle; truncating the same path bounds the
/// resident long-running process too. Returns whether it truncated.
fn trim_log_if_oversized(path: &std::path::Path, max_bytes: u64) -> std::io::Result<bool> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(false);
    };
    if meta.len() <= max_bytes {
        return Ok(false);
    }
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_len(0)?;
    Ok(true)
}

fn spawn_log_guard(path: std::path::PathBuf) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(30));
        let _ = trim_log_if_oversized(&path, LOG_MAX_BYTES);
    });
}

#[tokio::main]
async fn main() -> Result<()> {
    // macOS: first statement in the process, before any log setting, state
    // path or policy is resolved. A 4755 binary runs as root for whoever
    // executes it, so the caller's environment must be gone before anything
    // reads it, and the mode must be known before the dispatcher may refuse an
    // operator verb. Nothing else on any platform is affected.
    #[cfg(target_os = "macos")]
    let privilege = guard_setuid_launch();
    // Persistent logging is opt-in. A resident VPN must not fill the system
    // drive by default; `%ProgramData%\SmartVPN\log.cfg` (or SMARTVPN_LOG)
    // turns it on for diagnosis. `info` also enables the memory sampler.
    let log_mode = configured_log_mode();
    let filter = tracing_subscriber::EnvFilter::new(log_filter(log_mode.as_deref()));
    // A double-clicked exe has no console at all, and the logon task has none
    // either, so stderr is unreachable there: keep a copy on disk.
    // `SMARTVPN_LOG_FILE` overrides the default location — `%PROGRAMDATA%` on
    // Windows, `/Library/Logs` for a root run on macOS and the user's own
    // `Library/Logs` otherwise.
    let log_path = log_enabled(log_mode.as_deref()).then(|| {
        std::env::var_os("SMARTVPN_LOG_FILE")
            .map(std::path::PathBuf::from)
            .or_else(sv_model::paths::log_file)
            .unwrap_or_else(|| sv_model::paths::no_base("run.log"))
    });
    // macOS: the system log directory does not exist until the first write, and
    // `run.log` prints the panel URL with its token — so the directory is the
    // engine's own, created `0700`. Windows install creates its own folder and
    // keeps that behaviour.
    #[cfg(not(windows))]
    if let Some(dir) = log_path.as_ref().and_then(|path| path.parent()) {
        let _ = sv_model::paths::ensure_private_dir(dir);
    }
    // Every CLI path prints, so attach to the terminal that started us. When
    // there is no parent terminal — the logon task, a double-click — stderr and
    // the panic hook get `run.log` instead. This is before the first write,
    // because std caches the handle it finds on first use.
    let has_console = attach_parent_console();
    if stderr_should_redirect(has_console, &log_path) {
        if let Some(path) = log_path.as_ref() {
            // A `run.log` that cannot be opened is reported by the file layer
            // below, which is opening the same path.
            let _ = redirect_stderr_to_log(path);
        }
    } else if !has_console {
        // Logging off and no terminal: `println!`/`eprintln!` must still have a
        // valid handle, or the GUI process panics on its first status line.
        let _ = redirect_output_to_nul();
    }
    let log_file = log_path.as_ref().and_then(|path| {
        let _ = trim_log_if_oversized(path, LOG_MAX_BYTES);
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            Ok(file) => Some(std::sync::Mutex::new(file)),
            Err(e) => {
                eprintln!("log file {path:?}: {e}");
                None
            }
        }
    });
    {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;
        let file_layer = log_file.map(|file| {
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                // `Mutex<File>` as the writer holds the lock for the whole
                // event, so lines from parallel tasks cannot interleave.
                .with_writer(file)
        });
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_ansi(false))
            .with(file_layer)
            .init();
    }
    if let Some(path) = log_path.clone() {
        spawn_log_guard(path);
    }
    let cli = Cli::parse();
    // One exe carries its wintun driver, and Wintun needs a file: put it in
    // ProgramData before any command can reach TUN, repair, serve or an update.
    #[cfg(windows)]
    stage_wintun_at_startup();
    let cmd = match cli.cmd {
        Some(c) => c,
        // What the logon task and the elevation relaunch ask for.
        None if cli.boot => Cmd::Boot,
        // Double-click with no arguments.
        None => {
            skill::sync_current_user();
            // macOS: one process, one implementation. Already privileged — root,
            // setuid, or the copy the one authorization started — means the app
            // and the engine are this process; otherwise the menu bar is this
            // process and the engine is its one authorized child. No daemon, no
            // install step, no login item.
            #[cfg(target_os = "macos")]
            {
                // The process that just installed this build started us: go
                // straight to the engine.
                if update::applying() {
                    return run_app().await;
                }
                return start_app().await;
            }
            #[cfg(not(target_os = "macos"))]
            {
                // The process that just installed this build started us: go
                // straight to the engine. Waiting for a published endpoint here
                // would watch a panel that does not exist yet, and asking for
                // elevation again would hand the machine to a third copy.
                if update::applying() {
                    return boot().await;
                }
                let admin = running_as_admin();
                // The logon task's engine can still be bringing the adapter
                // up; a double-click waits it out.
                if published_engine().is_none() {
                    let _ = wait_for_published_engine(Duration::from_secs(20));
                }
                // A live endpoint is an engine, token in its fragment or not:
                // its page opens. Sending a tokenless endpoint to Boot/Elevate
                // instead would leave a second engine fighting the lock behind
                // a panel that already answers.
                return match decide_no_arg_start(published_engine().map(|e| e.url()), admin) {
                    // The engine owns the tray, the routes and the panel
                    // already: show its page and get out of the way.
                    StartAction::OpenPanel(url) => {
                        open_panel(&url);
                        Ok(())
                    }
                    // Already elevated — the task, or a hand run: take the
                    // machine.
                    StartAction::Boot => boot().await,
                    // Nothing is running: one elevation, and the elevated copy
                    // is the process that runs.
                    StartAction::Elevate => match relaunch_elevated("--boot") {
                        Ok(true) => {
                            eprintln!("elevation: a second, elevated instance is starting");
                            Ok(())
                        }
                        Ok(false) => {
                            eprintln!("elevation: declined or unavailable — the panel alone cannot capture traffic");
                            std::process::exit(1);
                        }
                        Err(e) => {
                            eprintln!("elevation: cannot relaunch: {e}");
                            std::process::exit(1);
                        }
                    },
                };
            }
        }
    };
    // A setuid binary runs as root for whoever executes it. The verbs that
    // rewrite routing or state, or signal a root process, are an operator's,
    // not a caller's; the app's own launch — the no-argument branch above —
    // never reaches this check, and real root (`getuid() == 0`) is unaffected.
    #[cfg(target_os = "macos")]
    if privilege == platform_mac::Privilege::Setuid {
        let verb = verb_of(&cmd);
        if verb_refused_by_setuid(verb) {
            anyhow::bail!(
                "{}: this is a setuid launch, not root; refusing. Run it with sudo when you mean it",
                verb_name(verb)
            );
        }
    }
    match cmd {
        Cmd::Probe { sub, live } => probe(&sub, live).await,
        Cmd::Sub { url } => sub_cmd(&url).await,
        Cmd::Conns { json } => conns(json),
        Cmd::Repair => {
            // A live engine owns the routes and the managed hosts section: only
            // after it is really gone may this process sweep them. A stop that
            // times out aborts before repair clears anything.
            let notes = repair_with_engine_check(
                published_engine(),
                &stop_external_engine,
                &stalled_engine_pid,
                &kill_stalled_engine,
                &sv_net::repair,
            )
            .map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string_pretty(&notes)?);
            Ok(())
        }
        Cmd::Quit => {
            match published_engine() {
                Some(engine) => {
                    // The engine clears its own managed section before exiting;
                    // a stop that times out must leave it untouched. An engine
                    // that published no credential is stopped by the pid that
                    // same endpoint file names — a missing token never means
                    // there is nothing to stop.
                    stop_external_engine(&engine).map_err(anyhow::Error::msg)?;
                    println!("engine stopped");
                }
                None => {
                    // No engine to clear up after itself: remove a stranded
                    // managed hosts section here (idempotent).
                    let outcome = sv_net::hosts_sync::clear_now();
                    println!(
                        "no engine is running; hosts cleanup applied={} {}",
                        outcome.applied,
                        outcome.error.unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        Cmd::Install { .. } => anyhow::bail!("this build has no installer"),
        #[cfg(not(target_os = "macos"))]
        Cmd::Install { uninstall } => install(uninstall),
        #[cfg(target_os = "macos")]
        Cmd::Boot => anyhow::bail!("this build has no installer"),
        #[cfg(not(target_os = "macos"))]
        Cmd::Boot => {
            skill::sync_current_user();
            boot().await
        }
        Cmd::Serve {
            url,
            idle,
            tun,
            fake_node,
            tray,
            port,
            publish,
            watch_parent,
        } => {
            skill::sync_current_user();
            serve(
                url,
                idle,
                tun,
                fake_node,
                tray,
                port,
                publish,
                watch_parent,
            )
            .await
        }
        Cmd::TunSmoke {
            dest,
            seconds,
            report,
        } => {
            // reqwest::blocking (the relay's own subscription fetch) panics if
            // dropped inside a tokio runtime.
            tokio::task::spawn_blocking(move || tun_smoke(dest, seconds, report)).await?
        }
        #[cfg(windows)]
        Cmd::TunRelay {
            sub,
            node,
            seconds,
            k1_probe,
            exempt_probe,
            exempt_probe_any,
            exempt_app,
            exempt_port,
            permit_self,
            block_not_self,
            fake_node,
            suicide_after,
            max_mb,
            report,
        } => {
            let (sub, node) = if fake_node {
                fake_profile()?
            } else {
                (sub, node)
            };
            // This entry drives the real relay without `serve()`; the fixed
            // budget must apply here too, or the debug path measures a
            // different allocator from the engine it stands in for.
            sv_net::alloc::init();
            tokio::task::spawn_blocking(move || {
                let path = report
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string());
                let r = sv_net::relay::run_relay(
                    &sub,
                    &node,
                    seconds,
                    path,
                    k1_probe,
                    exempt_probe,
                    exempt_probe_any,
                    exempt_app,
                    exempt_port,
                    permit_self,
                    block_not_self,
                    suicide_after,
                    max_mb,
                );
                let json = serde_json::to_string_pretty(&r)?;
                println!("{json}");
                if let Some(path) = report {
                    std::fs::write(path, &json)?;
                }
                // Same contract as `tun-smoke`: a failed run is a failed exit.
                if let Some(code) = tun_exit_code(r.ok) {
                    std::process::exit(code);
                }
                anyhow::Ok(())
            })
            .await?
        }
        // `tun-relay` is the Windows engine's debug entry: it drives the Windows
        // relay directly. The macOS data path exists and runs inside `serve
        // --tun` ([`run_scoped_relay`]), which owns its utun, its routes and its
        // teardown, so there is no second entry into it here.
        #[cfg(target_os = "macos")]
        Cmd::TunRelay { .. } => anyhow::bail!(
            "`tun-relay` drives the Windows relay; this build's macOS forwarding engine runs inside `serve --tun`"
        ),
        #[cfg(not(any(windows, target_os = "macos")))]
        Cmd::TunRelay { .. } => anyhow::bail!(
            "`tun-relay` drives the Windows relay; this build has no forwarding engine to drive"
        ),
    }
}

/// The exit contract both tun commands share: a report whose run failed is a
/// failed exit, so a script reading `$?` cannot mistake a dead relay for a
/// clean one. `None` means "exit normally".
fn tun_exit_code(ok: bool) -> Option<i32> {
    (!ok).then_some(1)
}

fn tun_smoke(dest: String, seconds: u64, report: Option<std::path::PathBuf>) -> Result<()> {
    let r = sv_net::run(&dest, seconds);
    let json = serde_json::to_string_pretty(&r)?;
    println!("{json}");
    if let Some(path) = report {
        std::fs::write(path, &json)?;
    }
    if let Some(code) = tun_exit_code(r.ok) {
        std::process::exit(code);
    }
    Ok(())
}

async fn probe(path: &str, live: bool) -> Result<()> {
    let text = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("cannot read {path}"))?;
    let sub = sv_sub::parse::parse_subscription(&text, "now")?;
    print!("{}", render_table(&sub));
    if !live {
        return Ok(());
    }

    let now = Instant::now();
    for node in &sub.nodes {
        let ep = Endpoint {
            server: &node.server,
            // A one-shot CLI process has no takeover state of its own, so it can
            // neither know the physical gateway nor add a host route: the engine's
            // exemptions (installed for the whole node list) are what keep this
            // dial out of the TUN.
            addr: None,
            port: node.port,
            sni: &node.sni,
            password: &node.password,
            skip_cert_verify: node.skip_cert_verify,
        };
        let started = Instant::now();
        let outcome = match sv_out::roundtrip(
            &ep,
            &Target::Domain("cp.cloudflare.com".into(), 80),
            b"GET /generate_204 HTTP/1.0\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
        )
        .await
        {
            Ok(body) if body.starts_with(b"HTTP/1.1 204") => ProbeOutcome::Ok,
            Ok(body) if body.starts_with(b"HTTP/1.1 4") || body.starts_with(b"HTTP/1.1 5") => {
                ProbeOutcome::AuthSuspect
            }
            Ok(_) => ProbeOutcome::BadPayload,
            Err(_) => ProbeOutcome::Timeout,
        };
        let ms = started.elapsed().as_millis() as f64;
        let mut health = NodeHealth::default();
        let ev = health.apply(outcome, Some(ms), Some(ms), now);
        println!(
            "{:<44} {:>7.0}ms  {:?}{}",
            node.name,
            ms,
            ev.state,
            if ev.request_refresh {
                "  (auth suspect -> refresh subscription)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

async fn sub_cmd(url: &str) -> Result<()> {
    let now = Instant::now();
    let mut src = Source::new(RefreshPolicy::default(), now);
    match sv_sub::cache::dir() {
        Some(dir) => src = src.with_cache(dir),
        None => eprintln!(
            "sub: no per-user state directory (no HOME, or a root run is machine-scoped); \
             the fetch is not cached"
        ),
    }
    src.seed_from_cache(now);
    match refresh(&mut src, &HttpFetcher::new(), url, now).await {
        RefreshOutcome::Applied(sub) => {
            print!("{}", render_table(&sub));
            Ok(())
        }
        RefreshOutcome::Skipped { next_in } => {
            // Say plainly that the provider was not contacted: a table printed
            // from cache must never look like a fresh fetch.
            match src.last_good() {
                Some(sub) => {
                    println!(
                        "(no request: cached copy is {next_in}s short of the 10-minute gate)"
                    );
                    print!("{}", render_table(sub));
                    Ok(())
                }
                None => Err(anyhow::anyhow!(
                    "no fetch allowed for another {next_in}s and no cached subscription"
                )),
            }
        }
        RefreshOutcome::Failed(e) => Err(anyhow::anyhow!("{e}")),
    }
}

/// Console helpers (`powershell`, `fltmc`, `tasklist`, `schtasks`) run from a
/// GUI process. Without this flag Windows creates a console window for each
/// one, which the user sees as a periodic flash.
#[cfg(windows)]
fn no_window(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
}

#[cfg(not(windows))]
fn no_window(_cmd: &mut std::process::Command) {}

/// IP -> name from the Windows resolver cache. `Get-DnsClientCache` is
/// structured JSON, unlike parsing `ipconfig /displaydns` whose field names are
/// localized.
fn dns_cache() -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut command = std::process::Command::new("powershell");
    no_window(&mut command);
    let Ok(o) = command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-DnsClientCache | Where-Object { $_.Data } | Select-Object Entry,Data | ConvertTo-Json -Compress",
        ])
        .output()
    else {
        return out;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&o.stdout) else {
        return out;
    };
    let rows = match &v {
        Value::Array(a) => a.clone(),
        Value::Object(_) => vec![v.clone()],
        _ => return out,
    };
    for r in rows {
        let (Some(entry), Some(data)) = (r["Entry"].as_str(), r["Data"].as_str()) else {
            continue;
        };
        let data = data.trim();
        if data.parse::<std::net::IpAddr>().is_err() {
            continue; // CNAME targets and PTR noise are not addresses
        }
        let name = entry.trim_end_matches('.').to_ascii_lowercase();
        out.entry(data.to_string()).or_insert(name);
    }
    out
}

fn conn_json(c: &sv_netinfo::Conn) -> Value {
    json!({
        "proto": match c.proto { sv_netinfo::Proto::Tcp => "tcp", sv_netinfo::Proto::Udp => "udp" },
        "local": c.local.to_string(),
        "remote": c.remote.map(|r| r.to_string()),
        "state": format!("{:?}", c.state),
        "pid": c.pid,
        "process": c.process.as_deref(),
        "io": sv_netinfo::io_bytes(c.pid),
    })
}

/// The engine's own record of what it measured for this destination. Every
/// TCP_INFO number is emitted only when it was measured: `rtt_ms` absent means
/// no sample was ever read, and a `retrans: 0` from that same absence would read
/// as "clean link" — the same lie a `0 ms` dial was, where `dial_ms` is omitted
/// for a row that never dialled. A measured zero is still a number, so `Some(0)`
/// goes out as `0`. `flow_state` and `reset_reason` are separate: they say what
/// the watchdog concluded, sample or no sample.
fn flow_json(row: &mut Value, f: &sv_net::flows::FlowStat) {
    if let Some(d) = f.dial_ms {
        row["dial_ms"] = json!(d);
    }
    row["via"] = json!(f.via);
    row["outcome"] = json!(f.outcome);
    if let Some(t) = f.ttfb_ms {
        row["ttfb_ms"] = json!(t);
    }
    if let Some(r) = f.rtt_ms {
        row["rtt_ms"] = json!(r);
    }
    if let Some(x) = f.retrans {
        row["retrans"] = json!(x);
    }
    if let Some(x) = f.in_flight {
        row["in_flight"] = json!(x);
    }
    row["flow_state"] = json!(f.state);
    if let Some(r) = f.reset_reason {
        row["reset_reason"] = json!(r);
    }
}

/// §14.2: the round that currently owns this name's slot, as the card shows
/// it — the published outcome named exactly as the probe layer decided it
/// (`alternative`/`tunnel`/`no-alternative`/`inconclusive`, `running` while the
/// slot is still measuring), the rev it opened against, the §7 receipt rev it
/// published with (`0` = none), how many flows its answer covers, and how old
/// the slot is on the probe clock — the same clock §15.2 compares intent times
/// against. `None`: no slot has ever opened for this name.
fn round_json(profile: &str, domain: &str) -> Option<Value> {
    let slot = sv_net::probe::round_outcome(profile, domain)?;
    let outcome = match slot.outcome.as_ref() {
        None => "running",
        Some(sv_net::probe::Outcome::Alternative { .. }) => "alternative",
        Some(sv_net::probe::Outcome::Tunnel { .. }) => "tunnel",
        Some(sv_net::probe::Outcome::NoAlternative) => "no-alternative",
        Some(sv_net::probe::Outcome::Inconclusive) => "inconclusive",
    };
    Some(json!({
        "outcome": outcome,
        "base_rev": slot.base_rev,
        "validated_rev": slot.validated_rev,
        "joined": slot.join_set.len(),
        "age_ms": sv_net::probe::now_ms().saturating_sub(slot.at_ms),
    }))
}

/// §7: the one-word summary of the slot. A route-named outcome only ever
/// publishes with its §7 rev — `round_publication` refuses every other pairing
/// — so `verified` is a fact. `round_publication` collapses three different
/// finishes into one `Inconclusive` (a move whose receipt failed §7, a tunnel
/// row without a validated verdict, a round that measured nothing), so the
/// summary names that state `inconclusive` and claims no refusal it cannot
/// see. `none`: a running round, or a name that never had a slot. The
/// flow-level grace latch (§14.1) lives in the watchdog's per-flow registry
/// and has no domain-keyed view; the row does not invent one.
fn round_receipt(profile: &str, domain: &str) -> &'static str {
    match sv_net::probe::round_outcome(profile, domain).and_then(|slot| slot.outcome) {
        Some(sv_net::probe::Outcome::Alternative { .. })
        | Some(sv_net::probe::Outcome::Tunnel { .. }) => "verified",
        Some(sv_net::probe::Outcome::Inconclusive) => "inconclusive",
        _ => "none",
    }
}

/// §23: the watchdog counters the smart card carries — the pool of superseded
/// flows waiting out their silence deadline and the reaper counters that walk
/// it. They are read from the same getters the reaper pass itself reports, so
/// the card cannot drift from the machinery's own numbers.
#[cfg(any(windows, target_os = "macos"))]
fn selection_diagnostics() -> Value {
    let pool = sv_net::watchdog::superseded_pool_stats(Instant::now());
    let reaper = sv_net::watchdog::reaper_stats();
    json!({
        "superseded_pool": {
            "entries": pool.entries,
            "oldest_silence_ms": pool.oldest_silence_ms,
        },
        "reaper": {
            "scans": reaper.scans,
            "closed": reaper.closed,
            "deferred_by_cap": reaper.deferred_by_cap,
            "dropped_ended": reaper.dropped_ended,
            "panics": reaper.panics,
        },
    })
}

/// Platforms without a forwarding flow registry report no watchdog counters,
/// rather than zeros that would read as an idle but healthy engine.
#[cfg(not(any(windows, target_os = "macos")))]
fn selection_diagnostics() -> Value {
    json!({})
}

fn conns(as_json: bool) -> Result<()> {
    let poller = sv_netinfo::Poller::default();
    let list = poller.snapshot();
    if as_json {
        let rows: Vec<Value> = list.iter().map(conn_json).collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    println!("{} rows (showing traffic only)", list.len());
    for c in list.iter().filter(|c| c.is_traffic()).take(40) {
        println!(
            "{} {:>6} {:<28} {:<28} {}",
            match c.proto {
                sv_netinfo::Proto::Tcp => "TCP",
                sv_netinfo::Proto::Udp => "UDP",
            },
            c.pid,
            c.local.to_string(),
            c.remote.map(|r| r.to_string()).unwrap_or_default(),
            c.process.as_deref().unwrap_or("<unknown>")
        );
    }
    Ok(())
}

impl EngineState {
    /// Fold the current table into the recent map. Called on a timer, not just
    /// when someone asks: a flow that lives 100ms is invisible to a 2s poll.
    /// Refresh IP→name every 15s while someone is watching. PowerShell is not
    /// cheap, so this never runs on the request path.
    fn names_due(&self) -> bool {
        const TTL: Duration = Duration::from_secs(15);
        if self.names_dead.load(std::sync::atomic::Ordering::Relaxed) {
            return false;
        }
        self.names
            .lock()
            .map(|guard| guard.0.elapsed() >= TTL)
            .unwrap_or(false)
    }

    fn refresh_names(&self) {
        const TTL: Duration = Duration::from_secs(15);
        if self.names_dead.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        {
            let guard = self.names.lock().expect("names poisoned");
            if guard.0.elapsed() < TTL {
                return;
            }
        }
        let fresh = dns_cache();
        if fresh.is_empty() {
            let misses = self.names_misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if misses >= 2 {
                self.names_dead.store(true, std::sync::atomic::Ordering::Relaxed);
                tracing::info!("dns cache unavailable here; names come from SNI only");
            }
        } else {
            self.names_misses.store(0, std::sync::atomic::Ordering::Relaxed);
        }
        let mut guard = self.names.lock().expect("names poisoned");
        *guard = (Instant::now(), fresh);
    }

    fn name_of(&self, remote: &str) -> Option<String> {
        let ip = remote.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']'])).unwrap_or(remote);
        // Names learned from TLS while forwarding beat the resolver cache: they
        // are what the app actually asked for, not what the cache happens to hold.
        if let Some(n) = sv_net::learned_name(ip) {
            return Some(n);
        }
        let guard = self.names.lock().ok()?;
        guard.1.get(ip).cloned()
    }

    /// Adds name, origin and CN mark. Names come from TLS SNI while the engine
    /// is in the path; there is no proxy re-dialling, so nothing here invents a
    /// connection the app did not make itself.
    fn enrich(&self, row: &mut Value) {
        let Some(remote) = row["remote"].as_str().map(|s| s.to_string()) else {
            return;
        };
        let ip = remote
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(['[', ']']).to_string())
            .unwrap_or(remote.clone());
        // Only two honest sources remain: the SNI of a flow we forwarded, or
        // the resolver cache. No proxy, so nothing is re-dialled.
        if let Some(name) = sv_net::learned_name(&ip).or_else(|| self.name_of(&remote)) {
            row["name"] = json!(name);
        }
        if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
            row["cn"] = json!(sv_rules::cn::contains(addr) == Some(true));
        }
        // What the forwarding path measured for this destination.
        if let Some(f) = sv_net::flows::get(&remote) {
            flow_json(row, &f);
        }
    }

    /// Runs one probe round and returns `{rows, stale, revision, selection}`.
    /// The round is an atomic unit: its subscription generation is checked
    /// before any evidence is written, so a mid-round refresh discards it.
    fn measure(&self, nodes: Vec<sv_model::Node>) -> Value {
        self.probe_inflight
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let out = self.measure_inner(nodes);
        self.probe_inflight
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        self.probe_pending
            .store(false, std::sync::atomic::Ordering::Relaxed);
        out
    }

    fn measure_inner(&self, nodes: Vec<sv_model::Node>) -> Value {
        let token = sv_net::select::ProbeToken::capture(&nodes);
        if nodes.is_empty() {
            return sv_net::select::probe_result(false);
        }
        // A bare TCP connect is useless here: middleboxes answer the SYN in
        // under a millisecond, so every node "looks" like 0 ms. Measure the
        // real thing — a trojan handshake plus a 204 request through the node.
        let endpoints: std::collections::HashMap<String, u64> = nodes
            .iter()
            .map(|n| (n.name.clone(), sv_net::health::endpoint_fp(n)))
            .collect();
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(_) => return sv_net::select::probe_result(true),
        };
        let measured: Vec<(String, Option<u128>)> = rt.block_on(async move {
            let first = probe_pass(nodes.clone(), "cp.cloudflare.com").await;
            let failed: Vec<sv_model::Node> = nodes
                .iter()
                .filter(|n| {
                    first
                        .iter()
                        .any(|(name, ms)| name == &n.name && ms.is_none())
                })
                .cloned()
                .collect();
            if failed.is_empty() {
                return first;
            }
            // One failed request is not proof: a node can be slow on the first
            // handshake, or blocked for one particular host. Retry the failures
            // against a second host before calling them dead.
            let second = probe_pass(failed, "www.gstatic.com").await;
            first
                .into_iter()
                .map(|(name, ms)| match ms {
                    Some(_) => (name, ms),
                    None => {
                        let alt = second.iter().find(|(n, _)| n == &name).and_then(|(_, m)| *m);
                        (name, alt)
                    }
                })
                .collect()
        });
        if token.is_stale() {
            // The subscription changed while this round ran. Writing these
            // results would attach old-endpoint evidence to new endpoints.
            return sv_net::select::probe_result(true);
        }
        let round: Vec<(String, u64, Option<f64>)> = measured
            .iter()
            .map(|(name, best)| {
                (
                    name.clone(),
                    endpoints.get(name).copied().unwrap_or(0),
                    best.as_ref().map(|ms| *ms as f64),
                )
            })
            .collect();
        sv_net::health::apply_probe_round(&round);
        let rows: Vec<Value> = measured
            .iter()
            .map(|(name, best)| {
                json!({ "node": name, "latency_ms": best, "ok": best.is_some() })
            })
            .collect();
        let selection = self.selection_json();
        json!({
            "revision": selection.get("revision").cloned().unwrap_or(json!(0)),
            "stale": false,
            "rows": rows,
            "selection": selection,
        })
    }

    /// The page stopped watching: drop the connection snapshot and DNS table.
    /// Both are session-scoped views, not engine state; keeping them after the
    /// last poll pins a table the user is no longer looking at.
    fn release_idle_state(&self) {
        self.poller.clear();
        if let Ok(mut recent) = self.recent.lock() {
            if !recent.is_empty() {
                recent.clear();
                recent.shrink_to_fit();
            }
        }
        if let Ok(mut names) = self.names.lock() {
            if !names.1.is_empty() {
                names.1.clear();
                names.1.shrink_to_fit();
            }
        }
    }

    fn sample_flows(&self) {
        const KEEP: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        for c in self.poller.snapshot_shared().iter().filter(|c| c.is_visible()) {
            use std::collections::hash_map::Entry;
            let key = sv_netinfo::ConnKey::from_conn(c);
            let row = sv_netinfo::CompactConn::from_conn(c);
            match recent.entry(key) {
                Entry::Occupied(mut slot) => {
                    let (kept, seen) = slot.get_mut();
                    *seen = now;
                    if kept.state != row.state || kept.process != row.process {
                        *kept = row;
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert((row, now));
                }
            }
        }
        recent.retain(|_, (_, seen)| now.duration_since(*seen) <= KEEP);
    }
}

impl EngineState {
    /// `phase = probing` while a round is pending or in flight.
    fn probing(&self) -> bool {
        self.probe_pending.load(std::sync::atomic::Ordering::Relaxed)
            || self.probe_inflight.load(std::sync::atomic::Ordering::Relaxed) > 0
    }
}

/// How many probe rounds this process has run. The panel shows it so "is it
/// probing in the background again?" is answerable instead of a guess.
static PROBE_ROUNDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// One concurrent probe round: a trojan handshake plus a 204 request through
/// every node, so a middlebox answering the SYN cannot fake a working node.
async fn probe_pass(
    nodes: Vec<sv_model::Node>,
    host: &'static str,
) -> Vec<(String, Option<u128>)> {
    // Resolve and exempt once per node before the round, then dial that exact
    // address. Under a takeover a fresh lookup inside `sv_out` can return an A
    // record nobody put a /32 host route behind, and the SYN lands in our own
    // TUN: our netstack completes the handshake, so the round would score a node
    // that is not there at all. A node whose address cannot be made safe is not
    // dialled and is reported as failed, with the reason in the log.
    let prepared: Vec<(sv_model::Node, Result<Option<std::net::SocketAddr>, String>)> = {
        let snapshot = nodes.clone();
        match tokio::task::spawn_blocking(move || {
            snapshot
                .into_iter()
                .map(|n| {
                    let pinned = sv_net::ensure_node_addr(&n, Duration::from_millis(1500));
                    if let Err(why) = &pinned {
                        tracing::warn!(
                            "probe: node {} not dialled, its address is not exempt: {why}",
                            n.name
                        );
                    }
                    (n, pinned)
                })
                .collect()
        })
        .await
        {
            Ok(v) => v,
            Err(e) => {
                // The blocking pass itself died: fall back to name-based dials,
                // which is what this path did before the gate existed.
                tracing::warn!("probe: exempt pass failed ({e}); dialling by name");
                nodes.iter().cloned().map(|n| (n, Ok(None))).collect()
            }
        }
    };
    let mut set = tokio::task::JoinSet::new();
    for (n, pinned) in prepared {
        let addr = match pinned {
            Ok(addr) => addr,
            Err(_) => continue,
        };
        set.spawn(async move {
            let ep = sv_out::Endpoint {
                server: &n.server,
                addr,
                port: n.port,
                sni: &n.sni,
                password: &n.password,
                skip_cert_verify: n.skip_cert_verify,
            };
            let started = Instant::now();
            let req = format!(
                "GET /generate_204 HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            );
            let target = sv_out::Target::Domain(host.to_string(), 80);
            let ok = matches!(
                tokio::time::timeout(
                    Duration::from_secs(4),
                    sv_out::roundtrip(&ep, &target, req.as_bytes())
                )
                .await,
                Ok(Ok(body)) if body.starts_with(b"HTTP/1.1 204")
            );
            (n.name.clone(), ok.then(|| started.elapsed().as_millis()))
        });
    }
    // A node that was never dialled still has to be reported: silence would read
    // as "not measured" instead of "measured, unreachable".
    let mut out: Vec<(String, Option<u128>)> =
        nodes.iter().map(|n| (n.name.clone(), None)).collect();
    while let Some(r) = set.join_next().await {
        if let Ok(v) = r {
            if let Some(slot) = out.iter_mut().find(|(name, _)| *name == v.0) {
                *slot = v;
            } else {
                out.push(v);
            }
        }
    }
    out
}

/// Hands a freshly parsed subscription to the forwarder: new nodes become
/// dialable immediately, and any node address we have not exempted yet gets
/// its host route so our own dial does not loop into the TUN.
/// Set by POST /api/quit: the engine must unwind, delete its routes and exit.
static QUIT_REQ: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Ask the engine to stop, from anywhere in this process: `/api/quit`, the
/// macOS menu-bar item's `退出`, and the test seams all set this one flag.
/// `Relaxed` is enough because every reader polls it; the work the stop
/// triggers is ordered by the poll that saw it, not by the store.
fn request_quit() {
    QUIT_REQ.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// A saved URL arrived while the source was locked by a fetch.
static ALLOW_NOW_REQ: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// SIGINT/SIGTERM on the macOS data path mean "quit", not "die".
///
/// The default action kills the process with its utun: the interface's own routes
/// go with it, but a takeover's exemption host routes sit on the physical NIC and
/// stay behind, still sending a node or a resolver straight out. Setting the same
/// flag `/api/quit` sets hands the teardown to the code that already owns it —
/// the relay deletes what it installed, and the shutdown path's bounded sweep
/// catches whatever it could not.
#[cfg(target_os = "macos")]
fn install_macos_quit_handler() {
    extern "C" fn on_signal(_signal: libc::c_int) {
        // Async-signal-safe: one atomic store, read by the 200 ms poll loops.
        QUIT_REQ.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    // SAFETY: both constants are valid signal numbers; the handler is a plain
    // function pointer that touches nothing but an atomic.
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
}

/// False in `--fake-node` runs: the relay uses its own fake profile, and
/// publishing a cached provider list would make every flow dial the provider.
static PUBLISH_NODES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

fn push_nodes(engine: &EngineState, sub: &Subscription) {
    if !PUBLISH_NODES.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    // A throttled provider reply parses into a placeholder 127.0.0.1 node. The
    // relay skips it for its own dialling; publishing it would make every flow
    // pick a node that cannot work.
    if sub.nodes.iter().all(|n| n.server.trim() == "127.0.0.1") {
        return;
    }
    // Exempt first: publishing makes the new nodes selectable immediately, and
    // a dial that starts before its /32 route exists would loop into our TUN.
    let added = sv_net::refresh_node_exempts(&sub.nodes);
    if added > 0 {
        tracing::info!("nodes: {added} new exempt route(s) for the updated subscription");
    }
    let changed = sv_net::set_live_nodes(sub.nodes.clone());
    // Every install path asks for a round. The request is sticky: the startup
    // loop clears it only when a round really starts past the takeover gate.
    engine
        .probe_all_req
        .store(true, std::sync::atomic::Ordering::Relaxed);
    // A same-endpoint automatic refresh changes nothing and must not show
    // "探测中"; a reset/new evidence or a selector with no usable node does.
    if changed || !sv_net::select::has_usable() {
        engine
            .probe_pending
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Puts the probe tally where the panel already reads subscription state, so
/// "启动/刷新后探测" is visible without opening the probe window.
fn record_probe(engine: &EngineState, response: &serde_json::Value, when: &str) {
    if response.get("stale").and_then(|v| v.as_bool()) == Some(true) {
        return;
    }
    let Some(list) = response.get("rows").and_then(|v| v.as_array()) else {
        return;
    };
    if list.is_empty() {
        return;
    }
    let total = list.len();
    let ok = list
        .iter()
        .filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
        .count();
    if let Ok(mut st) = engine.refresh_state.lock() {
        *st = format!("{when}全量探测：{ok}/{total} 可用");
    }
}

/// `https://host/path?token=…` → `https://host/…` — the host is enough to
/// recognise the provider, the token is the private part.
fn mask_url(url: &str) -> String {
    let no_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let host = no_scheme.split(['/', '?', '#']).next().unwrap_or(no_scheme);
    let scheme = if url.starts_with("https://") { "https://" } else { "http://" };
    format!("{scheme}{host}/…")
}

struct EngineState {
    running: std::sync::atomic::AtomicBool,
    /// A subscription install asked for a first round (shown as 探测中).
    probe_pending: std::sync::atomic::AtomicBool,
    /// Rounds currently running; `> 0` also means probing.
    probe_inflight: std::sync::atomic::AtomicU64,
    runtime: Arc<sv_rules::runtime::Runtime>,
    src: tokio::sync::Mutex<Source>,
    last: Mutex<Option<Subscription>>,
    poller: sv_netinfo::Poller,
    /// Recently seen flows. The table is an instant: a request that opens and
    /// closes between two polls would otherwise never appear at all, which read
    /// as "only port 443 exists".
    recent: std::sync::Mutex<
        std::collections::HashMap<sv_netinfo::ConnKey, (sv_netinfo::CompactConn, Instant)>,
    >,
    /// Last time a page asked for connections. Sampling only runs while someone
    /// is looking: a 100ms poll forever would burn CPU for nothing.
    watching: std::sync::Mutex<Option<Instant>>,
    /// Why the takeover is not running, in one line the panel can show.
    tun_note: Mutex<String>,
    /// IP -> hostname, taken from the Windows DNS cache. The connection table
    /// only knows addresses; this is what lets the panel say "douyin.com"
    /// instead of "221.204.73.160".
    names: Mutex<(Instant, std::collections::HashMap<String, String>)>,
    /// Set after two empty cache reads: this machine either hides the cache or
    /// keeps it empty, and spawning PowerShell every 15s helps nobody.
    names_dead: std::sync::atomic::AtomicBool,
    names_misses: std::sync::atomic::AtomicU8,
    /// A page asked for a subscription fetch. The loop that owns the source and
    /// the throttle does the work; the panel must not fetch on its own.
    refresh_req: std::sync::atomic::AtomicBool,
    /// One line the panel shows: 未获取 / 获取中 / 已更新 / 冷却中.
    refresh_state: Mutex<String>,
    /// Set after a successful refresh: the next probe round must run even when
    /// the node set looks unchanged.
    probe_all_req: std::sync::atomic::AtomicBool,
}

/// The takeover half of `/api/state`: what the relay owns, read straight from
/// sv-net so the panel cannot drift from the forwarder. `rx_dropped` is the
/// bounded Wintun→netstack queue's counter: non-zero means netstack could not
/// keep up and captured frames were dropped instead of queued without bound.
/// The managed hosts block, on macOS, belongs to the account that owns
/// `/etc/hosts`: in the product that is the root engine. A user-level run records
/// why it is not written instead of surfacing an EACCES as a failure with an
/// endless retry behind it.
///
/// Windows keeps its unconditional sync: `is_root()` is a macOS question there,
/// and the elevator already decided who may write the file.
#[cfg(target_os = "macos")]
fn sync_hosts_if_allowed() {
    if sv_model::paths::is_root() || std::env::var_os("SMARTVPN_HOSTS").is_some() {
        sv_net::hosts_sync::sync_now();
    } else {
        sv_net::hosts_sync::note_unprivileged();
    }
}

#[cfg(not(target_os = "macos"))]
fn sync_hosts_if_allowed() {
    sv_net::hosts_sync::sync_now();
}

#[cfg(windows)]
fn relay_counters() -> (u64, u64) {
    (sv_net::relay::rx_dropped(), sv_net::relay::syn_dropped())
}

#[cfg(target_os = "macos")]
use platform_mac::relay_counters;

fn tun_state_json(tun_note: &str) -> Value {
    let (v6_up, v6_note) = sv_net::v6_status();
    let (rx_dropped, syn_dropped) = relay_counters();
    let (arena_used, arena_free, arena_refused) = (
        sv_net::alloc::used_bytes(),
        sv_net::alloc::free_bytes(),
        sv_net::alloc::REFUSED.load(std::sync::atomic::Ordering::Relaxed),
    );
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "tun": sv_net::takeover_up(),
        "tun_note": tun_note,
        "rx_dropped": rx_dropped,
        "syn_dropped": syn_dropped,
        "resident_sockets": sv_net::resident_sockets(),
        "arena_used": arena_used,
        "arena_free": arena_free,
        "arena_refused": arena_refused,
        "ipv6": {"up": v6_up, "note": v6_note},
    })
}

/// The subscription address the panel is allowed to store, validated before a
/// byte is written: an http(s) URL with a host, on one line, with no space or
/// control character in it. A prefix check alone is not enough — `http://` and
/// `https://` pass it and then fail at fetch time, and a tab or a second line
/// survives `trim` to become a URL the fetcher and the file no longer agree on.
/// Returns the text to write, so what is stored is exactly what was checked.
fn check_subscription_url(text: &str) -> Result<String, String> {
    let url = text.trim();
    if url.is_empty() {
        return Err("地址不能为空".into());
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("地址不能包含空格或控制字符".into());
    }
    let parsed = url::Url::parse(url).map_err(|e| format!("地址不是有效的 URL：{e}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("地址必须以 http:// 或 https:// 开头".into());
    }
    if parsed.host_str().unwrap_or_default().is_empty() {
        return Err("地址缺少主机名".into());
    }
    Ok(url.to_string())
}

impl Dashboard for EngineState {
    fn request_quit(&self) -> Value {
        request_quit();
        serde_json::json!({ "ok": true })
    }

    fn state_json(&self) -> Value {
        // Selection-related fields come from one selector snapshot; `try_lock`
        // only decides whether the refresh bookkeeping is available. Both
        // branches carry the same identity fields: the panel depends on them.
        let snap = sv_net::select::snapshot();
        let mut out = tun_state_json(
            &self
                .tun_note
                .lock()
                .map(|n| n.clone())
                .unwrap_or_default(),
        );
        out["nodes"] = json!(snap.nodes.len());
        out["nodes_rev"] = json!(snap.nodes_rev);
        out["selection_rev"] = json!(snap.revision);
        out["probing"] = json!(self.probing());
        match self.src.try_lock() {
            Ok(src) => {
                out["last_error"] = json!(src.last_error());
                out["next_refresh_s"] = json!(
                    src.next_at()
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                );
            }
            Err(_) => {
                out["refreshing"] = json!(true);
            }
        }
        out
    }

    fn selection_json(&self) -> Value {
        sv_net::select::selection_json(self.probing())
    }

    fn resolve_group(&self, group: &Value) -> Option<Vec<String>> {
        let snap = sv_net::select::snapshot();
        let index = snap.group_index(group)?;
        let mut names = snap.resolved_members(index)?;
        // A routine group probe skips parked nodes, exactly like a full
        // round: only the cooldown loop may reset a park, by naming it.
        names.retain(|name| {
            snap.nodes
                .iter()
                .find(|n| &n.node.name == name)
                .map(|n| n.state != sv_net::select::NodeState::Parked)
                .unwrap_or(false)
        });
        Some(names)
    }

    fn nodegroups_changed(&self) {
        // The panel just wrote the file; reload it now instead of waiting for
        // the relay's 2s watcher. An empty/broken load keeps the old groups.
        let Some(path) = nodegroups_path() else {
            return;
        };
        let fresh = sv_net::groups::load(&path);
        if !fresh.is_empty() {
            sv_net::select::install_groups(fresh);
        }
    }

    fn runtime_json(&self) -> Value {
        let (total, unmatched) = self.runtime.totals();
        // Bytes in flows that are still open: the cumulative counters only see
        // a flow when it ends, so a long transfer must be added here or the
        // panel shows nothing until it closes.
        let (live_in, live_out) = sv_net::live::totals();
        fn label(d: &sv_rules::pipeline::Decision) -> String {
            match d {
                sv_rules::pipeline::Decision::Direct => "direct".to_string(),
                sv_rules::pipeline::Decision::Block => "block".to_string(),
                sv_rules::pipeline::Decision::Tunnel(g) => format!("tunnel {g}"),
            }
        }
        let traces: Vec<Value> = self
            .runtime
            // The ring already holds 200; slicing here was the reason a smart
            // hit looked "missing" seconds after it happened.
            .traces(200)
            .into_iter()
            .map(|t| {
                json!({
                    "at": t.at, "app": t.app, "dst": t.dst,
                    "refs": t.refs.iter().map(|(s, e)| json!([s, e])).collect::<Vec<_>>(),
                    "steps": t.steps,
                    "decision": label(&t.decision),
                    // Present when smart routing decided the flow before the
                    // pipeline; such rows have empty refs and steps starting
                    // with 智能路由.
                    "smart": t.smart.as_ref().map(|s| json!({
                        "entry": s.entry, "decision": label(&s.decision),
                    })),
                    // Present when an Agent Tick decided the flow before the
                    // pipeline; such rows have empty refs and no smart entry.
                    "tick": t.tick.as_ref().map(|r| json!({
                        "mode": r.mode, "decision": label(&r.decision),
                    })),
                    "bytesIn": t.bytes_in, "bytesOut": t.bytes_out,
                })
            })
            .collect();
        // Per-entry counters, keyed as "stage:entry" so the panel can attach
        // them to the row that produced them.
        let mut entries = serde_json::Map::new();
        for stage in 0u8..3 {
            for idx in 0u32..64 {
                if let Some(c) = self.runtime.entry(stage, idx) {
                    entries.insert(
                        format!("{stage}:{idx}"),
                        json!({"hits": c.hits, "packets": c.packets,
                               "bytesIn": c.bytes_in, "bytesOut": c.bytes_out}),
                    );
                }
            }
        }
        let stages: Vec<Value> = self
            .runtime
            .stage_counts()
            .iter()
            .map(|(arrived, left)| json!({"in": arrived, "exit": left}))
            .collect();
        let kinds = self.runtime.kinds();
        let smart = self.runtime.smart();
        let tick = self.runtime.tick_counters();
        json!({
            "entries": entries,
            "stages": stages,
            "kinds": {"tunnel": kinds[0], "direct": kinds[1], "block": kinds[2]},
            "live": {"bytesIn": live_in, "bytesOut": live_out},
            "totals": {"hits": total.hits, "packets": total.packets,
                       "bytesIn": total.bytes_in + live_in,
                       "bytesOut": total.bytes_out + live_out},
            "unmatched": {"hits": unmatched.hits, "packets": unmatched.packets,
                          "bytesIn": unmatched.bytes_in, "bytesOut": unmatched.bytes_out},
            // Smart-decided flows are included in totals/kinds and the trace
            // ring, but never in `entries`/`stages`/`unmatched`; this bucket
            // is their breakdown.
            "smart_hits": {"total": smart.total, "direct": smart.direct,
                           "tunnel": smart.tunnel,
                           "domain_unknown": sv_net::smart::domain_unknown()},
            // Agent Tick flows are also in totals/kinds and the ring, but
            // never in `entries`/`stages`/`unmatched`/`smart_hits`.
            "tick_hits": {"total": tick.total, "direct": tick.direct,
                          "tunnel": tick.tunnel},
            "traces": traces,
        })
    }

    fn smart_json(&self) -> Value {
        // The same snapshot the relay reads: `None` means the feature is off
        // (no entries), not "installed but quiet".
        let snapshot = sv_net::smart_snapshot();
        let enabled = snapshot.is_some();
        // The round slots are keyed by (profile, domain); the card shows the
        // active profile, so the receipt lookup runs under the name the engine
        // actually routes.
        let routing = sv_net::routing_snapshot();
        let profile = &routing.profile;
        let domains = match snapshot.as_deref() {
            Some(smart) => smart
                .domains
                .iter()
                .map(|d| {
                    json!({
                        "domain": d.domain,
                        "state": d.state,
                        "generation": d.generation,
                        // §6: the selection identity of the decision this row
                        // is showing. A panel that cannot see the rev cannot
                        // tell the row's current choice from a stale round.
                        "selection_rev": d.selection_rev,
                        // §7: whether the last finished round for this domain
                        // published with a confirmed commit receipt, and the
                        // §14.2 facts behind that word — the slot's own outcome,
                        // revs, coverage and age.
                        "receipt": round_receipt(profile, &d.domain),
                        "round": round_json(profile, &d.domain),
                        "manual": d.manual,
                        "method": d.method,
                        "interval_s": d.interval_s,
                        // Milliseconds on the model's clock; the probe
                        // layer fills it, 0 means "not scheduled yet".
                        "next_check_at": d.next_check_ms,
                        "last": d.last,
                        // The address the last probe actually dialed, so the
                        // panel can show the current exit.
                        "pin": d.pin,
                    })
                })
                .collect::<Vec<_>>(),
            None => Vec::new(),
        };
        let smart = self.runtime.smart();
        json!({
            "enabled": enabled,
            "domains": domains,
            "hits": {"total": smart.total, "direct": smart.direct, "tunnel": smart.tunnel},
            // Passive side of the loop: failed flows counted, and probes they
            // asked for. Visible so "no trigger" can be told apart from "no
            // failures" without a debugger.
            "passive": {
                "fail_events": sv_net::smart::fail_events(),
                "triggers": sv_net::smart::fail_triggers(),
            },
            // §23: the pool and reaper counters, live engine state — they ride
            // the card root, never the `smart` edit base.
            "diagnostics": selection_diagnostics(),
        })
    }

    fn probe_filtered(&self, names: &[String], only: &[String], force: bool) -> Value {
        PROBE_ROUNDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Routine rounds skip parked nodes; only an explicit `names` request
        // (cooldown retry, one troubled node) may measure them. This is the
        // one filter: a full round can never shorten another node's cooldown.
        let nodes = sv_net::select::probe_targets(names, only, force);
        self.measure(nodes)
    }

    fn nodes_json(&self) -> Value {
        sv_net::select::nodes_json()
    }

    fn reload_json(&self, text: Option<&str>) -> Value {
        let path = sv_rules::policy::resolve_path();
        if let Some(text) = text {
            if let Err(e) = sv_rules::policy::Policy::parse(text) {
                tracing::warn!("reload rejected: {e}");
                return json!({ "ok": false, "error": e });
            }
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = sv_model::atomic_file::write(&path, text.as_bytes()) {
                return json!({ "ok": false, "error": e.to_string() });
            }
        }
        match sv_rules::policy::Policy::load(&path) {
            Some(p) => {
                let Some(active) = p.active_pipeline().cloned() else {
                    return json!({ "ok": false, "error": "策略文件里没有可用的组" });
                };
                let group = p.groups.get(p.active).map(|g| g.name.clone()).unwrap_or_default();
                let entries = active.first.entries.len()
                    + active.second.entries.len()
                    + active.decide.entries.len();
                let gen = sv_net::install_routing(sv_net::RoutingUpdate::Pipeline(
                    std::sync::Arc::new(active),
                ));
                tracing::info!("reload: group={group} entries={entries} epoch={gen}");
                json!({
                    "ok": true,
                    "group": group,
                    "entries": entries,
                    "generation": gen,
                    "tun": self.running.load(std::sync::atomic::Ordering::Relaxed),
                    "path": path.display().to_string(),
                })
            }
            None => json!({ "ok": false, "error": format!("读不出 {}（文件不存在或格式错误）", path.display()) }),
        }
    }

    fn connections_json(&self) -> Value {
        *self.watching.lock().expect("watching poisoned") = Some(Instant::now());
        self.sample_flows();
        let now = Instant::now();
        let recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        // Fold on borrowed socket records first. The old path built a full
        // `Value` (and ran `enrich`/`io_bytes`) for every recent row before
        // folding to 200; a 17k TimeWait table therefore allocated 17k trees
        // every two seconds. The panel only needs the surviving rows.
        let mut folded: std::collections::HashMap<
            (Option<std::sync::Arc<str>>, Option<std::net::IpAddr>),
            (sv_netinfo::Conn, Instant, u32),
        > = std::collections::HashMap::new();
        for (key, (row, seen)) in recent.iter() {
            let c = row.to_conn(key);
            let key = (c.process.clone(), c.remote.map(|r| r.ip()));
            match folded.get_mut(&key) {
                Some((kept, kept_at, conns)) => {
                    *conns += 1;
                    if seen < kept_at {
                        *kept = c.clone();
                        *kept_at = *seen;
                    }
                }
                None => {
                    folded.insert(key, (c.clone(), *seen, 1));
                }
            }
        }
        // A proxied or tunnelled flow exists twice in the OS table: the app's
        // own socket and the one we dialled on its behalf. Keep the app's.
        let seen_remotes: std::collections::HashSet<std::net::SocketAddr> = folded
            .values()
            .filter(|(c, _, _)| {
                !c.process
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().ends_with("smartvpn.exe"))
                    .unwrap_or(false)
            })
            .filter_map(|(c, _, _)| c.remote)
            .collect();
        let mut rows: Vec<(sv_netinfo::Conn, Instant, u32)> = folded
            .into_values()
            .filter(|(c, _, _)| {
                let ours = c.process
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().ends_with("smartvpn.exe"))
                    .unwrap_or(false);
                !(ours && c.remote.is_some_and(|r| seen_remotes.contains(&r)))
            })
            .collect();
        rows.sort_by_key(|(_, seen, _)| std::cmp::Reverse(*seen));
        rows.truncate(200);
        let rows = rows
            .into_iter()
            .map(|(c, seen, conns)| {
                let mut v = conn_json(&c);
                v["age"] = json!(now.duration_since(seen).as_secs());
                v["conns"] = json!(conns);
                self.enrich(&mut v);
                v
            })
            .collect();
        Value::Array(rows)
    }

    fn subscription_json(&self) -> Value {
        let nodes = self.last.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|s| s.nodes.len()).unwrap_or(0);
        let state = self
            .refresh_state
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        // The address carries the account token: never send it back whole.
        let raw = sv_sub::cache::dir()
            .and_then(|dir| std::fs::read_to_string(dir.join("subscription.url")).ok())
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let masked = raw.as_deref().map(mask_url);
        // Provider-declared quota; the panel shows it in the header so the user
        // sees the remaining traffic without opening anything.
        let traffic = self
            .last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| {
                json!({
                    "left": s.meta.traffic_left,
                    "total": s.meta.traffic_total,
                    "expires_in_days": s.meta.expires_in_days,
                    "reset_day": s.meta.reset_day,
                })
            })
            .unwrap_or(Value::Null);
        json!({
            "nodes": nodes,
            "state": state,
            "has_url": raw.is_some(),
            "url": masked,
            "probes": PROBE_ROUNDS.load(std::sync::atomic::Ordering::Relaxed),
            "traffic": traffic,
        })
    }

    fn set_subscription_url(&self, text: &str) -> Value {
        let url = match check_subscription_url(text) {
            Ok(url) => url,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let Some(dir) = sv_sub::cache::dir() else {
            return json!({
                "ok": false,
                "error": "没有可用的用户级状态目录（未设置 HOME，或 root 运行按机器级处理），订阅地址无处保存"
            });
        };
        if let Err(e) = sv_model::paths::ensure_private_dir(&dir)
            .and_then(|_| std::fs::write(dir.join("subscription.url"), &url))
        {
            return json!({ "ok": false, "error": e.to_string() });
        }
        // A machine-wide base is openable by the console user once an endpoint
        // is published, and `ensure_private_dir` above may have just re-made it
        // private around that endpoint. Both sides of that trade are fixed here:
        // the provider URL drops back to `0600`, and the endpoint poll restores
        // the directory's own mode on its next tick.
        #[cfg(target_os = "macos")]
        seal_credentials(&dir);
        // A new provider means the old hourly gate no longer applies. The
        // source mutex is held across a fetch, so remember the request and let
        // the loop apply it once it owns the lock.
        ALLOW_NOW_REQ.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut src) = self.src.try_lock() {
            src.allow_now(Instant::now());
            ALLOW_NOW_REQ.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        *self.refresh_state.lock().unwrap_or_else(|e| e.into_inner()) =
            "地址已保存，点「重新获取订阅」".to_string();
        json!({ "ok": true, "url": mask_url(&url) })
    }

}

/// Whether this process already holds the machine.
///
/// Windows: `fltmc` succeeds only for an elevated process and does not depend
/// on an optional service. macOS has no filtered token and no `fltmc`, so the
/// effective uid is the test.
fn running_as_admin() -> bool {
    #[cfg(windows)]
    {
        let mut command = std::process::Command::new("fltmc");
        no_window(&mut command);
        command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        sv_model::paths::is_root()
    }
}

/// Asks the host to start this executable again with administrator rights and
/// waits for that command. Windows uses it for the logon-task install; macOS
/// does not, because its app launch runs in place ([`start_app`]).

#[cfg(windows)]
fn relaunch_elevated(args: &str) -> Result<bool> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let exe = std::env::current_exe()?;
    let wide = |s: &std::ffi::OsStr| -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(std::iter::once(0)).collect()
    };
    let file = wide(exe.as_os_str());
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let parameters: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    };
    // ShellExecuteW returns a value > 32 on success.
    Ok(result as isize > 32)
}

fn nodegroups_path() -> Option<std::path::PathBuf> {
    // Same override the control plane and the relay honour; ignoring it here
    // made a panel save land in a file the engine never reloads.
    if let Ok(path) = std::env::var("SMARTVPN_NODEGROUPS") {
        return Some(std::path::PathBuf::from(path));
    }
    // The machine-wide copy the engine works with wins when it exists; macOS
    // always answers it, so a root engine never writes a user's home.
    sv_model::paths::shared_file("nodegroups.json")
}

/// `SMARTVPN_SMART` wins (tests, hand runs); the engine and the panel share the
/// machine-wide file otherwise, exactly like `nodegroups.json` — `%PROGRAMDATA%`
/// on Windows, `/Library/Application Support/SmartVPN` on macOS.
///
/// `None` means this platform has no machine-wide base at all: the watcher, the
/// curve writer and the probe scheduler stay off rather than agree on a path no
/// resolver can find.
fn smart_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("SMARTVPN_SMART") {
        return Some(std::path::PathBuf::from(p));
    }
    sv_model::paths::state_file("smart.json")
}

/// A previous build kept adaptive curves beside `smart.json`. The file is dead
/// state now; remove it once at startup, best effort.
fn remove_legacy_curve_file(path: &std::path::Path) {
    match std::fs::remove_file(path) {
        Ok(()) => tracing::info!("removed legacy curve file {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!("cannot remove legacy curve file {}: {e}", path.display()),
    }
}

/// The policy group the engine routes for, or `None` when the policy file is
/// there but cannot be understood.
///
/// This has to be answered before `smart.json` is read: a v1 file has no group
/// of its own, so the group it migrates into is the one the policy names. A
/// missing file is seeded, because the panel and the engine have to agree on one
/// file. A file that exists but cannot be read — not as bytes, not as grammar —
/// is never overwritten, and its group is not guessed either: migrating the
/// user's smart file into a profile their policy does not name is worse than
/// leaving smart routing off.
fn active_group_at(policy: &std::path::Path) -> Option<String> {
    let seeded = sv_rules::policy::Policy::seeded();
    let group_of = |policy: &sv_rules::policy::Policy| {
        policy
            .groups
            .get(policy.active)
            .map(|group| group.name.clone())
            .unwrap_or_default()
    };
    match std::fs::read_to_string(policy) {
        Ok(text) => match sv_rules::policy::Policy::parse(&text) {
            Ok(policy) => Some(group_of(&policy)),
            Err(e) => {
                tracing::warn!(
                    "policy: {} does not parse ({e}); smart routing stays off",
                    policy.display()
                );
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(dir) = policy.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = seeded.save(policy) {
                tracing::warn!("policy: cannot seed {} ({e})", policy.display());
            }
            Some(group_of(&seeded))
        }
        Err(e) => {
            tracing::warn!(
                "policy: cannot read {} ({e}); smart routing stays off",
                policy.display()
            );
            None
        }
    }
}

/// The active group of the policy file this engine shares with the panel.
fn active_group() -> Option<String> {
    active_group_at(&sv_rules::policy::resolve_path())
}

/// Moves an unreadable `smart.json` aside so the next start is clean and the
/// bytes are kept. A second corrupt write must not be stranded because the
/// first `.bad` is still there.
fn quarantine_smart(path: &std::path::Path) {
    let mut bad = path.as_os_str().to_os_string();
    bad.push(".bad");
    let bad = std::path::PathBuf::from(bad);
    let _ = std::fs::remove_file(&bad);
    let _ = std::fs::rename(path, &bad);
}

/// The one profile the engine runs, or smart off when the store has none.
///
/// An active profile that fails validation turns the feature off but leaves the
/// file alone: the other profiles in the same file stay readable, and the
/// broken body is the user's to fix, not a reason to quarantine the store.
fn active_profile(
    file: &sv_smart::SmartFile,
    group: &str,
    path: &std::path::Path,
) -> sv_smart::Smart {
    match file.profile_smart(group) {
        Ok(smart) => smart,
        Err(e) => {
            tracing::warn!(
                "smart: profile {group:?} in {} is unusable ({e}); smart routing stays off",
                path.display()
            );
            sv_smart::Smart::default()
        }
    }
}

/// Reads the v2 store and returns the profile of `active_group`.
///
/// A v1 file is migrated once into a profile named by that group and written
/// back atomically, so every later writer (the probe, the panel) sees one
/// profile per policy group. A file whose JSON cannot be read at all keeps
/// today's behaviour: it is moved to `smart.json.bad` and smart routing stays
/// off. A group with no profile is smart off, never a rewrite.
fn load_smart_file(path: &std::path::Path, active_group: Option<&str>) -> Arc<sv_smart::Smart> {
    let off = || Arc::new(sv_smart::Smart::default());
    // No readable policy means no group to select and none to migrate into: the
    // store is left exactly as it is and smart routing stays off.
    let Some(active_group) = active_group else {
        return off();
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return off(),
    };
    match sv_smart::SmartFile::from_json(&text) {
        Ok(file) => Arc::new(active_profile(&file, active_group, path)),
        Err(sv_smart::LoadError::Version { found: 1, .. }) => {
            match sv_smart::SmartFile::migrate_v1(&text, active_group) {
                Ok(file) => {
                    let smart = Arc::new(active_profile(&file, active_group, path));
                    // The converted store goes to disk before anything runs on
                    // it, so a second start reads v2 instead of migrating the
                    // same bytes again.
                    let written = serde_json::to_vec_pretty(&file)
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| {
                            sv_model::config_lock::with_config_lock(|| {
                                sv_model::atomic_file::write(path, &bytes)
                                    .map_err(|e| format!("{}", e))
                            })
                        });
                    match written {
                        Ok(()) => {
                            tracing::info!(
                                "smart: {} migrated to profile {active_group:?} (v2)",
                                path.display()
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                "smart: cannot write the migrated {} ({e})",
                                path.display()
                            );
                        }
                    }
                    smart
                }
                Err(e) => {
                    tracing::warn!(
                        "smart: {} is invalid ({e}); smart routing stays off",
                        path.display()
                    );
                    quarantine_smart(path);
                    off()
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                "smart: {} is invalid ({e}); smart routing stays off",
                path.display()
            );
            quarantine_smart(path);
            off()
        }
    }
}

/// Installs the policy group the file names, before the first flow is decided.
/// The routing slot seeds itself from the built-in policy, so without this a
/// start that never saw `/api/reload` would run the user's smart profile under
/// rules their file does not contain — and the group the reload guard compares
/// against would not be the group the engine routes. `None` means the file is
/// missing or unreadable: smart routing is off for the same reason, and the
/// panel's own seed path handles it.
fn startup_policy_pipeline(policy: &std::path::Path) -> Option<u64> {
    let policy = sv_rules::policy::Policy::load(policy)?;
    let pipeline = policy.active_pipeline()?.clone();
    Some(sv_net::install_routing(sv_net::RoutingUpdate::Pipeline(
        std::sync::Arc::new(pipeline),
    )))
}

/// True when the installed pipeline keys on domains **and** none of the pinned
/// names can answer one of its rows.
///
/// On macOS the only names a flow can carry come from the managed hosts block:
/// a pinned address is the record the machine's own resolver answered from, so
/// `DOMAIN` (exact) and `DOMAIN-SUFFIX` (plain suffix) rows match it. A pin set
/// that is disjoint from the rows leaves the same silent fall through the
/// decide stage's `default:` as no pins at all, so the rows are asked — with the
/// matcher the forwarder itself uses — rather than merely counted.
#[cfg(target_os = "macos")]
fn domain_rows_cannot_match(
    pipeline: &sv_rules::pipeline::Pipeline,
    pins: &[sv_net::hosts_file::WrittenPin],
) -> bool {
    pipeline.uses_domains()
        && !pins
            .iter()
            .any(|pin| pipeline.domain_rule_matches(&pin.domain))
}

/// One line at startup, and only while it is true: the rule the operator wrote
/// is not silently absent. Called after the startup hosts sync, because until a
/// pin set exists the answer is not known yet.
#[cfg(target_os = "macos")]
#[cfg(target_os = "macos")]
fn warn_unmatchable_domains() {
    let routing = sv_net::routing::routing_snapshot();
    let pins = sv_net::hosts_sync::last_outcome()
        .map(|outcome| outcome.written_pins)
        .unwrap_or_default();
    if domain_rows_cannot_match(&routing.pipeline, &pins) {
        eprintln!(
            "macOS: no pinned name matches a DOMAIN/DOMAIN-SUFFIX row (nothing pinned, \
             or the pins and the rows are disjoint), so those rows cannot match this \
             round; gate rows fall through to miss/continue and decide rows to the \
             default"
        );
    }
}

/// One startup order for the managed hosts section: repair a dead run, install
/// the snapshot the relay and watcher read, then rebuild the block from the
/// persisted pins before the first probe. Split out so the order itself is a
/// test rather than a comment.
fn startup_hosts(
    store: Option<&std::path::Path>,
    active_group: Option<&str>,
) -> (Arc<sv_smart::Smart>, u64) {
    startup_hosts_at(
        store,
        active_group,
        || {
            let notes = sv_net::repair();
            if notes.iter().any(|n| n.contains("removed") || n.contains("re-registered")) {
                eprintln!("repair on start: {notes:?}");
            }
        },
        |smart, group| {
            sv_net::install_routing(sv_net::RoutingUpdate::Smart { profile: group, smart })
        },
        // The startup sync's outcome is not a commit receipt: no probe round
        // is waiting on it. The writer reports it on the card either way.
        || {
            sync_hosts_if_allowed();
        },
    )
}

fn startup_hosts_at<R, I, S>(
    store: Option<&std::path::Path>,
    active_group: Option<&str>,
    repair: R,
    install: I,
    sync: S,
) -> (Arc<sv_smart::Smart>, u64)
where
    R: FnOnce(),
    I: FnOnce(Arc<sv_smart::Smart>, &str) -> u64,
    S: FnOnce(),
{
    repair();
    // No store is an empty profile, not a failed read: the repair and the hosts
    // sync still run, because both are about the live run and not the model.
    let smart = match store {
        Some(path) => load_smart_file(path, active_group),
        None => Arc::new(sv_smart::Smart::default()),
    };
    // Without a policy group the model is empty, and a blank name records no
    // identity, so neither the probe nor the panel can pick a slot to write.
    let gen = install(smart.clone(), active_group.unwrap_or(""));
    sync();
    (smart, gen)
}

/// The watcher's identity for one profile: the group name plus its serialized
/// body. Two equal digests mean the **live** profile did not change, so an edit
/// that only touched another group's slot in the same file must not reinstall,
/// bump the epoch or sync hosts.
fn profile_digest(group: Option<&str>, smart: &sv_smart::Smart) -> String {
    let body = serde_json::to_string(smart).unwrap_or_default();
    format!("{}\u{0}{body}", group.unwrap_or("").trim())
}

/// What the watcher believes is live: the profile body it last installed and the
/// group that install was for. The group is what tells a pair swap it did not
/// cause apart from a pipeline-only install of the group it already installed;
/// the digest is what tells an unchanged store apart from an edit that landed
/// while the watcher slept.
struct LiveWatch {
    digest: String,
    group: String,
}

/// The reload half of one watcher tick, split out so the digest rule and the
/// ordering against an activation are a test rather than a sleep loop. The
/// caller holds `with_config_lock`, which is what makes `group` and the live
/// snapshot agree: an activation holds the same lock across its own
/// read-write-swap, so a tick can neither read the outgoing group and then
/// install it over a confirmed pair, nor read the incoming group while the pair
/// is still the outgoing one.
///
/// An unchanged active profile updates nothing at all: no install, no epoch
/// bump, no hosts sync.
///
/// A file whose active group is not the live one never installs that group: the
/// watcher keeps following the live profile — its own slot stays fresh — and an
/// activation is what moves the pair. Installing the file's active group over a
/// live one would route B's model under A's pipeline, pins and hosts records.
fn reload_smart_if_changed(
    path: &std::path::Path,
    group: Option<&str>,
    watch: &mut LiveWatch,
) -> bool {
    // A committed probe writes smart.json itself. Reloading that write would
    // install a file snapshot over newer in-memory rows, bump the global epoch
    // and discard every in-flight round; only an external edit may do that.
    if sv_net::probe::is_self_write(path) {
        return false;
    }
    let live = sv_net::routing::routing_snapshot();
    let wanted = group.unwrap_or("").trim();
    // A hand-edited `active:` line and a live pair can disagree: the file says
    // B while the engine still routes A, because only an activation moves both
    // halves together. Installing B's model then would put it under A's
    // pipeline, A's probe rows and A's hosts records — a pair no activation
    // ever decided. The watcher follows what is live until an activation moves
    // it, so the file's say-so is never stronger than the engine's.
    let follow: &str = if !live.profile.is_empty() && live.profile != wanted {
        tracing::warn!(
            "smart: {} names profile {wanted:?} but the engine routes {:?}; following the live profile — 切换活动组请用 POST /api/activate",
            path.display(),
            live.profile
        );
        live.profile.as_str()
    } else {
        wanted
    };
    let smart = load_smart_file(path, Some(follow));
    let next = profile_digest(Some(follow), &smart);
    if next == watch.digest {
        tracing::debug!(
            "smart: {} changed but the live profile {follow:?} did not",
            path.display()
        );
        return false;
    }
    if live.profile != watch.group
        && live.profile == follow
        && next == profile_digest(Some(&live.profile), &live.smart)
    {
        // The pair was swapped by someone else — an activation installed this
        // very profile, from this same file, under this same lock, together with
        // the policy half — and the store still holds exactly what it installed.
        // Re-installing would prune the failure counters activation left
        // standing, bump the epoch and re-sync hosts for nothing: anchor on what
        // is live. Two cases do
        // **not** qualify: a pipeline-only install of the group this watcher
        // already installed (its epoch bump says nothing about the model), and an
        // edit to the just-activated group that landed before this first tick —
        // that body is not live, so it installs like any other edit.
        watch.digest = next;
        watch.group = follow.to_string();
        tracing::debug!(
            "smart: profile {follow:?} is already live (epoch {}), nothing to reload",
            live.epoch
        );
        return false;
    }
    watch.digest = next;
    let entries = smart.domains.len();
    let epoch = sv_net::install_routing(sv_net::RoutingUpdate::Smart {
        profile: follow,
        smart,
    });
    watch.group = follow.to_string();
    // The watcher is the live-install path for a panel PUT: rebuild the
    // managed block from the new model now, not on the next probe round.
    sv_net::hosts_sync::sync_now();
    tracing::info!(
        "smart: reloaded {entries} domain(s) of profile {follow:?} from {} (epoch {epoch})",
        path.display()
    );
    true
}

/// Same shape as the relay's nodegroups watcher: poll the mtime and reload.
/// A deletion is a change too: removing the file turns the feature off.
/// `watch` is the pair as startup installed it, so the first event of a tick
/// that only moved another group's slot is skipped as well.
fn watch_smart(path: &std::path::Path, mut watch: LiveWatch) {
    let mut stamp = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let now = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if now == stamp {
            continue;
        }
        stamp = now;
        // The policy decides which profile is live, so the reload re-reads it —
        // and it re-reads it inside the config lock, together with the digest
        // check and the install. An activation is one read-modify-write of the
        // policy and the store, and this tick is one too; the lock is what keeps
        // the two from interleaving into a pair that never existed.
        sv_model::config_lock::with_config_lock(|| {
            let group = active_group();
            reload_smart_if_changed(path, group.as_deref(), &mut watch);
        });
    }
}

/// `engine.json` in the machine-wide base — written by the engine, read by
/// every later start: a no-argument run opens that panel instead of hosting a
/// second one, and the CLI uses it to find the engine to stop. The directory is
/// world-readable on Windows, so no elevation is needed to discover the panel;
/// the token inside is the capability.
///
/// `None` means this platform has no machine-wide base; there is nothing to
/// publish and no endpoint to discover.
fn publish_path() -> Option<std::path::PathBuf> {
    sv_model::paths::state_file("engine.json")
}

/// The token from the previous endpoint document. macOS stores it in the 0600
/// token file beside `engine.json`; Windows stores it in `engine.json` itself.
fn previous_token(endpoint: Option<&std::path::Path>) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let text = std::fs::read_to_string(token_file(endpoint?)?).ok()?;
        let token = text.trim();
        return (token.len() >= 16).then(|| token.to_string());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let text = std::fs::read_to_string(endpoint?).ok()?;
        let value: serde_json::Value = serde_json::from_str(&text).ok()?;
        let token = value.get("token")?.as_str()?.trim();
        (token.len() >= 16).then(|| token.to_string())
    }
}

/// The control token's own file, beside the endpoint file: `0600`, owned by the
/// console user.
///
/// macOS splits what Windows keeps in one file, because the two halves have
/// different readers: the menu-bar item runs in the console user's session
/// while the engine runs as root. The address is therefore readable by that
/// session and the credential is not. Windows keeps the one file that holds
/// both — its `%PROGRAMDATA%` base is world-readable by design.
#[cfg(target_os = "macos")]
fn token_file(endpoint: &std::path::Path) -> Option<std::path::PathBuf> {
    Some(endpoint.parent()?.join("token"))
}

/// The token from that file, or `None` when the engine had no console session
/// to hand it to.
#[cfg(target_os = "macos")]
fn panel_token(endpoint: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(token_file(endpoint)?).ok()?;
    let token = text.trim();
    (!token.is_empty()).then(|| token.to_string())
}

/// The uid that owns `/dev/console` — the session the menu-bar item sits in.
/// macOS chowns `/dev/console` to the console user, so no framework call is
/// needed. Root-owned means nobody is logged in: there is no session to
/// authorize, and the engine publishes no token at all.
#[cfg(target_os = "macos")]
fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/dev/console").ok()?.uid();
    (uid != 0).then_some(uid)
}

/// Files in the machine-wide base the console user's session must be able to
/// open; everything else inside keeps `0600`.
#[cfg(target_os = "macos")]
const PUBLIC_MACHINE_FILES: [&str; 3] = ["engine.json", "panel.url", "cn-cidr.txt"];

/// macOS: once a directory that holds the endpoint is open to `0755`, nothing
/// that carries a credential may ride that mode. The subscription cache is the
/// one that matters — it holds the provider URL and every node's credentials —
/// so it keeps `0600` whatever the directory says. Files the user's session has
/// to open ([`PUBLIC_MACHINE_FILES`]) are left alone.
#[cfg(target_os = "macos")]
fn seal_credentials(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if PUBLIC_MACHINE_FILES.contains(&name.as_str()) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.permissions().mode() & 0o077 == 0 {
            continue;
        }
        if let Err(e) =
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o600))
        {
            eprintln!("publish: {}: {e}", entry.path().display());
        }
    }
}

/// Give `path` to `uid`, keeping its group. Failing that (an engine that is not
/// root) leaves the file `0600` and the engine's own: a menu-bar item that
/// cannot read it, which is said out loud rather than fixed by widening the
/// mode.
#[cfg(target_os = "macos")]
fn hand_to(path: &std::path::Path, uid: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let gid = std::fs::metadata(path).map(|meta| meta.gid()).unwrap_or(0);
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        eprintln!("publish: {} cannot be passed to chown", path.display());
        return;
    };
    // SAFETY: `c_path` is a NUL-terminated path that outlives the call.
    if unsafe { libc::chown(c_path.as_ptr(), uid, gid) } != 0 {
        eprintln!(
            "publish: cannot give {} to uid {uid}: {}; the menu-bar item cannot read the token",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
}

/// Publish the endpoint the way macOS reads it back: `{pid, port, url}` in
/// `engine.json` with **no** token in it, and the token in a `0600` file handed
/// to `owner`.
///
/// * In the machine-wide base the directory is opened to `0755` so that session
///   can open the endpoint file at all — the reachability Windows'
///   `%PROGRAMDATA%` base already has — and every other file inside is sealed
///   (see [`seal_credentials`]).
/// * The token is rotated on every start (see [`serve`]) and re-handed whenever
///   the console user changes, so a session never reads a token that belongs to
///   another engine or another user.
/// * `owner == None` publishes the address alone. The token stays inside this
///   process: nothing is leaked, and the tray says what it has no way to
///   authorize with.
#[cfg(target_os = "macos")]
fn publish_endpoint_and_token(
    endpoint: &std::path::Path,
    port: u16,
    token: &str,
    owner: Option<u32>,
    in_machine_base: bool,
) {
    use std::os::unix::fs::PermissionsExt;
    let body = json!({
        "url": format!("http://127.0.0.1:{port}/"),
        "port": port,
        "pid": std::process::id(),
    });
    if let Err(e) = std::fs::write(endpoint, body.to_string()) {
        eprintln!("publish: {}: {e}", endpoint.display());
        return;
    }
    if let Err(e) = std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o644)) {
        eprintln!("publish: {}: {e}", endpoint.display());
    }
    let Some(dir) = endpoint.parent() else {
        return;
    };
    if in_machine_base {
        if let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)) {
            eprintln!("publish: {}: {e}", dir.display());
        }
        seal_credentials(dir);
    }
    let Some(token_path) = token_file(endpoint) else {
        return;
    };
    let Some(owner) = owner else {
        // Fail closed: a token file from an earlier engine must not sit there
        // with nobody to authorize.
        match std::fs::remove_file(&token_path) {
            Ok(()) => {
                eprintln!("publish: no console session on this machine; the stale token file was removed")
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("publish: no console session on this machine; the control token stays in the engine")
            }
            Err(e) => eprintln!("publish: {}: {e}", token_path.display()),
        }
        return;
    };
    if let Err(e) = std::fs::write(&token_path, format!("{token}\n")) {
        eprintln!("publish: {}: {e}", token_path.display());
        return;
    }
    // `0600` first, while the file is still the engine's own; only then does it
    // become that session's to read.
    if let Err(e) = std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)) {
        eprintln!("publish: {}: {e}", token_path.display());
    }
    hand_to(&token_path, owner);
}

/// macOS: keep the published endpoint usable and the credentials sealed for the
/// life of the engine. Three things drift after startup, all of them normal:
/// the next write into the machine-wide base re-creates it `0700` (a
/// subscription fetch does exactly that), that write leaves a credential file at
/// the umask default, and the console session can appear or change — a daemon
/// that booted before anyone logged in had nobody to hand its token to. The
/// token itself never changes here, only the file that carries it.
#[cfg(target_os = "macos")]
fn maintain_endpoint(endpoint: &std::path::Path, port: u16, token: &str) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let in_base = sv_model::paths::machine_dir().as_deref() == endpoint.parent();
    if in_base {
        if let Some(dir) = endpoint.parent() {
            if let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)) {
                eprintln!("publish: {}: {e}", dir.display());
            }
            seal_credentials(dir);
        }
    }
    let Some(owner) = console_uid() else {
        return;
    };
    let Some(token_path) = token_file(endpoint) else {
        return;
    };
    let held_by = std::fs::metadata(&token_path).ok().map(|meta| meta.uid());
    if held_by == Some(owner) && panel_token(endpoint).as_deref() == Some(token) {
        return;
    }
    publish_endpoint_and_token(endpoint, port, token, Some(owner), in_base);
}

/// The engine's own exit path. It never announces itself over HTTP: the control
/// port is closing in this same process, so a POST would wait on (or race) the
/// very listener it is shutting down. Cleanup is the bounded
/// [`sv_net::hosts_sync::shutdown`].
fn exit_engine_self() {
    #[cfg(test)]
    if let Some(cleanup) = SELF_EXIT_CLEANUP
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        cleanup();
        return;
    }
    let hosts = sv_net::hosts_sync::shutdown();
    if let Some(error) = &hosts.error {
        eprintln!("hosts cleanup on exit: {error}");
    }
}

/// Armed once the startup sync has built the managed section: any early return
/// from `serve` then clears it instead of leaving pinned records behind.
struct HostsExitGuard;

impl Drop for HostsExitGuard {
    fn drop(&mut self) {
        exit_engine_self();
    }
}

/// Test seam so the self-exit shape can be executed without touching the real
/// Windows hosts file. Only the test that arms it sees an effect.
#[cfg(test)]
static SELF_EXIT_CLEANUP: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

/// How long an external stop may take: the old engine unwinds routes/relay
/// first and only then closes the control port.
const EXTERNAL_STOP_WAIT: Duration = Duration::from_secs(20);

/// How long the stall probe may take to decide the control port is silent. Short
/// on purpose: `repair` already waited the whole stop budget, and this is a
/// confirmation, not a second wait.
const STALL_PROBE: Duration = Duration::from_millis(1500);

/// Budget for `taskkill` and for the wait that follows it.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// An engine the endpoint file names and the machine still shows: which process
/// it is, which port answers, and — separately — whether this process can
/// authenticate to it.
///
/// Finding an engine and being allowed to command it are two different facts.
/// A macOS daemon that booted before anyone logged in has no console session to
/// hand its token to, so macOS' `publish_endpoint_and_token` deliberately
/// publishes the endpoint and no credential. The machine is still captured: every
/// caller that needs to know *whether* an engine is running, or has to stop one,
/// must see it — only the callers that open or command the panel need the token.
/// Windows keeps both halves in `engine.json`, so there `token` is never
/// `None` for a file this build wrote.
struct PublishedEngine {
    /// The process the endpoint file names, alive when it was read.
    pid: u32,
    /// The control port it names, open when it was read.
    port: u16,
    /// The control token, when the endpoint publishes one.
    token: Option<String>,
}

impl PublishedEngine {
    /// `host:port` of the control host.
    fn hostport(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// The panel URL: the token in the fragment where there is one, the bare
    /// address where there is none — so a summary line never invents a
    /// credential, and never leaks one either.
    fn url(&self) -> String {
        match &self.token {
            Some(token) => format!("http://127.0.0.1:{}/#t={}", self.port, token),
            None => format!("http://127.0.0.1:{}/", self.port),
        }
    }

    /// The URL worth pointing a browser at — only where there is a token to
    /// authorize with. A page opened without one renders, then fails every call.
    /// Non-macOS decision tables take [`Self::url`] instead: there a live
    /// endpoint opens its panel tokenless rather than booting a second engine.
    #[cfg(target_os = "macos")]
    fn panel_url(&self) -> Option<String> {
        self.token.is_some().then(|| self.url())
    }

    /// Whether that engine is still there. Both halves are asked: a live pid can
    /// be a recycled number, an open port another process's listener.
    fn is_alive(&self) -> bool {
        pid_alive(self.pid) && engine_port_open(self.port)
    }
}

impl std::fmt::Display for PublishedEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.url())
    }
}

/// True only when the control port answers an actual request. A bare connect
/// proves nothing: while the accept loop is parked, the listen backlog still
/// completes TCP handshakes, so a wedged engine looks healthy to a probe that
/// only connects — and `repair` would refuse to clean up a machine that is in
/// fact captured by a dead process.
fn control_port_answers(port: u16, probe: Duration) -> bool {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut sock) = std::net::TcpStream::connect_timeout(&addr, probe) else {
        return false;
    };
    // Both directions bounded: the whole point of the probe is that the other
    // side may never answer.
    if sock.set_read_timeout(Some(probe)).is_err() || sock.set_write_timeout(Some(probe)).is_err()
    {
        return false;
    }
    if sock
        .write_all(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 64];
    match sock.read(&mut buf) {
        // Any byte back means the accept loop is running and a handler executed:
        // the engine is alive, however slow it is.
        Ok(n) if n > 0 => true,
        // EOF or a timeout: the port is open but nobody is home.
        _ => false,
    }
}

/// The image path of `pid`, or `None` when it is gone or unreadable.
/// `PROCESS_QUERY_LIMITED_INFORMATION` needs no elevation for a process of the
/// same user, and asking creates no process.
#[cfg(windows)]
fn process_image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// macOS: `proc_pidpath` answers for a process of the same uid (and for any
/// process, for root — the uid the root daemon needs to be signalled from
/// anyway). A process owned by somebody else answers `EPERM`, which is reported
/// as "unreadable" rather than as "not ours".
#[cfg(target_os = "macos")]
fn process_image_path(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let n = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as u32,
        )
    };
    if n <= 0 {
        return None;
    }
    String::from_utf8(buf[..n as usize].to_vec()).ok()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn process_image_path(_pid: u32) -> Option<String> {
    None
}

/// Path equality the way Windows reports paths: case-insensitive, and the
/// `\\?\` prefix the image API sometimes adds is not part of the identity.
fn same_path(a: &str, b: &std::path::Path) -> bool {
    // Resolve symlinks first: macOS reports an executable under /private/... for
    // a build tree reached through /tmp, and a literal compare would then refuse
    // to recognise the engine as this program.
    if let (Ok(a), Ok(b)) = (
        std::fs::canonicalize(std::path::Path::new(a)),
        std::fs::canonicalize(b),
    ) {
        if a == b {
            return true;
        }
    }
    let norm = |s: &str| {
        s.trim_start_matches("\\\\?\\")
            .replace('\\', "/")
            .to_lowercase()
    };
    norm(a) == norm(&b.to_string_lossy())
}

/// Proves a stalled engine is *this program* before anything is killed: the pid
/// is the one the endpoint file published for that port (discovery read it and
/// found the process alive), that pid's image path must be this executable, and
/// its control port must really be silent. Any check that fails means no kill at
/// all. Killing by image name (`taskkill /IM smartvpn.exe`) is never used — it
/// would take a healthy engine, or a second user's process, down with it.
fn stalled_engine_pid(engine: &PublishedEngine) -> Result<u32, String> {
    let (pid, port) = (engine.pid, engine.port);
    // The identity checks below need a live process; a pid that is already gone
    // is a good outcome, not something to kill.
    if !pid_alive(pid) {
        return Err(format!("pid {pid} is already gone; nothing to kill"));
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let image = process_image_path(pid)
        .ok_or_else(|| format!("pid {pid} has no readable image path (already gone, or access denied)"))?;
    if !same_path(&image, &exe) {
        return Err(format!(
            "pid {pid} runs {image}, not {}; refusing to kill it",
            exe.display()
        ));
    }
    if control_port_answers(port, STALL_PROBE) {
        return Err(format!(
            "pid {pid} still answers the control port on {port}: the engine is slow, not stalled"
        ));
    }
    Ok(pid)
}

/// Proves a pid is *our* engine before `quit` signals it. Same identity rule as
/// [`stalled_engine_pid`], minus the stall probe: an engine with no published
/// token is stopped while it is healthy, so a silent port is not required here.
/// Where the image path cannot be read — `proc_pidpath` refuses across users —
/// the engine's own lock file is the other proof: only this program writes that
/// pid, and the engine holds the flock for its whole life.
#[cfg(target_os = "macos")]
fn pid_is_our_engine(pid: u32) -> Result<(), String> {
    if !pid_alive(pid) {
        return Err(format!("pid {pid} is not running"));
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    match process_image_path(pid) {
        Some(image) if same_path(&image, &exe) => Ok(()),
        Some(image) => Err(format!(
            "pid {pid} runs {image}, not {}; refusing to signal it",
            exe.display()
        )),
        None if engine_lock::owner_pid().as_deref() == Some(pid.to_string().as_str()) => Ok(()),
        None => Err(format!(
            "pid {pid} has no readable image path and does not hold the engine lock: refusing to signal it"
        )),
    }
}

/// Ends a stalled engine by its verified pid, then waits (bounded) for the pid
/// to really go. A failure is reported as a failure: no sweep follows, because
/// sweeping under a live engine would take down routes it still owns.
#[cfg(target_os = "macos")]
fn kill_stalled_engine(pid: u32) -> Result<(), String> {
    platform_mac::kill_stalled_engine(pid, KILL_WAIT)
}

#[cfg(windows)]
fn kill_stalled_engine(pid: u32) -> Result<(), String> {
    let out = sv_net::relay::run_bounded(
        "taskkill",
        &["/F".into(), "/PID".into(), pid.to_string()],
        KILL_WAIT,
    )?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let why = if why.is_empty() {
            format!("exit {}", out.status)
        } else {
            why
        };
        return Err(format!("taskkill /F /PID {pid} failed: {why}"));
    }
    // `taskkill` can report success for a process that is still being torn down;
    // the pid disappearing is the fact that matters.
    let deadline = Instant::now() + KILL_WAIT;
    while pid_alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if pid_alive(pid) {
        return Err(format!(
            "pid {pid} is still alive after taskkill /F (access denied, or a hung kernel thread)"
        ));
    }
    Ok(())
}

/// `smartvpn repair`, with the engine check made explicit. A live engine owns
/// the routes and the managed hosts section, so the sweep only runs once it is
/// really gone — and with **no engine published the sweep runs immediately**.
/// That is the recovery path a force-killed or crashed engine leaves behind: it
/// must work with nothing running, and it never creates a TUN. A published
/// engine that will not answer the stop is treated as stalled: it is identified
/// before it is ended, and an engine that cannot be identified is never killed.
/// An engine that published **no token** and is still alive afterwards is a
/// machine still captured by a process this one could neither ask nor signal to
/// stop: the sweep is refused outright rather than run under it. Windows and
/// Linux never take that branch — their endpoint file always carries the token.
/// `stop`, `stalled`, `kill` and `sweep` are injected so every branch is testable
/// without touching the machine.
fn repair_with_engine_check(
    published: Option<PublishedEngine>,
    stop: &dyn Fn(&PublishedEngine) -> Result<(), String>,
    stalled: &dyn Fn(&PublishedEngine) -> Result<u32, String>,
    kill: &dyn Fn(u32) -> Result<(), String>,
    sweep: &dyn Fn() -> Vec<String>,
) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    if let Some(engine) = &published {
        // A stop that does not finish used to abort the whole command, which left
        // the machine captured with nothing left to try. Now the stalled case is
        // handled: identify first, kill only what is provably ours, and only then
        // sweep. If identity cannot be proven, no process is touched and the
        // routing sweep still runs — that is the part that puts the network back.
        if let Err(e) = stop(engine) {
            match stalled(engine) {
                Err(why) => notes.push(format!(
                    "engine did not stop ({e}); NOT killing it: {why}; sweeping routes/adapter/hosts only"
                )),
                Ok(pid) => {
                    if let Err(why) = kill(pid) {
                        return Err(format!(
                            "engine pid {pid} was stalled and could not be ended: {why}; nothing was swept, because a live engine still owns those routes"
                        ));
                    }
                    notes.push(format!(
                        "engine pid {pid} was stalled (control port silent); ended it before sweeping"
                    ));
                }
            }
        }
        // The stalled path above only ends an engine whose control port has gone
        // silent. A tokenless engine that is still answering — or that this
        // process had no permission to signal — is still capturing the machine:
        // sweeping its routes and hosts under it makes the box look clean while
        // traffic keeps flowing through a live takeover.
        #[cfg(target_os = "macos")]
        if engine.token.is_none() && engine.is_alive() {
            return Err(format!(
                "engine pid {} on 127.0.0.1:{} published no control token and is still running: \
                 this process could not stop it, and nothing was swept because it still owns those routes",
                engine.pid, engine.port,
            ));
        }
    }
    notes.extend(sweep());
    Ok(notes)
}

/// Stops *another* process. With a published token that means POST `/api/quit`
/// and then waiting until both its control port and its pid are gone. With none
/// (the macOS daemon that had no console session to hand a token to) the endpoint
/// file is the pidfile and the stop goes by that pid — see
/// [`stop_engine_without_token`]. Either way a timeout is an error because the
/// engine may still be writing the managed hosts section; the caller must not
/// clear it.
fn stop_external_engine(engine: &PublishedEngine) -> Result<(), String> {
    match &engine.token {
        Some(token) => stop_external_engine_at(
            &engine.hostport(),
            engine.port,
            token,
            engine.pid,
            EXTERNAL_STOP_WAIT,
        ),
        None => stop_engine_without_token(engine),
    }
}

/// macOS: no token is not a licence to leave the engine running. The endpoint
/// file names the pid, and that pid is verified to be this executable (or to
/// hold the engine's own lock) before anything is signalled. `SIGTERM` is the
/// polite stop: [`install_macos_quit_handler`] sets the same flag `/api/quit`
/// sets, so the engine unwinds its own routes and managed hosts section. The
/// wait afterwards is the same bounded one the HTTP path uses.
#[cfg(target_os = "macos")]
fn stop_engine_without_token(engine: &PublishedEngine) -> Result<(), String> {
    pid_is_our_engine(engine.pid).map_err(|why| {
        format!(
            "engine on 127.0.0.1:{} published no control token and its pid is not provably ours: {why}; nothing was stopped",
            engine.port
        )
    })?;
    terminate_pid(engine.pid)?;
    wait_until_engine_gone(engine.port, engine.pid, EXTERNAL_STOP_WAIT)
}

/// Windows/Linux: the endpoint file holds the credential, so a published engine
/// with no token is a file this build never wrote. `/api/quit` is the only stop
/// these builds know, and the pid of a service host is not ours to signal: the
/// refusal is the same one the old URL parse produced.
#[cfg(not(target_os = "macos"))]
fn stop_engine_without_token(engine: &PublishedEngine) -> Result<(), String> {
    Err(format!("not a published engine URL: {}", engine.url()))
}

/// `SIGTERM` to an engine pid already proven to be ours.
#[cfg(target_os = "macos")]
fn terminate_pid(pid: u32) -> Result<(), String> {
    // SAFETY: a valid signal number to a pid this function verified; the handler
    // installed by `install_macos_quit_handler` only stores an atomic.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if rc != 0 {
        return Err(format!(
            "kill({pid}, SIGTERM): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// The bounded wait both stop paths share: until the control port is closed and
/// the pid is gone.
fn wait_until_engine_gone(port: u16, pid: u32, wait: Duration) -> Result<(), String> {
    let deadline = Instant::now() + wait;
    loop {
        let port_up = engine_port_open(port);
        let pid_up = pid_alive(pid);
        if !port_up && !pid_up {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let still = match (port_up, pid_up) {
                (true, true) => "port is open and the pid is alive",
                (true, false) => "port is still open",
                _ => "pid is still alive",
            };
            return Err(format!(
                "engine on 127.0.0.1:{port} did not stop within {} ms: {still}; hosts left untouched",
                wait.as_millis()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn stop_external_engine_at(
    hostport: &str,
    port: u16,
    token: &str,
    pid: u32,
    wait: Duration,
) -> Result<(), String> {
    post_quit(hostport, port, token);
    wait_until_engine_gone(port, pid, wait)
}

/// Plain HTTP over loopback: the token travels in the fragment of the URL the
/// engine published. A refused connection is not an error here — the wait loop
/// decides whether the engine is really gone.
fn post_quit(hostport: &str, port: u16, token: &str) {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "POST /api/quit HTTP/1.1\r\nHost: {hostport}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).is_ok() {
        let mut buf = [0u8; 128];
        let _ = s.read(&mut buf);
    }
}

fn engine_port_open(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(300),
    )
    .is_ok()
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    let mut command = std::process::Command::new("tasklist");
    no_window(&mut command);
    command
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn pid_alive(pid: u32) -> bool {
    // `kill(pid, 0)` is the question without the signal. Success means it is
    // there; `EPERM` means it is there and belongs to somebody else — the root
    // engine, seen from the user's session that launched this app — and only
    // `ESRCH` means gone. Reading `EPERM` as "gone" made every root engine
    // invisible to the session that is supposed to reach it.
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// The live engine, or `None` when nothing live is published. Windows keeps the
/// address and the credential in the one `engine.json`: the token rides in the
/// url's fragment, so an endpoint that names a live engine names its token too.
#[cfg(not(target_os = "macos"))]
fn published_engine() -> Option<PublishedEngine> {
    let text = std::fs::read_to_string(publish_path()?).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let url = v["url"].as_str()?.to_string();
    let pid = v["pid"].as_u64()? as u32;
    let port = v["port"].as_u64()? as u16;
    if !(engine_port_open(port) && pid_alive(pid)) {
        return None;
    }
    Some(PublishedEngine {
        pid,
        port,
        token: url
            .rsplit_once("/#t=")
            .map(|(_, token)| token.trim().to_string()),
    })
}

/// macOS: the address comes from `engine.json` and the token from the `0600`
/// file beside it. The pid is checked first: it is free to check, and a port left
/// open by some other process must not make a stale endpoint look live (or stall
/// the menu bar's status poll on a 300ms connect timeout).
///
/// A published endpoint with no token file (nobody was logged in when the engine
/// started) is still an engine — one this process has nothing to authorize a
/// request with. That is a field of the answer, not a reason to answer "none".
#[cfg(target_os = "macos")]
fn engine_at_endpoint(endpoint: &std::path::Path) -> Option<PublishedEngine> {
    let text = std::fs::read_to_string(endpoint).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let pid = v["pid"].as_u64()? as u32;
    let port = v["port"].as_u64()? as u16;
    if !pid_alive(pid) || !engine_port_open(port) {
        return None;
    }
    Some(PublishedEngine {
        pid,
        port,
        token: panel_token(endpoint),
    })
}

#[cfg(target_os = "macos")]
fn published_engine() -> Option<PublishedEngine> {
    engine_at_endpoint(&publish_path()?)
}

/// The one scheduled task: the user logon task that runs the engine, the
/// control plane and the tray in a single process. macOS has no logon task,
/// so the task name is only part of a non-macOS build.
#[cfg(not(target_os = "macos"))]
const ENGINE_TASK: &str = "SmartVPN Engine";

/// `whoami /user /fo csv /nh` answers `"DOMAIN\\User","S-1-5-..."`, so the SID
/// is the last CSV field. The task principal must be a SID: install runs
/// elevated, and the SID is how the XML names the interactive user.
fn parse_whoami_sid(output: &str) -> Option<String> {
    let line = output.lines().rev().map(str::trim).find(|l| !l.is_empty())?;
    let field = line.split(',').rev().map(str::trim).find(|f| !f.is_empty())?;
    let sid = field.trim_matches('"').trim();
    sid.starts_with("S-1-").then(|| sid.to_string())
}

/// The interactive user's SID, which only the task XML below needs: the task
/// principal is named by SID, and macOS builds no task.
#[cfg(not(target_os = "macos"))]
fn current_user_sid() -> Result<String> {
    let mut command = std::process::Command::new("whoami");
    no_window(&mut command);
    let out = command
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .context("cannot run whoami /user to find the current user SID")?;
    match parse_whoami_sid(&String::from_utf8_lossy(&out.stdout)) {
        Some(sid) => Ok(sid),
        None => anyhow::bail!(
            "whoami /user /fo csv /nh gave no SID: {}{}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// One task, one process: the logon task starts this exe directly with
/// `--boot`, and that process owns the engine, the control plane and the tray.
/// There is no `cmd.exe` in the action and no redirect — the engine writes its
/// own `run.log` — and there is no second Startup entry, because the old task
/// ran as SYSTEM and had no desktop to put a tray on. Registered from XML, not
/// `/TR`: the principal is a SID and the action carries arguments, neither of
/// which `/TR` can express.
/// `InteractiveToken` at `HighestAvailable` puts the tray on the user's desktop
/// and still lets the adapter be created; the trigger names the same SID, so
/// only this user's logon starts it; the 10s delay waits out the network stack;
/// `Hidden` + `IgnoreNew` because this is a long-running process, not a job;
/// `PT0S` so the scheduler never kills a working tunnel.
fn engine_task_xml(exe: &std::path::Path, sid: &str) -> String {
    let sid = xml_escape(sid);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>SmartVPN Engine</Description></RegistrationInfo>
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId><Delay>PT10S</Delay></LogonTrigger></Triggers>
<Principals><Principal id="Author"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>true</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>
<Actions Context="Author"><Exec><Command>{}</Command><Arguments>--boot</Arguments></Exec></Actions>
</Task>"#,
        xml_escape(&exe.display().to_string())
    )
}

/// The Startup shortcut the previous build wrote so its thin tray would come
/// back at logon. The logon task carries the tray now, so install and uninstall
/// only ever delete this name; nothing writes it again. A Windows/Startup
/// concept: macOS has no such shortcut to clear.
#[cfg(not(target_os = "macos"))]
fn legacy_shortcut_path() -> Option<std::path::PathBuf> {
    std::env::var_os("APPDATA").map(|base| {
        std::path::PathBuf::from(base)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
            .join("SmartVPN.lnk")
    })
}

#[cfg(not(target_os = "macos"))]
fn remove_legacy_shortcut() {
    let Some(path) = legacy_shortcut_path() else {
        return;
    };
    match std::fs::remove_file(&path) {
        Ok(()) => println!("startup: removed {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => println!("startup: cannot remove {}: {e}", path.display()),
    }
}

#[cfg(not(target_os = "macos"))]
fn wait_for_published_engine(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if published_engine().is_some() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// One place to reach the scheduler: install and uninstall both end, delete and
/// create the same task name. `schtasks` exists on no other platform, and the
/// macOS installer owns its own lifecycle.
#[cfg(not(target_os = "macos"))]
fn schtasks(args: &[&str]) -> Result<std::process::Output> {
    let mut command = std::process::Command::new("schtasks");
    no_window(&mut command);
    Ok(command.args(args).output()?)
}

/// Delete the task the previous build registered — a SYSTEM principal running a
/// `cmd.exe` action — so what is left on the machine is exactly the one logon
/// task this build owns.
#[cfg(not(target_os = "macos"))]
fn delete_engine_task(task: &str) {
    let _ = schtasks(&["/End", "/TN", task]);
    match schtasks(&["/Delete", "/TN", task, "/F"]) {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text.trim();
            if !line.is_empty() {
                println!("task: {line}");
            }
        }
        Err(e) => println!("task: delete failed: {e}"),
    }
}

/// The Windows/Linux logon task: register it, or remove it.
#[cfg(not(target_os = "macos"))]
fn install(uninstall: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    let task = ENGINE_TASK;
    if uninstall {
        // The engine owns the machine while it runs. A stop that does not
        // finish aborts here, before the task/publish file or the managed hosts
        // section is touched.
        if let Some(engine) = published_engine() {
            stop_external_engine(&engine).map_err(anyhow::Error::msg)?;
        } else {
            // No engine to clear up after itself: drop a stranded managed
            // section before the task that would rebuild it is removed.
            let outcome = sv_net::hosts_sync::clear_now();
            if let Some(error) = &outcome.error {
                eprintln!("uninstall: hosts cleanup: {error}");
            }
        }
        remove_legacy_shortcut();
        delete_engine_task(task);
        if let Some(path) = publish_path() {
            let _ = std::fs::remove_file(path);
        }
        println!("uninstall: task {task} removed, engine.json removed");
        return Ok(());
    }
    // Installing over a live engine must not let the new process tear down the
    // old engine's routes while it is still serving traffic.
    if let Some(engine) = published_engine() {
        stop_external_engine(&engine).map_err(anyhow::Error::msg)?;
    }
    // The logon task carries the tray now: the Startup entry the previous build
    // wrote would only start a second one.
    remove_legacy_shortcut();
    let sid = current_user_sid()?;
    let Some(publish) = publish_path() else {
        return Ok(());
    };
    let Some(dir) = publish.parent().map(|d| d.to_path_buf()) else {
        return Ok(());
    };
    let _ = std::fs::create_dir_all(&dir);
    // The engine works from the machine-wide directory, so the logon task, an
    // elevated hand run and an unelevated panel all read the same data: give it
    // the data files and the policy, once, where all of them can read them.
    let user_dir = sv_sub::cache::dir();
    let exe_dir = exe.parent().map(|p| p.to_path_buf());
    // A profile has to come from somewhere the user already blessed. The local
    // Clash copy is a file, not a fetch, so no provider request is involved.
    let existing = dir.join("sub-cache.yaml");
    // An existing file is only good if it actually yields a usable node; a
    // stale throttle placeholder must be replaced, not kept forever.
    let existing_ok = std::fs::read_to_string(&existing)
        .ok()
        .and_then(|t| sv_sub::parse::parse_subscription(&t, "install").ok())
        .map(|s| s.nodes.iter().any(|n| n.server.trim() != "127.0.0.1"))
        .unwrap_or(false);
    if !existing_ok {
        // The old file may be owned by SYSTEM; install runs elevated, so drop it
        // instead of trying to overwrite in place.
        let _ = std::fs::remove_file(&existing);
        if let Ok(appdata) = std::env::var("APPDATA") {
            let profiles = std::path::PathBuf::from(appdata)
                .join("io.github.clash-verge-rev.clash-verge-rev")
                .join("profiles");
            if let Ok(entries) = std::fs::read_dir(&profiles) {
                let newest = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().map(|e| e == "yaml" || e == "yml").unwrap_or(false))
                    // Clash Verge keeps several small profiles (merge, rules,
                    // scripts); only one of them actually carries `proxies:`.
                    .filter(|p| {
                        std::fs::read_to_string(p)
                            .map(|t| t.starts_with("proxies:") || t.contains("\nproxies:"))
                            .unwrap_or(false)
                    })
                    .filter_map(|p| std::fs::metadata(&p).ok().and_then(|m| m.modified().ok()).map(|t| (t, p)))
                    .max_by_key(|(t, _)| *t)
                    .map(|(_, p)| p);
                match newest {
                    Some(src) => match std::fs::copy(&src, &existing) {
                        Ok(n) => println!("install: profile {} ({} bytes)", src.display(), n),
                        Err(e) => println!("install: profile copy failed: {e}"),
                    },
                    None => println!(
                        "install: no profile with `proxies:` found in {}",
                        profiles.display()
                    ),
                }
            }
        }
    }
    // Refresh the managed CN table on every install: older copies are
    // IPv4-only, and a "copy if missing" rule would keep them forever. Through
    // the temp-and-rename helper: a half-written table is a table with no
    // ranges in it, and the loader refuses that on the next run.
    let cn_dst = dir.join("cn-cidr.txt");
    if let Err(e) = sv_model::atomic_file::write(&cn_dst, sv_rules::cn::seed_text().as_bytes()) {
        println!("install: CN table refresh failed: {e}");
    }
    // `wintun.dll` is not here: the exe carries it and every start extracts it
    // to this same directory, so install never has to move a driver.
    for name in ["nodegroups.json", "subscription.url", "sub-attempt.ts"] {
        let dst = dir.join(name);
        if dst.exists() {
            continue;
        }
        for src in user_dir
            .iter()
            .map(|dir| dir.join(name))
            .chain(exe_dir.as_ref().map(|d| d.join(name)))
        {
            if src.exists() {
                let _ = std::fs::copy(&src, &dst);
                break;
            }
        }
    }
    // A fresh install gets the built-in split in the machine-wide file, not
    // whatever a stale per-user `policy.cfg` happens to hold: the engine reads
    // `%ProgramData%\SmartVPN\policy.cfg` when it exists.
    let shared_policy = dir.join("policy.cfg");
    match sv_rules::policy::seed_shared_policy() {
        Ok(Some(p)) => println!("install: policy seeded {}", p.display()),
        Ok(None) => {}
        Err(e) => println!("install: policy seed failed: {e}"),
    }
    if !shared_policy.exists() {
        let _ = std::fs::copy(sv_rules::policy::resolve_path(), &shared_policy);
    }
    let task_xml = dir.join("engine-task.xml");
    let xml = engine_task_xml(&exe, &sid);
    let mut utf16 = Vec::with_capacity(2 + xml.len() * 2);
    utf16.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&task_xml, utf16)?;
    let task_xml_arg = task_xml.to_string_lossy().into_owned();
    // The task the previous build registered goes first, then this one takes the
    // name: what is left on the machine is exactly the logon task.
    delete_engine_task(task);
    let out = schtasks(&["/Create", "/TN", task, "/XML", &task_xml_arg, "/F"])?;
    let _ = std::fs::remove_file(&task_xml);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        anyhow::bail!(
            "schtasks create failed: {}{}",
            stdout.trim(),
            stderr.trim()
        );
    }
    println!("install: {}", stdout.trim());
    // `/Run` starts the task in this very session, so the engine, the panel and
    // the tray come up now — no shortcut, no second process, no UAC prompt.
    let run = schtasks(&["/Run", "/TN", task])?;
    println!("start: {}", String::from_utf8_lossy(&run.stdout).trim());
    let ready = wait_for_published_engine(Duration::from_secs(45));
    println!(
        "engine: {}",
        if ready { "ready" } else { "not ready after 45s" }
    );
    Ok(())
}

/// One engine per machine. A second `serve` would capture nothing (the relay
/// mutex refuses) while still serving a panel whose counters never move —
/// exactly the "counts are frozen" confusion. Returns false when another
/// instance already owns the name.
///
/// macOS takes the machine with `flock` on `/var/run/com.smartvpn.engine.lock`
/// (see [`engine_lock`]): a second `serve` over a live takeover used to run its
/// startup `repair`, which deleted the first engine's capture routes while that
/// engine still reported `tun: true` — every IPv4 packet then left the physical
/// NIC in the clear. The kernel drops the lock when the owner ends, so a
/// `kill -9` leaves nothing stale behind.
#[cfg(target_os = "macos")]
fn claim_single_instance() -> bool {
    engine_lock::claim()
}

/// A platform with no engine lock at all. `true` is the same value the Windows
/// path returns when it cannot enforce the rule: the caller only prints a
/// message, so this must not report a clash that never happened.
#[cfg(not(any(windows, target_os = "macos")))]
fn claim_single_instance() -> bool {
    true
}

/// The refusal a second engine answers with. The pid comes from the lock file:
/// naming it is what lets the user stop the right process instead of hunting
/// for whichever `serve` won.
#[cfg(target_os = "macos")]
fn engine_already_running() -> ! {
    match engine_lock::owner_pid() {
        Some(pid) => eprintln!("macOS: an engine is already running (pid {pid})"),
        None => eprintln!("macOS: an engine is already running (pid unknown)"),
    }
    std::process::exit(2)
}

#[cfg(windows)]
fn claim_single_instance() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    // `Global\` so a second copy with a different token or in another session
    // sees the same mutex: with `Local\` the second one passed the check and its
    // `repair()` tore down the live engine's routes.
    for name in ["Global\\SmartVPN-Serve\0", "Local\\SmartVPN-Serve\0"] {
        let wide: Vec<u16> = name.encode_utf16().collect();
        unsafe {
            // CreateMutexW only reports ERROR_ALREADY_EXISTS when the last-error
            // slot starts clean; without this a stale 183 (e.g. from
            // create_dir_all) made a brand-new mutex look taken.
            SetLastError(0);
            let h = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
            if h.is_null() {
                continue; // ACCESS_DENIED on Global\ for unelevated runs
            }
            return GetLastError() != ERROR_ALREADY_EXISTS;
        }
    }
    true // cannot enforce; do not block the run
}

/// The engine's own relay run has no traffic ceiling. A 256 MiB cap was a test
/// harness limit that shipped: a working VPN stopped capturing after 256 MiB and
/// looked like an outage. Only the explicit `tun-relay`/`tun-smoke` commands take
/// a cap, from their own `--max-mb`.
#[cfg_attr(not(windows), allow(dead_code))]
const ENGINE_RELAY_CAP_MB: Option<u64> = None;

/// How long the engine's relay run is allowed to live. `0` = no deadline: the run
/// ends only on a real event — someone asks the engine to quit, the data plane
/// dies, the accept stream closes, or the profile/adapter setup fails outright.
/// It used to be 3600, and before that 120 — a deadline at this level is not a
/// watchdog, it is a timer that deletes every route and drops every live flow
/// while the supervision loop reinstalls them. `sv_net::relay::relay_run_budget`
/// states the contract; `the_engine_relay_run_arms_no_deadline` below keeps it
/// that way. macOS has no Windows relay to arm, so the constant only names the
/// contract there.
#[cfg_attr(not(windows), allow(dead_code))]
const ENGINE_RELAY_SECONDS: u64 = 0;

/// How long a relay run has to survive to count as a session rather than a failed
/// attempt. Routes were installed, the adapter answered, traffic flowed: that run
/// earned a prompt restart. Anything shorter is a run that died while coming up,
/// and restarting it immediately would add and delete the default routes several
/// times a second — a route flap is worse for the machine than staying down while
/// the backoff ladder waits.
const ENGINE_RELAY_MIN_HELD: Duration = Duration::from_secs(60);

/// Whether a relay run that ended with nobody asking it to stop was a session
/// (restart promptly, reset the backoff) or a failed attempt (pace it through the
/// backoff ladder). With no deadline the only ways here are a closed accept
/// stream or a data-plane teardown, so both have to be paced until one proves it
/// can hold the machine.
fn relay_run_was_held(ok: bool, held: Duration) -> bool {
    ok && held >= ENGINE_RELAY_MIN_HELD
}

/// The cooldown key for a scope: the endpoint or the route it names, never a
/// fingerprint or a route *identity* — both move every time the route does, and
/// a key that moves with them restarts the backoff ladder on every refresh.
#[cfg(any(windows, target_os = "macos"))]
fn reset_gate_key(scope: &sv_net::watchdog::ResetScope) -> String {
    use sv_net::watchdog::ResetScope;
    match scope {
        ResetScope::Node { node, .. } => format!("node:{node}"),
        ResetScope::Smart { profile, domain, .. } => format!("smart:{profile}:{domain}"),
        ResetScope::Target(addr) => format!("target:{addr}"),
    }
}

/// The close every pass ends with, once it is entitled to close: read the gate
/// without consuming it, then cancel only the flows the watchdog actually
/// blamed inside `scope`. The cooldown is spent only if something really
/// closed, so a pass that found nothing leaves the ladder exactly where it was.
/// `None` means the gate refused this pass.
#[cfg(any(windows, target_os = "macos"))]
fn close_after_gate(
    gate: &sv_net::watchdog::ResetGate,
    key: &str,
    scope: &sv_net::watchdog::ResetScope,
) -> Option<usize> {
    if !gate.ready(key, Instant::now()) {
        return None;
    }
    let n = sv_net::watchdog::cancel_unhealthy_scope(scope, sv_net::watchdog::RESET_CAP);
    if n > 0 {
        gate.commit(key, Instant::now());
    }
    Some(n)
}

/// What one §15 failure pass decided, so the verdict is testable apart from a
/// live model and a TUN, and the coordinator only has to turn it into a log line.
#[cfg(any(windows, target_os = "macos"))]
#[derive(Debug)]
enum SmartPass {
    /// The round's commit **verified**: `pooled` direct-origin flows left on the
    /// old route entered the pool at step (a), then `closed` of the flows the
    /// watchdog blamed closed through the ladder at step (b). A `0` here means the
    /// scope held nothing unhealthy to close, and no ladder step was spent.
    Committed { rev_new: u64, pooled: usize, closed: usize },
    /// Verified, but the scope is inside its cooldown: no step spent, and the
    /// flows step (a) pooled are still closed by the next reaper scan, not by the
    /// 300 s residency sweep (§15.4's P4 ordering).
    GateRefused { rev_new: u64, pooled: usize },
    /// Nothing usable: the round finished with `NoAlternative`/`Inconclusive`, or
    /// its `Tunnel` answer did not pass §17's order check. No commit, no close, no
    /// pin or hosts change, no gate step; the covered flows latch
    /// `NoAlternative` and live until the TCP/application timeout.
    /// `tunnel_unconfirmed` says which of the two it was.
    NoAlternative { tunnel_unconfirmed: bool },
    /// The budget expired with the round still running (§14.4). This is **not** a
    /// verdict: nothing is closed, nothing is latched terminal, no ladder step is
    /// spent. The flows that were waiting on the row's round go back to their
    /// pre-emit latch, because the pass that owned their next label is finished. A
    /// late publication then finds them free to join the next round rather than
    /// resting `ProbePending` until §19.3 sweeps them closed.
    Running,
    /// The failure channel refused to ask for a round at all: the row is in the
    /// tunnel, has no live row under this profile, or has no family to measure
    /// (§3.2 step 2). Quarantine still happened; what did not happen is a
    /// measurement, so nothing was waited for, nothing closed and nothing charged.
    /// A refusal is not a verdict: the flow that asked — and every other flow
    /// resting on this row's round, including one whose intent the copy loop's
    /// channel dropped — goes back to its non-terminal pre-emit latch and out of
    /// the join set. No publication is coming to re-arm it, and leaving it
    /// `ProbePending` with nobody left to label it is the 90 s residency sweep's,
    /// not this row's.
    Refused,
    /// The published answer is no longer the live selection (§15.4's last row):
    /// the covered flows latch `StaleGeneration` and the pass spends nothing.
    Stale,
}

/// §15's failure pass: **probe, then commit, then close**.
///
/// `reprobe` is §15.2's first step: quarantine the pin or peer the flow failed on
/// and ask the scheduler to choose again, on the failure channel — a route change is
/// not a passive trigger and must not wait out the backoff. It reports whether the
/// row accepted the request: a refusal is not a cooldown and not a verdict, it is the
/// absence of a round, and the pass ends there as [`SmartPass::Refused`] instead of
/// waiting out the budget for a measurement nobody asked for. `emitter` is the flow
/// that emitted the intent — the one told when the failure channel refuses.
/// `outcome` is the await
/// for that round's published verdict, bounded by the caller with
/// [`sv_net::probe::PROBE_PASS_BUDGET_MS`]: the pass waits for the **answer the
/// round owes the flows that joined it**, not for the model to start looking
/// different.
///
/// `verify` is §15.4's confirmation — the receipt's rev, the route the outcome
/// named and the live row agreeing on one commit — and it replaces the shipped "did
/// the route move" test, which a move to something else entirely also satisfied.
/// `tunnel_ok` is §17's order check, the only thing allowed to close a flow on a
/// `Tunnel` answer.
///
/// The ladder accounting is the shipped trio in [`close_after_gate`], unchanged:
/// `ready()` reads the cooldown without consuming it, `cancel_unhealthy_scope` takes
/// only the flows the watchdog blamed, and `commit` moves the ladder **only when
/// something really closed**. What §15 narrows is reachability: that trio sits at
/// step (b) below and nowhere else in the pass, so one `rev_new` spends at most one
/// rung (§15.4's charge invariant, D32). An all-fail round, a round still running,
/// an unverified answer and a `Tunnel` answer that failed the order check never
/// reach it, and step (a)'s `pool_superseded` is forbidden from touching the gate at
/// any entry count (§10.3 step 0). Pool **then** gate is deliberate (P4): a refusal
/// leaves the flows step (a) pooled to the 20 s grace scan rather than the 300 s
/// sweep, and still charges nothing.
#[cfg(any(windows, target_os = "macos"))]
async fn smart_reset_pass(
    gate: &sv_net::watchdog::ResetGate,
    scope: &sv_net::watchdog::ResetScope,
    emitter: u64,
    reprobe: impl FnOnce() -> bool,
    outcome: impl std::future::Future<Output = Option<sv_net::probe::RoundOutcome>>,
    verify: impl FnOnce(&sv_net::probe::RoundOutcome) -> Option<u64>,
    tunnel_ok: impl FnOnce(&sv_net::probe::RoundOutcome) -> bool,
) -> SmartPass {
    use sv_net::probe::Outcome;
    use sv_net::watchdog::{FlowLatch, SupersedeReason};
    let sv_net::watchdog::ResetScope::Smart { ref domain, ref profile, .. } = *scope else {
        unreachable!("only a smart scope reaches the smart pass");
    };
    // Both ways this pass can end without an answer strand the same flows, so both
    // go through one step: the flows waiting on the row's round go back to their
    // pre-emit latch. The publication wake deliberately leaves a **covered** flow
    // where it is because the pass's arm owns its next label (§14.5), and a pass
    // that gave up has no arm left to run — leaving them `ProbePending` would mean
    // a verdict published a second later labels nothing, and the flow rests until
    // §19.3 sweeps it closed. A budget expiry still writes nothing terminal, closes
    // nothing and charges nothing (§14.4).
    let give_up_waiting = || sv_net::watchdog::rearm_waiting_flows(profile, domain, Instant::now());
    if !reprobe() {
        // §3.2 step 2: the failure channel refused, so there is no round to wait
        // for. Ending here is the whole point of returning the bool: awaiting
        // `outcome` would hold the serial coordinator for the full budget and then
        // re-arm flows for an answer that was never asked for. Ending here is also
        // why the release is deeper than [`give_up_waiting`]: with no round asked
        // there is no publication left to re-arm a flow whose intent the copy loop's
        // channel dropped, so leaving it `ProbePending` hands a flow no pass ever
        // ran to the 90 s residency sweep. A refusal is not a verdict: the emitter
        // goes back to its non-terminal latch with the rest, never `GateRefused`.
        sv_net::watchdog::release_refused_joiners(profile, domain, Instant::now());
        sv_net::watchdog::note_flow_outcome(emitter, FlowLatch::Normal, Instant::now());
        return SmartPass::Refused;
    }
    let Some(slot) = outcome.await else {
        // §14.4: no verdict, and the absence of one is not a verdict either.
        let rearmed = give_up_waiting();
        tracing::debug!(
            "smart reset: {}'s round had no answer inside {} ms; {} flow(s) back on their pre-emit latch",
            domain,
            sv_net::probe::PROBE_PASS_BUDGET_MS,
            rearmed,
        );
        return SmartPass::Running;
    };
    let now = Instant::now();
    let (route, tunnel) = match slot.outcome {
        Some(Outcome::Alternative { route }) => (route, false),
        Some(Outcome::Tunnel { route, .. }) => (route, true),
        // The round finished and found nothing usable: no commit, no close, no pin
        // or hosts change, and the covered flows latch `NoAlternative` — which is
        // what stops this same flow probing again.
        Some(_) => {
            sv_net::watchdog::note_round_outcome(&slot, FlowLatch::NoAlternative, now);
            return SmartPass::NoAlternative { tunnel_unconfirmed: false };
        }
        // A slot with no outcome answers nobody, exactly like no slot at all.
        None => {
            give_up_waiting();
            return SmartPass::Running;
        }
    };
    let Some(rev_new) = verify(&slot) else {
        sv_net::watchdog::note_round_outcome(&slot, FlowLatch::StaleGeneration, now);
        return SmartPass::Stale;
    };
    if tunnel && !tunnel_ok(&slot) {
        sv_net::watchdog::note_round_outcome(&slot, FlowLatch::NoAlternative, now);
        return SmartPass::NoAlternative { tunnel_unconfirmed: true };
    }
    // (a) pool first. A `Tunnel` answer pools nothing: the pool admits an entry only
    // where a §7 receipt superseded a **direct** selection (§10.2's origin filter,
    // §17), and a stage-three commit withdraws the pin instead of moving it, so
    // there is no `rev_new` for an entry's `rev` to be compared against.
    let pooled = if tunnel {
        0
    } else {
        sv_net::watchdog::pool_superseded(
            profile,
            domain,
            rev_new,
            route,
            SupersedeReason::Failure,
            now,
        )
    };
    // (b) then the ladder — the only charge this `rev_new` will ever make. Profile +
    // domain is the key: a route identity moves with every pin refresh, and a key
    // that moves restarts the backoff ladder on a refresh that changed nothing.
    match close_after_gate(gate, &reset_gate_key(scope), scope) {
        None => {
            sv_net::watchdog::note_round_outcome(&slot, FlowLatch::GateRefused, now);
            SmartPass::GateRefused { rev_new, pooled }
        }
        Some(closed) => {
            // The flows this pass actually closed — plus the ones `RESET_CAP` left
            // open, which §19.3 sweeps — take `Committed`. A verified commit that
            // found nothing unhealthy leaves its joiners on the mark step (a) wrote.
            let latch = if closed > 0 { FlowLatch::Committed } else { FlowLatch::Normal };
            sv_net::watchdog::note_round_outcome(&slot, latch, now);
            SmartPass::Committed { rev_new, pooled, closed }
        }
    }
}

/// The pass wired to the live process: the await for the round this intent joined,
/// §15.4's verification against the installed model, and §17's order check against
/// the live node list. The budget is the coordinator's, and it is the only owner of
/// that timeout (§3.1).
#[cfg(any(windows, target_os = "macos"))]
async fn run_smart_pass(
    gate: &sv_net::watchdog::ResetGate,
    scope: &sv_net::watchdog::ResetScope,
    identity: &sv_net::watchdog::ProbeIdentity,
    reprobe: impl FnOnce() -> bool,
) -> SmartPass {
    use sv_net::probe::Outcome;
    let sv_net::watchdog::ResetScope::Smart { ref domain, ref profile, .. } = *scope else {
        unreachable!("only a smart scope reaches the smart pass");
    };
    let budget = Duration::from_millis(sv_net::probe::PROBE_PASS_BUDGET_MS);
    // §15.2: the answer has to be this intent's — published at the intent's rev or
    // later, and **after** the intent existed, so an entry an earlier round left
    // behind inside its 90 s TTL is never read as this flow's verdict.
    let outcome = sv_net::probe::await_round_outcome(
        profile,
        domain,
        identity.selection_rev,
        identity.intent_at,
        budget,
    );
    smart_reset_pass(
        gate,
        scope,
        identity.id,
        reprobe,
        outcome,
        |slot| sv_net::probe::round_commit(profile, domain, slot),
        |slot| match (&slot.outcome, identity.node.as_deref()) {
            // §15.4: a `Tunnel` answer closes a flow only through §17's order
            // check, and only for a flow that is actually sitting on a node.
            (Some(Outcome::Tunnel { group, node, .. }), Some(blamed)) => {
                sv_net::probe::node_order_fixed(*group, node, blamed)
            }
            _ => false,
        },
    )
    .await
}

/// What one §17 node pass decided.
#[cfg(any(windows, target_os = "macos"))]
#[derive(Debug)]
enum NodePass {
    /// A candidate answered the stalled flow's **own request**, the blamed node is
    /// parked out of the order and the candidate is the head of it: `closed` of the
    /// flows the scope names closed, on the `node:{node}` ladder.
    Closed { candidate: String, closed: usize },
    /// Entitled to close, inside the cooldown.
    Cooldown { candidate: String },
    /// No candidate validated, or the order check failed: nothing closed, and the
    /// flows resting on the scope latch `NoAlternative`.
    Unconfirmed { candidates: usize },
}

/// §17: the node pass, owned by the coordinator because the coordinator is the only
/// place that holds the flow's identity. It validates **its own path**: it measures
/// the candidates behind the blamed node with the stalled request, and it never
/// consults the domain's round outcome — the round measures the head of the order,
/// and the whole point of this pass is that the head is the node that stalled.
///
/// The coordinator is a serial consumer, so the pass is bounded rather than
/// opportunistic: at most [`sv_net::probe::MAX_NODE_CANDIDATES`] candidates, each
/// inside [`sv_net::probe::TUNNEL_PROBE_CAP_MS`], and a candidate is only started if
/// the whole-pass budget [`sv_net::probe::NODE_PROBE_TOTAL_BUDGET_MS`] still has
/// room for a full one — the second candidate of a failing pass therefore costs
/// nothing instead of pushing the pass past its ceiling.
///
/// `park` penalises the blamed endpoint (`health::park`) and `order_ok` is the
/// stale-order re-read; both are arguments so the pass can be decided without a live
/// node or a TUN. The scheduled round never grows a forced-node parameter: this is
/// the only place that names a candidate, and it does not touch the round's outcome
/// or the selection rev.
///
/// It pools nothing, bumps no `selection_rev` and returns no §7 receipt. The flows
/// it closes are the unhealthy ones inside its own `node:{node}` scope, and it
/// remains the only closer of a stale **tunnel** flow (§10.2, owner rule 6).
#[cfg(any(windows, target_os = "macos"))]
async fn node_reset_pass<F>(
    gate: &sv_net::watchdog::ResetGate,
    scope: &sv_net::watchdog::ResetScope,
    blamed: &str,
    candidates: Vec<String>,
    total: Duration,
    mut probe: impl FnMut(String) -> F,
    order_ok: impl Fn(&str) -> bool,
    park: impl Fn(&str),
) -> NodePass
where
    F: std::future::Future<Output = sv_net::probe::TunnelVerdict>,
{
    use sv_net::watchdog::FlowLatch;
    let started = Instant::now();
    let mut tried = 0usize;
    let mut validated: Option<String> = None;
    for candidate in candidates.into_iter().take(sv_net::probe::MAX_NODE_CANDIDATES) {
        // A candidate only starts if there is room to finish one: the ceiling is on
        // the whole pass, not on the average candidate.
        if total.saturating_sub(started.elapsed())
            < Duration::from_millis(sv_net::probe::TUNNEL_PROBE_CAP_MS)
        {
            tracing::info!(
                "watchdog: node {blamed}: no measurement budget left for {candidate}; pass stops"
            );
            break;
        }
        tried += 1;
        let verdict = probe(candidate.clone()).await;
        if verdict.validated() {
            validated = Some(candidate);
            break;
        }
    }
    let Some(candidate) = validated else {
        let latched = sv_net::watchdog::note_scope_outcome(scope, FlowLatch::NoAlternative, Instant::now());
        tracing::info!(
            "watchdog: node {blamed} stalled and {tried} candidate(s) proved nothing; no reset ({latched} flow(s) latched)"
        );
        return NodePass::Unconfirmed { candidates: tried };
    };
    // The witness is believed only when the fix is observable: park the blamed
    // endpoint, then require it **gone** from the order and the witness at its head.
    // "Validated somewhere ahead" is not enough — the next flow dials the head.
    park(blamed);
    if !order_ok(&candidate) {
        let latched = sv_net::watchdog::note_scope_outcome(scope, FlowLatch::NoAlternative, Instant::now());
        tracing::info!(
            "watchdog: node {candidate} answered, but the order did not move to it; no reset ({latched} flow(s) latched)"
        );
        return NodePass::Unconfirmed { candidates: tried };
    }
    match close_after_gate(gate, &reset_gate_key(scope), scope) {
        None => {
            sv_net::watchdog::note_scope_outcome(scope, FlowLatch::GateRefused, Instant::now());
            NodePass::Cooldown { candidate }
        }
        Some(closed) => {
            let latch = if closed > 0 { FlowLatch::Committed } else { FlowLatch::Normal };
            sv_net::watchdog::note_scope_outcome(scope, latch, Instant::now());
            NodePass::Closed { candidate, closed }
        }
    }
}

/// The node pass wired to the live process: the candidates are the group's own dial
/// order behind the blamed node, and each measurement is the stalled identity's
/// request through that node (§16's probe, forced).
#[cfg(any(windows, target_os = "macos"))]
async fn run_node_pass(
    gate: &sv_net::watchdog::ResetGate,
    scope: &sv_net::watchdog::ResetScope,
    identity: &sv_net::watchdog::ProbeIdentity,
) -> NodePass {
    let sv_net::watchdog::ResetScope::Node { ref node, .. } = *scope else {
        unreachable!("only a node intent reaches the node pass");
    };
    let Some(group) = identity.group else {
        // §17's candidates come from the flow's own group, so a flow registered with
        // no group has no order to look behind and nothing to measure. That is a
        // verdict, not a skipped pass: the flow that asked has to be told, or it
        // would sit `ProbePending` for the full 90 s and then be swept as though a
        // round had simply been slow.
        //
        // It is a verdict for **that flow alone**. A node scope with no domain of
        // its own wildcard-matches every flow on the endpoint, and a neighbour that
        // does carry a group has its own pass and its own candidates to measure;
        // labelling the scope here would answer their intent with this flow's dead
        // end and take their measurement away. `identity.id` is the flow that
        // emitted this intent (§13), so the latch goes to it and nobody else.
        let latched = sv_net::watchdog::note_flow_outcome(
            identity.id,
            sv_net::watchdog::FlowLatch::NoAlternative,
            Instant::now(),
        );
        tracing::info!(
            "watchdog: node {node} stalled, but the flow carries no group; no node pass ({})",
            if latched { "flow latched no-alternative" } else { "its flow is already gone" }
        );
        return NodePass::Unconfirmed { candidates: 0 };
    };
    let candidates = sv_net::probe::node_candidates(group, node);
    node_reset_pass(
        gate,
        scope,
        node,
        candidates,
        Duration::from_millis(sv_net::probe::NODE_PROBE_TOTAL_BUDGET_MS),
        |candidate| sv_net::probe::node_probe(identity.clone(), candidate),
        |candidate| sv_net::probe::node_order_fixed(group, candidate, node),
        |blamed| sv_net::health::park(blamed),
    )
    .await
}

/// §18: a target-only stall is reported and latched, never probed and never closed.
/// With no target canary nothing can tell a dead destination from an application
/// that stopped talking, and a flow with no row has no configured request to
/// re-measure. The latch is what keeps it from spamming the channel.
#[cfg(any(windows, target_os = "macos"))]
fn target_stall(scope: &sv_net::watchdog::ResetScope, identity: &sv_net::watchdog::ProbeIdentity) {
    let latched = sv_net::watchdog::note_flow_outcome(
        identity.id,
        sv_net::watchdog::FlowLatch::NoAlternative,
        Instant::now(),
    );
    tracing::info!(
        "watchdog: target-only stall {scope:?}; no reset (no target canary){}",
        if latched { ", flow latched no-alternative" } else { "" }
    );
}

/// §13 (R1): does this intent still describe the request the user configured?
/// The five user-owned fields — method, request, the resolved target, port, tls —
/// are compared against the live row. Any difference is an edit made while the
/// flow was open: the pass is abandoned, the emitting flow is latched
/// `Abandoned`, and nothing else happens — no gate token, no probe, no pin
/// quarantine, no hosts change, no close. An engine transition moves
/// `selection_rev` alone and belongs to §6/§15, never to this check, and a name
/// with no live row in this profile has no configured request to compare
/// against, so it is not a move either.
#[cfg(any(windows, target_os = "macos"))]
fn abandon_if_identity_moved(identity: &sv_net::watchdog::ProbeIdentity) -> bool {
    let live = match sv_net::watchdog::ProbeIdentity::live(&identity.domain) {
        Some(live) if live.profile == identity.profile => live,
        _ => return false,
    };
    if identity.same_user_request(&live) {
        return false;
    }
    sv_net::watchdog::abandon_flow(identity.id, std::time::Instant::now());
    tracing::info!(
        "watchdog: identity-moved on {}: the request this flow was dialled under is no longer the configured one; pass abandoned, no gate step",
        identity.domain
    );
    true
}

/// Installs the flow registry's intent channel and starts the coordinator that
/// turns an accusation into a verdict. Must run before `run_relay`: a flow that
/// starts first has no channel and can only report itself unhealthy.
///
/// The channel is installed once, into [`sv_net::watchdog::intents`], and nothing
/// replaces it: this task is the only reader it will ever have, so what it must never
/// be is the thing that dies. See [`reset_coordinator`].
#[cfg(any(windows, target_os = "macos"))]
fn spawn_reset_coordinator() {
    let (tx, rx) = tokio::sync::mpsc::channel::<sv_net::watchdog::ResetIntent>(64);
    sv_net::watchdog::set_intent_sender(tx);
    tokio::spawn(reset_coordinator(rx));
}

/// The coordinator loop: take one intent, run its pass on a task of its own, then
/// wait for that task's handle.
///
/// Still strictly serial — the next intent is not taken until this pass is over, so
/// the ladder, the probes and the closes keep the order §15/§17 describe — but the
/// pass no longer runs *inside* the consumer. Running it inline made every pass share
/// the loop's fate: one unwind and the only reader of the installed sender was gone,
/// each later intent sat unread in a channel nobody drained, and recovery ended
/// without a word, leaving stalled flows to §19.3's residency sweep alone. On this
/// boundary a panic comes back as a [`tokio::task::JoinError`]: it is counted, logged,
/// and the loop goes on listening for the next intent — the same shape as
/// [`sv_net::watchdog::reaper_loop`]'s per-scan catch. A dead pass leaves its own
/// flows `ProbePending`, which is the documented resting state for an unanswered
/// intent, not a leak.
#[cfg(any(windows, target_os = "macos"))]
async fn reset_coordinator(mut rx: tokio::sync::mpsc::Receiver<sv_net::watchdog::ResetIntent>) {
    let gate = std::sync::Arc::new(sv_net::watchdog::ResetGate::default());
    let mut lost = 0u64;
    while let Some(intent) = rx.recv().await {
        // Named before the pass starts: the pass is what may fail, and a log line
        // about it has to come from the side that survived.
        let label = intent_label(&intent);
        let gate = std::sync::Arc::clone(&gate);
        if let Err(err) = tokio::spawn(async move { run_reset_pass(&gate, intent).await }).await {
            lost += 1;
            tracing::error!(
                "watchdog: the {label} panicked ({err}); the coordinator keeps listening ({lost} pass(es) lost so far)"
            );
        }
    }
}

/// One intent, from the §13 identity check to the logged verdict.
///
/// Every intent that may close a flow runs one shape: the §13 identity check, then
/// **probe first**, then verify that probe's own answer, and only then `ready` →
/// cancel → `commit`, inside [`close_after_gate`]. The verification is never "the
/// situation started looking different": a smart scope requires the round's published
/// commit to still be the live selection ([`smart_reset_pass`], §15.4); a node scope
/// requires a candidate that answered *this* flow's request and ended up at the head
/// of the re-read order ([`node_reset_pass`], §17). A pass that finds nothing closes
/// nothing, spends no cooldown, leaves the pin and hosts record untouched, and labels
/// the flows it waited on — which is what stops the same flow probing again (§14.5).
///
/// One `rev_new` charges the ladder at most once (§15.4's charge invariant, D32):
/// `pool_superseded` is not a gate step at any entry count, and no arm reaches the
/// trio anywhere but at the single site inside the pass that owns it.
///
/// Every pass starts with the §13 identity check ([`abandon_if_identity_moved`]),
/// before any measurement: a §17 probe dials with the flow's own request, so an
/// intent for a request the user has since edited abandons the pass, latches its flow
/// `Abandoned` and spends nothing.
#[cfg(any(windows, target_os = "macos"))]
async fn run_reset_pass(gate: &sv_net::watchdog::ResetGate, intent: sv_net::watchdog::ResetIntent) {
    match intent {
        sv_net::watchdog::ResetIntent::Node(scope, _, identity) => {
            if abandon_if_identity_moved(&identity) {
                return;
            }
            // The node name, not its fingerprint: the fingerprint moves when
            // the node's address does, and the cooldown exists to bound how
            // often one node may be reset.
            log_node_pass(&scope, run_node_pass(gate, &scope, &identity).await);
        }
        sv_net::watchdog::ResetIntent::Smart(scope, identity) => {
            if abandon_if_identity_moved(&identity) {
                return;
            }
            let pass = run_smart_pass(gate, &scope, &identity, || {
                reprobe_scope(&scope, None)
            })
            .await;
            log_smart_pass(&scope, pass);
        }
        sv_net::watchdog::ResetIntent::NoResponse(scope, identity) => {
            if abandon_if_identity_moved(&identity) {
                return;
            }
            run_no_response_pass(gate, &scope, None, &identity).await;
        }
        sv_net::watchdog::ResetIntent::NoResponsePeer(scope, peer, identity) => {
            if abandon_if_identity_moved(&identity) {
                return;
            }
            run_no_response_pass(gate, &scope, peer, &identity).await;
        }
        // §3.2: the retrans verdict's own pass. The copy loop already ran the
        // pre-probe address check on the detection tick, and the pass re-asks it
        // before it asks for anything — an intent can wait behind a busy
        // coordinator while its row publishes a new pin or moves into the tunnel —
        // so what is left is the measurement: probe, verify, and close nothing on a
        // route verdict. The post-switch window owns that close (Task 4's commit
        // point).
        sv_net::watchdog::ResetIntent::SmartRetrans(scope, peer, identity) => {
            if abandon_if_identity_moved(&identity) {
                return;
            }
            log_retrans_pass(&scope, run_retrans_pass(&scope, &identity, peer).await);
        }
        sv_net::watchdog::ResetIntent::Target(scope, identity) => {
            target_stall(&scope, &identity);
        }
    }
}

/// The arm and the scope of one intent, in the few words a panic log needs. The pass
/// itself is the thing that died, so this has to be said without running it.
#[cfg(any(windows, target_os = "macos"))]
fn intent_label(intent: &sv_net::watchdog::ResetIntent) -> String {
    let (arm, scope) = match intent {
        sv_net::watchdog::ResetIntent::Node(scope, _, _) => ("node", scope),
        sv_net::watchdog::ResetIntent::Smart(scope, _) => ("smart", scope),
        sv_net::watchdog::ResetIntent::NoResponse(scope, _) => ("no-response", scope),
        sv_net::watchdog::ResetIntent::NoResponsePeer(scope, _, _) => ("no-response", scope),
        sv_net::watchdog::ResetIntent::SmartRetrans(scope, _, _) => ("retrans", scope),
        sv_net::watchdog::ResetIntent::Target(scope, _) => ("target", scope),
    };
    match scope_domain(scope) {
        Some(domain) => format!("{arm} pass for {domain}"),
        None => format!("{arm} pass for {scope:?}"),
    }
}

/// On a build with no forwarding flow registry there is no channel to install.
#[cfg(not(any(windows, target_os = "macos")))]
fn spawn_reset_coordinator() {}

/// §15.2's probe-side half, for whatever the scope can name: quarantine the address
/// this flow failed on — the pin its row published, or the peer it actually dialled,
/// which is the address an app reconnect would otherwise reuse — and ask the scheduler
/// to choose again on the **failure** channel, which probes immediately with no time
/// gate or throttle. A scope with no name of its own (a bare target, or a node) has
/// neither a pin to quarantine nor a route to move; §17 penalises a node endpoint
/// through `health::park`, on its own measurement.
///
/// Returns whether the scheduler was asked. `false` says the row refused a new
/// measurement — it is in the tunnel, has no live row, or has nothing to measure —
/// and a pass that has no round to wait for must not wait: the caller ends the pass
/// instead of burning the whole probe budget on nothing. A scope with nothing to ask
/// about is not a refusal: it says so with `true`.
#[cfg(any(windows, target_os = "macos"))]
fn reprobe_scope(scope: &sv_net::watchdog::ResetScope, peer: Option<std::net::SocketAddr>) -> bool {
    let sv_net::watchdog::ResetScope::Smart { ref domain, ref profile, route } = *scope else {
        return true;
    };
    match peer {
        Some(peer) => sv_net::probe::mark_address_bad(profile, domain, peer.ip()),
        None => {
            sv_net::probe::mark_pin_bad_for_route(profile, domain, route.pin_fp);
        }
    }
    sv_net::probe::request_failure(profile, domain)
}

/// The name a scope can name, for a log line. A bare target has none: it was never a
/// configured row, which is the whole reason §18 defers it.
#[cfg(any(windows, target_os = "macos"))]
fn scope_domain(scope: &sv_net::watchdog::ResetScope) -> Option<&str> {
    match scope {
        sv_net::watchdog::ResetScope::Smart { domain, .. } => Some(domain),
        sv_net::watchdog::ResetScope::Node { domain: Some(domain), .. } => Some(domain),
        sv_net::watchdog::ResetScope::Node { .. } | sv_net::watchdog::ResetScope::Target(_) => None,
    }
}

/// §15.4's target-only row, reached by a `NoResponse` intent. The flow reported the
/// whole case itself — it sent a request and no upstream byte came back for a full
/// [`NO_PROGRESS`](sv_net::watchdog::NO_PROGRESS) window — and it has no row of its
/// own: no name to key a round by, and no `selection_rev` for a commit to be compared
/// against. So the round is a cost here, not a precondition, and there is nothing to
/// verify: the scope, `RESET_CAP` and the cooldown ladder are what bound the pass, and
/// the flows it closes are still only the ones the watchdog blamed. This is **not**
/// §18's target arm: that one is for a stall with no response evidence at all.
///
/// The refusal is the **emitting** flow's verdict, not the scope's. A `Target` scope
/// is an ip:port, and [`sv_net::watchdog::FlowMeta::matches`] takes every flow dialled
/// to that address — among them a smart-managed flow that happens to share the
/// endpoint and is waiting on its own round. Labelling the scope here would answer
/// that flow with a cooldown refusal belonging to somebody else's request and latch
/// it terminal, and §14.6 gives it no way back. `emitter` is the registry id of the
/// flow that emitted this intent (§13), the only flow this pass was told about. The
/// **close** stays scope-wide: a reset that does run is a reaction to the breach on
/// this endpoint, and every unhealthy flow sitting on it is inside the blast radius
/// ([`sv_net::watchdog::cancel_unhealthy_scope`]).
#[cfg(any(windows, target_os = "macos"))]
fn no_response_pass(
    gate: &sv_net::watchdog::ResetGate,
    scope: &sv_net::watchdog::ResetScope,
    emitter: u64,
    reprobe: impl FnOnce(),
) -> Option<usize> {
    reprobe();
    match close_after_gate(gate, &reset_gate_key(scope), scope) {
        // The cooldown refused the close, and the flow is still stalled: label it
        // `GateRefused` like the smart and node arms do, so it stops re-emitting for
        // a stall this scope has already been told not to reset.
        None => {
            sv_net::watchdog::note_flow_outcome(emitter, sv_net::watchdog::FlowLatch::GateRefused, Instant::now());
            None
        }
        Some(n) => Some(n),
    }
}

/// The `NoResponse` / `NoResponsePeer` family, dispatched by what the scope can name
/// (§15.4's three rows): a **node** scope is §17's leg of the same stall, a **smart**
/// route goes through §15.4's verified arm like any other `Smart` intent, and a bare
/// **target** has nothing to round-trip and goes straight to the ladder.
#[cfg(any(windows, target_os = "macos"))]
async fn run_no_response_pass(
    gate: &sv_net::watchdog::ResetGate,
    scope: &sv_net::watchdog::ResetScope,
    peer: Option<std::net::SocketAddr>,
    identity: &sv_net::watchdog::ProbeIdentity,
) {
    match scope {
        sv_net::watchdog::ResetScope::Node { .. } => {
            log_node_pass(scope, run_node_pass(gate, scope, identity).await)
        }
        sv_net::watchdog::ResetScope::Smart { .. } => {
            let pass = run_smart_pass(gate, scope, identity, || reprobe_scope(scope, peer)).await;
            log_smart_pass(scope, pass)
        }
        sv_net::watchdog::ResetScope::Target { .. } => {
            // A bare target has no row to ask the failure channel about, so there
            // is nothing this closure can refuse: `reprobe_scope` returns `true`
            // for it. The ladder below is the whole pass.
            match no_response_pass(gate, scope, identity.id, || {
                reprobe_scope(scope, peer);
            }) {
                None => tracing::info!(
                    "watchdog: no response on {scope:?}, but its reset is still inside the cooldown"
                ),
                Some(n) => tracing::info!("watchdog: no response on {scope:?}: closed {n} stalled flow(s)"),
            }
        }
    }
}

/// What one §3.2 retrans pass decided. It names no close and no pool entry because
/// the pass owns neither: a verified commit leaves every flow open and the
/// post-switch window decides.
#[cfg(any(windows, target_os = "macos"))]
#[derive(Debug)]
enum RetransPass {
    /// §3.2 step 4's invariant: a post-switch window is open on this flow — it may
    /// have been armed by another flow's commit while this intent waited in the
    /// channel. The pass steps aside without quarantining, relabelling or closing:
    /// the window's 20 s re-read owns this flow's verdict.
    PostSwitchWindow,
    /// §3.2 step 3 re-asked at the pass: the live row no longer publishes the
    /// address this flow dialled — a new pin, the tunnel, or no row under this
    /// profile. The flow is closed on the spot, the flows still resting on this
    /// row's round are released with it, and no measurement is asked for:
    /// re-measuring a row this flow is not running on says nothing it could act on.
    OffSelectedRoute,
    /// The failure channel refused the request (§3.2 step 2: row in the tunnel,
    /// no live row, or nothing to measure). No round was asked for, so none was
    /// waited for; the emitting flow and the row's other joiners go back to their
    /// non-terminal latch, never a terminal verdict.
    Refused,
    /// The round committed and that commit is still the live selection: `rev_new`.
    /// The covered flows are back on `Normal`, still open, and the commit point's
    /// post-switch arm owns their 20 s verdict.
    Verified { rev_new: u64 },
    /// The published answer is no longer the live selection (§15.4's last row): the
    /// covered flows latch `StaleGeneration`, and nothing closes or charges.
    Stale,
    /// The round finished with nothing usable (`NoAlternative`/`Inconclusive`): the
    /// covered flows latch `NoAlternative` and keep the route they have, open.
    NoAlternative,
    /// No answer inside the budget — or a slot that published nothing. Not a
    /// verdict: the flows that waited go back to their pre-emit latch.
    Running { rearmed: usize },
}

/// §3.2 steps 2-6: the retrans verdict's own pass, and the only pass in this design
/// that never closes a flow **on a route verdict**.
///
/// The flow that grew its retransmit counter on the address its row still publishes
/// is asking one thing: measure the route again. So this pass quarantines what the
/// flow failed on, asks on the **failure** channel, and waits for that round's
/// answer — then it does nothing to the flow. There is no `close_after_gate`, no
/// superseded pool entry and no ladder step anywhere on this path: closing a flow
/// whose route may have moved is the post-switch window's job (§3.2 step 5), and
/// only the commit point arms it (the arm is not this pass's to write). A verified
/// commit therefore only labels its covered flows `Normal` — unlocked from the round
/// and still open — and an unverified or empty answer labels them what the round
/// really said.
///
/// The one flow this pass does end is one the live row no longer publishes
/// ([`sv_net::watchdog::cancel_if_off_selected_route`]), re-asked here because the
/// intent may have waited behind a busy coordinator and the row may have moved since
/// the copy loop checked it. That is not a route verdict: the flow is already sitting
/// on a retired selection, and re-measuring the row answers nothing. A flow under an
/// open post-switch window is exempt even from that: the window may have been armed
/// by another flow's commit while this intent waited, and while it runs the 20 s
/// re-read is the only thing allowed to close the flow, so the pass ends without
/// quarantining, relabelling or closing anything.
///
/// A refusal on the failure channel is not a verdict either: nothing was asked, so
/// there is no round to wait for, and the pass ends on the spot rather than holding
/// the serial coordinator for [`sv_net::probe::PROBE_PASS_BUDGET_MS`] over a
/// measurement that will never come. The quarantine it paid for stands. Every flow
/// resting on this row's round — the one that asked included — is released
/// ([`sv_net::watchdog::release_refused_joiners`]) back to its non-terminal latch:
/// a round that was never asked for will never publish the wake that re-arms it,
/// and leaving it `ProbePending` hands it to the 90 s residency sweep.
#[cfg(any(windows, target_os = "macos"))]
async fn run_retrans_pass(
    scope: &sv_net::watchdog::ResetScope,
    identity: &sv_net::watchdog::ProbeIdentity,
    peer: Option<std::net::SocketAddr>,
) -> RetransPass {
    use sv_net::probe::Outcome;
    use sv_net::watchdog::FlowLatch;
    let sv_net::watchdog::ResetScope::Smart { ref domain, ref profile, route } = *scope else {
        unreachable!("only a smart scope reaches the retrans pass");
    };
    // §3.2 step 4's invariant, asked first: while a post-switch window is open on
    // this flow, the 20 s re-read is the only thing allowed to close it, and the
    // window may have been armed by **another** flow's commit while this intent sat
    // in the channel. A flow under an open window is on the retired route by
    // definition, so neither the address check nor quarantine means anything here:
    // the window's verdict is what decides what that address was worth.
    if sv_net::watchdog::flow_is_post_switch_armed(identity.id) {
        return RetransPass::PostSwitchWindow;
    }
    // §3.2 step 3, re-asked here: the intent may have waited behind a busy
    // coordinator, and the row it was checked against may have published a new pin,
    // moved into the tunnel, or gone with the old profile in that time. Quarantine
    // and re-measurement would answer nothing this flow can act on. A flow the live
    // selection no longer owns is ended here, and the flows still resting on this
    // row's round with it: like a refused request, this pass asked for no round, so
    // no publication will come to re-arm them.
    if sv_net::watchdog::cancel_if_off_selected_route(identity.id) {
        sv_net::watchdog::release_refused_joiners(profile, domain, Instant::now());
        return RetransPass::OffSelectedRoute;
    }
    match peer {
        Some(peer) => sv_net::probe::mark_address_bad(profile, domain, peer.ip()),
        None => {
            sv_net::probe::mark_pin_bad_for_route(profile, domain, route.pin_fp);
        }
    }
    if !sv_net::probe::request_failure(profile, domain) {
        // §3.2 step 2: no round was asked for, so no publication will ever come to
        // re-arm the flows already resting on this row's round — including one whose
        // intent the copy loop's channel dropped. They go home now, out of the latch
        // and out of the join set, or the residency sweep closes them at 90 s for an
        // intent no pass ran. A refusal is not a verdict: the emitting flow goes
        // home with them on its non-terminal latch, never `GateRefused`.
        sv_net::watchdog::release_refused_joiners(profile, domain, Instant::now());
        sv_net::watchdog::note_flow_outcome(identity.id, FlowLatch::Normal, Instant::now());
        return RetransPass::Refused;
    }
    let Some(slot) = sv_net::probe::await_round_outcome(
        profile,
        domain,
        identity.selection_rev,
        identity.intent_at,
        Duration::from_millis(sv_net::probe::PROBE_PASS_BUDGET_MS),
    )
    .await
    else {
        return RetransPass::Running {
            rearmed: sv_net::watchdog::rearm_waiting_flows(profile, domain, Instant::now()),
        };
    };
    let now = Instant::now();
    match slot.outcome {
        Some(Outcome::Alternative { .. }) | Some(Outcome::Tunnel { .. }) => {
            match sv_net::probe::round_commit(profile, domain, &slot) {
                Some(rev_new) => {
                    sv_net::watchdog::note_round_outcome(&slot, FlowLatch::Normal, now);
                    RetransPass::Verified { rev_new }
                }
                None => {
                    sv_net::watchdog::note_round_outcome(&slot, FlowLatch::StaleGeneration, now);
                    RetransPass::Stale
                }
            }
        }
        Some(_) => {
            sv_net::watchdog::note_round_outcome(&slot, FlowLatch::NoAlternative, now);
            RetransPass::NoAlternative
        }
        // A slot with no published outcome answers nobody, exactly like an expired
        // budget: the waiting flows go home and nothing is labelled.
        None => RetransPass::Running {
            rearmed: sv_net::watchdog::rearm_waiting_flows(profile, domain, now),
        },
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn log_retrans_pass(scope: &sv_net::watchdog::ResetScope, pass: RetransPass) {
    let domain = scope_domain(scope).unwrap_or("?");
    match pass {
        RetransPass::PostSwitchWindow => tracing::info!(
            "watchdog: retrans {domain}: a post-switch window is open on this flow; the pass asks and closes nothing, the window's re-read decides"
        ),
        RetransPass::OffSelectedRoute => tracing::info!(
            "watchdog: retrans {domain}: its row no longer publishes the address this flow dialled; the flow is closed, its row's other waiting joiners released, no measurement asked"
        ),
        RetransPass::Refused => tracing::info!(
            "watchdog: retrans {domain}: the failure channel refused a new measurement (tunnel row, no row, or nothing to measure); no round asked and no wait"
        ),
        RetransPass::Verified { rev_new } => tracing::info!(
            "watchdog: retrans {domain}: rev {rev_new} verified; the flows stay open and the post-switch window decides"
        ),
        RetransPass::Stale => tracing::info!(
            "watchdog: retrans {domain}: the round's commit is no longer the live selection; nothing closed"
        ),
        RetransPass::NoAlternative => tracing::info!(
            "watchdog: retrans {domain}: its round proved nothing; the flow keeps the route it has"
        ),
        RetransPass::Running { rearmed } => tracing::info!(
            "watchdog: retrans {domain}: no answer inside {}ms; {rearmed} flow(s) back on their pre-emit latch",
            sv_net::probe::PROBE_PASS_BUDGET_MS,
        ),
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn log_smart_pass(scope: &sv_net::watchdog::ResetScope, pass: SmartPass) {
    let domain = scope_domain(scope).unwrap_or("?");
    match pass {
        SmartPass::Committed { rev_new, pooled, closed } => tracing::info!(
            "watchdog: smart {domain}: rev {rev_new} verified, {pooled} flow(s) pooled, closed {closed} stalled flow(s)"
        ),
        SmartPass::GateRefused { rev_new, pooled } => tracing::info!(
            "watchdog: smart {domain}: rev {rev_new} verified and {pooled} pooled, but the reset is still inside the cooldown"
        ),
        SmartPass::NoAlternative { tunnel_unconfirmed } => tracing::info!(
            "watchdog: smart {domain}: {} proved nothing; the stalled flows stay open to their own timeout",
            if tunnel_unconfirmed { "the tunnel answer's node order" } else { "the round" },
        ),
        SmartPass::Running => tracing::info!(
            "watchdog: smart {domain}: its round had no answer inside {}ms; its waiting flows are back on their pre-emit latch",
            sv_net::probe::PROBE_PASS_BUDGET_MS,
        ),
        SmartPass::Refused => tracing::info!(
            "watchdog: smart {domain}: the failure channel refused a new measurement; no round asked and no wait"
        ),
        SmartPass::Stale => tracing::info!(
            "watchdog: smart {domain}: the round's commit is no longer the live selection; nothing closed"
        ),
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn log_node_pass(scope: &sv_net::watchdog::ResetScope, pass: NodePass) {
    let sv_net::watchdog::ResetScope::Node { node, .. } = scope else {
        return;
    };
    match pass {
        NodePass::Closed { candidate, closed } => tracing::info!(
            "watchdog: node {node}: closed {closed} stalled flow(s); {candidate} answers this flow's request and heads the order"
        ),
        NodePass::Cooldown { candidate } => tracing::info!(
            "watchdog: node {node} confirmed by {candidate}, but its reset is still inside the cooldown"
        ),
        NodePass::Unconfirmed { candidates } => tracing::info!(
            "watchdog: node {node}: {candidates} candidate(s) measured, nothing confirmed; the stalled flows stay open to their own timeout"
        ),
    }
}

/// The engine's one superseded-flow reaper: a 1 s loop that closes the direct
/// flows a verified commit retired, once they have gone quiet for
/// `SUPERSEDED_GRACE_MS`. It is neither the probe cadence (per-domain, minutes)
/// nor the confirmation loop (which only exists while a round is in flight), and
/// it must not become either: the grace window is sampled by this timer alone
/// (§10.3). One task per engine, no per-domain or per-round loop anywhere.
#[cfg(any(windows, target_os = "macos"))]
fn spawn_flow_reaper() {
    sv_net::watchdog::spawn_reaper();
}

#[cfg(not(any(windows, target_os = "macos")))]
fn spawn_flow_reaper() {}

/// A resident relay must report its own footprint: a memory spiral left
/// unobserved is how a 39GB commit reaches the machine's limit. This is a log
/// signal, not a kill switch; the hard bounds live in the RX queue, flow gate
/// and learned-name maps.
#[cfg(windows)]
fn memory_snapshot() -> Option<(u64, u64, u64)> {
    use std::mem::size_of;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut c: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    c.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut c as *mut PROCESS_MEMORY_COUNTERS_EX as *mut _,
            c.cb,
        )
    };
    (ok != 0).then_some((c.PrivateUsage as u64, c.WorkingSetSize as u64, c.PagefileUsage as u64))
}

/// macOS has no per-process commit charge, so the Windows triple maps as
/// follows: `private` takes `ri_phys_footprint`, the footprint the kernel
/// holds for this process and the number Activity Monitor prints as "Memory"
/// — it is the one that grows when a leak grows, which is what the 512 MiB
/// warning line is watching. `working_set` takes `ri_resident_size`, the pages
/// resident in RAM right now. `pagefile` has no macOS counterpart (compressed
/// memory and swap are not attributed per process the way a pagefile is), so
/// it stays 0; the log line itself is shared with the Windows reporter and
/// must keep its format.
#[cfg(target_os = "macos")]
fn mac_memory_fields(footprint: u64, resident: u64) -> (u64, u64, u64) {
    (footprint, resident, 0)
}

#[cfg(target_os = "macos")]
fn memory_snapshot() -> Option<(u64, u64, u64)> {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            std::process::id() as i32,
            libc::RUSAGE_INFO_V4,
            &mut info as *mut _ as *mut libc::rusage_info_t,
        )
    };
    (rc == 0).then(|| mac_memory_fields(info.ri_phys_footprint, info.ri_resident_size))
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn memory_snapshot() -> Option<(u64, u64, u64)> {
    None
}

fn spawn_memory_log() {
    if !memory_log_enabled(configured_log_mode().as_deref()) {
        return;
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let Some((private, working, pagefile)) = memory_snapshot() else {
                continue;
            };
            tracing::info!(
                "memory: private={} KiB working_set={} KiB pagefile={} KiB resident_sockets={}",
                private / 1024,
                working / 1024,
                pagefile / 1024,
                sv_net::resident_sockets(),
            );
            if private > 512 * 1024 * 1024 {
                tracing::warn!(
                    "memory: private commit {} MiB exceeds the 512 MiB warning line; capture the process before it grows further",
                    private / (1024 * 1024),
                );
            }
        }
    });
}

/// The printable half of a panel URL: the address, never the fragment.
///
/// The fragment is the control token — the whole capability over this machine's
/// engine — and a print here is not private: with logging on, the stdout and
/// stderr of a run that has no terminal go to `run.log`, which on Windows sits
/// in `%PROGRAMDATA%` where every local account can read it. The full address,
/// token and all, is in SmartVPN's private `panel.url` file; a log line only has
/// to say where to look. macOS is not here because its panel is opened by the
/// menu-bar item, and its own prints already name the port only.
#[cfg(not(target_os = "macos"))]
fn panel_address(url: &str) -> &str {
    url.split('#').next().unwrap_or(url)
}

/// The banner that says the panel is up: the port, the idle setting, and the
/// private file that carries the real page address. It takes no token, so it
/// has no way to print one.
#[cfg(not(target_os = "macos"))]
fn control_banner(port: u16, idle: u64, panel_file: Option<&std::path::Path>) -> String {
    match panel_file {
        Some(path) => format!(
            "control: http://127.0.0.1:{port}/ (idle {idle}s; the panel's full address is in {})",
            path.display()
        ),
        None => format!("control: http://127.0.0.1:{port}/ (idle {idle}s)"),
    }
}

/// The tray's start line: the panel's address, not the credential the tray was
/// handed to drive the page with — stderr here is `run.log` when the run has no
/// console of its own.
#[cfg(windows)]
fn tray_start_line(panel_url: &str) -> String {
    format!("tray: starting with {}", panel_address(panel_url))
}

/// A failed `panel.url` write, as a log line that names the operation and the
/// OS error but not the target: the target embeds the account name, and a print
/// here can land in a `run.log` every local account can read.
fn panel_write_failure(scope: &str, error: &std::io::Error) -> String {
    format!("{scope} panel.url write: {error}")
}

/// The engine process: the control panel, the policy/hosts pipeline and the
/// watchdog, plus the forwarding data path. `--tun` asks for the takeover, which
/// on macOS is [`run_scoped_relay`] running `sv_net::relay_mac`: the utun, its
/// routes and its teardown belong to this process. The Windows relay has a
/// separate debug entry (`tun-relay`); macOS has this one only.
async fn serve(
    url: Option<String>,
    idle: u64,
    tun: bool,
    fake_node: bool,
    tray: bool,
    port: u16,
    publish: Option<std::path::PathBuf>,
    watch_parent: Option<u32>,
) -> Result<()> {
    // Every resident-engine start funnels here: `Serve`, `Boot`, the
    // no-argument app launch and the updater's restart. One-shot CLI verbs
    // never reach it, so the fixed budget is committed only for the engine.
    sv_net::alloc::init();
    // A setuid engine may be started by any local user. The subscription source
    // and the publish location decide what this root process reads and writes,
    // so they come from the machine, never from the caller's arguments.
    #[cfg(target_os = "macos")]
    let (url, publish) = if platform_mac::privilege() == platform_mac::Privilege::Setuid {
        (None, sv_model::paths::machine_file("engine.json"))
    } else {
        (url, publish)
    };
    // macOS: the launch line sends this process's stdout and stderr to the
    // engine log, so a line here is the first thing a human — or the menu's
    // status row — can read when a start does not come up. No token, ever:
    // that file is world-readable.
    #[cfg(target_os = "macos")]
    eprintln!(
        "engine: start pid={} tun={tun} tray={tray} publish={}",
        std::process::id(),
        publish
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "default".to_string())
    );
    spawn_memory_log();
    // A killed app cannot stop its engine, so the engine watches it instead.
    // Armed before the takeover: a parent that dies during startup must leave
    // nothing capturing, and this is the same flag `/api/quit` sets.
    #[cfg(target_os = "macos")]
    if let Some(parent) = watch_parent {
        spawn_parent_watch(parent);
    }
    #[cfg(not(target_os = "macos"))]
    if watch_parent.is_some() {
        eprintln!("--watch-parent is a macOS lifecycle flag; ignored on this platform");
    }
    // An elevated run is machine-scoped by nature: publish the endpoint and use
    // the shared profile, whether it was started from a task or a double-click.
    let publish = publish.or_else(|| running_as_admin().then(publish_path).flatten());
    // A staged update installs itself here — before the single-instance mutex,
    // before wintun is loaded, before anything of this process's is on the
    // machine. The new engine has to be able to take all of it while this one
    // only watches, and a healthy new engine means this start is over.
    // Windows only: the staged-update handoff renames and spawns files inside
    // the install directory, and on macOS that directory belongs to the user who
    // dragged the app in, so a root engine must never act on it.
    #[cfg(windows)]
    if matches!(update::apply_pending(publish.clone(), tun), update::Applied::Handoff) {
        return Ok(());
    }
    // Adopt the user's group file once, so the panel and the relay agree.
    // Two machine-level bases with nothing between them is a first start; a
    // per-user file already there is the one the old build edited.
    if let (Some(shared), Some(src)) = (
        sv_model::paths::machine_file("nodegroups.json"),
        sv_model::paths::user_file("nodegroups.json"),
    ) {
        if !shared.exists() && src.exists() {
            let _ = sv_model::paths::ensure_machine_dir();
            let _ = std::fs::copy(&src, &shared);
        }
    }
    // A first run with nothing machine-wide must not route by an old per-user
    // policy: seed the built-in split into `%ProgramData%\SmartVPN\policy.cfg`
    // before anything resolves the policy path — the active group, the startup
    // pipeline and the smart profile all read that path below. An existing file,
    // explicit or not, is never overwritten.
    match sv_rules::policy::seed_shared_policy() {
        Ok(Some(p)) => tracing::info!("policy: seeded {}", p.display()),
        Ok(None) => {}
        Err(e) => tracing::warn!("policy: machine-wide seed failed: {e}"),
    }
    if fake_node {
        // The relay is about to run a profile of its own; the cached provider
        // list must not become the live one.
        PUBLISH_NODES.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    if !claim_single_instance() {
        // macOS refuses: a second engine would sweep the live one's routes on
        // its way in. The Windows path keeps its old quiet exit.
        #[cfg(target_os = "macos")]
        engine_already_running();
        #[cfg(not(target_os = "macos"))]
        {
            eprintln!("another SmartVPN engine is already running; this instance will exit");
            return Ok(());
        }
    }
    #[cfg(target_os = "macos")]
    eprintln!("engine: single-instance lock held");
    update::spawn();
    // Smart routing: repaired, installed and rebuilt in one order. `repair`
    // first, because a dead run's routes/records must be gone before this run
    // writes; `sync_now` last, so the managed block exists from the persisted
    // pins before the first probe round. `HostsExitGuard` is armed below, so
    // every later return path clears it.
    {
        // The policy decides which smart profile is live, so it is resolved
        // (and seeded on a first run) before the store is read: a v1
        // `smart.json` has no group of its own and migrates into this one.
        let group = active_group();
        let store = smart_path();
        // The curve file a previous build kept is dead state. A platform with no
        // machine-wide store has no such file and nothing to clean.
        if let Some(path) = store.as_deref() {
            remove_legacy_curve_file(&path.with_file_name("smart-baseline.json"));
        }
        // The snapshot has to be the active group's **pair** from the first flow
        // on: the routing slot starts on the seeded policy, so a start that
        // never saw a reload would decide every flow with rules the user's file
        // does not contain. The smart install below completes the pair.
        if let Some(epoch) = startup_policy_pipeline(&sv_rules::policy::resolve_path()) {
            tracing::info!("policy: group {group:?} installed at startup (epoch {epoch})");
        }
        let (smart, gen) = startup_hosts(store.as_deref(), group.as_deref());
        // The warning needs both halves of the answer, and only the sync above
        // produces one of them: a pin set is what makes a domain row matchable,
        // so asking before it would warn about a state nothing decided.
        #[cfg(target_os = "macos")]
        warn_unmatchable_domains();
        let entries = smart.domains.len();
        match store.as_deref() {
            Some(path) => tracing::info!(
                "smart: {entries} domain(s) of profile {group:?} from {} (gen {gen})",
                path.display()
            ),
            // Naming a Windows path here was what made a macOS start look like
            // it had read a store that cannot exist on this platform.
            None => tracing::info!(
                "smart: {entries} domain(s) of profile {group:?}; no smart store on this platform yet (gen {gen})"
            ),
        }
        // Everything below follows the store: with no path there is nothing to
        // reload and nothing for the probe scheduler to write. A start on such a
        // platform says so once instead of running a thread that can only fail.
        if let Some(path) = store {
            let watch_path = path.clone();
            // The watcher starts from the profile startup installed: an edit that
            // leaves this profile's bytes alone is not a reload. The group is the
            // same install's, so a later pair swap it did not cause is visible, and
            // a pipeline-only install of this group is not.
            let watch = LiveWatch {
                digest: profile_digest(group.as_deref(), &smart),
                group: group.clone().unwrap_or_default(),
            };
            std::thread::spawn(move || watch_smart(&watch_path, watch));
            // Active probing: one task for the process. It waits for `takeover_up`
            // itself, reads the live snapshot every round (so a file edit needs no
            // restart), and exits with `stop_requested`. `SMARTVPN_PROBE=off`
            // disables it for tests and live debugging.
            sv_net::probe::spawn(path);
        } else {
            tracing::info!(
                "smart: no store on this platform; the watcher and probe scheduler stay off"
            );
        }
    }
    // The managed section exists from here on: a clean return and an error
    // return must both clear it, through the one bounded self-exit path.
    let _hosts_exit_guard = HostsExitGuard;
    // Agent Tick expiry: exactly one loop for the whole process — never per
    // flow, never per API call. A tick's death has no event of its own, so
    // this 1 s scan is what takes an expired IP pin out of the hosts block.
    // It is a plain tokio task on the serving runtime, so it exits with the
    // process. The registry is memory-only: every start begins empty, and the
    // startup hosts sync above already rebuilt the block without any pin a
    // killed previous run left behind.
    tokio::spawn(async move {
        let mut expiry = tokio::time::interval(std::time::Duration::from_secs(1));
        expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            expiry.tick().await;
            if !sv_net::tick::expire_due().is_empty() {
                // The rebuild is blocking file I/O on the hosts file: keep it
                // off the serving runtime, and await it so one sweep's rebuild
                // finishes before the next one can start.
                let _ = tokio::task::spawn_blocking(sv_net::hosts_sync::sync_now).await;
            }
        }
    });
    let now = Instant::now();
    // Running elevated: state (cache, profile, token) lives beside engine.json
    // in the machine-wide base, not in a per-user folder a task cannot see.
    if let Some(dir) = publish.as_ref().and_then(|p| p.parent()) {
        std::env::set_var("SV_CACHE_DIR", dir);
    } else if std::env::var("SV_CACHE_DIR").is_err() {
        // A double-clicked elevated tray has no --publish: use the machine-wide
        // profile if that is where the real subscription lives.
        if let Some(shared) = sv_model::paths::machine_dir() {
            if shared.join("sub-cache.yaml").exists() {
                std::env::set_var("SV_CACHE_DIR", &shared);
            }
        }
    }
    // Automatic fetch is the product default now: the panel owns
    // `subscription.url` and the cached profile's age decides the cadence
    // (one hour). `SMARTVPN_FETCH=0` keeps the "never fetch" mode for tests and
    // offline runs; an explicit `--url` still wins.
    let fetch_disabled = std::env::var("SMARTVPN_FETCH")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false"))
        .unwrap_or(false);
    let url = match url {
        Some(u) => Some(u),
        None if !fetch_disabled => {
            sv_sub::cache::dir()
                .and_then(|dir| std::fs::read_to_string(dir.join("subscription.url")).ok())
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        }
        None => None,
    };
    // Move a legacy policy.txt into place before anything reads the file.
    let _ = sv_rules::policy::resolve_path();
    // Seed the China table if this install has none: without it every
    // `GEOIP: CN -> direct` rule silently stops matching.
    match sv_rules::cn::load_default() {
        Some(n) => tracing::info!("cn ranges: {n}"),
        None => tracing::warn!("cn ranges missing: GEOIP: CN rules will never match"),
    }

    let runtime = Arc::new(sv_rules::runtime::Runtime::default());
    sv_net::set_runtime(runtime.clone());
    let engine = Arc::new(EngineState {
        running: std::sync::atomic::AtomicBool::new(false),
        probe_pending: std::sync::atomic::AtomicBool::new(false),
        probe_inflight: std::sync::atomic::AtomicU64::new(0),
        runtime: runtime.clone(),
        src: {
            // Seed from the on-disk cache so a restart does not fetch early and
            // a throttled reply can never replace the last good profile.
            let mut src = Source::new(RefreshPolicy::default(), now);
            if let Some(dir) = sv_sub::cache::dir() {
                src = src.with_cache(dir);
            }
            src.seed_from_cache(now);
            tokio::sync::Mutex::new(src)
        },
        last: Mutex::new(None),
        poller: sv_netinfo::Poller::default(),
        recent: std::sync::Mutex::new(std::collections::HashMap::new()),
        watching: std::sync::Mutex::new(None),
        tun_note: Mutex::new(String::new()),
        names: Mutex::new((Instant::now() - Duration::from_secs(60), std::collections::HashMap::new())),
        names_dead: std::sync::atomic::AtomicBool::new(false),
        names_misses: std::sync::atomic::AtomicU8::new(0),
        refresh_req: std::sync::atomic::AtomicBool::new(false),
        refresh_state: Mutex::new("未获取订阅（点「重新获取订阅」）".to_string()),
        probe_all_req: std::sync::atomic::AtomicBool::new(false),
    });

    // The selector is the panel's only source of truth; install the groups
    // before the control plane can serve /api/selection. A missing file gets
    // the same three defaults the panel shows.
    {
        // A missing base means no saved groups; the panel's three defaults are
        // still the answer, so the selector is never empty.
        let mut fresh = nodegroups_path()
            .map(|path| sv_net::groups::load(&path))
            .unwrap_or_default();
        if fresh.is_empty() {
            fresh = sv_net::groups::defaults();
        }
        sv_net::select::install_groups(fresh);
    }

    // Passive evidence -> active probe. Every failed tunnel flow bumps a
    // counter; this loop turns that into a probe round (rate-limited), which
    // is what actually re-ranks the nodes.
    {
        let engine = engine.clone();
        tokio::spawn(async move {
            let mut seen = sv_net::health::trouble_count();
            let mut last = std::time::Instant::now() - Duration::from_secs(60);
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let now = sv_net::health::trouble_count();
                if now == seen {
                    continue;
                }
                seen = now;
                if last.elapsed() < Duration::from_secs(15) {
                    continue;
                }
                last = std::time::Instant::now();
                // Ask for one real probe of the node that just failed. The
                // selector derives the switch from the evidence; there is no
                // second "current node" to write here.
                if let Some(suspect) = sv_net::health::trouble_node() {
                    let dash = engine.clone();
                    let names = vec![suspect.clone()];
                    let _ = tokio::task::spawn_blocking(move || {
                        dash.probe_filtered(&names, &[], true)
                    })
                    .await;
                    tracing::info!("trouble: probed {suspect}");
                }
            }
        });
    }

    // Cooldown retry: forwarding quality cannot be probed, so a parked node is
    // only re-admitted when its own connectivity answers again after 10 min.
    {
        let engine = engine.clone();
        tokio::spawn(async move {
            loop {
                // Tick often enough that a short cooldown (tests) is honoured;
                // the cooldown itself still defaults to 10 minutes.
                tokio::time::sleep(Duration::from_secs(5)).await;
                let cooldown = std::env::var("SMARTVPN_PARK_SECS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(600);
                let due = sv_net::health::parked_due(Duration::from_secs(cooldown));
                if due.is_empty() {
                    continue;
                }
                // A bare TCP connect is answered by middleboxes and proves
                // nothing; the cooldown retry is the same real 204 probe.
                let dash = engine.clone();
                let names = due.clone();
                let response = tokio::task::spawn_blocking(move || {
                    dash.probe_filtered(&names, &[], true)
                })
                .await;
                let Ok(response) = response else { continue };
                if response.get("stale").and_then(|v| v.as_bool()) == Some(true) {
                    continue;
                }
                for row in response
                    .get("rows")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default()
                {
                    let Some(name) = row["node"].as_str() else { continue };
                    if row["ok"].as_bool() == Some(true) && due.iter().any(|d| d == name) {
                        // The successful probe wrote the evidence; ending the
                        // park is still an explicit decision of this loop.
                        sv_net::health::unpark(name);
                        tracing::info!("cooldown: {name} passed a real probe, back in rotation");
                    }
                }
            }
        });
    }

    // Startup / refresh probe: without one, a freshly started engine has no
    // latency for any node, so the selector has nothing to rank and the panel
    // shows "—" until something fails. Wait for the takeover to be up and the
    // node list to stop changing, so the probe does not race the canary or a
    // refresh that is still writing the subscription.
    {
        let engine = engine.clone();
        let needs_tun = tun;
        tokio::spawn(async move {
            let mut last_fp: Option<(u64, usize, String)> = None;
            let mut stable_since: Option<std::time::Instant> = None;
            let mut done: Option<(u64, usize, String)> = None;
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let fp = {
                    let last = engine.last.lock().unwrap_or_else(|e| e.into_inner());
                    match last.as_ref() {
                        Some(s) if !s.nodes.is_empty() => Some((
                            // Endpoint fingerprint too: a provider rotating
                            // endpoints without renaming must re-probe even
                            // while the TUN gate is still closed.
                            sv_net::nodes_rev(),
                            s.nodes.len(),
                            s.nodes
                                .iter()
                                .map(|n| n.name.as_str())
                                .collect::<Vec<_>>()
                                .join("\u{1}"),
                        )),
                        _ => None,
                    }
                };
                let forced = engine
                    .probe_all_req
                    .load(std::sync::atomic::Ordering::Relaxed);
                let Some(fp) = fp else {
                    stable_since = None;
                    continue;
                };
                if forced && (!needs_tun || sv_net::takeover_up()) {
                    // Sticky until a round really starts: clearing it while the
                    // takeover gate is down would leave `probe_pending` set
                    // forever.
                    engine
                        .probe_all_req
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    let dash = engine.clone();
                    let response = tokio::task::spawn_blocking(move || dash.probe_filtered(&[], &[], false))
                        .await
                        .unwrap_or(serde_json::Value::Null);
                    record_probe(&engine, &response, "刷新后");
                    tracing::info!("probe: full round after a subscription refresh");
                    done = Some(fp);
                    continue;
                }
                if Some(&fp) != last_fp.as_ref() {
                    last_fp = Some(fp.clone());
                    stable_since = None;
                    continue;
                }
                if done.as_ref() == Some(&fp) {
                    continue;
                }
                // Nothing to probe yet: the tunnel canary is still running.
                if needs_tun && !sv_net::takeover_up() {
                    stable_since = None;
                    continue;
                }
                let since = *stable_since.get_or_insert_with(std::time::Instant::now);
                if since.elapsed() < Duration::from_secs(8) {
                    continue;
                }
                let dash = engine.clone();
                let response = tokio::task::spawn_blocking(move || dash.probe_filtered(&[], &[], false))
                    .await
                    .unwrap_or(serde_json::Value::Null);
                record_probe(&engine, &response, "启动");
                tracing::info!("probe: full round after start/refresh");
                done = Some(fp);
            }
        });
    }

    // Sample fast only while a page is open: a 100ms flow is invisible to a 2s
    // poll, but a timer that runs forever is a waste. Fifteen seconds after the
    // last request the loop goes quiet.
    {
        let sampler = engine.clone();
        tokio::spawn(async move {
            loop {
                sv_net::flows::sweep();
                let watching = sampler
                    .watching
                    .lock()
                    .ok()
                    .and_then(|w| *w)
                    .map(|t| t.elapsed() < Duration::from_secs(15))
                    .unwrap_or(false);
                if watching {
                    sampler.sample_flows();
                    if sampler.names_due() {
                        // PowerShell takes a few hundred ms; never block a
                        // runtime worker that the panel's handlers share.
                        let s2 = sampler.clone();
                        let _ = tokio::task::spawn_blocking(move || s2.refresh_names()).await;
                    }
                    // The panel itself polls every 2s. Sampling at 5 Hz rebuilt
                    // four MIB tables and a Conn tree five times per second for
                    // no UI benefit; one second still catches flows that span a
                    // poll without pinning a high-water allocation every cycle.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                } else {
                    sampler.release_idle_state();
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        });
    }

    // Without a refresh the panel still wants "how many nodes am I holding":
    // read the cached profile once. No network involved.
    if engine.last.lock().map(|l| l.is_none()).unwrap_or(false) {
        let cached = [
            publish.as_ref().and_then(|p| p.parent().map(|d| d.join("sub-cache.yaml"))),
            sv_sub::cache::dir().map(|d| d.join("sub-cache.yaml")),
        ]
        .into_iter()
        .flatten()
        .find(|p| p.exists());
        if let Some(path) = cached {
            if let Ok(text) = std::fs::read_to_string(&path) {
                if let Ok(sub) = sv_sub::parse::parse_subscription(&text, "cache") {
                    push_nodes(&engine, &sub);
                    *engine.last.lock().expect("last poisoned") = Some(sub);
                }
            }
        }
    }

    // Manual fetch: the panel's button sets the flag, this loop owns the
    // throttle and the network call. Reading subscription.url here (not at
    // startup) keeps the promise that nothing fetches unless asked.
    {
        let engine = engine.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(700)).await;
                if !engine
                    .refresh_req
                    .swap(false, std::sync::atomic::Ordering::Relaxed)
                {
                    continue;
                }
                let url = sv_sub::cache::dir()
                    .and_then(|dir| std::fs::read_to_string(dir.join("subscription.url")).ok())
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty());
                let Some(url) = url else {
                    *engine.refresh_state.lock().unwrap_or_else(|e| e.into_inner()) =
                        "没有 subscription.url".to_string();
                    continue;
                };
                let mut src = engine.src.lock().await;
                let now = Instant::now();
                if ALLOW_NOW_REQ.swap(false, std::sync::atomic::Ordering::Relaxed) {
                    src.allow_now(now);
                }
                if !src.is_due(now) {
                    let wait = src.next_at().saturating_duration_since(now).as_secs();
                    *engine.refresh_state.lock().unwrap_or_else(|e| e.into_inner()) =
                        format!("冷却中：{wait} 秒后才可再次获取");
                    continue;
                }
                *engine.refresh_state.lock().unwrap_or_else(|e| e.into_inner()) =
                    "获取中…".to_string();
                let outcome = refresh(&mut src, &HttpFetcher::new(), &url, now).await;
                let state = match outcome {
                    RefreshOutcome::Applied(sub) => {
                        let n = sub.nodes.len();
                        drop(src);
                        push_nodes(&engine, &sub);
                        *engine.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(sub);
                        format!("已更新：{n} 个节点")
                    }
                    RefreshOutcome::Failed(e) => format!("获取失败：{e}"),
                    RefreshOutcome::Skipped { next_in } => format!("冷却中：{next_in} 秒"),
                };
                *engine.refresh_state.lock().unwrap_or_else(|e| e.into_inner()) = state;
            }
        });
    }

    if let Some(url) = url {
        let engine2 = engine.clone();
        tokio::spawn(async move {
            loop {
                // The provider address can be replaced from the panel; a loop
                // pinned to the address it started with would fetch the old one
                // and lock the new provider out for an hour.
                let live = sv_sub::cache::dir()
                    .and_then(|dir| std::fs::read_to_string(dir.join("subscription.url")).ok())
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| url.clone());
                let due = engine2.src.lock().await.is_due(Instant::now());
                if due {
                    let mut src = engine2.src.lock().await;
                    let now = Instant::now();
                    if ALLOW_NOW_REQ.swap(false, std::sync::atomic::Ordering::Relaxed) {
                        src.allow_now(now);
                    }
                    match refresh(&mut src, &HttpFetcher::new(), &live, now).await {
                        RefreshOutcome::Applied(sub) => {
                            push_nodes(&engine2, &sub);
                            *engine2.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(sub);
                        }
                        RefreshOutcome::Failed(e) => tracing::warn!("refresh failed: {e}"),
                        RefreshOutcome::Skipped { .. } => {}
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    // A hand-run `serve --tun` must mean the same thing as the installed task:
    // without the scope flag the relay would only capture a test range, and the
    // user would see "it says taken over but nothing changed".
    if tun && std::env::var("SMARTVPN_SCOPE").is_err() {
        std::env::set_var("SMARTVPN_SCOPE", "all");
        eprintln!("tun: SMARTVPN_SCOPE defaulted to all (export it explicitly to override)");
    }

    let tun_finished = if tun {
        // A Ctrl-C must run the same teardown `/api/quit` runs, not kill the
        // process over a table it was still installing routes into.
        #[cfg(target_os = "macos")]
        install_macos_quit_handler();
        engine.running.store(true, std::sync::atomic::Ordering::Relaxed);
        *engine.tun_note.lock().expect("tun_note poisoned") = String::new();
        // The channel goes in before the relay can start a flow: a flow that
        // opens with no channel installed still runs its watchdog and still
        // reports itself unhealthy, but it has nobody to ask for a reset.
        spawn_reset_coordinator();
        // The superseded-flow reaper starts with the engine and never stops: a
        // flow whose address a verified commit retired is closed by this loop's
        // grace timer, and nothing else in the design closes it.
        spawn_flow_reaper();
        let running = engine.clone();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Armed before the relay can even start: a takeover that hangs while
        // installing routes is the same failure as one that hangs while
        // forwarding, and in both cases the routes must not stay behind.
        let watch_finished = finished.clone();
        std::thread::spawn(move || {
            let done = move || watch_finished.load(std::sync::atomic::Ordering::SeqCst);
            run_watchdog(
                &quit_requested,
                // The relay's own heartbeat: routes deleted, adapter released,
                // adapter wait polling, session (re)started, backoff ticking.
                &relay_progress,
                &claim_fallback_teardown,
                &done,
                &|| CLEAN_SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst),
                WATCHDOG_IDLE_BOUND,
                WATCHDOG_POLL,
                &|d| std::thread::sleep(d),
                // Bounded by construction: the watchdog may not hang inside the
                // recovery it exists to trigger.
                &|| {
                    let notes = sv_net::repair_bounded(WATCHDOG_REPAIR_BUDGET);
                    TEARDOWN_DONE.store(true, std::sync::atomic::Ordering::SeqCst);
                    notes
                },
                &|code| std::process::exit(code),
            )
        });
        let relay_returned = finished.clone();
        std::thread::spawn(move || {
            let _finished = RelayFinishedGuard(finished);
            eprintln!("tun: thread start (fake={fake_node})");
            // macOS: the data path is capture + tunnel/direct/reject, and none
            // of the body below — subscription fetch, the Windows relay and its
            // adapter — is part of it. The dispatch only lets a concrete /24
            // reach this thread, so this is the whole relay.
            if run_scoped_relay(&running, fake_node) {
                return;
            }
            // Windows: the relay and its adapter, the one capture start/stop
            // that differs. macOS returned from `run_scoped_relay` above.
            #[cfg(windows)]
            {
            let (sub, node) = if fake_node {
                match fake_profile() {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("tun: fake node failed: {e}");
                        *running.tun_note.lock().expect("tun_note poisoned") =
                            format!("测试节点没起来：{e}");
                        running
                            .running
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                }
            } else {
                if sv_net::stop_requested() {
                    running
                        .running
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                // No --url: use whatever profile the app already cached, so the
                // installed engine works without being handed a token every run.
                // Nothing here touches the network.
                let path = [
                    publish_path().and_then(|p| p.parent().map(|d| d.join("sub-cache.yaml"))),
                    sv_sub::cache::dir().map(|d| d.join("sub-cache.yaml")),
                ]
                .into_iter()
                .flatten()
                .find(|p| p.exists());
                let ready = path
                    .as_ref()
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .and_then(|t| sv_sub::parse::parse_subscription(&t, "engine").ok())
                    .map(|s| s.nodes.iter().any(|n| n.server.trim() != "127.0.0.1"))
                    == Some(true);
                if ready {
                    // The note was only a "still waiting" hint.
                    *running.tun_note.lock().expect("tun_note poisoned") = String::new();
                    (path.unwrap().to_string_lossy().to_string(), String::new())
                } else {
                    // No cached profile, or one with nothing but placeholders:
                    // waiting (15 s, then forever) left the machine uncaptured
                    // for no reason. The direct-only sentinel starts the relay in
                    // a mode where adapter, routes and direct forwarding still
                    // come up, and the fetch loop keeps watching
                    // `subscription.url`, so nodes that appear later are dialled
                    // by the flows this session already carries.
                    *running.tun_note.lock().expect("tun_note poisoned") =
                        "没有可用订阅：仅直连接管（拿到节点后自动转发）".into();
                    (sv_net::relay::DIRECT_ONLY_SUB.to_string(), String::new())
                }
            };
            eprintln!(
                "tun: relay starting with sub={}",
                if sub == sv_net::relay::DIRECT_ONLY_SUB {
                    "<direct-only, no subscription>"
                } else {
                    &sub
                }
            );
            // A VPN that silently stops capturing is the same class of failure
            // as an outage. If the relay returns while nobody asked it to stop,
            // restart it and say so in the panel. With no deadline (see
            // `ENGINE_RELAY_SECONDS`) a return here is always a real event: the
            // accept stream closed, the data plane died, or the adapter/profile
            // setup failed.
            let mut attempt = 0u32;
            let mut backoff = 2u64;
            loop {
                let run_started = Instant::now();
                let report = sv_net::relay::run_relay(
                    &sub, &node, ENGINE_RELAY_SECONDS, None, false, false, false, None, None,
                    false, false, None, ENGINE_RELAY_CAP_MB,
                );
                let held = run_started.elapsed();
                eprintln!(
                    "tun: stopped after {}s, ok={} notes={:?}",
                    held.as_secs(),
                    report.ok,
                    report.notes
                );
                if sv_net::stop_requested() {
                    *running.tun_note.lock().expect("tun_note poisoned") =
                        "已停止（用户退出）".into();
                    break;
                }
                let raw = if report.ok {
                    format!(
                        "转发结束（{} 个决定，{}s）",
                        report.direct_ok + report.proxied_ok + report.rejected,
                        held.as_secs()
                    )
                } else {
                    report
                        .notes
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "无原因".into())
                };
                if relay_run_was_held(report.ok, held) {
                    // A run that held the machine for a real session and then
                    // ended on its own is a new session, not a symptom: reset the
                    // ladder and come back promptly. This branch used to be the
                    // normal path — the deadline ended every run, so the engine
                    // rebuilt the machine on a clock and had to keep forgiving
                    // itself for it. Nothing does that now.
                    attempt = 0;
                    backoff = 2;
                    relay_beating_sleep(200);
                    continue;
                }
                // Never give up: a logon start can beat the network by a
                // minute (DHCP/VPN dial), and the old five-attempt cap left the
                // machine uncaptured until a manual restart. Backoff is capped
                // at 30 s, so recovery is prompt once the adapter is usable.
                // The ladder is also what keeps a run that dies while coming up
                // from becoming a route flap: adding and deleting the default
                // routes several times a second hurts more than staying down
                // between attempts (`relay_run_was_held`).
                attempt = attempt.saturating_add(1);
                *running.tun_note.lock().expect("tun_note poisoned") =
                    format!("转发中断，{backoff}s 后第 {attempt} 次重试：{raw}");
                relay_beating_sleep(backoff * 1000);
                backoff = (backoff * 2).min(30);
            }
            running
                .running
                .store(false, std::sync::atomic::Ordering::Relaxed);
            }
        });
        // Never joined: joining a thread parked in the kernel is the hang this
        // path exists to avoid. `serve` polls the flag the thread sets on the way
        // out, bounded by the watchdog's own bound.
        Some(relay_returned)
    } else {
        None
    };

    // From here on, every way out of `serve` is a shutdown the watchdog must know
    // about — including an error return that skips the teardown tail. The guard is
    // tied to `tun_finished` so it exists exactly when a TUN thread can be holding
    // routes, and it arms when `serve` returns, not when the block above ends.
    let _shutdown_arm = tun_finished.as_ref().map(|_| ShutdownArmGuard);

    // An open panel talks to the previous port with the previous token. Reuse
    // both when nothing else holds them, so a restart does not leave every
    // rendered page polling a dead endpoint and looking "wrong" until the user
    // finds panel.url again. A saved value that no longer binds falls back.
    let previous = publish
        .as_ref()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
    let previous_port = previous
        .as_ref()
        .and_then(|v| v.get("port"))
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0);
    // Reuse the token as well as the port: an open panel holds the URL it was
    // given, and a new token turns every one of its polls into a 401 - which the
    // page cannot show, so the list freezes and its filters stop answering. The
    // file is 0600 and belongs to the console user, so carrying it across a
    // restart adds no capability.
    // The token location differs by platform: macOS keeps it in the 0600 file
    // beside the endpoint document, while Windows keeps it inside that one
    // document. Reusing it keeps an open panel working across a restart; its
    // polls would otherwise all become 401s the page cannot show.
    let token = previous_token(publish.as_deref()).unwrap_or_else(new_token);
    let config = |port: u16| ControlConfig {
        token: token.clone(),
        port,
        // The tray owns the lifetime; the panel may idle out only when the
        // process is meant to exit with it.
        idle: Duration::from_secs(if tray { 0 } else { idle }),
    };
    let wanted = if port != 0 {
        port
    } else {
        previous_port.unwrap_or(0)
    };
    let handle = match ControlHost::start(config(wanted), engine.clone()) {
        Ok(handle) => handle,
        Err(e) if wanted != 0 => {
            eprintln!("control: port {wanted} unavailable ({e}), picking a fresh one");
            ControlHost::start(config(0), engine.clone())?
        }
        Err(e) => return Err(e.into()),
    };
    // Keep the address for the banner, then hand the handle to the waiter.
    let addr = handle.addr;
    // A stale tab keeps rendering its last frame and its polls fail, which
    // looks exactly like "the data is wrong". Publish the live URL in a fixed
    // place so the user never has to guess which port is current.
    let panel_url = format!("http://127.0.0.1:{}/#t={}", addr.port(), token);
    // Which private `panel.url` actually persisted. A failed write is never
    // advertised, and a failed per-user write never replaces an earlier
    // successful cache write: a banner that names a file with no new URL in it
    // would send the operator to a stale token.
    #[cfg(not(target_os = "macos"))]
    let mut panel_file: Option<std::path::PathBuf> = None;
    #[cfg(not(target_os = "macos"))]
    let mut panel_write_errors: Vec<String> = Vec::new();
    {
        // Where the cache is: the per-user folder for a hand run, the
        // machine-wide one when `serve` pointed `SV_CACHE_DIR` at it above.
        if let Some(dir) = sv_sub::cache::dir() {
            // `panel.url` carries the control token: the directory private.
            // macOS' cache directory for an elevated run *is* the machine-wide
            // base, and that one has to stay openable by the user's session, so
            // the file there names the address only — the token is the `0600`
            // file next to it.
            #[cfg(target_os = "macos")]
            let here = if sv_model::paths::machine_dir().as_deref() == Some(dir.as_path()) {
                format!("http://127.0.0.1:{}/", addr.port())
            } else {
                panel_url.clone()
            };
            #[cfg(not(target_os = "macos"))]
            let here = panel_url.clone();
            let _ = sv_model::paths::ensure_private_dir(&dir);
            let written = dir.join("panel.url");
            match std::fs::write(&written, &here) {
                Ok(()) => {
                    #[cfg(not(target_os = "macos"))]
                    if panel_file.is_none() {
                        panel_file = Some(written);
                    }
                }
                Err(e) => {
                    let failure = panel_write_failure("cache", &e);
                    eprintln!("panel: {failure}");
                    #[cfg(not(target_os = "macos"))]
                    panel_write_errors.push(failure);
                }
            }
        }
        // The copy a non-elevated reader opens. Windows keeps its `%LOCALAPPDATA%`
        // write; macOS answers the user's own Library for a user run and no
        // per-user base at all for root, so a root engine never reaches into a
        // home it does not own.
        if let Some(user_dir) = sv_model::paths::user_dir() {
            let _ = sv_model::paths::ensure_private_dir(&user_dir);
            let written = user_dir.join("panel.url");
            match std::fs::write(&written, &panel_url) {
                Ok(()) => {
                    // The per-user copy is the one that opens in the user's own
                    // session, so it wins over the cache copy when it persisted.
                    #[cfg(not(target_os = "macos"))]
                    {
                        panel_file = Some(written);
                    }
                }
                Err(e) => {
                    let failure = panel_write_failure("per-user", &e);
                    eprintln!("panel: {failure}");
                    #[cfg(not(target_os = "macos"))]
                    panel_write_errors.push(failure);
                }
            }
        }
    }
    if let Some(path) = &publish {
        let in_machine_base = path
            .parent()
            .is_some_and(|dir| sv_model::paths::machine_dir().as_deref() == Some(dir));
        if let Some(dir) = path.parent() {
            // The default parent is the machine-wide base, whose mode the
            // resolver owns (`0700` on macOS). A custom `--publish` path is the
            // caller's to create.
            if in_machine_base {
                let _ = sv_model::paths::ensure_machine_dir();
            } else {
                let _ = std::fs::create_dir_all(dir);
            }
        }
        // macOS splits the endpoint from the credential; see
        // [`publish_endpoint_and_token`].
        #[cfg(target_os = "macos")]
        publish_endpoint_and_token(
            path,
            addr.port(),
            &token,
            console_uid(),
            in_machine_base,
        );
        #[cfg(not(target_os = "macos"))]
        {
            let body = json!({
                "url": panel_url,
                "port": addr.port(),
                "token": token,
                "pid": std::process::id(),
            });
            let _ = std::fs::write(path, body.to_string());
        }
    }
    // macOS: after this point the endpoint and the console session can drift
    // apart on their own — the next subscription fetch re-creates the base
    // private, and a daemon that booted before anyone logged in had no session
    // to hand its token to. One cheap poll keeps the pair honest for the life of
    // the engine.
    #[cfg(target_os = "macos")]
    if let Some(path) = publish.clone() {
        let token = token.clone();
        let port = addr.port();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if QUIT_REQ.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                maintain_endpoint(&path, port, &token);
            }
        });
    }
    // macOS hands the token in its own `0600` file; elsewhere the private
    // `panel.url` holds the full address. Neither belongs in a print that can
    // land in `run.log` for a run without a terminal.
    #[cfg(target_os = "macos")]
    println!(
        "control: http://127.0.0.1:{}/ (token in the token file; idle {}s)",
        addr.port(),
        idle
    );
    #[cfg(not(target_os = "macos"))]
    match panel_file.as_deref() {
        Some(path) => println!("{}", control_banner(addr.port(), idle, Some(path))),
        None => {
            let why = if panel_write_errors.is_empty() {
                "no private profile directory was available".to_string()
            } else {
                panel_write_errors.join("; ")
            };
            // Name no file here: an old `panel.url` may still be sitting there
            // with the previous engine's token, and pointing at it is worse
            // than saying plainly that nothing persisted.
            eprintln!(
                "control: no panel.url could be written ({why}); the tokened page address was not saved by this start"
            );
            println!("{}", control_banner(addr.port(), idle, None));
        }
    }

    // Whoever owns the lifetime — the tray loop or the panel — the engine
    // leaves only through one path: a stop request, a relay that is really
    // joined, and a forced cleanup if it is not.
    if tray {
        #[cfg(windows)]
        {
        let url = format!("http://127.0.0.1:{}/#t={}", addr.port(), token);
        eprintln!("{}", tray_start_line(&url));
        // A quit request (CLI or panel) arrives over HTTP; the tray's own menu
        // closes this window. Both end the same loop.
        tokio::spawn(async move {
            loop {
                if QUIT_REQ.load(std::sync::atomic::Ordering::Relaxed) {
                    tray::request_close();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        let tray_loop = tokio::task::spawn_blocking(move || {
            tray::run(url, "SmartVPN - 右键打开设置".to_string())
        });
        // Do not depend on the tray window delivering WM_DESTROY: if the engine
        // is asked to quit (CLI, panel) the shutdown must happen even when the
        // message loop never returns.
        tokio::select! {
            _ = tray_loop => {}
            _ = wait_for_quit() => {}
        }
        }
        // macOS: the menu-bar item takes the main thread for as long as the
        // engine is up. AppKit answers nowhere else, and `serve` is on the main
        // thread here, so handing it over is the whole wiring. It returns once
        // 退出 (or the item's poll of the engine's quit flag) stops the run
        // loop, and the teardown below then runs exactly as it does for a CLI or
        // panel stop: relay unwound, managed hosts section cleared, and the
        // engine lock dropped when the process leaves.
        #[cfg(target_os = "macos")]
        {
            // No token here: this process's stderr is the engine log, and that
            // file is readable by every local user.
            eprintln!(
                "tray: menu-bar item starting (control port {})",
                addr.port()
            );
            tray_mac::run(panel_url);
        }
        // Other non-Windows platforms have no menu-bar item at all.
        #[cfg(all(not(windows), not(target_os = "macos")))]
        anyhow::bail!("serve --tray is not part of this build");
    } else {
        // A hand run without `--tray` has no tray loop, and nobody owns the
        // panel either, so "stop because the panel closed" must still not fire.
        // A POST /api/quit has to end it as well, otherwise a quit leaves the
        // machine captured in exactly the way the user just saw.
        // Poll instead of blocking on `wait_stopped`: a spawn_blocking task
        // cannot be cancelled, and tokio waits for the blocking pool before the
        // process exits — that is what kept the engine alive after /api/quit
        // even though its routes were already gone.
        loop {
            if QUIT_REQ.load(std::sync::atomic::Ordering::Relaxed) || handle.try_done() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    // Network first, panel second: the user must not see "控制面已退出" while
    // traffic is still captured by a relay that has not unwound yet.
    // The marker goes first: the watchdog arms on it, and it must be armed before
    // the runtime is asked to stop — a runtime that never reaches its teardown
    // tail is precisely the case the watchdog exists for.
    SHUTDOWN_REQ.store(true, std::sync::atomic::Ordering::SeqCst);
    sv_net::request_stop();
    if let Some(finished) = &tun_finished {
        // Bounded and flag-based, not a join: a join on a thread parked in the
        // kernel never returns. The bound is the watchdog's own idle bound, so
        // whichever of the two notices first is the one that sweeps.
        let deadline = Instant::now() + WATCHDOG_IDLE_BOUND;
        while !finished.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !finished.load(std::sync::atomic::Ordering::SeqCst) {
            // The relay did not answer the stop request, and the routes it
            // installed are still in the table. They must go before this process
            // leaves — exiting over a half-deleted route table is how the machine
            // stays offline with no panel left to blame. One sweep, one owner:
            // whoever wins the claim runs it, the other waits for it to land.
            tracing::warn!(
                "shutdown: the relay thread made no progress for {}s; taking over the sweep",
                WATCHDOG_IDLE_BOUND.as_secs()
            );
            if claim_fallback_teardown() {
                for note in sv_net::repair_bounded(WATCHDOG_REPAIR_BUDGET) {
                    eprintln!("repair: {note}");
                }
                TEARDOWN_DONE.store(true, std::sync::atomic::Ordering::SeqCst);
            } else {
                let until = Instant::now() + WATCHDOG_REPAIR_BUDGET + Duration::from_secs(2);
                while !TEARDOWN_DONE.load(std::sync::atomic::Ordering::SeqCst)
                    && Instant::now() < until
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            // Not a clean exit: the sweep above is the only thing standing between
            // this machine and a captured network with no engine to blame.
            exit_engine_self();
            std::process::exit(1);
        }
    }
    // The engine must not leave pinned hosts records behind: clear them before
    // the final exit through the same bounded path the guard uses.
    exit_engine_self();
    handle.shutdown();
    eprintln!("serve: exited");
    // Exit explicitly: a spawn_blocking task (the tray message loop) cannot be
    // cancelled, and dropping the runtime would wait for it forever — the
    // process would stay alive with its routes already removed.
    // Teardown is complete and the process is about to exit on its own terms:
    // stand the watchdog down so a normal (if slow) shutdown is never preempted
    // by a second sweep. A relay thread that never returned is the case the
    // watchdog is still allowed to finish — its routes are the ones left behind.
    CLEAN_SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    std::process::exit(0);
}

/// Resolves when an external caller asked the engine to quit.
#[cfg(windows)]
async fn wait_for_quit() {
    loop {
        if QUIT_REQ.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// How long the relay thread may go *without a heartbeat* after the quit request
/// before the watchdog sweeps the routing itself. Every step of its teardown is
/// bounded (3 s per route command, 1.5 s waiting for the adapter) and beats when
/// it lands, and the start/backoff path beats too — so a live relay is never
/// silent this long. A fixed 5 s wall-clock bound fired on healthy shutdowns:
/// movement is the only signal that separates "slow" from "wedged".
const WATCHDOG_IDLE_BOUND: Duration = Duration::from_secs(10);

/// Poll step of the watchdog thread.
const WATCHDOG_POLL: Duration = Duration::from_millis(100);

/// Budget for the watchdog's own sweep. Tighter than `smartvpn repair`'s: this
/// runs on the exit path of a process that is already wedged, so the sweep has
/// to be the shortest bounded thing that can still put the routing back.
const WATCHDOG_REPAIR_BUDGET: Duration = Duration::from_secs(10);

/// Set once the engine's own teardown has finished. The watchdog stands down on
/// it: without this, a clean shutdown that happens to be slow could be preempted
/// by the watchdog's own sweep and `process::exit`.
static CLEAN_SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set at the head of serve's teardown — tray close, idle close, page close, an
/// error path — before the runtime is asked to stop the relay. The watchdog arms
/// on this *or* on the control plane's quit, and never on `sv_net::stop_requested`:
/// that flag only appears once a task reaches its tail, which is the very step
/// that can hang.
static SHUTDOWN_REQ: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// One fallback sweep per process: two `repair_bounded` calls racing over the
/// same routes is how a cleanup ends up half-deleted.
static TEARDOWN_CLAIMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set when that sweep has landed, so whoever lost the claim waits for it
/// instead of exiting over a route table that is still being edited.
static TEARDOWN_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn claim_fallback_teardown() -> bool {
    !TEARDOWN_CLAIMED.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// What the watchdog arms on: the control plane's quit (set synchronously by the
/// control plane thread, before any await) or serve's own teardown marker.
fn quit_requested() -> bool {
    QUIT_REQ.load(std::sync::atomic::Ordering::Relaxed)
        || SHUTDOWN_REQ.load(std::sync::atomic::Ordering::SeqCst)
}

/// Arms the shutdown marker on every way out of `serve` once a TUN thread exists
/// — including the `?` paths that never reach the teardown tail. Those early
/// returns are exactly the ones that used to leave the routes installed.
struct ShutdownArmGuard;

impl Drop for ShutdownArmGuard {
    fn drop(&mut self) {
        SHUTDOWN_REQ.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// One watchdog pass: `waited` is the time since the quit request, and the sweep
/// only runs once `bound` is exceeded. `cleanup` always runs before `exit`; all
/// three are injected so the bound is testable without a real relay, a real
/// wait, or a real process exit. `cleanup` must be a bounded primitive — the
/// watchdog is the last line of defence and may not hang in it.
/// Returns true when the watchdog ended the run.
fn watchdog_pass(
    waited: Duration,
    bound: Duration,
    cleanup: &dyn Fn() -> Vec<String>,
    exit: &dyn Fn(i32),
) -> bool {
    if waited < bound {
        return false;
    }
    eprintln!(
        "watchdog: the relay thread has made no progress {}s after the quit request; removing routes on its behalf",
        waited.as_secs_f32()
    );
    let notes = cleanup();
    eprintln!("watchdog: bounded repair {notes:?}");
    eprintln!(
        "watchdog: exiting the process; the routes are volatile, so a reboot or the next \
         engine start (which runs `repair` first) clears whatever this left behind"
    );
    exit(1);
    true
}

/// The watchdog thread body. A plain OS thread on purpose: the failure it covers
/// is a runtime that can no longer make progress, so the recovery path must not
/// depend on tokio. It waits for the quit request, gives the relay `idle_bound`
/// of *silence* — `beat` is the relay's progress counter, and any movement resets
/// the clock — then runs the bounded sweep before ending the process. It stands
/// down when the relay returns, when the engine says its own teardown is
/// complete, or when the shutdown path already owns the sweep.
fn run_watchdog(
    quit: &dyn Fn() -> bool,
    beat: &dyn Fn() -> u64,
    claim: &dyn Fn() -> bool,
    relay_finished: &dyn Fn() -> bool,
    cancelled: &dyn Fn() -> bool,
    idle_bound: Duration,
    poll: Duration,
    sleep: &dyn Fn(Duration),
    cleanup: &dyn Fn() -> Vec<String>,
    exit: &dyn Fn(i32),
) {
    eprintln!("watchdog: armed; waiting for the quit request");
    while !quit() {
        if cancelled() {
            eprintln!("watchdog: the engine finished without a quit request; standing down");
            return;
        }
        sleep(poll);
    }
    eprintln!(
        "watchdog: quit requested; the relay gets {}s of silence before the sweep",
        idle_bound.as_secs()
    );
    let mut idle = Duration::ZERO;
    let mut last_beat = beat();
    loop {
        if cancelled() {
            eprintln!("watchdog: teardown is complete; standing down");
            return;
        }
        if relay_finished() {
            eprintln!("watchdog: the relay thread returned; its own teardown is the answer");
            return;
        }
        let now_beat = beat();
        if now_beat != last_beat {
            // The relay is working — mid-teardown, mid-backoff, anything. A slow
            // shutdown is not a hung one; only silence is.
            last_beat = now_beat;
            idle = Duration::ZERO;
        } else {
            idle += poll;
        }
        if idle >= idle_bound {
            if !claim() {
                eprintln!(
                    "watchdog: the shutdown path already owns the fallback sweep; standing down \
                     instead of racing it"
                );
                return;
            }
            watchdog_pass(idle, idle_bound, cleanup, exit);
            return;
        }
        sleep(poll);
    }
}

/// The forwarding engine's heartbeat, whichever one this platform runs: the
/// watchdog uses it to tell a slow teardown from a wedged one.
#[cfg(windows)]
fn relay_progress() -> u64 {
    sv_net::relay::progress()
}

#[cfg(target_os = "macos")]
fn relay_progress() -> u64 {
    sv_net::relay_mac::progress()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn relay_progress() -> u64 {
    0
}

/// Sleeps in slices, beating the relay's progress heartbeat each slice. Waiting
/// for a node profile or for the next relay attempt is not a hang, and the
/// watchdog must not read a 30 s backoff as one — it would sweep and exit a
/// process that was about to recover on its own.
#[cfg(windows)]
fn relay_beating_sleep(ms: u64) {
    let mut left = ms;
    while left > 0 {
        let step = left.min(500);
        std::thread::sleep(Duration::from_millis(step));
        left -= step;
        sv_net::relay::note_progress();
    }
}

/// Runs the macOS data path on this thread: one /24 or the full takeover, both
/// capture + tunnel/direct/reject.
///
/// Returns false on every other platform, where the rest of the caller's body is
/// the relay. This path owns the utun, its routes and its own teardown, so there
/// is no subscription to fetch and no adapter to stage here.
fn run_scoped_relay(running: &Arc<EngineState>, fake_node: bool) -> bool {
    #[cfg(target_os = "macos")]
    {
        // The tunnel leg reads the active list, so a `--fake-node` run installs
        // its single node before the first flow can ask for one. Nothing else on
        // this path reads a profile: here the fake node *is* the list, and a
        // failure to start it must fail the run instead of leaving a capture
        // with no node behind it.
        if fake_node {
            match sv_net::fake::spawn() {
                Ok(port) => {
                    eprintln!("relay-mac: --fake-node: trojan node \"fake\" on 127.0.0.1:{port}");
                    sv_net::set_live_nodes(vec![sv_model::Node::new(
                        0,
                        "fake".to_string(),
                        "127.0.0.1".to_string(),
                        port,
                        sv_net::fake::PASSWORD.to_string(),
                        sv_net::fake::SNI.to_string(),
                        true,
                    )]);
                }
                Err(e) => {
                    let why = format!("fake trojan node did not start: {e}");
                    eprintln!("relay-mac: {why}");
                    *running.tun_note.lock().expect("tun_note poisoned") = why;
                    running
                        .running
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    return true;
                }
            }
        }
        match sv_net::relay_mac::run(sv_net::relay_mac::MacRelayArgs { seconds: 0 }) {
            Ok(report) => {
                // The run prints its own per-category lines. Returning while no
                // stop was requested means the data path died (its error list
                // says how), and the panel must say that instead of looking
                // healthy. A user stop leaves the note alone: the engine is
                // already on its way out.
                if !sv_net::stop_requested() {
                    if let Some(first) = report.errors.first() {
                        *running.tun_note.lock().expect("tun_note poisoned") =
                            format!("数据面已停止：{first}");
                    }
                }
            }
            Err(e) => {
                eprintln!("relay-mac: {e}");
                *running.tun_note.lock().expect("tun_note poisoned") = e;
            }
        }
        running
            .running
            .store(false, std::sync::atomic::Ordering::Relaxed);
        true
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (running, fake_node);
        false
    }
}

/// Marks the relay thread as returned for the watchdog, on every way out of the
/// thread body — including the early returns for a missing profile.
struct RelayFinishedGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for RelayFinishedGuard {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

fn new_token() -> String {
    let mut buf = [0u8; 16];
    if getrandom::getrandom(&mut buf).is_err() {
        // Fall back to time+pid only if the OS RNG is unavailable.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0) as u64;
        let mixed = nanos ^ ((std::process::id() as u64) << 32);
        return format!("{:032x}", mixed as u128 * 0x9e37_79b9_7f4a_7c15);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / 1024.0 / 1024.0 / 1024.0
}

fn render_table(sub: &Subscription) -> String {
    let mut s = String::new();
    let m = &sub.meta;
    if let Some(a) = &m.account {
        s.push_str(&format!("账号: {a}\n"));
    }
    if let Some(p) = &m.plan {
        s.push_str(&format!("套餐: {p}"));
        if let Some(d) = m.expires_in_days {
            s.push_str(&format!("（剩余 {d} 天）"));
        }
        s.push('\n');
    }
    if let (Some(left), Some(total)) = (m.traffic_left, m.traffic_total) {
        s.push_str(&format!(
            "剩余: {:.1} GiB / {:.1} GiB\n",
            gib(left),
            gib(total)
        ));
    }
    if let Some(d) = m.reset_day {
        s.push_str(&format!("重置: 每月{d}日\n"));
    }
    if let Some(t) = &m.server_time {
        s.push_str(&format!("服务端时间: {t}\n"));
    }
    s.push_str(&format!("\n节点 ({}):\n", sub.nodes.len()));
    for n in &sub.nodes {
        s.push_str(&format!(
            "  {:<6} {:<44} {}:{}\n",
            format!("{}x", n.cost_multiplier),
            n.name,
            n.server,
            n.port
        ));
    }
    s.push_str(&format!("\n组 ({}):\n", sub.groups.len()));
    for g in &sub.groups {
        s.push_str(&format!(
            "  {} [{:?}] {} 成员{}\n",
            g.name,
            g.kind,
            g.members.len(),
            if g.dropped.is_empty() {
                String::new()
            } else {
                format!("，丢弃伪节点{}", g.dropped.len())
            }
        ));
    }
    s.push_str(&format!("\n基础规则: {}\n", sub.base_rules.len()));
    if !m.unparsed.is_empty() {
        s.push_str("\n未识别文案:\n");
        for u in &m.unparsed {
            s.push_str(&format!("  {u}\n"));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn previous_token_reuses_only_a_long_token_from_engine_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("engine.json");
        let good = "a".repeat(32);
        std::fs::write(&path, format!(r#"{{"port":5000,"token":"{good}"}}"#)).unwrap();
        assert_eq!(previous_token(Some(&path)), Some(good));
        std::fs::write(&path, r#"{"port":5000,"token":"short"}"#).unwrap();
        assert_eq!(previous_token(Some(&path)), None);
        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(previous_token(Some(&path)), None);
        assert_eq!(previous_token(None), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_memory_fields_maps_footprint_to_private_and_leaves_pagefile_zero() {
        assert_eq!(mac_memory_fields(1234, 999), (1234, 999, 0));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_memory_snapshot_reports_the_test_process_footprint() {
        let Some((private, working, pagefile)) = memory_snapshot() else {
            panic!("proc_pid_rusage must succeed for the current process");
        };
        assert!(private > 0, "physical footprint must be non-zero");
        assert!(working > 0, "resident size must be non-zero");
        assert_eq!(pagefile, 0, "macOS has no per-process pagefile slot");
    }

    #[test]
    fn logging_is_off_by_default_and_explicitly_enableable() {
        assert_eq!(log_filter(None), "off");
        assert!(!log_enabled(None));
        assert!(!memory_log_enabled(None));
        assert_eq!(log_filter(Some("off")), "off");
        assert_eq!(log_filter(Some("garbage")), "off");
        assert!(!log_enabled(Some("off")));
        assert!(!log_enabled(Some("garbage")));
        assert!(log_enabled(Some("info")));
        assert!(memory_log_enabled(Some("info")));
        assert!(log_filter(Some("info")).starts_with("info,"));
    }

    #[test]
    fn oversized_log_is_truncated_at_runtime() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("run.log");
        let mut writer = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        writer.write_all(&vec![b'x'; 1025]).unwrap();
        assert!(trim_log_if_oversized(&path, 1024).unwrap());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        // The resident writer must keep working after the truncation.
        writer.write_all(b"after").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 5);
        assert!(!trim_log_if_oversized(&path, 1024).unwrap());
    }

    #[test]
    fn table_contains_nodes_and_meta() {
        let text = include_str!("../../sv-sub/tests/fixtures/clash_sanitized.yaml");
        let sub = sv_sub::parse::parse_subscription(text, "2026-11-20T08:00:00Z").unwrap();
        let out = render_table(&sub);
        assert!(out.contains("hk-example-1"));
        assert!(out.contains("2x"));
        assert!(out.contains("账号: user@example.com"));
        assert!(out.contains("剩余: 120.0 GiB / 200.0 GiB"));
        assert!(out.contains("重置: 每月1日"));
    }

    /// The engine's own relay run must never carry a traffic ceiling: the 256
    /// MiB cap was a harness limit that shipped, and a working VPN stopped
    /// capturing mid-session. Only `tun-relay`/`tun-smoke` take one, from the
    /// user's own `--max-mb`.
    #[test]
    fn the_engine_relay_runs_without_a_traffic_cap() {
        assert_eq!(
            ENGINE_RELAY_CAP_MB,
            None,
            "serve must pass None to run_relay; a cap belongs to the tun commands"
        );
    }

    /// The other half of the same rule: the engine's run must not carry a clock
    /// either. A deadline ends the accept loop, and the tail teardown then
    /// deletes every route and drops every flow that was still carrying traffic.
    /// 3600 here meant a rebuild of the machine once an hour; 120 meant one every
    /// two minutes, which users reported as periodic disconnects. The contract
    /// is the Windows relay's; `sv_net::relay` is not built on macOS.
    #[cfg(windows)]
    #[test]
    fn the_engine_relay_run_arms_no_deadline() {
        assert_eq!(
            sv_net::relay::relay_run_budget(ENGINE_RELAY_SECONDS),
            None,
            "serve must pass 0 to run_relay: only quit, the traffic cap or a dead data \
             plane may end it, never a clock"
        );
    }

    /// §10.3: the engine's boot starts the superseded-flow reaper, and that loop
    /// keeps scanning on its own 1 s timer. The probe cadence is per-domain and
    /// measured in minutes, and the confirmation loop only exists while a round is
    /// in flight, so neither can sample a 20 s grace window: if this spawn is
    /// dropped, a retired direct socket stays open forever.
#[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn the_engine_starts_the_superseded_reaper() {
        let before = sv_net::watchdog::reaper_stats().scans;
        spawn_flow_reaper();
        tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
        let scans = sv_net::watchdog::reaper_stats().scans - before;
        assert!(
            scans >= 2,
            "the reaper must scan on `REAPER_SCAN_MS`, got {scans} scans in 2.2 s",
        );
    }

    /// A relay run that ended on its own with no quit request has to be paced.
    /// With no deadline the honest cases are "it held the machine for a long time
    /// and the accept stream closed" (restart promptly) and "it died while coming
    /// up" (back off). Restarting the second case immediately is a route flap:
    /// default routes added and deleted several times a second.
    #[test]
    fn only_a_run_that_held_the_machine_restarts_promptly() {
        assert!(
            relay_run_was_held(true, Duration::from_secs(4000)),
            "a long clean run was a session; reset the backoff"
        );
        assert!(
            !relay_run_was_held(true, Duration::from_millis(5)),
            "a clean run that died at once must be paced, not restarted at once"
        );
        assert!(
            !relay_run_was_held(false, Duration::from_secs(4000)),
            "a failed run is never a session, however long it lasted"
        );
    }

    /// Both tun commands report a failed run through the exit code, so a script
    /// cannot mistake a dead relay for a clean one.
    #[test]
    fn a_failed_tun_report_exits_nonzero() {
        assert_eq!(tun_exit_code(false), Some(1), "a failed run is a failed exit");
        assert_eq!(tun_exit_code(true), None, "a healthy run exits normally");
    }

    /// The panel's subscription address is checked before it is written: a
    /// prefix match let `http://` (no host), a bare hostname, an `ftp://` URL
    /// and a two-line paste through to the fetcher.
    #[test]
    fn only_a_real_http_url_is_stored_as_the_subscription() {
        assert_eq!(
            check_subscription_url("https://example.com/a.yaml").as_deref(),
            Ok("https://example.com/a.yaml")
        );
        assert_eq!(
            check_subscription_url("  http://example.com:8080/a  ").as_deref(),
            Ok("http://example.com:8080/a"),
            "the surrounding blanks are the panel's, not part of the address"
        );
        for bad in [
            "",
            "   ",
            "example.com/a.yaml",
            "ftp://example.com/a.yaml",
            "http://",
            "https://",
            "https://:8080/a.yaml",
            "http://exa mple.com/a.yaml",
            "https://example.com/a.yaml\nhttps://evil.example",
            "https://example.com/a\t.yaml",
        ] {
            assert!(check_subscription_url(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn a_missing_or_broken_smart_file_is_off_not_a_crash() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sv-smart-load-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Missing: an empty model, so the relay pays nothing.
        assert!(load_smart_file(&dir.join("missing.json"), Some("默认"))
            .domains
            .is_empty());

        let good = dir.join("smart.json");
        std::fs::write(
            &good,
            r#"{"version":2,"profiles":[{"group":"默认","domains":[{"domain":"example.com","state":"tunnel"}]}]}"#,
        )
        .unwrap();
        let model = load_smart_file(&good, Some("默认"));
        assert_eq!(model.domains.len(), 1);
        assert_eq!(model.domains[0].state, sv_smart::State::Tunnel);

        // Invalid: still empty, and the bytes are kept beside the file.
        let bad = dir.join("bad.json");
        std::fs::write(&bad, "{not json").unwrap();
        assert!(load_smart_file(&bad, Some("默认")).domains.is_empty());
        assert!(!bad.exists(), "the corrupt file is moved aside");
        assert!(dir.join("bad.json.bad").exists());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_v1_smart_file_migrates_to_the_active_group_once() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-smart-migrate-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::fs::write(
            &path,
            r#"{"version":1,"group_id":"A","resolvers":["8.8.8.8"],"domains":[{"domain":"example.com","state":"tunnel"}]}"#,
        )
        .unwrap();

        let smart = load_smart_file(&path, Some("默认"));
        assert_eq!(smart.domains.len(), 1);
        assert_eq!(smart.resolvers, ["8.8.8.8"]);

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(
            !on_disk.contains("group_id"),
            "the migrated write drops the dead key: {on_disk}"
        );
        let file = sv_smart::SmartFile::from_json(&on_disk).expect("the file is v2 now");
        assert_eq!(file.version, sv_smart::FILE_VERSION);
        assert_eq!(file.profiles.len(), 1);
        assert_eq!(file.for_group("默认").expect("the active group").group, "默认");
        assert_eq!(file.profile_smart("默认").unwrap().resolvers, ["8.8.8.8"]);

        // A second load is a plain read: the bytes stay as they were written.
        let again = load_smart_file(&path, Some("默认"));
        assert_eq!(again.domains.len(), 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), on_disk);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_v2_file_loads_only_the_active_profile() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-smart-active-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"默认","domains":[{"domain":"a.example.com"}]},
                {"group":"工作","domains":[{"domain":"b.example.com"},{"domain":"c.example.com"}]}
            ]}"#,
        )
        .unwrap();

        let active = load_smart_file(&path, Some("工作"));
        assert_eq!(
            active
                .domains
                .iter()
                .map(|entry| entry.domain.as_str())
                .collect::<Vec<_>>(),
            vec!["b.example.com", "c.example.com"],
            "the other profile is stored config, not routing"
        );

        // A group with no profile is smart off, not a crash and not a rewrite.
        let before = std::fs::read_to_string(&path).unwrap();
        let missing = load_smart_file(&path, Some("没有这个组"));
        assert!(missing.domains.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_invalid_active_profile_is_off_and_the_file_stays() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-smart-invalid-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"默认","domains":[{"domain":"localhost"}]},
                {"group":"工作","domains":[{"domain":"b.example.com"}]}
            ]}"#,
        )
        .unwrap();

        let smart = load_smart_file(&path, Some("默认"));
        assert!(
            smart.domains.is_empty(),
            "an unusable active profile turns smart off"
        );
        assert!(path.exists(), "the file is not quarantined");
        assert!(!dir.join("smart.json.bad").exists());
        // The other profile still reads back.
        let other = load_smart_file(&path, Some("工作"));
        assert_eq!(other.domains.len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_policy_is_seeded_and_names_the_migration_group() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-policy-seed-{}-{nonce}", std::process::id()));
        let policy = dir.join("policy.cfg");

        // The engine has to know the active group before it can migrate a v1
        // smart file, so a first run seeds the policy instead of guessing.
        let group = active_group_at(&policy);
        assert!(
            group.as_deref().is_some_and(|g| !g.is_empty()),
            "a seeded policy always has a group"
        );
        assert!(policy.exists(), "the seeded policy is on disk for the panel");

        let smart = dir.join("smart.json");
        std::fs::write(
            &smart,
            r#"{"version":1,"group_id":"A","domains":[{"domain":"example.com"}]}"#,
        )
        .unwrap();
        let smart_model = load_smart_file(&smart, group.as_deref());
        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&smart).unwrap())
            .expect("migrated to v2");
        assert!(
            file.for_group(group.as_deref().unwrap()).is_some(),
            "one profile, the active group"
        );
        assert_eq!(smart_model.domains.len(), 1);

        // An existing policy is read, never overwritten. A valid file needs two
        // gate stages and a decide stage, so the text is a real one.
        std::fs::write(
            &policy,
            "active: 工作\nmiss: direct\n\ngroup: 工作\n[gate] a\nmode: whitelist\n[gate] b\nmode: blacklist\n[decide] c\nANY:  -> tunnel 0\n",
        )
        .unwrap();
        assert_eq!(active_group_at(&policy).as_deref(), Some("工作"));
        let text = std::fs::read_to_string(&policy).unwrap();
        assert_eq!(active_group_at(&policy).as_deref(), Some("工作"));
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), text);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unreadable_policy_is_never_seeded_over_and_keeps_smart_off() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-policy-unreadable-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        // Not UTF-8: reading fails with something other than NotFound, so this
        // is a file that exists and cannot be read, not a first run.
        std::fs::write(&policy, [0xff, 0xfe, b'a', 0x00]).unwrap();
        let before = std::fs::read(&policy).unwrap();

        assert_eq!(
            active_group_at(&policy),
            None,
            "an unreadable policy has no group to report"
        );
        assert_eq!(
            std::fs::read(&policy).unwrap(),
            before,
            "the user's bytes are never replaced by a seed"
        );

        // A v1 store beside it is not migrated into a guessed group, and it is
        // not quarantined either: nothing here is wrong with it.
        let smart = dir.join("smart.json");
        std::fs::write(
            &smart,
            r#"{"version":1,"group_id":"A","domains":[{"domain":"example.com"}]}"#,
        )
        .unwrap();
        let smart_before = std::fs::read_to_string(&smart).unwrap();
        let model = load_smart_file(&smart, active_group_at(&policy).as_deref());
        assert!(model.domains.is_empty(), "smart routing stays off");
        assert_eq!(
            std::fs::read_to_string(&smart).unwrap(),
            smart_before,
            "the store is left exactly as it was"
        );
        assert!(!dir.join("smart.json.bad").exists(), "nothing is quarantined");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The same rule for a file that reads as text but is not a policy: the
    /// seeded group name is a guess about a file the engine **can** read, so a
    /// parse failure keeps smart off exactly like an unreadable file does, and
    /// the v1 store is left for the user to fix.
    #[test]
    fn an_unparsable_policy_keeps_smart_off_and_its_v1_store_alone() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-policy-unparsable-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.cfg");
        // Valid UTF-8, and the parser refuses it: no `group:` chunk, so there is
        // no active group to name and none to migrate into.
        std::fs::write(&policy, "active: 工作\nmiss: direct\n").unwrap();
        let before = std::fs::read(&policy).unwrap();

        assert_eq!(
            active_group_at(&policy),
            None,
            "a policy that does not parse has no group to report"
        );
        assert_eq!(
            std::fs::read(&policy).unwrap(),
            before,
            "the user's bytes are never replaced by a seed"
        );

        let smart = dir.join("smart.json");
        std::fs::write(
            &smart,
            r#"{"version":1,"group_id":"A","domains":[{"domain":"example.com"}]}"#,
        )
        .unwrap();
        let smart_before = std::fs::read_to_string(&smart).unwrap();
        let model = load_smart_file(&smart, active_group_at(&policy).as_deref());
        assert!(model.domains.is_empty(), "smart routing stays off");
        assert_eq!(
            std::fs::read_to_string(&smart).unwrap(),
            smart_before,
            "the v1 store is not migrated into a guessed group"
        );
        assert!(!dir.join("smart.json.bad").exists(), "nothing is quarantined");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The routing snapshot and the curve store are process-wide, so the tests
    /// that publish one must not run against each other.
    static ROUTING_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// An allowed startup sync must reach the hosts writer. When
    /// `SMARTVPN_HOSTS` (or root) makes the write legal, the permission gate
    /// used to call itself: the first real write on macOS overflowed the stack
    /// before the engine could publish its control endpoint, so the daemon
    /// restarted forever. A stale managed block in the temp hosts file proves
    /// the writer actually ran, not merely that the gate returned.
    #[test]
    fn an_allowed_startup_sync_reaches_the_writer_instead_of_recursing() {
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sv-sync-allowed-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        std::fs::write(
            &hosts,
            format!(
                "127.0.0.1 localhost\n{}\n",
                sv_smart::block(&[sv_smart::Entry {
                    ip: "127.0.0.2".parse().unwrap(),
                    names: vec!["sync-recursion.example".to_string()],
                }])
            ),
        )
        .unwrap();
        std::env::set_var("SMARTVPN_HOSTS", &hosts);
        // An empty live model: the sync must take the stale block back out.
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(sv_smart::Smart::default()),
        });
        sync_hosts_if_allowed();
        let outcome = sv_net::hosts_sync::last_outcome().expect("a startup sync ran");
        assert!(outcome.applied, "the allowed sync must reach the writer: {outcome:?}");
        let text = std::fs::read_to_string(&hosts).unwrap();
        assert!(
            !text.contains(sv_smart::START_MARKER),
            "the stale managed block must be cleared by this sync: {text}"
        );
        std::env::remove_var("SMARTVPN_HOSTS");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn startup_removes_a_legacy_curve_file() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-legacy-curve-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart-baseline.json");
        std::fs::write(&path, "{not json").unwrap();
        remove_legacy_curve_file(&path);
        assert!(!path.exists(), "the dead curve file is removed");
        remove_legacy_curve_file(&path);
        assert!(!path.exists(), "a second startup is still quiet");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The watcher's digest rule: an edit that only moves another group's slot
    /// must not reinstall the live profile or bump the epoch — and the same
    /// digest must still notice an edit to the live one.
    #[test]
    fn a_change_to_another_group_does_not_reload_the_live_profile() {
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("sv-watch-digest-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");

        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"}]}
            ]}"#,
        )
        .unwrap();
        let model = load_smart_file(&path, Some("A"));
        let epoch = sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::clone(&model),
        });
        let mut watch = LiveWatch {
            digest: profile_digest(Some("A"), &model),
            group: "A".into(),
        };

        // The panel saved group B: the file moved, the live profile did not.
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"},{"domain":"new.example.com"}]}
            ]}"#,
        )
        .unwrap();
        assert!(
            !reload_smart_if_changed(&path, Some("A"), &mut watch),
            "an inactive profile changes nothing"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.epoch, epoch, "no install means no epoch bump");
        assert_eq!(live.profile, "A");
        assert_eq!(
            live.smart
                .domains
                .iter()
                .map(|entry| entry.domain.as_str())
                .collect::<Vec<_>>(),
            vec!["a.example.com"],
            "the live model is exactly what startup installed"
        );

        // The other direction: the live profile's own body moved.
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"},{"domain":"c.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"}]}
            ]}"#,
        )
        .unwrap();
        let after = load_smart_file(&path, Some("A"));
        assert_ne!(
            profile_digest(Some("A"), &after),
            watch.digest,
            "an edit to the live profile is a reload"
        );

        // Leave the process-wide routing without a profile for the other tests.
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(sv_smart::Smart::default()),
        });
        std::fs::remove_dir_all(&dir).ok();
    }

    /// §7/§14.2: the live row carries the facts of the round that owns the
    /// name's slot. The `round` object names the published outcome as the probe
    /// layer decided it — `alternative`/`tunnel`/`no-alternative`/`inconclusive`
    /// — while `running` means the slot is still measuring. A route-named
    /// outcome only publishes with its §7 rev, so the one-word `receipt` says
    /// "verified" exactly then; `round_publication` collapses a refused
    /// receipt, an unvalidated tunnel and a round that measured nothing into
    /// one `Inconclusive`, so the summary names that state by what the layer
    /// can actually see — "inconclusive" — never a refusal it cannot prove.
    #[test]
    fn the_row_carries_the_slots_round_facts() {
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut model = sv_smart::Smart::default();
        model.domains.push(sv_smart::Domain::new("receipt.example"));
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "rcp",
            smart: Arc::new(model),
        });

        // Nothing ever opened a slot for this name: no round, no receipt.
        assert!(round_json("rcp", "receipt.example").is_none());
        assert_eq!(round_receipt("rcp", "receipt.example"), "none");
        let slot = sv_net::probe::begin_round("rcp", "receipt.example", sv_net::probe::RoundOrigin::Normal)
            .expect("the live row opens a slot");
        // A round still measuring: running, opened against the live rev, with
        // an age on the probe clock.
        let running = round_json("rcp", "receipt.example").expect("the slot is there");
        assert_eq!(running["outcome"], "running");
        assert_eq!(running["base_rev"], slot.base_rev);
        assert_eq!(running["validated_rev"], 0u64, "nothing has committed yet");
        assert_eq!(running["joined"], 0u64, "nobody has joined this slot");
        assert!(running["age_ms"].is_number(), "the age rides the probe clock: {running}");
        // A round still measuring has issued nothing yet.
        assert_eq!(round_receipt("rcp", "receipt.example"), "none");
        sv_net::probe::publish_round_outcome(
            "rcp",
            "receipt.example",
            sv_net::probe::Outcome::NoAlternative,
            0,
            slot.token(),
        );
        assert_eq!(
            round_json("rcp", "receipt.example").unwrap()["outcome"],
            "no-alternative",
            "a measured answer is named, not guessed at"
        );
        assert_eq!(
            round_receipt("rcp", "receipt.example"),
            "none",
            "a measured `nothing better` is an answer with no receipt"
        );

        let slot = sv_net::probe::begin_round("rcp", "receipt.example", sv_net::probe::RoundOrigin::Normal).unwrap();
        let route = sv_net::route_id("receipt.example").expect("the installed row has a route");
        sv_net::probe::publish_round_outcome(
            "rcp",
            "receipt.example",
            sv_net::probe::Outcome::Alternative { route },
            9,
            slot.token(),
        );
        let verified = round_json("rcp", "receipt.example").unwrap();
        assert_eq!(verified["outcome"], "alternative");
        assert_eq!(verified["validated_rev"], 9u64, "the §7 rev the round committed at");
        assert_eq!(
            round_receipt("rcp", "receipt.example"),
            "verified",
            "a route-named outcome only ever publishes with its §7 rev"
        );
        // A flow joining the published slot shows in the coverage count.
        sv_net::probe::join_round("rcp", "receipt.example", 123)
            .expect("the published slot answers joiners too");
        assert_eq!(
            round_json("rcp", "receipt.example").unwrap()["joined"],
            1u64,
            "the join set is visible"
        );

        let slot = sv_net::probe::begin_round("rcp", "receipt.example", sv_net::probe::RoundOrigin::Normal).unwrap();
        sv_net::probe::publish_round_outcome(
            "rcp",
            "receipt.example",
            sv_net::probe::Outcome::Inconclusive,
            0,
            slot.token(),
        );
        assert_eq!(
            round_json("rcp", "receipt.example").unwrap()["outcome"],
            "inconclusive",
            "the collapsed finish is named honestly"
        );
        assert_eq!(
            round_receipt("rcp", "receipt.example"),
            "inconclusive",
            "the summary claims no refusal the layer cannot see"
        );

        // Leave the process-wide routing without a profile for the other tests.
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(sv_smart::Smart::default()),
        });
    }

    /// §23: the card's `diagnostics` is the live pool and reaper counters, not
    /// a frozen shape: the moment a commit pools flows, the card counts them.
    #[cfg(windows)]
    #[test]
    fn the_card_counters_follow_the_pool() {
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{pool_superseded, superseded_pool_stats, SupersedeReason};
        let _pool = pool_guard();
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 13 };
        let other = RouteId { state: sv_smart::State::Free, pin_fp: 14 };
        let published = RouteId { state: sv_smart::State::Free, pin_fp: 15 };
        let (_guards, _ctls) =
            stalled_trio("diagnostics.example", "203.0.113.61", route, other);
        let before = selection_diagnostics();
        assert_eq!(
            before["superseded_pool"]["entries"],
            superseded_pool_stats(Instant::now()).entries as u64,
            "the card reads the same pool the engine decides on"
        );
        for key in ["scans", "closed", "deferred_by_cap", "dropped_ended", "panics"] {
            assert!(
                before["reaper"][key].is_number(),
                "the reaper block carries {key}: {before}"
            );
        }
        let pooled = pool_superseded(
            "A",
            "diagnostics.example",
            9,
            published,
            SupersedeReason::Failure,
            Instant::now(),
        );
        assert_eq!(pooled, 3, "every direct flow of that name rides the retired selection");
        let after = selection_diagnostics();
        assert_eq!(
            after["superseded_pool"]["entries"].as_u64(),
            Some(before["superseded_pool"]["entries"].as_u64().unwrap() + 3),
            "the pooled flows show up in the card's count"
        );
    }

    /// The cross-group guard: a hand-edit moved `active:` to B, but no
    /// activation ran, so the engine still routes A. The tick must not install
    /// B's model under A's pipeline, A's probe rows and A's hosts records — it
    /// follows the live profile instead, and a later edit to A's own slot still
    /// lands while the file keeps naming B.
    #[test]
    fn a_hand_moved_active_line_never_installs_another_group() {
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sv-watch-cross-group-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        // The follow path installs, and an install syncs hosts: keep that write
        // inside the temp dir.
        std::env::set_var("SMARTVPN_HOSTS", dir.join("hosts"));
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"}]}
            ]}"#,
        )
        .unwrap();

        // Startup: A is live, and the watcher is anchored on that install.
        let model = load_smart_file(&path, Some("A"));
        let epoch = sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::clone(&model),
        });
        let mut watch = LiveWatch {
            digest: profile_digest(Some("A"), &model),
            group: "A".into(),
        };

        // The tick after the hand-edit: the file names B, the engine routes A.
        assert!(
            !reload_smart_if_changed(&path, Some("B"), &mut watch),
            "the file's active group is not the live one, so nothing installs"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.epoch, epoch, "no install means no epoch bump");
        assert_eq!(live.profile, "A", "the live pair did not move");
        assert!(
            live.smart
                .domains
                .iter()
                .any(|entry| entry.domain == "a.example.com"),
            "A's model is still live: {:?}",
            live.smart.domains
        );
        assert!(
            !live.smart
                .domains
                .iter()
                .any(|entry| entry.domain == "b.example.com"),
            "B's model must not be installed under A's pipeline"
        );

        // Following the live profile is not a frozen watcher: an edit to A's own
        // slot lands, while the policy still names B.
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"},{"domain":"c.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"}]}
            ]}"#,
        )
        .unwrap();
        assert!(
            reload_smart_if_changed(&path, Some("B"), &mut watch),
            "an edit to the live profile is still a reload"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.epoch, epoch + 1, "exactly one install");
        assert_eq!(live.profile, "A", "and it is still A");
        assert!(
            live.smart
                .domains
                .iter()
                .any(|entry| entry.domain == "c.example.com"),
            "the edit landed: {:?}",
            live.smart.domains
        );
        assert!(
            !live.smart
                .domains
                .iter()
                .any(|entry| entry.domain == "b.example.com"),
            "B stays out of the live model"
        );

        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(sv_smart::Smart::default()),
        });
        std::env::remove_var("SMARTVPN_HOSTS");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The watcher against a confirmed activation. Activation installed group
    /// B's profile together with B's pipeline (one write) and pruned the failure
    /// counters down to B's rows. The next tick still believes A is live, so its
    /// digest differs — and it must not re-install B from the store: that would
    /// prune those counters again, bump the epoch and re-sync hosts for
    /// nothing. It anchors on the live pair instead, and still notices a later
    /// edit to B's own slot.
    #[test]
    fn a_tick_after_an_activation_anchors_on_the_live_pair() {
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sv-watch-activate-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        // The reload path syncs hosts: keep that write inside the temp dir.
        std::env::set_var("SMARTVPN_HOSTS", dir.join("hosts"));
        const STORE: &str = r#"{"version":2,"profiles":[
            {"group":"A","domains":[{"domain":"a.example.com"}]},
            {"group":"B","domains":[{"domain":"b.example.com"}]}
        ]}"#;
        std::fs::write(&path, STORE).unwrap();

        // Startup: A is live and the watcher is anchored on that install.
        let model = load_smart_file(&path, Some("A"));
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::clone(&model),
        });
        let mut watch = LiveWatch {
            digest: profile_digest(Some("A"), &model),
            group: "A".into(),
        };

        // The activation, exactly as sv_net::routing::activate leaves it: both
        // halves in one write.
        let file = sv_smart::SmartFile::from_json(STORE).expect("a v2 store");
        let mut pipeline = sv_rules::policy::Policy::seeded()
            .active_pipeline()
            .cloned()
            .expect("the seeded policy has a group");
        pipeline.decide.name = "激活".into();
        let activated = sv_net::install_routing(sv_net::RoutingUpdate::Activate {
            profile: "B",
            smart: Arc::new(file.profile_smart("B").expect("B has a profile")),
            pipeline: Arc::new(pipeline),
        });
        // The tick: the watcher still believes A, the policy now says B.
        assert!(
            !reload_smart_if_changed(&path, Some("B"), &mut watch),
            "an activation already installed the live profile"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.epoch, activated, "the tick must not install again");
        assert_eq!(live.profile, "B");
        assert_eq!(
            live.pipeline.decide.name, "激活",
            "the policy half stays with the profile it was activated with"
        );
        // The anchor is real, not a frozen digest: an edit to B's own slot is a
        // reload again.
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"},{"domain":"new.example.com"}]}
            ]}"#,
        )
        .unwrap();
        assert!(
            reload_smart_if_changed(&path, Some("B"), &mut watch),
            "an edit to the live profile after the anchor is still a reload"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.profile, "B");
        assert!(
            live.smart
                .domains
                .iter()
                .any(|entry| entry.domain == "new.example.com"),
            "the edit landed in the live model"
        );

        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(sv_smart::Smart::default()),
        });
        std::env::remove_var("SMARTVPN_HOSTS");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The other side of the anchor: an edit to the group that was just
    /// activated, landing before that group's first tick. The store no longer
    /// matches what activation installed, so the tick installs it — exactly once
    /// — and the following quiet tick installs nothing.
    #[test]
    fn an_edit_before_the_first_tick_after_an_activation_still_installs() {
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sv-watch-activate-edit-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_HOSTS", dir.join("hosts"));
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"}]}
            ]}"#,
        )
        .unwrap();

        let model = load_smart_file(&path, Some("A"));
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::clone(&model),
        });
        let mut watch = LiveWatch {
            digest: profile_digest(Some("A"), &model),
            group: "A".into(),
        };

        let file = sv_smart::SmartFile::from_json(&std::fs::read_to_string(&path).unwrap())
            .expect("a v2 store");
        let mut pipeline = sv_rules::policy::Policy::seeded()
            .active_pipeline()
            .cloned()
            .expect("the seeded policy has a group");
        pipeline.decide.name = "激活".into();
        let activated = sv_net::install_routing(sv_net::RoutingUpdate::Activate {
            profile: "B",
            smart: Arc::new(file.profile_smart("B").expect("B has a profile")),
            pipeline: Arc::new(pipeline),
        });

        // The panel edits B's slot before the watcher wakes for this group.
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]},
                {"group":"B","domains":[{"domain":"b.example.com"},{"domain":"new.example.com"}]}
            ]}"#,
        )
        .unwrap();
        assert!(
            reload_smart_if_changed(&path, Some("B"), &mut watch),
            "an edit to the just-activated group is not already live"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.epoch, activated + 1, "exactly one install");
        assert_eq!(live.profile, "B", "the activated group stays live");
        assert_eq!(
            live.pipeline.decide.name, "激活",
            "the activated policy survives the model install"
        );
        assert!(
            live.smart
                .domains
                .iter()
                .any(|entry| entry.domain == "new.example.com"),
            "the edit landed: {:?}",
            live.smart.domains
        );

        assert!(
            !reload_smart_if_changed(&path, Some("B"), &mut watch),
            "the edit is live now"
        );
        assert_eq!(
            sv_net::routing::routing_snapshot().epoch,
            activated + 1,
            "a quiet tick installs nothing"
        );

        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(sv_smart::Smart::default()),
        });
        std::env::remove_var("SMARTVPN_HOSTS");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The anchor must never swallow a real edit. A reload (or the relay
    /// watcher, or startup) installs only the policy half: the epoch moves, the
    /// live profile does not. An edit to that same profile afterwards is still a
    /// reload — exactly once — and the tick after it is quiet.
    #[test]
    fn a_pipeline_only_install_never_anchors_a_real_edit_away() {
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sv-watch-pipeline-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("smart.json");
        std::env::set_var("SMARTVPN_HOSTS", dir.join("hosts"));
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"}]}
            ]}"#,
        )
        .unwrap();

        let model = load_smart_file(&path, Some("A"));
        let epoch = sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::clone(&model),
        });
        let mut watch = LiveWatch {
            digest: profile_digest(Some("A"), &model),
            group: "A".into(),
        };

        // A reload: only the policy half moves, and the epoch moves with it.
        let mut pipeline = sv_rules::policy::Policy::seeded()
            .active_pipeline()
            .cloned()
            .expect("the seeded policy has a group");
        pipeline.decide.name = "重载".into();
        let reloaded = sv_net::install_routing(sv_net::RoutingUpdate::Pipeline(Arc::new(pipeline)));
        assert!(reloaded > epoch, "a pipeline-only install bumps the epoch");

        // The user edits the live profile's own slot.
        std::fs::write(
            &path,
            r#"{"version":2,"profiles":[
                {"group":"A","domains":[{"domain":"a.example.com"},{"domain":"c.example.com"}]}
            ]}"#,
        )
        .unwrap();
        assert!(
            reload_smart_if_changed(&path, Some("A"), &mut watch),
            "a real edit after a pipeline-only install still installs"
        );
        let live = sv_net::routing::routing_snapshot();
        assert_eq!(live.epoch, reloaded + 1, "exactly one install");
        assert_eq!(live.profile, "A", "the same group stays live");
        assert_eq!(
            live.pipeline.decide.name, "重载",
            "the reloaded policy survives the model install"
        );
        assert!(
            live.smart
                .domains
                .iter()
                .any(|entry| entry.domain == "c.example.com"),
            "the edit landed: {:?}",
            live.smart.domains
        );

        // The next tick sees the same bytes: nothing moved, nothing installs.
        assert!(
            !reload_smart_if_changed(&path, Some("A"), &mut watch),
            "the edit is already live"
        );
        assert_eq!(
            sv_net::routing::routing_snapshot().epoch,
            reloaded + 1,
            "a quiet tick installs nothing"
        );
        // Neither the reload nor the install recreates the curve file a
        // pre-removal build kept beside the store.
        assert!(
            !path.with_file_name("smart-baseline.json").exists(),
            "a reload leaves no legacy curve file behind"
        );

        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "",
            smart: Arc::new(sv_smart::Smart::default()),
        });
        std::env::remove_var("SMARTVPN_HOSTS");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn token_is_hex_and_varies() {
        let a = new_token();
        let b = new_token();
        assert_eq!(a.len(), 32, "128-bit token in hex");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn startup_sequence_repairs_then_installs_then_syncs_once() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sv-startup-{}-{nonce}", std::process::id()));
        let path = dir.join("missing.json");
        let events = std::cell::RefCell::new(Vec::new());

        let (smart, gen) = startup_hosts_at(
            Some(&path),
            Some("默认"),
            || events.borrow_mut().push("repair"),
            |model, group| {
                assert_eq!(group, "默认", "the install names the profile it loaded");
                assert!(model.domains.is_empty(), "a missing file installs an empty model");
                events.borrow_mut().push("install");
                7
            },
            || events.borrow_mut().push("sync"),
        );

        assert_eq!(*events.borrow(), vec!["repair", "install", "sync"]);
        assert_eq!(gen, 7);
        assert!(smart.domains.is_empty());
    }

    fn run_self_exit_with_fake_control_port() -> (usize, bool) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let accept = {
            let hits = hits.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok(_) => {
                            hits.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
        };

        let cleaned = Arc::new(AtomicBool::new(false));
        *SELF_EXIT_CLEANUP.lock().unwrap_or_else(|e| e.into_inner()) = {
            let cleaned = cleaned.clone();
            Some(Box::new(move || cleaned.store(true, Ordering::SeqCst)))
        };
        exit_engine_self();
        stop.store(true, Ordering::SeqCst);
        let _ = accept.join();

        (hits.load(Ordering::SeqCst), cleaned.load(Ordering::SeqCst))
    }

    #[test]
    fn exit_engine_self_never_touches_the_control_port() {
        let (hits, cleaned) = run_self_exit_with_fake_control_port();
        assert!(cleaned, "self exit still runs the bounded hosts clear");
        assert_eq!(hits, 0, "self exit must not POST /api/quit at its own port");
    }

    fn run_external_stop_against_open_port() -> (Result<(), String>, bool) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let accept = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            let mut buf = [0u8; 512];
                            let _ = s.read(&mut buf);
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
        };

        let engine = PublishedEngine {
            pid: std::process::id(),
            port,
            token: Some("t0k".into()),
        };
        let result = stop_external_engine(&engine);
        // The caller's contract: clear only after `Ok`, never after `Err`.
        let cleared = result.is_ok();
        stop.store(true, Ordering::SeqCst);
        let _ = accept.join();
        (result, cleared)
    }

    #[test]
    fn an_open_port_makes_the_external_stop_err_and_clear_nothing() {
        let (result, cleared) = run_external_stop_against_open_port();
        assert!(result.is_err(), "a live port must not look stopped: {result:?}");
        assert!(!cleared, "the caller must not clear while the engine is live");
    }

    /// A wedged engine's listen backlog still completes TCP handshakes, so a
    /// probe that only connects calls it alive and `repair` refuses to clean up
    /// the machine. The probe has to ask something and get an answer.
    #[test]
    fn a_port_that_accepts_but_never_answers_is_not_an_answer() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // Nobody accepts: the connection is taken from the backlog, which is
        // exactly what a bare connect mistakes for a live engine.
        assert!(
            !control_port_answers(port, Duration::from_millis(300)),
            "an open port with no response must read as stalled"
        );
        drop(listener);
    }

    /// Any response at all — even an error status — proves the accept loop and a
    /// handler are running: slow, not stalled, and `repair` must not kill it.
    #[test]
    fn a_port_that_answers_a_request_is_alive() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Read the request first, the way a real handler does: closing with
            // unread bytes in the queue makes Windows answer with a reset instead
            // of the response, which would test the wrong thing.
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n");
        });
        assert!(
            control_port_answers(port, Duration::from_millis(1500)),
            "a reply means the engine is answering"
        );
        serve.join().unwrap();
    }

    /// The watchdog must not sweep while the relay is still inside its silence
    /// bound, and must sweep *before* it ends the process once the bound is
    /// exceeded. A virtual clock makes the bound exact without anyone waiting.
    #[test]
    fn the_watchdog_sweeps_only_past_the_bound_and_before_exiting() {
        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let ticks = std::cell::Cell::new(0u32);
        run_watchdog(
            &|| true, // the quit request is already out (QUIT_REQ, set by the control plane)
            &|| 0, // the relay thread never comes back, and never makes progress
            &|| true, // the fallback sweep is still unclaimed
            &|| false, // the relay thread never comes back
            &|| false, // the engine never reported a clean shutdown
            Duration::from_secs(5),
            Duration::from_millis(100),
            &|d| {
                assert_eq!(d, Duration::from_millis(100), "the poll step is fixed");
                ticks.set(ticks.get() + 1);
            },
            &|| {
                events.lock().unwrap().push("cleanup".into());
                vec!["routes swept".into()]
            },
            &|code| events.lock().unwrap().push(format!("exit {code}")),
        );
        assert_eq!(
            ticks.get() + 1,
            50,
            "the sweep fires on the 50th look: exactly the 5s bound of silence"
        );
        assert_eq!(
            *events.lock().unwrap(),
            ["cleanup", "exit 1"],
            "the routes are swept before the process is ended"
        );
    }

    /// A relay that is slow but working must not be cut off: each heartbeat
    /// resets the silence clock, so 20 polls of a 300 ms bound pass without a
    /// sweep. This is the case a fixed wall-clock bound got wrong.
    #[test]
    fn the_watchdog_stands_down_while_the_relay_keeps_making_progress() {
        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let beats = std::cell::Cell::new(0u32);
        let polls = std::cell::Cell::new(0u32);
        run_watchdog(
            &|| true,
            &|| {
                beats.set(beats.get() + 1);
                beats.get() as u64
            },
            &|| true,
            &|| false,
            // Stands down only because the heartbeat keeps moving: give the loop
            // its own way out so the test cannot hang.
            &|| {
                polls.set(polls.get() + 1);
                polls.get() >= 20
            },
            Duration::from_millis(300),
            Duration::from_millis(100),
            &|_| {},
            &|| {
                events.lock().unwrap().push("cleanup".into());
                Vec::new()
            },
            &|code| events.lock().unwrap().push(format!("exit {code}")),
        );
        assert_eq!(
            *events.lock().unwrap(),
            Vec::<String>::new(),
            "a relay that keeps beating is never swept or ended"
        );
        assert!(
            polls.get() >= 20,
            "20 polls is far past the 300ms silence bound: {:?}",
            polls.get()
        );
    }

    /// Two sweeps over the same route table is how a cleanup ends up
    /// half-deleted, so the second claimant stands down instead of racing.
    #[test]
    fn the_watchdog_does_not_race_the_shutdown_path_for_the_sweep() {
        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        run_watchdog(
            &|| true,
            &|| 0,
            &|| false, // the shutdown path already owns the sweep
            &|| false,
            &|| false,
            Duration::from_millis(300),
            Duration::from_millis(100),
            &|_| {},
            &|| {
                events.lock().unwrap().push("cleanup".into());
                Vec::new()
            },
            &|code| events.lock().unwrap().push(format!("exit {code}")),
        );
        assert!(
            events.lock().unwrap().is_empty(),
            "the watchdog must not sweep a second time, nor exit under the sweep"
        );
    }

    /// The claim is process-wide, not per watchdog: serve and the watchdog thread
    /// both ask, exactly one of them gets to run the sweep.
    #[test]
    fn only_one_fallback_sweep_is_allowed_per_process() {
        assert!(
            claim_fallback_teardown(),
            "the first claimant owns the fallback sweep"
        );
        assert!(
            !claim_fallback_teardown(),
            "nobody else may run it over the same routes"
        );
    }

    /// A relay that unwinds on its own needs no sweep: the watchdog stands down
    /// without touching the routing or the process.
    #[test]
    fn the_watchdog_stands_down_when_the_relay_thread_returns() {
        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let ticks = std::cell::Cell::new(0u32);
        run_watchdog(
            &|| true,
            &|| 0,
            &|| true,
            &|| true,
            &|| false,
            Duration::from_secs(5),
            Duration::from_millis(100),
            &|_| ticks.set(ticks.get() + 1),
            &|| {
                events.lock().unwrap().push("cleanup".into());
                Vec::new()
            },
            &|code| events.lock().unwrap().push(format!("exit {code}")),
        );
        assert_eq!(ticks.get(), 0);
        assert!(events.lock().unwrap().is_empty(), "no sweep, no exit");
    }

    /// Guardrail: a shutdown the engine completed itself must never be preempted
    /// by the watchdog, even if the relay thread is still parked. Without this
    /// cancellation every normal exit risks a second sweep and a forced exit.
    #[test]
    fn the_watchdog_stands_down_on_a_clean_shutdown() {
        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        run_watchdog(
            &|| true,
            &|| 0,
            &|| true,
            &|| false, // the relay thread never returns
            &|| true, // but the engine says its teardown is done
            Duration::from_secs(5),
            Duration::from_millis(100),
            &|_| {},
            &|| {
                events.lock().unwrap().push("cleanup".into());
                Vec::new()
            },
            &|code| events.lock().unwrap().push(format!("exit {code}")),
        );
        assert!(
            events.lock().unwrap().is_empty(),
            "a clean shutdown must not be swept or ended by the watchdog"
        );
    }

    /// Nothing happens before the quit request: an engine that is simply running
    /// must never be torn down by its own watchdog. The trigger is `QUIT_REQ`
    /// (set synchronously by the control plane), never `sv_net::stop_requested`,
    /// which a wedged runtime never reaches.
    #[test]
    fn the_watchdog_waits_for_the_quit_request() {
        let polls = std::cell::Cell::new(0u32);
        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        run_watchdog(
            &|| {
                polls.set(polls.get() + 1);
                polls.get() >= 4
            },
            &|| 0,
            &|| true,
            &|| false,
            &|| false,
            Duration::from_secs(5),
            Duration::from_millis(100),
            &|_| {},
            &|| {
                events.lock().unwrap().push("cleanup".into());
                Vec::new()
            },
            &|code| events.lock().unwrap().push(format!("exit {code}")),
        );
        assert_eq!(polls.get(), 4, "it polls until the quit request lands");
        assert_eq!(
            *events.lock().unwrap(),
            ["cleanup", "exit 1"],
            "and only then starts its own bound"
        );
    }

    /// `/api/state` must carry the drop counter: a bounded queue that drops is
    /// only honest if the panel can see how much it dropped.
    #[test]
    fn state_json_reports_the_takeover_and_the_drop_counter() {
        let out = tun_state_json("等待订阅配置");
        assert_eq!(out["tun_note"], "等待订阅配置");
        assert!(out["tun"].is_boolean());
        assert!(
            out["rx_dropped"].is_number(),
            "the drop counter is part of /api/state: {out}"
        );
        assert!(
            out["resident_sockets"].is_number(),
            "the resident socket gauge is part of /api/state: {out}"
        );
        assert!(out["ipv6"].is_object());
        assert_eq!(
            out["version"],
            env!("CARGO_PKG_VERSION"),
            "the panel shows the running product version from /api/state"
        );
    }

    /// The panel prints an RTT chip as 本机↔节点 or 本机↔目标, so the row has to
    /// say which leg it came from and whether it exists at all. A flow with no
    /// TCP_INFO sample must not arrive with `retrans: 0`: that reads as a clean
    /// link, not as a link nobody measured.
    #[test]
    fn flow_json_carries_the_watchdog_numbers_only_when_they_were_measured() {
        use std::time::Instant;
        let at = Instant::now();
        let mut row = json!({"remote": "203.0.113.9:443"});
        flow_json(
            &mut row,
            &sv_net::flows::FlowStat {
                dial_ms: Some(40), via: "node", ttfb_ms: Some(90), outcome: "stopped", at,
                rtt_ms: Some(183), retrans: Some(7), in_flight: Some(4096),
                last_activity: at, state: "stopped", reset_reason: Some("in-flight-stall"),
            },
        );
        assert_eq!(row["dial_ms"].as_u64(), Some(40), "a measured dial is a chip");
        assert_eq!((row["via"].as_str(), row["flow_state"].as_str()), (Some("node"), Some("stopped")));
        assert_eq!(row["rtt_ms"].as_u64(), Some(183));
        assert_eq!(row["retrans"].as_u64(), Some(7));
        assert_eq!(row["in_flight"].as_u64(), Some(4096));
        assert_eq!(row["reset_reason"].as_str(), Some("in-flight-stall"));
        assert_eq!(row["ttfb_ms"].as_u64(), Some(90));

        // Just dialled: the copy has not sampled anything yet, so the only
        // honest answer is the absence of those keys.
        let mut open = json!({"remote": "203.0.113.9:443"});
        flow_json(
            &mut open,
            &sv_net::flows::FlowStat {
                dial_ms: Some(12), via: "direct", ttfb_ms: None, outcome: "open", at,
                rtt_ms: None, retrans: None, in_flight: None,
                last_activity: at, state: "open", reset_reason: None,
            },
        );
        assert_eq!(open["flow_state"], json!("open"));
        for k in ["rtt_ms", "retrans", "in_flight", "ttfb_ms", "reset_reason"] {
            assert!(open.get(k).is_none(), "{k} was never measured, so it must be absent: {open}");
        }
    }

    /// `retrans: 0` and no `retrans` key at all are different facts: one is a
    /// link the kernel says never retransmitted, the other is a leg nobody could
    /// sample. The numbers are optional on their own now, so the row says which
    /// one it is instead of bundling them behind `rtt_ms`.
    #[test]
    fn flow_json_keeps_a_measured_zero_apart_from_an_absent_sample() {
        use std::time::Instant;
        let at = Instant::now();
        let mut clean = json!({"remote": "203.0.113.14:443"});
        flow_json(
            &mut clean,
            &sv_net::flows::FlowStat {
                dial_ms: Some(30), via: "direct", ttfb_ms: None, outcome: "open", at,
                rtt_ms: Some(0), retrans: Some(0), in_flight: Some(0),
                last_activity: at, state: "open", reset_reason: None,
            },
        );
        assert_eq!(clean["rtt_ms"].as_u64(), Some(0), "a measured zero is still a number");
        assert_eq!(clean["retrans"].as_u64(), Some(0), "so is a measured zero retransmit");
        assert_eq!(clean["in_flight"].as_u64(), Some(0));

        // A row whose sample cannot be read any further reports no retransmit
        // figure at all, rather than the reassuring clean one.
        let mut partial = json!({"remote": "203.0.113.15:443"});
        flow_json(
            &mut partial,
            &sv_net::flows::FlowStat {
                dial_ms: Some(30), via: "node", ttfb_ms: None, outcome: "open", at,
                rtt_ms: Some(41), retrans: None, in_flight: None,
                last_activity: at, state: "stalled", reset_reason: None,
            },
        );
        assert_eq!(partial["rtt_ms"].as_u64(), Some(41));
        assert_eq!(partial["flow_state"].as_str(), Some("stalled"));
        for k in ["retrans", "in_flight"] {
            assert!(
                partial.get(k).is_none(),
                "{k} was never measured, so it must be absent: {partial}"
            );
        }
    }

    /// The dial chip is a millisecond, and `0 ms` reads as a fast handshake. A
    /// row the sampler opened for itself — or a flow the policy rejected before
    /// a socket existed — never dialled anything, so the row must not carry a
    /// dial at all.
    #[test]
    fn flow_json_omits_a_dial_that_was_never_measured() {
        use std::time::Instant;
        let at = Instant::now();
        let mut row = json!({"remote": "203.0.113.13:443"});
        flow_json(
            &mut row,
            &sv_net::flows::FlowStat {
                dial_ms: None, via: "node", ttfb_ms: None, outcome: "open", at,
                rtt_ms: Some(9), retrans: Some(0), in_flight: Some(512),
                last_activity: at, state: "open", reset_reason: None,
            },
        );
        assert!(
            row.get("dial_ms").is_none(),
            "no dial was measured, so the panel gets no chip: {row}",
        );
        assert_eq!(row["via"].as_str(), Some("node"), "the leg it sampled is still known");
    }

    /// `smartvpn repair` with no engine running: the sweep runs immediately,
    /// with nothing to stop. This is the recovery path a killed engine leaves.
    #[test]
    fn repair_sweeps_immediately_when_no_engine_is_running() {
        let swept = std::sync::atomic::AtomicBool::new(false);
        let notes = repair_with_engine_check(
            None,
            &|_| panic!("no engine means there is nothing to stop"),
            &|_| panic!("no engine means there is nothing to identify"),
            &|_| panic!("no engine means there is nothing to kill"),
            &|| {
                swept.store(true, std::sync::atomic::Ordering::SeqCst);
                vec!["routes on SmartVPN adapters: 0 v4 removed".into()]
            },
        )
        .expect("no engine, no reason to refuse");
        assert!(swept.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(notes.len(), 1);
    }

    /// Guardrail: an engine that will not stop is only ended when its identity is
    /// proven. If the pid is not provably this program, nothing is killed — but
    /// the routing sweep still runs, because that is what puts the network back.
    #[test]
    fn repair_never_kills_an_engine_it_cannot_identify_but_still_sweeps() {
        let out = repair_with_engine_check(
            Some(PublishedEngine { pid: 4242, port: 1, token: Some("t".into()) }),
            &|_| Err("stop timed out".into()),
            &|_| Err("pid 4242 runs C:\\Windows\\System32\\svchost.exe, not our exe".into()),
            &|_| panic!("an unidentified pid must never be killed"),
            &|| vec!["routes swept".into()],
        )
        .expect("the routing sweep still runs");
        assert!(
            out[0].starts_with("engine did not stop (stop timed out); NOT killing it:"),
            "{out:?}"
        );
        assert_eq!(out.last().unwrap(), "routes swept");
    }

    /// A stalled engine whose identity checks out is ended by pid, and only then
    /// is the routing swept.
    #[test]
    fn repair_ends_a_verified_stalled_engine_before_sweeping() {
        let killed: Mutex<Vec<u32>> = Mutex::new(Vec::new());
        let out = repair_with_engine_check(
            Some(PublishedEngine { pid: 4242, port: 1, token: Some("t".into()) }),
            &|_| Err("stop timed out".into()),
            &|_| Ok(4242),
            &|pid| {
                killed.lock().unwrap().push(pid);
                Ok(())
            },
            &|| vec!["routes swept".into()],
        )
        .expect("identified, ended, swept");
        assert_eq!(*killed.lock().unwrap(), [4242], "killed by pid, never by name");
        assert!(out[0].contains("engine pid 4242 was stalled"), "{out:?}");
        assert_eq!(out.last().unwrap(), "routes swept");
    }

    /// A kill that fails (access denied, hung kernel thread) is an explicit
    /// failure, and nothing is swept: a live engine still owns those routes.
    #[test]
    fn repair_reports_a_stalled_engine_it_cannot_end_and_sweeps_nothing() {
        let out = repair_with_engine_check(
            Some(PublishedEngine { pid: 4242, port: 1, token: Some("t".into()) }),
            &|_| Err("stop timed out".into()),
            &|_| Ok(4242),
            &|_| Err("taskkill /F /PID 4242 failed: access denied".into()),
            &|| panic!("nothing may be swept while the engine still owns the routes"),
        )
        .unwrap_err();
        assert!(
            out.contains("could not be ended") && out.contains("nothing was swept"),
            "{out}"
        );
    }

    /// An engine that publishes a token keeps the old contract even while it is
    /// still alive: `/api/quit` was delivered and the stalled path had its
    /// chance, so the routing sweep runs. That is the Windows path, unchanged.
    #[test]
    fn repair_still_sweeps_for_a_live_engine_it_asked_to_quit() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let out = repair_with_engine_check(
            Some(PublishedEngine {
                pid: std::process::id(),
                port,
                token: Some("t".into()),
            }),
            &|_| Err("stop timed out".into()),
            &|_| Err("still answers the control port: the engine is slow, not stalled".into()),
            &|_| panic!("an engine that answers its control port is never killed"),
            &|| vec!["routes swept".into()],
        )
        .expect("a tokened engine was asked politely; the sweep still runs");
        assert_eq!(out.last().unwrap(), "routes swept");
    }

    /// The case discovery used to hide: a macOS daemon that had no console
    /// session to hand its token to answers its port, publishes no credential,
    /// and cannot be identified for a kill. Sweeping its routes and hosts under
    /// it leaves the machine captured while looking clean, so the sweep is
    /// refused outright.
    #[cfg(target_os = "macos")]
    #[test]
    fn repair_refuses_to_sweep_under_a_live_engine_that_published_no_token() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let out = repair_with_engine_check(
            Some(PublishedEngine {
                pid: std::process::id(),
                port,
                token: None,
            }),
            &|_| Err("its pid is not provably ours: refusing to signal it".into()),
            &|_| Err("still answers the control port: the engine is slow, not stalled".into()),
            &|_| panic!("an engine that answers its control port is never killed"),
            &|| panic!("nothing may be swept while a tokenless engine owns the routes"),
        )
        .unwrap_err();
        assert!(
            out.contains("published no control token") && out.contains("nothing was swept"),
            "{out}"
        );
    }

    /// The refusal turns on the engine being *alive*, not on the missing token:
    /// once that engine's pid and port are gone the sweep runs as it always did.
    #[test]
    fn repair_sweeps_once_a_tokenless_engine_has_really_stopped() {
        let out = repair_with_engine_check(
            Some(PublishedEngine {
                pid: 4242,
                port: 1,
                token: None,
            }),
            &|engine| {
                assert!(engine.token.is_none(), "stopped by pid, not by /api/quit");
                Ok(())
            },
            &|_| panic!("a stopped engine is not stalled"),
            &|_| panic!("nothing to kill"),
            &|| vec!["routes swept".into()],
        )
        .expect("the tokenless engine is gone, so the sweep may run");
        assert_eq!(out.last().unwrap(), "routes swept");
    }

    /// A macOS daemon that booted before anyone logged in publishes its endpoint
    /// and no token. That is an engine: discovery names its pid and port and
    /// leaves the credential `None`, so `quit` and `repair` see the capture
    /// rather than an empty machine.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_endpoint_with_no_token_is_still_a_published_engine() {
        let dir = tempfile::TempDir::new().unwrap();
        let endpoint = dir.path().join("engine.json");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::fs::write(
            &endpoint,
            format!(
                r#"{{"url":"http://127.0.0.1:{port}/","port":{port},"pid":{}}}"#,
                std::process::id()
            ),
        )
        .unwrap();

        let engine =
            engine_at_endpoint(&endpoint).expect("a live pid and open port name an engine");
        assert_eq!(engine.pid, std::process::id());
        assert_eq!(engine.port, port);
        assert_eq!(engine.token, None, "no token file beside the endpoint");
        assert_eq!(
            engine.url(),
            format!("http://127.0.0.1:{port}/"),
            "the address it really publishes, no invented credential"
        );
        assert_eq!(engine.panel_url(), None, "nothing to authorize a panel with");
        assert!(engine.is_alive());
    }

    /// The same endpoint once a console session appears and the engine hands its
    /// token over: the engine is the same fact, the credential the new one.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_token_file_beside_the_endpoint_adds_the_panel_url() {
        let dir = tempfile::TempDir::new().unwrap();
        let endpoint = dir.path().join("engine.json");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::fs::write(
            &endpoint,
            format!(
                r#"{{"url":"http://127.0.0.1:{port}/","port":{port},"pid":{}}}"#,
                std::process::id()
            ),
        )
        .unwrap();
        std::fs::write(dir.path().join("token"), "t0k\n").unwrap();

        let engine = engine_at_endpoint(&endpoint).expect("the same live endpoint");
        assert_eq!(engine.token.as_deref(), Some("t0k"), "the side file's token");
        assert_eq!(
            engine.panel_url().as_deref(),
            Some(format!("http://127.0.0.1:{port}/#t=t0k").as_str()),
            "the panel URL is the address plus the token"
        );
    }

    /// Liveness is part of discovery: a pid that is gone makes the endpoint
    /// stale, with a token or without one. That is the state `quit` answers by
    /// clearing a stranded hosts section instead of stopping something.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_endpoint_naming_a_dead_pid_is_no_engine() {
        let dir = tempfile::TempDir::new().unwrap();
        let endpoint = dir.path().join("engine.json");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(!pid_alive(pid), "the child must be gone for this to mean anything");
        std::fs::write(
            &endpoint,
            format!(r#"{{"url":"http://127.0.0.1:{port}/","port":{port},"pid":{pid}}}"#),
        )
        .unwrap();

        assert!(
            engine_at_endpoint(&endpoint).is_none(),
            "a dead pid is a stale endpoint, not an engine"
        );
        std::fs::write(dir.path().join("token"), "t0k\n").unwrap();
        assert!(
            engine_at_endpoint(&endpoint).is_none(),
            "a token file does not bring a dead engine back"
        );
    }

    /// `quit` may only signal the pid an endpoint names once that pid is provably
    /// this program. A live process running something else is refused — the same
    /// rule `repair` follows before it kills.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_live_pid_running_something_else_is_never_signalled() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("20")
            .spawn()
            .unwrap();
        let pid = child.id();
        let why = pid_is_our_engine(pid).unwrap_err();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(why.contains("refusing to signal it"), "{why}");
    }

    /// The other side of that gate: this very test binary's pid is provably
    /// ours, so a real `quit` running beside a real engine gets through it.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_pid_of_this_very_program_passes_the_identity_gate() {
        pid_is_our_engine(std::process::id()).expect("our own pid runs this executable");
    }

    /// A tokenless stop that cannot verify the pid says so and signals nothing:
    /// a missing credential is never a licence to kill a stranger.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_tokenless_stop_that_cannot_verify_the_pid_signals_nothing() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(!pid_alive(pid));
        let out = stop_engine_without_token(&PublishedEngine {
            pid,
            port: 1,
            token: None,
        })
        .unwrap_err();
        assert!(
            out.contains("no control token") && out.contains("nothing was stopped"),
            "{out}"
        );
    }

    /// One task, one process: the logon task starts this same exe with
    /// `--boot`, and that process owns the engine, the panel and the tray.
    /// Nothing between the scheduler and the engine goes through a shell.
    #[test]
    fn the_logon_task_starts_the_exe_directly_with_boot() {
        let exe = std::path::Path::new("C:\\Program Files\\SmartVPN\\smartvpn.exe");
        let xml = engine_task_xml(exe, "S-1-5-21-1-2-3-1001");
        assert!(
            xml.contains(r#"<Command>C:\Program Files\SmartVPN\smartvpn.exe</Command>"#),
            "{xml}"
        );
        assert!(xml.contains("<Arguments>--boot</Arguments>"), "{xml}");
        assert!(!xml.contains("cmd.exe"), "no cmd.exe may start the engine: {xml}");
        assert!(!xml.contains("repair"), "repair stays manual: {xml}");
        assert!(!xml.contains("--publish"), "--boot publishes on its own: {xml}");
        assert!(!xml.contains("&amp;"), "no shell chaining left to escape: {xml}");
        assert!(!xml.contains("2>&1"), "no shell redirect: logs go to run.log: {xml}");
    }

    #[test]
    fn the_logon_task_runs_hidden_once_in_the_users_own_session() {
        let exe = std::path::Path::new("C:\\SmartVPN\\smartvpn.exe");
        let xml = engine_task_xml(exe, "S-1-5-21-1-2-3-1001");
        assert!(xml.contains("<LogonTrigger>"), "{xml}");
        assert!(!xml.contains("<BootTrigger>"), "a session-0 process has no tray to show: {xml}");
        assert!(!xml.contains("S-1-5-18"), "no SYSTEM principal: {xml}");
        // The element inside a logon trigger is `UserId` with the SID: the shape
        // Task Scheduler itself stores for the logon tasks on this machine.
        assert!(
            xml.contains(
                "<LogonTrigger><Enabled>true</Enabled><UserId>S-1-5-21-1-2-3-1001</UserId><Delay>PT10S</Delay></LogonTrigger>"
            ),
            "{xml}"
        );
        assert!(
            xml.contains(
                r#"<Principal id="Author"><UserId>S-1-5-21-1-2-3-1001</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal>"#
            ),
            "{xml}"
        );
        assert!(xml.contains("<Hidden>true</Hidden>"), "{xml}");
        assert!(
            xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"),
            "{xml}"
        );
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"), "{xml}");
    }

    /// Install and uninstall touch the one task name and the Startup shortcut
    /// the previous build wrote. Nothing puts a shortcut back: the logon task
    /// carries the tray, so a Startup entry would only start a second one.
    #[test]
    #[cfg(windows)]
    fn the_startup_shortcut_is_only_ever_deleted() {
        let shortcut = legacy_shortcut_path().expect("APPDATA is set for a Windows test run");
        assert!(shortcut.ends_with(r"Startup\SmartVPN.lnk"), "{shortcut:?}");
        let exe = std::path::Path::new("C:\\SmartVPN\\smartvpn.exe");
        let xml = engine_task_xml(exe, "S-1-5-21-1-2-3-1001");
        assert!(!xml.contains("Startup"), "the task must not point at Startup: {xml}");
        assert!(!xml.contains(".lnk"), "{xml}");
    }

    /// The release is one executable: the wintun driver it runs must be the one
    /// in `vendor/`, not whatever happened to sit in a directory.
    #[test]
    #[cfg(windows)]
    fn the_wintun_dll_ships_inside_the_exe() {
        let vendored =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/wintun/wintun.dll");
        let bytes = std::fs::read(&vendored).expect("the vendored driver is readable");
        assert_eq!(WINTUN_DLL, bytes.as_slice(), "the embedded copy is the vendored file");
        assert_eq!(
            sha256_hex(WINTUN_DLL),
            WINTUN_SHA256,
            "the pinned hash is the hash of the embedded driver"
        );
    }

    /// A directory with no driver of its own gets the embedded one, hashed to the
    /// pinned value; a second start leaves the good file alone.
    #[test]
    #[cfg(windows)]
    fn a_clean_directory_gets_the_embedded_driver() {
        let dir = tempfile::TempDir::new().unwrap();
        let wrote = stage_wintun(dir.path())
            .expect("extraction")
            .expect("nothing was there, so it is written");
        assert_eq!(wrote, dir.path().join("wintun.dll"));
        assert_eq!(sha256_hex(&std::fs::read(&wrote).unwrap()), WINTUN_SHA256);
        assert!(stage_wintun(dir.path()).unwrap().is_none(), "an exact copy is not rewritten");
        let litter: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(litter.is_empty(), "the temp name went away with the rename");
    }

    /// An old or unrelated `wintun.dll` in the machine-wide directory is not
    /// trusted: the embedded build replaces it.
    #[test]
    #[cfg(windows)]
    fn a_foreign_driver_in_the_data_directory_is_replaced() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("wintun.dll");
        std::fs::write(&target, b"not wintun at all").unwrap();
        assert!(stage_wintun(dir.path()).unwrap().is_some(), "the foreign file is replaced");
        assert_eq!(sha256_hex(&std::fs::read(&target).unwrap()), WINTUN_SHA256);
    }

    #[test]
    fn the_user_sid_is_the_last_field_of_whoami_user() {
        let out = "\"DESKTOP-1\\user\",\"S-1-5-21-3623811387-3361336748-1772346260-1001\"\r\n";
        assert_eq!(
            parse_whoami_sid(out).as_deref(),
            Some("S-1-5-21-3623811387-3361336748-1772346260-1001")
        );
    }

    #[test]
    fn a_whoami_answer_without_a_sid_is_refused() {
        assert_eq!(parse_whoami_sid("\"DESKTOP-1\\user\",\r\n"), None);
        assert_eq!(parse_whoami_sid(""), None);
    }

    /// `--boot` is what the task XML and the elevation relaunch pass; clap's
    /// subcommand spelling reaches the same handler.
    #[test]
    fn boot_is_a_command_on_both_spellings() {
        let flag = Cli::try_parse_from(["smartvpn", "--boot"]).expect("`--boot` parses");
        assert!(flag.boot && flag.cmd.is_none(), "the flag carries the command");
        let sub = Cli::try_parse_from(["smartvpn", "boot"]).expect("`boot` parses");
        assert!(matches!(sub.cmd, Some(Cmd::Boot)));
    }

    /// A quote inside the publish path must not become a second shell argument.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_quote_in_the_publish_path_cannot_end_the_argument() {
        assert_eq!(platform_mac::sh_quote("/tmp/a b"), "'/tmp/a b'");
        assert_eq!(platform_mac::sh_quote("/tmp/it's"), r#"'/tmp/it'\''s'"#);
    }

    /// A killed app cannot stop its engine, so the engine watches the app. A
    /// dead pid, or the number belonging to another program, both mean nobody
    /// is going to stop it: it takes its own exit path.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_engine_whose_app_died_stops_itself() {
        assert!(!parent_watch_decision(true, true), "the app is still there");
        assert!(parent_watch_decision(true, false), "the pid was recycled");
        assert!(parent_watch_decision(false, true), "the app is gone");
        assert!(parent_watch_decision(false, false));
    }

    /// A setuid launch is root for whoever ran the file. The verbs that rewrite
    /// routing or state, or stop a root process, are an operator's: they must
    /// refuse unless the caller is real root. The app's own path — the
    /// no-argument launch and its `serve` — is not one of them.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_setuid_launch_refuses_the_operator_verbs() {
        let refused = [
            Verb::Repair,
            Verb::Boot,
            Verb::Quit,
            Verb::Install,
            Verb::TunSmoke,
            Verb::TunRelay,
        ];
        let allowed = [Verb::Serve, Verb::Probe, Verb::Sub, Verb::Conns];
        for verb in refused {
            assert!(verb_refused_by_setuid(verb), "{}", verb_name(verb));
        }
        for verb in allowed {
            assert!(!verb_refused_by_setuid(verb), "{}", verb_name(verb));
        }
        // The dispatcher's own mapping, not a second list kept in a test.
        assert_eq!(verb_of(&Cmd::Repair), Verb::Repair);
        assert_eq!(verb_of(&Cmd::Quit), Verb::Quit);
        assert_eq!(verb_of(&Cmd::Boot), Verb::Boot);
        assert_eq!(verb_of(&Cmd::Install { uninstall: false }), Verb::Install);
        assert!(!verb_refused_by_setuid(verb_of(&Cmd::Serve {
            url: None,
            idle: 0,
            tun: true,
            fake_node: false,
            tray: true,
            port: 0,
            publish: None,
            watch_parent: None,
        })));
    }

    /// The environment a setuid caller controls is the `SMARTVPN_*` and `SV_*`
    /// families (hosts file, policy, node groups, capture scope, log, cache
    /// directory), `TMPDIR` (the engine lock's fallback) and the two account
    /// variables that name a home directory: `HOME`, which is answered from the
    /// password entry instead, and `USERPROFILE`, which no macOS code reads at
    /// all. `PATH` is left alone because nothing here resolves a program by
    /// name.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_setuid_launch_scrubs_the_callers_environment() {
        for name in [
            "SMARTVPN_HOSTS",
            "SMARTVPN_POLICY",
            "SMARTVPN_LOG",
            "SMARTVPN_LOG_FILE",
            "SMARTVPN_SCOPE",
            "SMARTVPN_NODEGROUPS",
            "SMARTVPN_SMART",
            "SMARTVPN_CN_TABLE",
            "SMARTVPN_UPDATE",
            "SV_CACHE_DIR",
            "SV_LOCK_CHAIN",
            "TMPDIR",
            "HOME",
            "USERPROFILE",
        ] {
            assert!(caller_controlled_var(std::ffi::OsStr::new(name)), "{name}");
        }
        for name in ["PATH", "USER", "SMARTVPN", "smartvpn_hosts", "TMP", "HOMES"] {
            assert!(!caller_controlled_var(std::ffi::OsStr::new(name)), "{name}");
        }
    }

    /// The scrub itself, over a known environment rather than the test
    /// process's own: exactly the caller-controlled names go, and everything
    /// else — including the bare `SMARTVPN` name that only looks like the family
    /// — stays where it was.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_scrub_removes_exactly_the_caller_controlled_names() {
        let env = [
            "SMARTVPN_HOSTS",
            "SV_CACHE_DIR",
            "TMPDIR",
            "HOME",
            "USERPROFILE",
            "PATH",
            "SMARTVPN",
        ];
        let mut removed: Vec<String> = caller_controlled_names(
            env.into_iter().map(std::ffi::OsString::from),
        )
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
        removed.sort();
        assert_eq!(
            removed,
            ["HOME", "SMARTVPN_HOSTS", "SV_CACHE_DIR", "TMPDIR", "USERPROFILE"]
        );
    }

    /// The line that reaches stdout/stderr — and, for a run with no terminal,
    /// `run.log`, which other local accounts can read — names the address and
    /// the private file holding it, never the fragment that *is* the token.
    /// None of these formatters is even handed a token, so they cannot print
    /// one on a later change by accident.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_printed_panel_lines_never_carry_the_token() {
        let tokened = "http://127.0.0.1:4321/#t=0123456789abcdef";
        assert_eq!(panel_address(tokened), "http://127.0.0.1:4321/");
        assert_eq!(
            panel_address("http://127.0.0.1:4321/"),
            "http://127.0.0.1:4321/"
        );
        let banner = control_banner(
            4321,
            300,
            Some(std::path::Path::new("C:/Users/me/AppData/Local/SmartVPN/panel.url")),
        );
        assert!(banner.contains("http://127.0.0.1:4321/"), "{banner}");
        assert!(banner.contains("panel.url"), "{banner}");
        assert!(!banner.contains("#t="), "{banner}");
        assert!(!banner.contains("0123456789abcdef"), "{banner}");
        let bare = control_banner(4321, 0, None);
        assert!(!bare.contains("#t="), "{bare}");
        assert!(!bare.contains("panel.url"), "{bare}");
        // A failed write names the operation and the OS error, never its target:
        // the target embeds the account name and can reach a shared run.log.
        let failure = panel_write_failure(
            "per-user",
            &std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        );
        assert_eq!(failure, "per-user panel.url write: denied");
        assert!(!failure.contains('/') && !failure.contains('\\'), "{failure}");
        #[cfg(windows)]
        {
            let tray = tray_start_line(tokened);
            assert!(tray.contains("127.0.0.1:4321"), "{tray}");
            assert!(!tray.contains("#t="), "{tray}");
            assert!(!tray.contains("0123456789abcdef"), "{tray}");
        }
    }

    /// The no-argument launch (Windows, and any non-macOS build that keeps
    /// the tray decision table): a live endpoint opens its panel whether its
    /// url carries a token or not — the engine is already running either way,
    /// and a second one behind the lock is the worse answer. With nothing
    /// live, an admin launch boots and a plain one asks for exactly one boot.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_double_click_reuses_the_running_engine_or_asks_for_one_boot() {
        let url = "http://127.0.0.1:17890/#t=t";
        assert!(
            matches!(decide_no_arg_start(Some(url.into()), false), StartAction::OpenPanel(u) if u == url),
            "the panel is opened, not re-hosted, and the engine stays up"
        );
        let bare = "http://127.0.0.1:17890/";
        assert!(
            matches!(decide_no_arg_start(Some(bare.into()), false), StartAction::OpenPanel(u) if u == bare),
            "a tokenless endpoint is still the running engine: open its panel"
        );
        assert!(matches!(decide_no_arg_start(None, true), StartAction::Boot));
        assert!(matches!(decide_no_arg_start(None, false), StartAction::Elevate));
    }

    /// `redirect_stderr_to_log` swaps the process's own std handles: a
    /// process-global side effect. Run inside the harness process it sends
    /// every later libtest line (and the final `test result:` summary) to the
    /// replaced handles — the run prints `running 92 tests`, shows only its
    /// head, never a summary, and still exits 0. The two bodies that call it
    /// therefore re-run themselves as a filtered child of this same test
    /// binary. Returns true when this process IS that child (so the caller
    /// runs the body here); as the parent it asserts the child ran exactly
    /// this one test and exited cleanly, then returns false. The child's
    /// summary line is swallowed by its own swap, so the filter line and the
    /// exit status are the oracle.
    #[cfg(windows)]
    fn std_handle_test_child(test_name: &str) -> bool {
        const CHILD_ENV: &str = "SV_CLI_STD_HANDLE_TEST_CHILD";
        if std::env::var(CHILD_ENV).ok().as_deref() == Some(test_name) {
            return true;
        }
        let exe = std::env::current_exe().expect("the test binary can name itself");
        let child = std::process::Command::new(exe)
            .arg("--exact")
            .arg(format!("tests::{test_name}"))
            .arg("--test-threads=1")
            .env(CHILD_ENV, test_name)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the isolated child must start");
        let out = String::from_utf8_lossy(&child.stdout).into_owned();
        let err = String::from_utf8_lossy(&child.stderr).into_owned();
        assert!(
            out.contains("running 1 test"),
            "the child filter must run exactly this test, saw:\n{out}{err}"
        );
        assert!(
            child.status.success(),
            "the body failed in its own process ({}), saw:\n{out}{err}",
            child.status
        );
        false
    }

    /// No parent console: stderr must be pointed at the log file instead of at
    /// a handle this process was never given. `main` installs this before
    /// anything prints, because std caches the handle it finds on first use, so
    /// the test asserts the mechanism: the directory appears, the standard
    /// error handle becomes a disk handle on that file, and a write through it
    /// lands in the log. The handle swap runs in an isolated child process —
    /// see [`std_handle_test_child`].
    #[test]
    #[cfg(windows)]
    fn stderr_without_a_console_is_pointed_at_the_log_file() {
        if !std_handle_test_child("stderr_without_a_console_is_pointed_at_the_log_file") {
            return;
        }
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, WriteFile, FILE_TYPE_DISK};
        use windows_sys::Win32::System::Console::{GetStdHandle, SetStdHandle, STD_ERROR_HANDLE};
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("SmartVPN").join("run.log");
        let saved = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        redirect_stderr_to_log(&path).expect("stderr must point at run.log");
        let installed = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        unsafe {
            SetStdHandle(STD_ERROR_HANDLE, saved);
        }
        assert_ne!(installed, saved, "the standard error handle was replaced");
        assert_eq!(unsafe { GetFileType(installed) }, FILE_TYPE_DISK, "stderr is a file");
        let line = b"a panic before the first log line\n";
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(installed, line.as_ptr(), line.len() as u32, &mut written, std::ptr::null_mut())
        };
        assert_ne!(ok, 0, "the log handle must accept a write");
        let text = std::fs::read_to_string(&path).expect("run.log must exist");
        assert!(text.contains("a panic before the first log line"), "{text:?}");
    }

    /// The same handle swap as the test above, so the same isolated child
    /// process; here the assertion is that `OPEN_ALWAYS` + `FILE_APPEND_DATA`
    /// keeps an existing log and appends instead of truncating.
    #[test]
    #[cfg(windows)]
    fn the_stderr_log_handle_appends_to_an_existing_run_log() {
        if !std_handle_test_child("the_stderr_log_handle_appends_to_an_existing_run_log") {
            return;
        }
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        use windows_sys::Win32::System::Console::{GetStdHandle, SetStdHandle, STD_ERROR_HANDLE};
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("run.log");
        std::fs::write(&path, "an earlier line\n").expect("seed the log");
        let saved = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        redirect_stderr_to_log(&path).expect("stderr must point at run.log");
        let installed = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        unsafe {
            SetStdHandle(STD_ERROR_HANDLE, saved);
        }
        let line = b"a panic after it\n";
        let mut written = 0u32;
        assert_ne!(
            unsafe {
                WriteFile(installed, line.as_ptr(), line.len() as u32, &mut written, std::ptr::null_mut())
            },
            0,
            "the log handle must accept a write"
        );
        let text = std::fs::read_to_string(&path).expect("run.log must exist");
        assert!(text.starts_with("an earlier line\n"), "the log was not truncated: {text:?}");
        assert!(text.ends_with("a panic after it\n"), "the write appended: {text:?}");
    }

    /// The call site in `main`: only a process that found no parent console and
    /// has a log path at all needs its stderr redirected. A CLI run in a
    /// terminal keeps its terminal.
    #[test]
    fn stderr_is_redirected_only_without_a_console_and_with_a_log_path() {
        let log = Some(std::path::PathBuf::from("run.log"));
        assert!(stderr_should_redirect(false, &log));
        assert!(!stderr_should_redirect(true, &log), "a terminal already gets stderr");
        assert!(
            !stderr_should_redirect(false, &None),
            "nowhere to redirect to; the tracing layers still print to stderr"
        );
        assert!(!stderr_should_redirect(true, &None));
    }

    // ---- Task 13: §15's failure pass, §17's node pass, §18's target arm ----

    /// A stalled flow on one scope, plus a healthy neighbour and a stalled flow
    /// on another route, so a pass that closes has to close exactly the one.
    #[cfg(windows)]
    fn stalled_trio(
        domain: &str,
        addr: &str,
        route: sv_net::smart::RouteId,
        other: sv_net::smart::RouteId,
    ) -> (Vec<sv_net::watchdog::FlowGuard>, Vec<std::sync::Arc<sv_net::watchdog::FlowControl>>) {
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{register_flow, FlowMeta};
        let meta = |route: RouteId, unhealthy: bool| {
            (
                FlowMeta {
                    id: 0, key: format!("{domain}:443"),
                    domain: Some(domain.into()),
                    state: Some(route.state),
                    profile: "A".into(), route: Some(route),
                    node: None, endpoint_fp: 0, peer: None,
                    target: format!("{addr}:443").parse().unwrap(), via: "direct",
                    identity: sv_net::watchdog::ProbeIdentity {
                        domain: domain.into(),
                        route: Some(route),
                        selection_rev: 7,
                        ..sv_net::watchdog::ProbeIdentity::unmanaged(
                            "A",
                            format!("{addr}:443").parse().unwrap(),
                            None,
                            0,
                        )
                    },
                },
                unhealthy,
            )
        };
        let mut guards = Vec::new();
        let mut ctls = Vec::new();
        for (m, unhealthy) in [
            meta(route, true),          // the flow the watchdog blamed
            meta(route, false),         // healthy on the very same route
            meta(other, true),          // blamed, but opened under another route
        ] {
            let (guard, ctl) = register_flow(m);
            if unhealthy {
                ctl.mark_unhealthy();
            }
            guards.push(guard);
            ctls.push(ctl);
        }
        (guards, ctls)
    }

    /// The superseded pool is one process-global table and these cells count its
    /// entries, so the cells that read it run one at a time. Flow registration is
    /// per-domain and needs no such guard; counting the pool does, because a count
    /// says nothing about which name it came from. The pool itself is the
    /// Windows watchdog's, so the cells that guard it are Windows tests too.
    #[cfg(windows)]
    static PASS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(windows)]
    fn pool_guard() -> std::sync::MutexGuard<'static, ()> {
        PASS_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The round outcome a pass waits on, built the way the scheduler publishes
    /// one: the join set is the flow ids that emitted an intent for it (§14.3).
    /// Only the Windows supervision passes read one.
    #[cfg(windows)]
    fn round_outcome(
        base_rev: u64,
        joined: &[u64],
        validated_rev: u64,
        outcome: sv_net::probe::Outcome,
    ) -> sv_net::probe::RoundOutcome {
        sv_net::probe::RoundOutcome {
            base_rev,
            round_gen: 1,
            origin: sv_net::probe::RoundOrigin::Normal,
            validated_rev,
            join_set: joined.iter().copied().collect(),
            outcome: Some(outcome),
            at_ms: 1_000,
        }
    }

    /// The flows of [`stalled_trio`] back in the state the watchdog leaves them
    /// in: breached, and resting on the round this pass is waiting for. The
    /// watchdog — and so these controls — is only built on Windows.
    #[cfg(windows)]
    fn armed(ctls: &[std::sync::Arc<sv_net::watchdog::FlowControl>]) -> Vec<u64> {
        let now = Instant::now();
        ctls
            .iter()
            .map(|c| {
                assert!(c.arm_probe(now), "a Normal flow may emit its intent");
                c.meta.id
            })
            .collect()
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_failure_pass_that_finds_no_alternative_closes_nothing() {
        // §15.4 / test 21: an all-fail round is a verdict, not a licence to close.
        // Nothing is cancelled, no cooldown is spent, the pin and hosts record are
        // untouched — and the flows that joined the round are latched, which is
        // what stops this same stall probing again every `NO_PROGRESS` window.
        use sv_net::probe::Outcome;
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{FlowLatch, ResetGate, ResetScope};
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 11 };
        let other = RouteId { state: sv_smart::State::Free, pin_fp: 12 };
        let scope = ResetScope::Smart {
            domain: "all-fail.example".into(), profile: "A".into(), route,
        };
        let (_guards, ctls) = stalled_trio("all-fail.example", "203.0.113.51", route, other);
        let joined = armed(&ctls);
        let gate = ResetGate::default();
        let asked = std::cell::Cell::new(0usize);
        let started = Instant::now();
        let pass = smart_reset_pass(
            &gate,
            &scope,
            ctls[0].meta.id,
            || {
                asked.set(asked.get() + 1);
                true
            },
            std::future::ready(Some(round_outcome(7, &joined, 0, Outcome::NoAlternative))),
            |_| None,
            |_| true,
        )
        .await;
        assert!(matches!(pass, SmartPass::NoAlternative { tunnel_unconfirmed: false }), "{pass:?}");
        assert_eq!(asked.get(), 1, "quarantine and prompt come first, before the wait (§15.2)");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the pass waits for the verdict, not for a route to move: {:?}",
            started.elapsed(),
        );
        for ctl in &ctls {
            assert_eq!(ctl.grace().latch, FlowLatch::NoAlternative, "labelled by the round it joined");
            assert!(
                !ctl.arm_probe(Instant::now()),
                "and it cannot ask again until a commit or a timeout moves it"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "an all-fail round closes no flow: it lives until the TCP/application timeout"
            );
        }
        assert!(
            gate.ready(&reset_gate_key(&scope), Instant::now()),
            "and it spends no rung of the cooldown ladder"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_verified_alternative_pools_before_it_charges_the_gate() {
        // §15.4 (tests 37/43, D32): the confirmation is the round's commit still
        // being the live selection, not the route having moved. The flows on the
        // retired selection go into the pool first, and the ladder moves exactly
        // once, for the flows the watchdog actually blamed.
        use sv_net::probe::Outcome;
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{superseded_pool_stats, FlowLatch, ResetGate, ResetScope};
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 13 };
        let other = RouteId { state: sv_smart::State::Free, pin_fp: 14 };
        let published = RouteId { state: sv_smart::State::Free, pin_fp: 15 };
        let scope = ResetScope::Smart {
            domain: "verified.example".into(), profile: "A".into(), route,
        };
        let (_guards, ctls) = stalled_trio("verified.example", "203.0.113.52", route, other);
        let joined = armed(&ctls[..1]);
        let gate = ResetGate::default();
        let _pool = pool_guard();
        let pool_before = superseded_pool_stats(Instant::now()).entries;
        let pass = smart_reset_pass(
            &gate,
            &scope,
            ctls[0].meta.id,
            || true,
            std::future::ready(Some(round_outcome(7, &joined, 9, Outcome::Alternative { route: published }))),
            |_| Some(9),
            |_| true,
        )
        .await;
        assert!(matches!(pass, SmartPass::Committed { rev_new: 9, closed: 1, .. }), "{pass:?}");
        let SmartPass::Committed { pooled, .. } = pass else { unreachable!() };
        assert_eq!(pooled, 3, "every direct flow of that name on the retired selection, healthy ones included");
        assert_eq!(
            superseded_pool_stats(Instant::now()).entries - pool_before,
            pooled,
            "and they are in the pool, which is step (a)"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), ctls[0].cancelled()).await.is_ok(),
            "the blamed flow on the scope's route closes, and the app redials"
        );
        for ctl in [&ctls[1], &ctls[2]] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "a healthy flow, or a flow on a route this scope does not name, is not closed here"
            );
        }
        assert_eq!(ctls[0].grace().latch, FlowLatch::Committed, "the pass closed it, so the pass labels it");
        let key = reset_gate_key(&scope);
        assert!(!gate.ready(&key, Instant::now() + Duration::from_secs(59)), "exactly one rung, not one per step");
        assert!(gate.ready(&key, Instant::now() + Duration::from_secs(60)), "and the normal 60s ladder");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_refused_gate_still_leaves_the_pooled_flows_to_the_reaper() {
        // §15.4's P4 ordering, decided by code and not by a comment: pooling is not
        // a gate step, so a refused pass still retires the flows on the old
        // selection, and the grace scan — not the 300 s residency sweep — closes
        // them. The cooldown is still exactly where it was.
        use sv_net::probe::Outcome;
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{
            reap_superseded, superseded_pool_stats, FlowLatch, ResetGate, ResetScope,
            SUPERSEDED_GRACE_MS,
        };
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 16 };
        let other = RouteId { state: sv_smart::State::Free, pin_fp: 17 };
        let scope = ResetScope::Smart {
            domain: "refused.example".into(), profile: "A".into(), route,
        };
        let (_guards, ctls) = stalled_trio("refused.example", "203.0.113.55", route, other);
        let joined = armed(&ctls[..1]);
        let gate = ResetGate::default();
        let _pool = pool_guard();
        let pool_before = superseded_pool_stats(Instant::now()).entries;
        let key = reset_gate_key(&scope);
        gate.commit(&key, Instant::now());
        let pass = smart_reset_pass(
            &gate,
            &scope,
            ctls[0].meta.id,
            || true,
            std::future::ready(Some(round_outcome(7, &joined, 9, Outcome::Alternative {
                route: RouteId { state: sv_smart::State::Free, pin_fp: 18 },
            }))),
            |_| Some(9),
            |_| true,
        )
        .await;
        assert!(matches!(pass, SmartPass::GateRefused { rev_new: 9, pooled: 3 }), "{pass:?}");
        assert_eq!(ctls[0].grace().latch, FlowLatch::GateRefused, "the refusal is labelled, not retried");
        for ctl in &ctls {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "a refused pass closes nothing through the ladder"
            );
        }
        assert_eq!(
            superseded_pool_stats(Instant::now()).entries - pool_before,
            3,
            "but step (a) already pooled them"
        );
        assert!(
            reap_superseded(Instant::now() + Duration::from_millis(SUPERSEDED_GRACE_MS + 1), 32) >= 3,
            "and the grace scan closes them 20 s later"
        );
        for ctl in &ctls {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_ok(),
                "the pooled flows are gone without a ladder step"
            );
        }
        assert!(
            !gate.ready(&key, Instant::now() + Duration::from_millis(SUPERSEDED_GRACE_MS + 1)),
            "the pass itself charged nothing on top of the pre-existing step"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn an_answer_that_is_no_longer_the_live_selection_closes_nothing() {
        // §15.4's last row (test 19): the round published an alternative, and by the
        // time the pass looked a third pin, a withdrawn pin or another group's model
        // had taken the name. `round_commit` says no, and the pass spends nothing.
        use sv_net::probe::Outcome;
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{FlowLatch, ResetGate, ResetScope};
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 19 };
        let other = RouteId { state: sv_smart::State::Free, pin_fp: 20 };
        let scope = ResetScope::Smart {
            domain: "stale-answer.example".into(), profile: "A".into(), route,
        };
        let (_guards, ctls) = stalled_trio("stale-answer.example", "203.0.113.56", route, other);
        let joined = armed(&ctls);
        let gate = ResetGate::default();
        let _pool = pool_guard();
        let pool_before = sv_net::watchdog::superseded_pool_stats(Instant::now()).entries;
        let pass = smart_reset_pass(
            &gate,
            &scope,
            ctls[0].meta.id,
            || true,
            std::future::ready(Some(round_outcome(7, &joined, 9, Outcome::Alternative {
                route: RouteId { state: sv_smart::State::Free, pin_fp: 21 },
            }))),
            |_| None,
            |_| true,
        )
        .await;
        assert!(matches!(pass, SmartPass::Stale), "{pass:?}");
        for ctl in &ctls {
            assert_eq!(ctl.grace().latch, FlowLatch::StaleGeneration, "the flows the round covered step aside");
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "an unverified answer closes nothing"
            );
        }
        assert_eq!(
            sv_net::watchdog::superseded_pool_stats(Instant::now()).entries,
            pool_before,
            "and nothing is pooled, because there is no verified commit to retire them"
        );
        assert!(gate.ready(&reset_gate_key(&scope), Instant::now()), "and no ladder step is spent");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_round_still_running_is_not_a_verdict() {
        // §14.4 / test 31: the budget expired with the round in flight. Nothing is
        // latched terminal — no `NoAlternative`, no close, no ladder step — because
        // the absence of an answer is not an answer. What the expiry does own is the
        // label these flows were waiting on: the pass has finished, so the flows go
        // back to their pre-emit latch rather than resting `ProbePending` for a
        // late verdict that no longer has a pass to act on it.
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{FlowLatch, ResetGate, ResetScope};
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 22 };
        let other = RouteId { state: sv_smart::State::Free, pin_fp: 23 };
        let scope = ResetScope::Smart {
            domain: "still-running.example".into(), profile: "A".into(), route,
        };
        let (_guards, ctls) = stalled_trio("still-running.example", "203.0.113.57", route, other);
        armed(&ctls);
        let gate = ResetGate::default();
        let _pool = pool_guard();
        let pool_before = sv_net::watchdog::superseded_pool_stats(Instant::now()).entries;
        let pass = smart_reset_pass(
            &gate,
            &scope,
            ctls[0].meta.id,
            || true,
            std::future::ready(None),
            |_| Some(9),
            |_| true,
        )
        .await;
        assert!(matches!(pass, SmartPass::Running), "{pass:?}");
        for ctl in &ctls {
            assert_eq!(
                ctl.grace().latch,
                FlowLatch::Normal,
                "no verdict, and not a wait either: the pass that owned the label is gone"
            );
            assert!(
                ctl.arm_probe(Instant::now()),
                "so the flow may join the round that is still running and get an answer"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "a timeout closes nothing"
            );
        }
        assert_eq!(sv_net::watchdog::superseded_pool_stats(Instant::now()).entries, pool_before);
        assert!(gate.ready(&reset_gate_key(&scope), Instant::now()), "a timeout is not a charge");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_tunnel_answer_closes_only_when_the_node_order_moves_to_it() {
        // §15.4 (tests 48/51): a round whose winner is the tunnel closes nothing on
        // its own — the tunnel leg is §17's to confirm, and until the order names
        // the node that answered, closing would only redial the node that stalled.
        use sv_net::probe::Outcome;
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{superseded_pool_stats, FlowLatch, ResetGate, ResetScope};
        let tunnel = RouteId { state: sv_smart::State::Tunnel, pin_fp: 0 };
        for (n, order_ok) in [("unconfirmed", false), ("confirmed", true)] {
            let domain = format!("tunnel-answer-{n}.example");
            let scope = ResetScope::Smart {
                domain: domain.clone(), profile: "A".into(), route: tunnel,
            };
            // The third flow of the trio opened under a different route identity of
            // the same name, so the scope names only one of the two stalled flows.
            let (_guards, ctls) = stalled_trio(
                &domain,
                "203.0.113.58",
                tunnel,
                RouteId { state: sv_smart::State::Free, pin_fp: 0 },
            );
            let joined = armed(&ctls[..1]);
            let gate = ResetGate::default();
            let _pool = pool_guard();
            let before = superseded_pool_stats(Instant::now()).entries;
            let pass = smart_reset_pass(
                &gate,
                &scope,
                ctls[0].meta.id,
                || true,
                std::future::ready(Some(round_outcome(7, &joined, 12, Outcome::Tunnel {
                    group: 3,
                    node: "hk".into(),
                    route: tunnel,
                }))),
                |_| Some(12),
                |_| order_ok,
            )
            .await;
            if !order_ok {
                assert!(matches!(pass, SmartPass::NoAlternative { tunnel_unconfirmed: true }), "{pass:?}");
                for ctl in &ctls {
                    assert!(
                        tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                        "a tunnel answer whose order did not move closes nothing"
                    );
                }
                assert_eq!(ctls[0].grace().latch, FlowLatch::NoAlternative);
                assert!(gate.ready(&reset_gate_key(&scope), Instant::now()), "and spends no rung");
            } else {
                assert!(matches!(pass, SmartPass::Committed { rev_new: 12, pooled: 0, closed: 1 }), "{pass:?}");
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), ctls[0].cancelled()).await.is_ok(),
                    "with the witness at the head of the order, the blamed flow closes"
                );
                assert_eq!(
                    superseded_pool_stats(Instant::now()).entries,
                    before,
                    "and a stage-three answer pools nothing: there is no superseded direct rev"
                );
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_smart_reset_never_touches_another_profile_or_route() {
        // The scope names the route the flow was opened under. Three stalled
        // flows on one domain must not all pay for one route's change.
        use sv_net::smart::RouteId;
        use sv_net::watchdog::{register_flow, ResetScope, FlowMeta};
        let route = RouteId { state: sv_smart::State::Free, pin_fp: 7 };
        let scope = ResetScope::Smart {
            domain: "reset-gate.example".into(),
            profile: "A".into(),
            route,
        };
        let meta = |profile: &str, route: RouteId| FlowMeta {
            id: 0, key: "reset-gate.example:443".into(),
            domain: Some("reset-gate.example".into()),
            state: Some(sv_smart::State::Free),
            profile: profile.into(), route: Some(route),
            node: None, endpoint_fp: 0, peer: None,
            target: "203.0.113.9:443".parse().unwrap(), via: "direct",
            identity: sv_net::watchdog::ProbeIdentity {
                domain: "reset-gate.example".into(),
                route: Some(route),
                ..sv_net::watchdog::ProbeIdentity::unmanaged(
                    profile,
                    "203.0.113.9:443".parse().unwrap(),
                    None,
                    0,
                )
            },
        };
        let (_guard_a, a) = register_flow(meta("A", route));
        let (_guard_b, b) = register_flow(meta("B", route));
        // Same profile, same name, but this flow opened after the pin refresh:
        // it is on a different route and the stalled one's reset must miss it.
        let (_guard_c, c) = register_flow(meta("A", RouteId { state: sv_smart::State::Free, pin_fp: 8 }));
        for ctl in [&a, &b, &c] {
            ctl.mark_unhealthy();
        }

        assert_eq!(
            sv_net::watchdog::cancel_unhealthy_scope(&scope, sv_net::watchdog::RESET_CAP),
            1,
            "only the flow on the scope's own profile and route is closed"
        );
        assert!(tokio::time::timeout(Duration::from_millis(50), a.cancelled()).await.is_ok());
        for ctl in [&b, &c] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "another profile's or another route's flow survives"
            );
        }
    }

    /// §15.4's target-only row, and the only close in the design that runs no
    /// probe and no verification. A `NoResponse` flow on a **named** route now goes
    /// through [`smart_reset_pass`] like any other smart intent (the cells above),
    /// and a `NoResponse` on a node scope goes through §17; only a flow with no row
    /// of its own has nothing to round-trip. It is its own witness — it sent a
    /// request and no upstream byte came back for a full window — and it is already
    /// dead, so the scope, `RESET_CAP` and the ladder are what bound the pass.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_no_response_stall_on_a_bare_target_closes_that_flow() {
        use sv_net::watchdog::{register_flow, FlowMeta, ResetGate, ResetScope, Trigger};
        let scope = ResetScope::Target("203.0.113.32:443".parse().unwrap());
        let meta = |addr: &str| FlowMeta {
            id: 0, key: addr.into(), domain: None, state: None,
            profile: "A".into(), route: None,
            node: None, endpoint_fp: 0, peer: None,
            target: addr.parse().unwrap(), via: "direct",
            identity: sv_net::watchdog::ProbeIdentity::unmanaged(
                "A",
                addr.parse().unwrap(),
                None,
                0,
            ),
        };
        let (_guard_stalled, stalled) = register_flow(meta("203.0.113.32:443"));
        let (_guard_healthy, healthy) = register_flow(meta("203.0.113.32:443"));
        let (_guard_elsewhere, elsewhere) = register_flow(meta("203.0.113.33:443"));
        for ctl in [&stalled, &elsewhere] {
            ctl.mark_breach(Trigger::NoResponse);
        }

        let gate = ResetGate::default();
        let emitter = stalled.meta.identity.id;
        assert_eq!(no_response_pass(&gate, &scope, emitter, || {}), Some(1));
        assert!(tokio::time::timeout(Duration::from_millis(50), stalled.cancelled()).await.is_ok());
        for ctl in [&healthy, &elsewhere] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "a healthy flow on the same target, or a stalled flow on another one, survives"
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_no_response_pass_spends_the_cooldown_only_when_it_closed_something() {
        // Two flows on one target report B a second apart: the first pass closes
        // the first one, the second finds nothing left to close and must leave
        // the gate exactly where it was.
        use sv_net::watchdog::{register_flow, FlowMeta, ResetGate, ResetScope, Trigger};
        let scope = ResetScope::Target("203.0.113.34:443".parse().unwrap());
        let key = reset_gate_key(&scope);
        let gate = ResetGate::default();
        let meta = || FlowMeta {
            id: 0, key: "203.0.113.34:443".into(), domain: None, state: None,
            profile: "A".into(), route: None,
            node: None, endpoint_fp: 0, peer: None,
            target: "203.0.113.34:443".parse().unwrap(), via: "direct",
            identity: sv_net::watchdog::ProbeIdentity::unmanaged(
                "A",
                "203.0.113.34:443".parse().unwrap(),
                None,
                0,
            ),
        };

        assert_eq!(no_response_pass(&gate, &scope, 0, || {}), Some(0), "nothing stalled in scope");
        assert!(gate.ready(&key, Instant::now()), "a pass that closed nothing spent no cooldown");

        let (_guard, stalled) = register_flow(meta());
        stalled.mark_breach(Trigger::NoResponse);
        let emitter = stalled.meta.identity.id;
        assert_eq!(no_response_pass(&gate, &scope, emitter, || {}), Some(1));
        assert!(!gate.ready(&key, Instant::now()), "the pass that closed a flow spent one step");
        assert!(gate.ready(&key, Instant::now() + Duration::from_secs(60)), "and it is the normal ladder");
    }

    /// §17: the candidates come from the flow's **own** group. A flow registered with
    /// no group has no order to look behind, and that is a verdict, not a skipped
    /// pass — leaving its flow `ProbePending` would cost the full 90 s before §19.3
    /// could sweep a flow that will never be answered. The verdict belongs to that
    /// flow alone: a node scope with no domain names every flow on the endpoint, and
    /// a neighbour that does have a group still has its own measurement to run.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_node_flow_with_no_group_latches_itself_instead_of_resting() {
        use sv_net::watchdog::{register_flow, FlowLatch, FlowMeta, ResetGate, ResetScope, Trigger};
        let peer: std::net::SocketAddr = "203.0.113.41:443".parse().unwrap();
        let scope = ResetScope::Node {
            node: "nogroup.example".into(), endpoint_fp: 4_401, peer, domain: None, state: None,
        };
        let meta = |fp: u64, domain: Option<&str>, group: Option<u32>| FlowMeta {
            id: 0, key: format!("{fp}"), domain: domain.map(str::to_string), state: None,
            profile: "A".into(), route: None,
            node: Some("nogroup.example".into()), endpoint_fp: fp, peer: Some(peer),
            target: peer, via: "node",
            identity: sv_net::watchdog::ProbeIdentity {
                group,
                ..sv_net::watchdog::ProbeIdentity::unmanaged(
                    "A",
                    peer,
                    Some("nogroup.example".into()),
                    fp,
                )
            },
        };
        let (_guard_stalled, stalled) = register_flow(meta(4_401, None, None));
        let (_guard_other, elsewhere) = register_flow(meta(4_402, None, None));
        // The neighbour shares the node, the endpoint fingerprint and the peer, so
        // this scope wildcard-matches it — but its identity carries a group, so a
        // node pass of its own can measure the candidates behind the blamed node.
        let (_guard_neighbour, neighbour) =
            register_flow(meta(4_401, Some("nogroup-neighbour.example"), Some(3)));
        for ctl in [&stalled, &elsewhere, &neighbour] {
            ctl.mark_breach(Trigger::NoResponse);
            assert!(ctl.arm_probe(Instant::now()), "all three reported the stall and are waiting on it");
        }

        let identity = stalled.meta.identity.clone();
        assert_eq!(identity.group, None, "the flow carries no policy group");
        let gate = ResetGate::default();
        let pass = run_node_pass(&gate, &scope, &identity).await;
        assert!(matches!(pass, NodePass::Unconfirmed { candidates: 0 }), "{pass:?}");
        assert_eq!(stalled.grace().latch, FlowLatch::NoAlternative, "no order exists for this flow, so the refusal is its verdict");
        assert!(!stalled.arm_probe(Instant::now()), "and it never asks again");
        assert_eq!(elsewhere.grace().latch, FlowLatch::ProbePending, "another endpoint is another scope");
        assert_eq!(
            neighbour.grace().latch,
            FlowLatch::ProbePending,
            "a flow that does have a group is not this flow's verdict: its own pass measures its own candidates"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stalled.cancelled()).await.is_err(),
            "the flow is labelled, not closed: nothing was measured"
        );
        assert!(gate.ready(&reset_gate_key(&scope), Instant::now()), "and no ladder step is spent");
    }

    /// The target arm runs no probe and verifies nothing, so the cooldown is the only
    /// thing between a stalled flow and a close. When the gate refuses, the flow has
    /// to be told: a `ProbePending` flow re-asks for the reset this scope just
    /// declined, exactly the retry the latch exists to stop (§14.6).
    ///
    /// The refusal belongs to the flow that asked and to nobody else. A `Target` scope
    /// is an ip:port, so a smart-managed flow dialled at the same endpoint shares it
    /// while waiting on a round of its own: this target's cooldown says nothing about
    /// that request, and `GateRefused` is terminal, so labelling the scope would end a
    /// flow that still has a round to answer it.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_refused_target_pass_latches_the_stalled_flow() {
        use sv_net::watchdog::{register_flow, FlowLatch, FlowMeta, ResetGate, ResetScope, Trigger};
        let addr: std::net::SocketAddr = "203.0.113.42:443".parse().unwrap();
        let scope = ResetScope::Target(addr);
        let key = reset_gate_key(&scope);
        let meta = |managed: Option<(&str, sv_net::smart::RouteId)>| FlowMeta {
            id: 0, key: addr.to_string(), domain: managed.map(|(d, _)| d.to_string()),
            state: None,
            profile: "A".into(), route: managed.map(|(_, r)| r),
            node: None, endpoint_fp: 0, peer: None,
            target: addr, via: "direct",
            identity: sv_net::watchdog::ProbeIdentity::unmanaged("A", addr, None, 0),
        };
        let (_guard, stalled) = register_flow(meta(None));
        stalled.mark_breach(Trigger::NoResponse);
        assert!(stalled.arm_probe(Instant::now()));
        // The neighbour: managed, with a row and a route of its own, dialled at the same
        // ip:port, so this bare target wildcard-matches it.
        let (_guard_managed, managed) = register_flow(meta(Some((
            "shared-endpoint.example",
            sv_net::smart::RouteId { state: sv_smart::State::Free, pin_fp: 9 },
        ))));
        managed.mark_breach(Trigger::NoResponse);
        assert!(managed.arm_probe(Instant::now()), "and it is waiting on its own round");

        let gate = ResetGate::default();
        gate.commit(&key, Instant::now()); // an earlier pass left this target in cooldown
        let emitter = stalled.meta.identity.id;
        assert_eq!(no_response_pass(&gate, &scope, emitter, || {}), None, "the gate refused");
        assert_eq!(stalled.grace().latch, FlowLatch::GateRefused, "the refusal is labelled, not retried");
        assert!(!stalled.arm_probe(Instant::now()), "and the flow stops asking for this stall");
        assert_eq!(
            managed.grace().latch,
            FlowLatch::ProbePending,
            "a managed flow on the same endpoint is not somebody else's verdict: its own round still owns it"
        );
        assert!(!managed.grace().latch.terminal(), "and it keeps a way back");
        for ctl in [&stalled, &managed] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "a refused pass closes nothing"
            );
        }
        assert!(
            !gate.ready(&key, Instant::now()),
            "and the refusal charges no rung on top of the pre-existing step"
        );
    }

    /// When that same target's cooldown has run out, the pass is allowed, and then the
    /// blast radius **is** the scope: every unhealthy flow on the endpoint is inside the
    /// breach, including the managed neighbour this pass never heard of. The label is
    /// per-flow; the close is per-scope.
    #[cfg(windows)]
    #[tokio::test]
    async fn an_allowed_target_pass_still_closes_every_unhealthy_flow_on_the_endpoint() {
        use sv_net::watchdog::{register_flow, FlowMeta, ResetGate, ResetScope, Trigger};
        let addr: std::net::SocketAddr = "203.0.113.44:443".parse().unwrap();
        let scope = ResetScope::Target(addr);
        let meta = |managed: bool| FlowMeta {
            id: 0, key: addr.to_string(),
            domain: managed.then(|| "shared-endpoint.example".to_string()),
            state: None,
            profile: "A".into(),
            route: managed.then(|| sv_net::smart::RouteId { state: sv_smart::State::Free, pin_fp: 10 }),
            node: None, endpoint_fp: 0, peer: None,
            target: addr, via: "direct",
            identity: sv_net::watchdog::ProbeIdentity::unmanaged("A", addr, None, 0),
        };
        let (_guard_stalled, stalled) = register_flow(meta(false));
        let (_guard_managed, managed) = register_flow(meta(true));
        for ctl in [&stalled, &managed] {
            ctl.mark_breach(Trigger::NoResponse);
        }

        let gate = ResetGate::default();
        let emitter = stalled.meta.identity.id;
        assert_eq!(no_response_pass(&gate, &scope, emitter, || {}), Some(2), "one intent, the whole unhealthy endpoint");
        for ctl in [&stalled, &managed] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_ok(),
                "the reset that runs closes every flow the watchdog blamed here"
            );
        }
    }

    /// The channel the coordinator installs is installed once, so the consumer that
    /// reads it is the only one there will ever be: a pass that unwinds inside the
    /// loop used to take it down, leaving the sender installed, every later intent
    /// unread and recovery over without a word. Here the pass is made to unwind by an
    /// intent whose scope contradicts its arm — the shape §15/§17's `unreachable!`
    /// guards exist for — and the thing under test is the intent **behind** it: only a
    /// consumer that survived the panic can label its flow.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_coordinator_survives_a_pass_that_panics() {
        use sv_net::watchdog::{register_flow, FlowLatch, FlowMeta, ResetIntent, ResetScope};
        let addr: std::net::SocketAddr = "203.0.113.47:443".parse().unwrap();
        let (_guard, stalled) = register_flow(FlowMeta {
            id: 0, key: addr.to_string(), domain: None, state: None,
            profile: "A".into(), route: None,
            node: None, endpoint_fp: 0, peer: None,
            target: addr, via: "direct",
            identity: sv_net::watchdog::ProbeIdentity::unmanaged("A", addr, None, 0),
        });
        let identity = stalled.meta.identity.clone();

        // The panic is the fixture, not a failure; keep the harness readable.
        let quiet = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let (tx, rx) = tokio::sync::mpsc::channel::<ResetIntent>(8);
        let loop_task = tokio::spawn(reset_coordinator(rx));
        tx.send(ResetIntent::Node(
            ResetScope::Smart {
                domain: String::new(), profile: "A".into(),
                route: sv_net::smart::RouteId { state: sv_smart::State::Free, pin_fp: 21 },
            },
            sv_net::watchdog::NodeTrigger::Other,
            identity.clone(),
        )).await.expect("the coordinator is listening");
        tx.send(ResetIntent::Target(ResetScope::Target(addr), identity))
            .await
            .expect("the coordinator is still listening after the panic");
        let reached = tokio::time::timeout(Duration::from_secs(5), async {
            while stalled.grace().latch != FlowLatch::NoAlternative {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        drop(tx);
        let survived = loop_task.await;
        std::panic::set_hook(quiet);

        assert!(reached.is_ok(), "the next intent is still taken: {survived:?}");
        assert!(survived.is_ok(), "the consumer itself is not what died: {survived:?}");
    }

    // ---- §3.2: the retrans pass — probe, verify, and close nothing ----

    /// Installs profile `A` with one row for `domain`: `state`, a pin publishing
    /// `ips` under rev 9 (no pin when `ips` is empty), and one family so the
    /// failure channel has something to measure. Call under `ROUTING_TEST_LOCK`.
    #[cfg(windows)]
    fn install_retrans_row(domain: &str, state: sv_smart::State, ips: &[&str]) {
        let mut row = sv_smart::Domain::new(domain);
        row.state = state;
        row.selection_rev = 9;
        row.exits = Some(sv_smart::Exits::new(vec![sv_smart::Family::V4], false));
        if !ips.is_empty() {
            row.pin = Some(sv_smart::Pin {
                family: sv_smart::Family::V4,
                ips: ips.iter().map(|ip| ip.to_string()).collect(),
                rev_stamp: 9,
                ..sv_smart::Pin::default()
            });
        }
        let mut model = sv_smart::Smart::default();
        model.domains = vec![row];
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::new(model),
        });
    }

    /// Like [`install_retrans_row`], but the row selected no address family: its
    /// pin still covers the flow's peer, while the failure channel has nothing to
    /// measure.
    #[cfg(windows)]
    fn install_retrans_row_unprobeable(domain: &str, ips: &[&str]) {
        let mut row = sv_smart::Domain::new(domain);
        row.state = sv_smart::State::Free;
        row.selection_rev = 9;
        row.exits = Some(sv_smart::Exits::new(vec![], false));
        row.pin = Some(sv_smart::Pin {
            family: sv_smart::Family::V4,
            ips: ips.iter().map(|ip| ip.to_string()).collect(),
            rev_stamp: 9,
            ..sv_smart::Pin::default()
        });
        let mut model = sv_smart::Smart::default();
        model.domains = vec![row];
        sv_net::install_routing(sv_net::RoutingUpdate::Smart {
            profile: "A",
            smart: Arc::new(model),
        });
    }

    /// A retrans-managed direct flow on `domain` at `peer`, dialled under the live
    /// row's rev 9 — the shape the copy loop's §3.2 rule registers.
    #[cfg(windows)]
    fn retrans_flow_meta(
        domain: &str,
        route: sv_net::smart::RouteId,
        peer: std::net::SocketAddr,
    ) -> sv_net::watchdog::FlowMeta {
        sv_net::watchdog::FlowMeta {
            id: 0, key: format!("{domain}:{}", peer.port()),
            domain: Some(domain.into()),
            state: Some(route.state),
            profile: "A".into(), route: Some(route),
            node: None, endpoint_fp: 0, peer: Some(peer),
            target: peer, via: "direct",
            identity: sv_net::watchdog::ProbeIdentity {
                domain: domain.into(),
                route: Some(route),
                selection_rev: 9,
                ..sv_net::watchdog::ProbeIdentity::unmanaged("A", peer, None, 0)
            },
        }
    }

    /// §3.2 steps 2-6: the round committed an alternative and the commit verified.
    /// The pass closes nothing, pools nothing and charges no ladder rung — the
    /// post-switch window owns the close — and it leaves the flow's detection
    /// baseline standing for the commit point that is still on its way to take it.
    #[cfg(windows)]
    #[tokio::test]
    async fn retrans_pass_verified_alternative_keeps_flow_no_gate_charge() {
        use sv_net::probe::Outcome;
        use sv_net::watchdog::{register_flow, FlowLatch, ResetScope};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-pass-verified.example";
        install_retrans_row(domain, sv_smart::State::Free, &["203.0.113.90"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.90:443".parse().unwrap();
        // §4: quarantine withdraws the pin (rev 9 -> 10) before the round
        // commits. The flow carries the old rev; the round starts at the live
        // post-quarantine rev.
        sv_net::probe::mark_address_bad("A", domain, peer.ip());
        let committed_route = sv_net::route_id(domain).expect("the row still has a route");
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        assert!(flow.arm_probe(Instant::now()), "its intent opened the round");
        flow.note_pre_probe_retrans(100);
        // The round the flow joined: joined at the live rev, then committed.
        let opened = sv_net::probe::join_round("A", domain, flow.meta.id)
            .expect("the live row opens a round");
        let slot = sv_net::probe::publish_round_outcome(
            "A", domain, Outcome::Alternative { route: committed_route }, 10, opened.token(),
        )
        .expect("the verdict is this round's to publish");
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let started = Instant::now();
        let pass = run_retrans_pass(&scope, &flow.meta.identity, Some(peer)).await;
        assert!(matches!(pass, RetransPass::Verified { rev_new: 10 }), "{pass:?}");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the published verdict answers the pass at once: {:?}",
            started.elapsed(),
        );
        assert_eq!(
            flow.grace().latch,
            FlowLatch::Normal,
            "the round is answered and the flow is free again, still open",
        );
        assert!(
            flow.grace().supersede_reason.is_none(),
            "it is not marked superseded and not in the grace pool: the post-switch window owns the close",
        );
        assert_eq!(
            flow.take_pre_probe_retrans(),
            Some(100),
            "and the commit point still owns the baseline it is about to arm the window with",
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), flow.cancelled()).await.is_err(),
            "this pass closes nothing: the 20 s verdict does",
        );
        assert_eq!(
            sv_net::probe::round_commit("A", domain, &slot),
            Some(10),
            "the fixture really was a verified commit",
        );
        sv_net::probe::clear_bad_pin("A", domain);
    }

    /// Finding 1: quarantine withdrawal bumps `selection_rev` before the round
    /// starts. The round opened at the new rev must still cover the joining
    /// emitter, so a NoAlternative verdict labels it terminal and the next
    /// growth tick cannot emit another round (no probe storm).
    #[cfg(windows)]
    #[tokio::test]
    async fn retrans_pass_no_alternative_latches_the_flow_terminal_after_quarantine_rev_bump() {
        use sv_net::probe::{Outcome, RoundOrigin};
        use sv_net::watchdog::{register_flow, FlowLatch, ResetScope};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-pass-noalternative.example";
        install_retrans_row(domain, sv_smart::State::Free, &["203.0.113.93"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.93:443".parse().unwrap();
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        assert!(flow.arm_probe(Instant::now()));
        flow.note_pre_probe_retrans(100);
        let joined = sv_net::probe::join_round("A", domain, flow.meta.id)
            .expect("the live row opens a round");
        assert!(joined.join_set.contains(&flow.meta.id));

        // The pass's first step withdraws the pin (rev 9 -> 10); the scheduler
        // then opens the round at live rev 10, keeping the join set.
        sv_net::probe::mark_address_bad("A", domain, peer.ip());
        let opened = sv_net::probe::begin_round("A", domain, RoundOrigin::Retrans)
            .expect("the live row reopens the round");
        assert_eq!(opened.base_rev, 10, "the round starts at the post-quarantine rev");
        let _slot = sv_net::probe::publish_round_outcome(
            "A", domain, Outcome::NoAlternative, 0, opened.token(),
        )
        .expect("the verdict publishes into the join set");
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let pass = run_retrans_pass(&scope, &flow.meta.identity, Some(peer)).await;
        assert!(matches!(pass, RetransPass::NoAlternative), "{pass:?}");
        assert_eq!(
            flow.grace().latch,
            FlowLatch::NoAlternative,
            "the joined emitter is covered by its own round and latches terminal",
        );
        assert!(!flow.arm_probe(Instant::now()), "terminal latch cannot emit another round");
        assert_eq!(flow.take_pre_probe_retrans(), None, "the unanswered round's baseline is gone");
        sv_net::probe::clear_bad_pin("A", domain);
    }

    /// §3.2 step 2: a refused request is not something to wait 19 s for, and it is
    /// not a verdict either — the flow stays open and non-terminal, free to ask
    /// again. The row selected no address family here, so the failure channel has
    /// nothing to measure while the flow is still on the address the row publishes.
    #[cfg(windows)]
    #[tokio::test]
    async fn retrans_pass_refused_request_rearms_the_flow_non_terminal() {
        use sv_net::watchdog::{register_flow, FlowLatch, ResetScope};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-pass-refused.example";
        install_retrans_row_unprobeable(domain, &["203.0.113.91"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.91:443".parse().unwrap();
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        assert!(flow.arm_probe(Instant::now()));
        flow.note_pre_probe_retrans(100);
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let started = Instant::now();
        let pass = run_retrans_pass(&scope, &flow.meta.identity, Some(peer)).await;
        assert!(matches!(pass, RetransPass::Refused), "{pass:?}");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "no round was asked for, so none is waited for: {:?}",
            started.elapsed(),
        );
        assert_eq!(
            flow.grace().latch,
            FlowLatch::Normal,
            "a refusal is not a verdict: the flow goes back to its non-terminal latch",
        );
        assert!(!flow.grace().latch.terminal(), "and keeps a way back");
        assert!(flow.arm_probe(Instant::now()), "so it can ask again immediately");
        assert_eq!(
            flow.take_pre_probe_retrans(),
            None,
            "a round that was never asked for is over: no baseline outlives it",
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), flow.cancelled()).await.is_err(),
            "a refusal closes nothing",
        );
    }

    /// §3.2 step 3, re-asked at the pass: an intent that waited behind a busy
    /// coordinator can find its row publishing another address — or the tunnel, or
    /// no row at all. Quarantine and a fresh round answer nothing for a flow that is
    /// off the selection, so the pass ends the flow and asks for nothing, instead of
    /// latching it `GateRefused` (which §19.3's sweep is exempt from) and leaving the
    /// socket running.
    #[cfg(windows)]
    #[tokio::test]
    async fn retrans_pass_closes_a_flow_whose_row_moved_while_its_intent_waited() {
        use sv_net::watchdog::{register_flow, FlowLatch, ResetScope};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-pass-row-moved.example";
        install_retrans_row(domain, sv_smart::State::Free, &["203.0.113.94"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.94:443".parse().unwrap();
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        // The detection tick's own address check passed: the latch went down and the
        // flow joined the round it asked for.
        assert!(flow.arm_probe(Instant::now()), "its intent opened the round");
        let opened = sv_net::probe::join_round("A", domain, flow.meta.id)
            .expect("the live row opens a round");
        assert!(opened.join_set.contains(&flow.meta.id), "the flow is a joiner");
        flow.note_pre_probe_retrans(100);
        // While the coordinator was busy, the selection moved to another address.
        install_retrans_row(domain, sv_smart::State::Free, &["203.0.113.98"]);
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let started = Instant::now();
        let pass = run_retrans_pass(&scope, &flow.meta.identity, Some(peer)).await;
        assert!(matches!(pass, RetransPass::OffSelectedRoute), "{pass:?}");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), flow.cancelled()).await.is_ok(),
            "a flow off the selection is closed here, not left to its own timeout",
        );
        assert_eq!(
            flow.grace().latch,
            FlowLatch::Normal,
            "the flow is released, never latched `GateRefused` — the one label §19.3's sweep is exempt from",
        );
        let slot = sv_net::probe::round_outcome("A", domain).expect("the join opened the slot");
        assert!(
            slot.outcome.is_none(),
            "no measurement was asked for a row this flow is not running on",
        );
        assert!(
            !slot.join_set.contains(&flow.meta.id),
            "and no round is left owing an answer to a flow that has been closed",
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "and the pass does not wait for a round it never asked for: {:?}",
            started.elapsed(),
        );
    }

    /// §4.8: quarantine withdraws the pin, and that must not make the flow
    /// whose peer is inside the quarantine episode look like stale-IP. The
    /// pass proceeds (here the unprobeable row refuses the request instead of
    /// cancelling the flow as off-selected-route).
    #[cfg(windows)]
    #[tokio::test]
    async fn retrans_pass_does_not_cancel_a_flow_whose_pin_quarantine_withdrew() {
        use sv_net::watchdog::{register_flow, ResetScope};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-pass-pin-withdrawn.example";
        install_retrans_row_unprobeable(domain, &["203.0.113.95"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.95:443".parse().unwrap();
        sv_net::probe::mark_address_bad("A", domain, peer.ip());
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        assert!(flow.arm_probe(Instant::now()));
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let pass = run_retrans_pass(&scope, &flow.meta.identity, Some(peer)).await;
        assert!(matches!(pass, RetransPass::Refused), "{pass:?}");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), flow.cancelled()).await.is_err(),
            "a quarantine-withdrawn pin is not stale-IP: the flow is not cancelled",
        );
        sv_net::probe::clear_bad_pin("A", domain);
    }

    /// §3.2 step 4's invariant at the pass: the window another flow's verified commit
    /// armed while this intent sat in the channel owns this flow's close, so the pass
    /// steps aside — no quarantine, no relabel, no close — even when the row has
    /// moved off the address this flow dials (which is what the window was armed on).
    #[cfg(windows)]
    #[tokio::test]
    async fn retrans_pass_steps_aside_for_a_flow_under_a_post_switch_window() {
        use sv_net::watchdog::{register_flow, FlowLatch, ResetScope, Trigger};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-pass-armed-window.example";
        install_retrans_row(domain, sv_smart::State::Free, &["203.0.113.99"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.99:443".parse().unwrap();
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        // Its own detection tick: blamed, latch down, joined the round it asked for.
        flow.mark_breach(Trigger::RetransDetected);
        assert!(flow.arm_probe(Instant::now()));
        let opened = sv_net::probe::join_round("A", domain, flow.meta.id)
            .expect("the live row opens a round");
        assert!(opened.join_set.contains(&flow.meta.id), "the flow is a joiner");
        // Another flow's commit armed this flow's window while its intent waited.
        flow.arm_post_switch(Instant::now(), None);
        // And the row moved on, as a commit's round is free to do.
        install_retrans_row(domain, sv_smart::State::Free, &["203.0.113.98"]);
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let pass = run_retrans_pass(&scope, &flow.meta.identity, Some(peer)).await;
        assert!(matches!(pass, RetransPass::PostSwitchWindow), "{pass:?}");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), flow.cancelled()).await.is_err(),
            "the 20 s re-read owns this flow's close, not the pass",
        );
        assert!(flow.is_post_switch_armed(), "and the window stays open over it");
        assert_eq!(
            flow.grace().latch,
            FlowLatch::ProbePending,
            "neither relabelled nor released: the round it joined still owes it an answer",
        );
        let slot = sv_net::probe::round_outcome("A", domain).expect("its join opened the slot");
        assert!(
            slot.join_set.contains(&flow.meta.id) && slot.outcome.is_none(),
            "still a joiner of a round nothing asked for here",
        );
    }

    /// §3.2 step 2 with §14.6: a refusal releases every flow resting on this row's
    /// round, not only the one that asked. The copy loop joins the round **before**
    /// it sends, so a flow whose intent the full channel dropped is a joiner of a
    /// round that was never asked for — and only a publication re-arms such a flow.
    /// Left `ProbePending`, §19.3's residency sweep closes it at 90 s for an intent
    /// no pass ever ran.
    #[cfg(windows)]
    #[tokio::test]
    async fn refused_retrans_pass_releases_the_joiner_whose_intent_was_dropped() {
        use sv_net::watchdog::{register_flow, FlowLatch, ResetScope};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "retrans-pass-refused-release.example";
        install_retrans_row_unprobeable(domain, &["203.0.113.96"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.96:443".parse().unwrap();
        let (_g_joiner, joiner) = register_flow(retrans_flow_meta(
            domain,
            route,
            "203.0.113.96:8443".parse().unwrap(),
        ));
        let (_g_emitter, emitter) = register_flow(retrans_flow_meta(domain, route, peer));
        // The joiner: latch down, joined the row's round, and its intent never
        // reached the coordinator (§14.6).
        assert!(joiner.arm_probe(Instant::now()));
        joiner.note_dropped_intent();
        let opened = sv_net::probe::join_round("A", domain, joiner.meta.id)
            .expect("the live row opens a round");
        assert!(opened.join_set.contains(&joiner.meta.id), "so it is a joiner");
        // The emitter's intent did arrive — and the row has no family to measure,
        // so the pass's request is refused.
        assert!(emitter.arm_probe(Instant::now()));
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let pass = run_retrans_pass(&scope, &emitter.meta.identity, Some(peer)).await;
        assert!(matches!(pass, RetransPass::Refused), "{pass:?}");
        assert_eq!(
            joiner.grace().latch,
            FlowLatch::Normal,
            "the dropped joiner is back on its pre-emit latch, not resting until the sweep takes it",
        );
        let slot = sv_net::probe::round_outcome("A", domain).expect("the join opened the slot");
        assert!(
            !slot.join_set.contains(&joiner.meta.id),
            "and the round that was never asked for no longer owes it an answer",
        );
        assert_eq!(
            emitter.grace().latch,
            FlowLatch::Normal,
            "the flow that asked is rearmed non-terminal with the rest, never latched `GateRefused`",
        );
        assert!(!emitter.grace().latch.terminal(), "and keeps a way back");
        assert!(emitter.arm_probe(Instant::now()), "so it can ask again immediately");
        for ctl in [&joiner, &emitter] {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ctl.cancelled()).await.is_err(),
                "a refusal closes nothing",
            );
        }
    }

    /// §3.2 step 2: the same short-circuit on the existing smart/no-response path.
    /// `reprobe_scope` returns the failure channel's answer, and a pass whose
    /// request was refused ends on [`SmartPass::Refused`] instead of awaiting the
    /// round budget for a measurement nobody asked for. It also releases the other
    /// flows resting on the row's round: no round means no publication, and a
    /// `ProbePending` flow with no arm left to label it is the sweep's, not this
    /// row's.
    #[cfg(windows)]
    #[tokio::test]
    async fn reprobe_false_short_circuits_no_wait() {
        use sv_net::watchdog::{register_flow, FlowLatch, ResetGate, ResetScope};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "smart-pass-refused.example";
        install_retrans_row(domain, sv_smart::State::Tunnel, &[]);
        let route = sv_net::route_id(domain).expect("the tunnel row still has a route");
        let peer: std::net::SocketAddr = "203.0.113.92:443".parse().unwrap();
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        assert!(flow.arm_probe(Instant::now()));
        // A second flow of the same row joined the round and had its intent dropped
        // by the full channel (§14.6): only a publication would ever re-arm it.
        let (_g_joiner, joiner) = register_flow(retrans_flow_meta(
            domain,
            route,
            "203.0.113.92:8443".parse().unwrap(),
        ));
        assert!(joiner.arm_probe(Instant::now()));
        joiner.note_dropped_intent();
        let opened = sv_net::probe::join_round("A", domain, joiner.meta.id)
            .expect("the live row opens a round");
        assert!(opened.join_set.contains(&joiner.meta.id), "so it is a joiner");
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let gate = ResetGate::default();
        let started = Instant::now();
        let pass = run_smart_pass(&gate, &scope, &flow.meta.identity, || {
            reprobe_scope(&scope, Some(peer))
        })
        .await;
        assert!(matches!(pass, SmartPass::Refused), "{pass:?}");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "a refused request is not a 19 s wait: {:?}",
            started.elapsed(),
        );
        assert_eq!(
            flow.grace().latch,
            FlowLatch::Normal,
            "a refusal is not a verdict: the emitter is rearmed non-terminal",
        );
        assert!(!flow.grace().latch.terminal(), "and keeps a way back");
        assert!(flow.arm_probe(Instant::now()), "so it can ask again immediately");
        assert_eq!(
            joiner.grace().latch,
            FlowLatch::Normal,
            "the dropped joiner goes home with the refusal instead of waiting for the sweep",
        );
        let slot = sv_net::probe::round_outcome("A", domain).expect("the join opened the slot");
        assert!(
            !slot.join_set.contains(&joiner.meta.id),
            "and the round that was never asked for no longer owes it an answer",
        );
        assert!(
            gate.ready(&reset_gate_key(&scope), Instant::now()),
            "a refusal spends no ladder step",
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), flow.cancelled()).await.is_err(),
            "a refusal closes nothing",
        );
    }

    /// §3.2 step 7's other half: the `NoResponse` intent a monitored domain's direct
    /// flow keeps — its retransmit counter cannot be read — is dispatched to
    /// [`run_no_response_pass`], whose smart arm is the close-capable one. Quarantine,
    /// ask on the throttled failure channel, verify the commit, then `close_after_gate`
    /// ends the flow the byte clock blamed. The retrans pass closes nothing, so routing
    /// this intent there would leave the flow open with no close path at all.
    #[cfg(windows)]
    #[tokio::test]
    async fn no_response_on_a_monitored_row_closes_after_a_verified_commit() {
        use sv_net::probe::Outcome;
        use sv_net::watchdog::{register_flow, ResetGate, ResetScope, Trigger};
        let _serial = ROUTING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let domain = "noresponse-smart-close.example";
        install_retrans_row(domain, sv_smart::State::Free, &["203.0.113.97"]);
        let route = sv_net::route_id(domain).expect("the installed row has a route");
        let peer: std::net::SocketAddr = "203.0.113.97:443".parse().unwrap();
        // §4: quarantine withdraws the pin (rev 9 -> 10) before the round
        // commits; the round commits against the live post-quarantine rev.
        sv_net::probe::mark_address_bad("A", domain, peer.ip());
        let committed_route = sv_net::route_id(domain).expect("the row still has a route");
        let _pool = pool_guard();
        let (_guard, flow) = register_flow(retrans_flow_meta(domain, route, peer));
        flow.mark_breach(Trigger::NoResponse);
        assert!(flow.arm_probe(Instant::now()), "its intent opened the round");
        let opened = sv_net::probe::join_round("A", domain, flow.meta.id)
            .expect("the live row opens a round");
        let _slot = sv_net::probe::publish_round_outcome(
            "A",
            domain,
            Outcome::Alternative { route: committed_route },
            10,
            opened.token(),
        )
        .expect("the verdict is this round's to publish");
        let scope = ResetScope::Smart { domain: domain.into(), profile: "A".into(), route };
        let gate = ResetGate::default();
        run_no_response_pass(&gate, &scope, Some(peer), &flow.meta.identity).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), flow.cancelled()).await.is_ok(),
            "the verified commit closes the unhealthy flow this rule leaves to the no-response pass",
        );
        assert!(
            !gate.ready(&reset_gate_key(&scope), Instant::now()),
            "and the close charged one ladder rung, as any other smart-scope close does",
        );
        // The retired old-route flow was pooled before the close; clear it.
        let _ = sv_net::watchdog::reap_superseded(Instant::now(), 32);
        sv_net::probe::clear_bad_pin("A", domain);
    }
}

/// Starts the in-process fake trojan node and writes a one-node profile that
/// points at it, so the relay exercises the real parse path without touching
/// the provider, the subscription URL or the quota.
#[cfg(windows)]
fn fake_profile() -> Result<(String, String)> {
    let port = sv_net::fake::spawn().context("start fake trojan node")?;
    let yaml = format!(
        "proxies:\n  - {{name: \"fake | 1x\", server: 127.0.0.1, port: {port}, type: trojan, \
         password: {}, sni: {}, skip-cert-verify: true}}\nrules:\n  - DST-PORT,80,fake | 1x\n  - DST-PORT,8080,DIRECT\n  - MATCH,REJECT\n",
        sv_net::fake::PASSWORD,
        sv_net::fake::SNI
    );
    let path = std::env::temp_dir().join("smartvpn-fake-sub.yaml");
    std::fs::write(&path, yaml).context("write fake profile")?;
    Ok((path.to_string_lossy().to_string(), "fake".to_string()))
}
