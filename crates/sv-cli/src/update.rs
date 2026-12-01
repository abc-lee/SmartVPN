//! Update work for the engine process.
//!
//! [`spawn`] only *stages* a verified package; [`apply_pending`] installs one.
//! The install runs at the very top of `serve`, before this process takes the
//! single-instance mutex or touches wintun: the new engine has to be able to
//! claim both while the old one only watches. There is no installer and no
//! helper binary — the running exe renames itself out of the way, the staged
//! exe is copied into place, and the new process is supervised before this one
//! exits. Every failure path puts the previous build back.

use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::Value;
use sv_update::staging::Pending;
use tracing::{debug, info, warn};

use crate::{
    engine_port_open, kill_stalled_engine, pid_alive, process_image_path, published_engine, same_path,
};

/// Set for the process an install starts: it must not become a thin-client
/// tray, must not ask for elevation again, and must not apply the same marker
/// a second time.
pub const APPLYING_ENV: &str = "SMARTVPN_UPDATE_APPLYING";

/// The name the previous build is parked under while the new one is tried.
const OLD_EXE: &str = "smartvpn_old.exe";
/// A build that shipped its wintun driver next to the exe parked that file as
/// it swapped. This build never makes one, but an upgrade from that build can
/// find it in the directory, and nothing else would ever clear it away.
const RETIRED_DLL: &str = "wintun_old.dll";
/// The one file a swap moves, spelled as `scripts/package-release.ps1` puts it
/// in the package.
const EXE_NAME: &str = "smartvpn.exe";

/// How long the new engine gets to publish itself and answer `/api/state`.
/// Creating the adapter and the managed hosts block is the slow part; a start
/// that needs longer than this is treated as broken, not slow.
const HEALTH_WAIT: Duration = Duration::from_secs(90);
const HEALTH_POLL: Duration = Duration::from_millis(500);

/// A swap that keeps failing must not be retried on every start forever: after
/// this many attempts the marker is dropped and the old build simply runs.
const MAX_ATTEMPTS: u32 = 3;
/// Attempt counter, next to the marker it belongs to. `pending.json` itself is
/// `deny_unknown_fields`, so the count cannot live inside it.
const RETRY_FILE: &str = "pending.retry";

/// What `apply_pending` decided about this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Nothing was installed (or the attempt was rolled back): serve normally.
    Continue,
    /// A new engine is live and healthy. This process must exit now, before it
    /// claims the mutex or the adapter the new engine already owns.
    Handoff,
}

/// True when this process was started by an install.
pub fn applying() -> bool {
    flag(APPLYING_ENV)
}

/// `SMARTVPN_UPDATE=0` turns the whole updater off, checks and install alike.
/// The menu bar's read-only release marker asks the same switch: one policy,
/// one place that answers it.
pub(crate) fn opted_out() -> bool {
    std::env::var("SMARTVPN_UPDATE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false"))
        .unwrap_or(false)
}

fn flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "" | "0" | "off" | "false"))
        .unwrap_or(false)
}

pub fn spawn() {
    if opted_out() {
        return;
    }
    if !cfg!(windows) {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            match check_once().await {
                Ok(()) => {}
                Err(e) => warn!("update: {e}"),
            }
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

/// Install the staged package, if there is one and this start may.
///
/// `publish` is where the engine announces itself (`serve`'s own target): the
/// health check reads the new process's url, port and pid from that file. With
/// no publish target there is nothing to verify, so nothing is installed.
/// `tun` is `serve`'s own takeover flag: a start that was asked to capture
/// traffic is only healthy once the new engine reports it really has, or the
/// handoff would leave the machine on the old routes with the old build gone.
pub fn apply_pending(publish: Option<PathBuf>, tun: bool) -> Applied {
    if applying() {
        info!("update: the process that started us is already applying this update; not applying again");
        return Applied::Continue;
    }
    if opted_out() {
        info!("update: SMARTVPN_UPDATE is off; a staged update stays staged");
        return Applied::Continue;
    }
    let Ok(exe) = std::env::current_exe() else {
        return Applied::Continue;
    };
    let Some(root) = exe.parent().map(|p| p.to_path_buf()) else {
        return Applied::Continue;
    };
    // A previous start may have left the parked exe behind: it is this
    // process's own image only when a rollback failed to rename it back.
    sweep_leftovers(&root, &exe);

    let pending = match sv_update::staging::read_pending(&root) {
        Ok(Some(p)) => p,
        // `read_pending` deletes a marker it cannot vouch for, so a corrupt
        // staging tree costs one log line and never bricks startup.
        Ok(None) => return Applied::Continue,
        Err(e) => {
            warn!("update: cannot read the pending marker: {e}");
            return Applied::Continue;
        }
    };
    // Only now, with a marker worth acting on, is it worth asking the machine
    // whether an engine is already up. That engine owns the adapter and the
    // mutex; installing under it would split the two halves of a swap across
    // two running builds.
    if published_engine().is_some() {
        info!("update: an engine is running; v{} waits for the next start", pending.version);
        return Applied::Continue;
    }
    // Without a publish target there is no way to prove the new engine is up:
    // an unelevated `serve` announces nothing, and making it announce something
    // would move its state into ProgramData. So the update waits for a start
    // that can be checked, instead of being installed and rolled back blind.
    let Some(publish) = publish.as_deref() else {
        info!("update: this run publishes no engine endpoint, so v{} cannot be verified; it stays staged", pending.version);
        return Applied::Continue;
    };
    let attempts = attempts(&root);
    if attempts >= MAX_ATTEMPTS {
        give_up(&root, &pending, "the last starts already failed to install it");
        return Applied::Continue;
    }
    if !dir_is_writable(&root) {
        warn!(
            "update: {} is not writable; v{} stays staged until it is",
            root.display(),
            pending.version
        );
        return Applied::Continue;
    }
    let slot = match install_slot(&root, &exe, &pending) {
        Ok(s) => s,
        Err(e) => {
            warn!("update: {e}");
            return Applied::Continue;
        }
    };
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    info!("update: installing v{} from {}", pending.version, root.join(&pending.staged_dir).display());
    let fx = Effects {
        step: &fs_step,
        spawn: &spawn_new,
        health: &|publish, child, want, want_tun| wait_healthy(publish, child, want, want_tun, HEALTH_WAIT),
        kill: &stop_child,
    };
    match install(&slot, &pending, &args, publish, tun, &fx) {
        Ok(()) => {
            // The new engine is answering as v{pending.version}: the marker and
            // the package it pointed at are spent. The parked exe goes on the
            // next start — this process is still running that exe.
            if let Err(e) = sv_update::staging::clear_pending(&root) {
                warn!("update: installed v{}, but the marker could not be cleared: {e}", pending.version);
            }
            clear_attempts(&root);
            // `install_slot` proved the marker names `updates/<version>/package`,
            // so this is the one version directory that marker could point at.
            let spent = root
                .join(sv_update::staging::UPDATES_DIR)
                .join(&pending.version);
            if let Err(e) = fs::remove_dir_all(&spent) {
                warn!("update: cannot remove the staged package {}: {e}", spent.display());
            }
            info!("update: v{} is running; this process is standing down", pending.version);
            Applied::Handoff
        }
        Err(why) => {
            let n = bump_attempts(&root);
            warn!("update: v{} not installed: {why} (attempt {n} of {MAX_ATTEMPTS})", pending.version);
            if n >= MAX_ATTEMPTS {
                give_up(&root, &pending, "every attempt failed");
            }
            Applied::Continue
        }
    }
}

/// Stop trying, and say so: a marker that fails on every start would otherwise
/// put a swap and a rollback in front of the engine forever.
fn give_up(root: &Path, pending: &Pending, because: &str) {
    warn!("update: giving up on v{} ({because}); the running build stays as it is", pending.version);
    if let Err(e) = sv_update::staging::clear_pending(root) {
        warn!("update: cannot clear the marker: {e}");
    }
    clear_attempts(root);
}

/// One file the swap moves: `live` is parked as `backup`, `staged` takes its
/// place. `live_existed` is whether the name was occupied when the plan was
/// built: a file that was never there has nothing to park and nothing to put
/// back, so a failed install of it means deleting it again.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    staged: PathBuf,
    live: PathBuf,
    backup: PathBuf,
    live_existed: bool,
}

/// The four file operations a swap and its undo are made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// live -> backup
    Backup,
    /// staged -> live
    Install,
    /// remove live (the copy that did not work out)
    Uninstall,
    /// backup -> live
    Restore,
}

impl Step {
    fn inverse(self) -> Step {
        match self {
            Step::Backup => Step::Restore,
            Step::Install => Step::Uninstall,
            Step::Uninstall => Step::Install,
            Step::Restore => Step::Backup,
        }
    }
}

fn label(slot: &Slot, step: Step) -> String {
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match step {
        Step::Backup => format!("rename {} to {}", name(&slot.live), name(&slot.backup)),
        Step::Install => format!("copy {} over {}", name(&slot.staged), name(&slot.live)),
        Step::Uninstall => format!("remove {}", name(&slot.live)),
        Step::Restore => format!("rename {} back to {}", name(&slot.backup), name(&slot.live)),
    }
}

/// The one file this install may move: the executable this process is running.
/// The wintun driver is inside that exe, so there is no second file to park and
/// no half-swap to fear — a build that found its driver in ProgramData keeps
/// using it, and the new exe extracts its own copy before it needs one.
fn install_slot(root: &Path, exe: &Path, pending: &Pending) -> Result<Slot, String> {
    // `read_pending` already proved the marker names `updates/<version>/package`
    // for a semver version. The install writes next to the running exe, so the
    // shape is proved again here rather than trusted across a module boundary:
    // nothing absolute, nothing that walks out of the exe directory.
    // The marker carries a platform-native string. On a host whose separator
    // is `/`, `..\` is one ordinary component and a `C:` prefix is not
    // absolute, so validate a separator-normalized view and refuse drives.
    let portable = pending.staged_dir.replace('\\', "/");
    let rel = Path::new(&portable);
    let has_drive = pending.staged_dir.as_bytes().get(1) == Some(&b':');
    if has_drive || rel.is_absolute() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!(
            "the pending marker names {}, which is not a directory under {}",
            pending.staged_dir,
            root.display()
        ));
    }
    // And it is exactly the one directory this version was staged in: the
    // success path deletes that directory, so "under the exe directory" is not
    // a tight enough promise to delete from.
    let expected = format!(
        "{}/{}/{}",
        sv_update::staging::UPDATES_DIR,
        pending.version,
        sv_update::staging::PACKAGE_DIR
    );
    if pending.staged_dir != expected {
        return Err(format!(
            "the pending marker names {}, not the {} directory it was staged in",
            pending.staged_dir, expected
        ));
    }
    let staged = root.join(rel).join(EXE_NAME);
    Ok(Slot {
        staged,
        backup: root.join(OLD_EXE),
        live_existed: exe.exists(),
        live: exe.to_path_buf(),
    })
}

/// The ordered plan: park the running exe, then put the staged one in its
/// place. A name that was never occupied has no Backup step — and so no
/// Restore either, which is why its undo is the plain `Uninstall` of what was
/// copied in.
fn plan(slot: &Slot) -> Vec<Step> {
    let mut steps = Vec::new();
    if slot.live_existed {
        steps.push(Step::Backup);
    }
    steps.push(Step::Install);
    steps
}

/// Run the plan; on failure undo every step that completed, in reverse. A copy
/// can die halfway and leave half a file under the live name, so the step that
/// failed is undone as well — the only way an exe that was never there before
/// is guaranteed not to be there afterwards.
fn swap(slot: &Slot, run: &dyn Fn(&Slot, Step) -> Result<(), String>) -> Result<(), String> {
    let steps = plan(slot);
    for (n, &step) in steps.iter().enumerate() {
        if let Err(e) = run(slot, step) {
            let mut done = steps[..n].to_vec();
            if step == Step::Install {
                done.push(step);
            }
            let problems = undo(&done, slot, run);
            if problems.is_empty() {
                return Err(format!("{e}; nothing was left changed"));
            }
            return Err(format!("{e}; the rollback itself failed: {}", problems.join("; ")));
        }
    }
    Ok(())
}

/// Undo a swap that succeeded on disk but produced an unhealthy engine.
fn revert(slot: &Slot, run: &dyn Fn(&Slot, Step) -> Result<(), String>) -> Vec<String> {
    undo(&plan(slot), slot, run)
}

fn undo(
    done: &[Step],
    slot: &Slot,
    run: &dyn Fn(&Slot, Step) -> Result<(), String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    for &step in done.iter().rev() {
        let back = step.inverse();
        if let Err(e) = run(slot, back) {
            problems.push(format!("{}: {e}", label(slot, back)));
        }
    }
    problems
}

/// The one file operation behind every step, so the plan and its undo share an
/// implementation.
fn fs_step(slot: &Slot, step: Step) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", label(slot, step));
    match step {
        Step::Backup => fs::rename(&slot.live, &slot.backup).map_err(failed),
        Step::Install => fs::copy(&slot.staged, &slot.live).map(|_| ()).map_err(failed),
        // Removing a name that is not there is the state the undo wanted.
        Step::Uninstall => match fs::remove_file(&slot.live) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(failed(e)),
        },
        Step::Restore => fs::rename(&slot.backup, &slot.live).map_err(failed),
    }
}

/// The effects `install` performs, injectable so the whole rollback matrix is
/// testable without starting a second engine.
struct Effects<'a> {
    step: &'a dyn Fn(&Slot, Step) -> Result<(), String>,
    spawn: &'a dyn Fn(&Path, &[OsString]) -> Result<u32, String>,
    health: &'a dyn Fn(&Path, u32, &str, bool) -> Result<(), String>,
    kill: &'a dyn Fn(&Path, u32) -> Result<(), String>,
}

/// Swap the exe, start the new one, and prove it is healthy. On any failure
/// the previous build is back in place when this returns.
fn install(
    slot: &Slot,
    pending: &Pending,
    args: &[OsString],
    publish: &Path,
    tun: bool,
    fx: &Effects,
) -> Result<(), String> {
    swap(slot, fx.step)?;
    let child = match (fx.spawn)(&slot.live, args) {
        Ok(pid) => pid,
        Err(e) => {
            let problems = revert(slot, fx.step);
            let how = rollback_note(problems);
            return Err(format!("{e}; the previous build was restored{how}"));
        }
    };
    if let Err(why) = (fx.health)(publish, child, &pending.version, tun) {
        let stopped = match (fx.kill)(&slot.live, child) {
            Ok(()) => "the new process was stopped".to_string(),
            Err(e) => format!("the new process could NOT be stopped: {e}"),
        };
        let problems = revert(slot, fx.step);
        return Err(format!(
            "{why}; {stopped}; the previous build was restored{}",
            rollback_note(problems)
        ));
    }
    Ok(())
}

fn rollback_note(problems: Vec<String>) -> String {
    if problems.is_empty() {
        String::new()
    } else {
        format!(", except: {}", problems.join("; "))
    }
}

/// Start the freshly installed exe with this process's own arguments, so a
/// task-launched engine comes back as a task-launched engine.
fn spawn_new(exe: &Path, args: &[OsString]) -> Result<u32, String> {
    let mut cmd = std::process::Command::new(exe);
    super::no_window(&mut cmd);
    cmd.args(args).env(APPLYING_ENV, "1").stdin(Stdio::null());
    let child = cmd.spawn().map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
    Ok(child.id())
}

/// Wait for the new process to publish an engine and answer `/api/state` as the
/// version we installed — and, when this start was asked to capture traffic,
/// with the capture actually up. Identity is the published pid, and it must be
/// the pid we started: a stale `engine.json` from an earlier boot never passes.
fn wait_healthy(
    publish: &Path,
    child: u32,
    want: &str,
    want_tun: bool,
    wait: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + wait;
    let mut last = "the new process has not published an engine yet".to_string();
    let mut polls = 0u32;
    loop {
        if let Some((port, token)) = published_child(publish, child) {
            match engine_report(port, &token) {
                Ok(got) => {
                    if got.version != want {
                        return Err(format!(
                            "the new engine reports version {}, not version {want}",
                            got.version
                        ));
                    }
                    if !want_tun || got.tun {
                        return Ok(());
                    }
                    // The right build is answering but has not taken the
                    // adapter yet: the control port opens before the takeover
                    // finishes, so this waits instead of handing off a machine
                    // that is not actually captured — and rolls back if the
                    // takeover never comes.
                    last = format!("v{want} is answering but has not taken over traffic");
                }
                Err(e) => last = e,
            }
        }
        // `pid_alive` asks the machine, so it runs every few polls: a process
        // that died is caught a second late, and a healthy one is not asked
        // about two hundred times.
        if polls % 4 == 0 && !pid_alive(child) {
            return Err(format!("the new process (pid {child}) exited before it published an engine"));
        }
        polls += 1;
        if Instant::now() >= deadline {
            return Err(format!(
                "no healthy engine from pid {child} within {}s (last: {last})",
                wait.as_secs()
            ));
        }
        std::thread::sleep(HEALTH_POLL);
    }
}

/// `{url, port, token, pid}` from the new process, and only from it.
fn published_child(path: &Path, child: u32) -> Option<(u16, String)> {
    let text = fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    if v["pid"].as_u64()? as u32 != child {
        return None;
    }
    let port = v["port"].as_u64()? as u16;
    let token = v["token"].as_str()?.trim().to_string();
    if token.is_empty() || !engine_port_open(port) {
        return None;
    }
    Some((port, token))
}

/// What `/api/state` says about the engine we started: which build it is,
/// whether it has taken over traffic, and — when it has not — the engine's own
/// one-line reason. The app's menu shows that reason; the updater only needs
/// the first two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) version: String,
    pub(crate) tun: bool,
    pub(crate) note: String,
}

/// One authorized `GET /api/state` over loopback. The token is used and never
/// logged; the url is never logged either.
pub(crate) fn engine_report(port: u16, token: &str) -> Result<Report, String> {
    use std::net::TcpStream;
    let hostport = format!("127.0.0.1:{port}");
    let mut sock = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("the control port on {hostport} is not answering: {e}"))?;
    let bounded = Duration::from_secs(3);
    let _ = sock.set_read_timeout(Some(bounded));
    let _ = sock.set_write_timeout(Some(bounded));
    let request = format!(
        "GET /api/state HTTP/1.1\r\nHost: {hostport}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(request.as_bytes())
        .map_err(|e| format!("cannot ask the control port: {e}"))?;
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match sock.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                body.extend_from_slice(&chunk[..n]);
                // `/api/state` is a few hundred bytes; anything past this is a
                // misdirected connection, not a state document.
                if body.len() > 1 << 20 {
                    break;
                }
            }
            // A timeout or a reset: parse what arrived.
            Err(_) => break,
        }
    }
    parse_report(&body).ok_or_else(|| "the control port did not answer with a state document".to_string())
}

/// Pull `version` and `tun` out of a raw HTTP/1.1 response, chunked or not.
/// `None` for a status line we cannot use or a body that will not parse; a
/// document that does not say it has taken over traffic is reported as not
/// having taken over, never as unknown.
fn parse_report(response: &[u8]) -> Option<Report> {
    let split = find(response, b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| find(response, b"\n\n").map(|i| i + 2))?;
    let head = &response[..split];
    let first_line = head.split(|b| *b == b'\r' || *b == b'\n').next().unwrap_or_default();
    // "HTTP/1.1 200 OK" — only a 2xx carries a state document.
    let code = first_line.split(|b| *b == b' ').nth(1).unwrap_or_default();
    if code.len() != 3 || !code.starts_with(b"2") {
        return None;
    }
    let chunked = find(&head.to_ascii_lowercase(), b"transfer-encoding: chunked").is_some();
    let body = &response[split..];
    let body = if chunked { dechunk(body)? } else { body.to_vec() };
    let doc: Value = serde_json::from_slice(&body).ok()?;
    Some(Report {
        version: doc["version"].as_str()?.to_string(),
        tun: doc["tun"].as_bool().unwrap_or(false),
        note: doc["tun_note"].as_str().unwrap_or("").to_string(),
    })
}

/// The chunk framing hyper puts on a body of unknown length.
fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = find(body, b"\r\n")?;
        let line = &body[..nl];
        let size_hex = line.split(|b| *b == b';' || *b == b' ').next().unwrap_or_default();
        let text = std::str::from_utf8(size_hex).ok()?.trim();
        let size = usize::from_str_radix(text, 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        let start = nl + 2;
        if body.len() < start + size + 2 {
            return None;
        }
        out.extend_from_slice(&body[start..start + size]);
        body = &body[start + size + 2..];
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Stop the process we started, and only it: its image path has to be the exe
/// we just installed. `POST /api/quit` is the polite stop for an engine we are
/// handing the machine over to; this one is being undone seconds after it
/// started, and it may never have published a port to ask at all.
fn stop_child(exe: &Path, pid: u32) -> Result<(), String> {
    match process_image_path(pid) {
        // Already gone: it exited on its own, which is what we wanted.
        None => Ok(()),
        Some(image) if same_path(&image, exe) => kill_stalled_engine(pid),
        Some(image) => Err(format!(
            "pid {pid} runs {image}, not {}; it is not ours to stop",
            exe.display()
        )),
    }
}

/// Remove the parked exe a previous start left, unless this very process is
/// running from it, and the parked driver an older build may have left beside
/// it. Nothing else on a single-exe machine would ever clear those away.
fn sweep_leftovers(root: &Path, exe: &Path) {
    for name in [OLD_EXE, RETIRED_DLL] {
        let path = root.join(name);
        if !path.exists() {
            continue;
        }
        if same_path(&path.to_string_lossy(), exe) {
            warn!("update: this process is running from {}; it cannot remove itself", path.display());
            continue;
        }
        if let Err(e) = fs::remove_file(&path) {
            warn!("update: cannot remove {}: {e}", path.display());
        }
    }
}

/// The honest writability check: try to create a file. A read-only attribute or
/// an ACL that denies us both fail here, and the marker stays for a start that
/// runs elevated.
fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".smartvpn-write-test-{}", std::process::id()));
    match fs::OpenOptions::new().create_new(true).write(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn attempts(root: &Path) -> u32 {
    fs::read_to_string(root.join(RETRY_FILE))
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

fn bump_attempts(root: &Path) -> u32 {
    let n = attempts(root).saturating_add(1);
    if let Err(e) = fs::write(root.join(RETRY_FILE), n.to_string()) {
        warn!("update: cannot record the attempt count: {e}");
    }
    n
}

fn clear_attempts(root: &Path) {
    let _ = fs::remove_file(root.join(RETRY_FILE));
}

const DEFAULT_FEED: &str =
    "https://github.com/abc-lee/SmartVPN/releases/latest/download/latest.json";
const TARGET: &str = "win-x64";
const FIRST_CHECK: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

async fn check_once() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let root: PathBuf = exe
        .parent()
        .ok_or_else(|| "executable has no parent directory".to_string())?
        .to_path_buf();

    match sv_update::staging::read_pending(&root).map_err(|e| e.to_string())? {
        Some(p) => {
            info!(
                "update: v{} is staged in {}; it will be installed on the next start",
                p.version,
                p.staged_dir
            );
            return Ok(());
        }
        None => {}
    }

    let feed = std::env::var("SMARTVPN_UPDATE_FEED")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_FEED.to_string());

    match sv_update::net::check(&feed, TARGET, env!("CARGO_PKG_VERSION")).await {
        Ok(Some(info)) => {
            let staged = sv_update::net::download_and_stage(&root, &info)
                .await
                .map_err(|e| e.to_string())?;
            info!(
                "update: staged v{} ({} bytes) in {}; it will be installed on the next start",
                staged.version,
                staged.total_bytes,
                staged.staged_dir.display()
            );
        }
        Ok(None) => debug!("update: already current"),
        Err(e) => return Err(e.to_string()),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
