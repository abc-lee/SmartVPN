//! The macOS install: one LaunchDaemon, and nothing else.
//!
//! One program has two modes here. `serve --tun` is the engine; `boot` is the
//! installer/status command for the job that runs it. The property list this
//! module writes is what makes launchd own the engine's lifetime: it starts
//! `serve --tun` at boot, restarts it if it dies, and the engine's own `flock`
//! (see [`crate::engine_lock`]) keeps a second one out.
//!
//! What it deliberately does not do:
//! * it never starts a second engine by hand — `launchctl` is the only thing
//!   that boots the daemon, so the engine lock keeps its one owner;
//! * it never invents a path: the binary it was asked to install is resolved to
//!   an absolute existing path first, and the plist is derived from it;
//! * it never touches `/Library/Application Support/SmartVPN`'s profile or
//!   policy — the engine owns that directory, and uninstall only removes the
//!   endpoint files an uninstalled engine would otherwise leave behind.
//!
//! `serve --tun --idle 0` is the one invocation this build accepts for the
//! takeover: `--idle 0` means "stay up until told otherwise", which is what a
//! `KeepAlive` job needs (the default 300 s would exit the daemon every five
//! minutes), and `SMARTVPN_SCOPE=all` in the job environment is the machine-wide
//! capture the dispatch requires.

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// The root engine's label. Also the name of its lock file
/// (`/var/run/com.smartvpn.engine.lock`) and of its plist, so one string is what
/// identifies the installed engine everywhere.
pub const DAEMON_LABEL: &str = "com.smartvpn.engine";
/// The LaunchDaemon plist. `launchctl bootstrap system` reads exactly this name.
pub const DAEMON_PLIST: &str = "/Library/LaunchDaemons/com.smartvpn.engine.plist";
/// launchd's own log for the daemon: what a failed bootstrap actually said, when
/// the terminal that ran `boot` is long gone.
/// The daemon's own stdout/stderr. It must stay readable: this is the file a
/// support run asks for, and a 0700 directory around it made every startup
/// failure invisible. It carries no token - the panel URL with its token is
/// written to `RUN_LOG`, which stays private.
pub const ENGINE_LOG: &str = "/var/log/smartvpn-engine.log";
/// The engine's tracing log, handed over as an environment variable so the job
/// does not depend on the resolver's default.
pub const RUN_LOG: &str = "/Library/Logs/SmartVPN/run.log";
/// Where both logs live. Created `0700 root:wheel` when this run is the one that
/// makes it.
pub const LOG_DIR: &str = "/Library/Logs/SmartVPN";

/// launchd itself, by absolute path: a root run inherits whatever `PATH` the
/// caller had, and a mistyped `launchctl` must not become a silent success.
const LAUNCHCTL: &str = "/bin/launchctl";
/// How long a bootstrapped daemon gets to report a pid before the install calls
/// the bootstrap a failure.
const BOOT_WAIT: Duration = Duration::from_secs(10);
/// How long the panel URL gets to appear after the pid does. The engine starts
/// the control plane after the relay, so the pid and the endpoint are two
/// different moments.
const PANEL_WAIT: Duration = Duration::from_secs(5);
/// How long `bootout` gets for `launchctl print` to stop listing the job before
/// uninstall treats the release as a failure and leaves everything in place.
const BOOTOUT_WAIT: Duration = Duration::from_secs(5);
/// How long a stopped engine gets to leave before uninstall says so out loud.
const STOP_WAIT: Duration = Duration::from_secs(10);

/// What `boot`, `--uninstall` and `--status` did, in one place: the command
/// prints it, and the tests read it without parsing stdout. Fields are printed
/// in the order they appear here.
#[derive(Debug, Default, Clone)]
pub struct Summary {
    /// Whether [`DAEMON_PLIST`] exists. `Some` for a status report; `None` for
    /// an install/uninstall, which already say what they wrote or removed.
    pub plist: Option<bool>,
    /// Files written (or refreshed) by this run.
    pub written: Vec<PathBuf>,
    /// Files removed by this run.
    pub removed: Vec<PathBuf>,
    /// What `launchctl` reported, one line per call that mattered.
    pub launchd: Vec<String>,
    /// Everything else the operator has to know: the binary, the panel, a
    /// cleanup note, the command that installs it.
    pub notes: Vec<String>,
    /// The engine's pid, read back from `launchctl print`; `None` when no
    /// engine is running.
    pub pid: Option<u32>,
}

impl Summary {
    fn note(&mut self, text: impl Into<String>) {
        self.notes.push(text.into());
    }

    /// One fact per line, in the order the operator reads them.
    pub fn report(&self) {
        if let Some(present) = self.plist {
            println!(
                "plist   : {DAEMON_PLIST} ({})",
                if present {
                    "installed"
                } else {
                    "not installed"
                }
            );
        }
        for path in &self.written {
            println!("written : {}", path.display());
        }
        for path in &self.removed {
            println!("removed : {}", path.display());
        }
        for line in &self.launchd {
            println!("launchd : {line}");
        }
        for line in &self.notes {
            println!("note    : {line}");
        }
        match self.pid {
            Some(pid) => println!("engine  : pid {pid}"),
            None => println!("engine  : not running"),
        }
    }
}

/// The one machine-wide endpoint file the engine publishes
/// (`{url, port, pid}`), resolved by the same function `serve` writes it with.
pub fn publish_path() -> Result<PathBuf, String> {
    // The daemon is machine-scoped: its endpoint is the machine-wide file
    // whatever account renders the plist. A user-level `serve` publishes into
    // that user's own store instead, which is a different question.
    sv_model::paths::machine_file_or_default("engine.json").ok_or_else(|| {
        "this machine has no machine-wide base to publish the engine endpoint in".to_string()
    })
}

/// The job the installer writes: this bundle's binary, taking over traffic,
/// kept up by launchd. Keys are emitted in a fixed order, so `boot --print` and
/// the installed file are byte-identical.
pub fn plist_xml(bin: &Path, publish: &Path) -> String {
    let program = [
        bin.display().to_string(),
        "serve".to_string(),
        "--tun".to_string(),
        "--idle".to_string(),
        "0".to_string(),
        "--publish".to_string(),
        publish.display().to_string(),
    ];
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    out.push_str("<plist version=\"1.0\">\n<dict>\n");
    keyed_string(&mut out, 1, "Label", DAEMON_LABEL);
    out.push_str("    <key>ProgramArguments</key>\n    <array>\n");
    for arg in &program {
        out.push_str(&format!(
            "{}<string>{}</string>\n",
            indent(2),
            crate::xml_escape(arg)
        ));
    }
    out.push_str("    </array>\n");
    keyed_bool(&mut out, "RunAtLoad", true);
    keyed_bool(&mut out, "KeepAlive", true);
    // Background keeps the daemon out of the foreground-app QoS; the throttle
    // stops a crash loop from hammering the machine once every restart.
    keyed_string(&mut out, 1, "ProcessType", "Background");
    keyed_string(&mut out, 1, "StandardOutPath", ENGINE_LOG);
    keyed_string(&mut out, 1, "StandardErrorPath", ENGINE_LOG);
    out.push_str("    <key>ThrottleInterval</key>\n    <integer>10</integer>\n");
    out.push_str("    <key>EnvironmentVariables</key>\n    <dict>\n");
    // `info` is what makes the daemon's own log a support artefact at all: with
    // logging off, a start that hangs leaves an empty file and nothing to read.
    // The log carries no token, so it can stay under /var/log; the panel URL is
    // only ever written by a run that has SMARTVPN_LOG_FILE set explicitly.
    keyed_string(&mut out, 2, "SMARTVPN_LOG", "info");
    keyed_string(&mut out, 2, "SMARTVPN_SCOPE", "all");
    out.push_str("    </dict>\n");
    out.push_str("</dict>\n</plist>\n");
    out
}

fn indent(depth: usize) -> String {
    "    ".repeat(depth)
}

fn keyed_string(out: &mut String, depth: usize, key: &str, value: &str) {
    let pad = indent(depth);
    out.push_str(&format!(
        "{pad}<key>{}</key>\n{pad}<string>{}</string>\n",
        key,
        crate::xml_escape(value)
    ));
}

fn keyed_bool(out: &mut String, key: &str, value: bool) {
    out.push_str(&format!(
        "    <key>{key}</key>\n    <{}/>\n",
        if value { "true" } else { "false" }
    ));
}

/// `boot --print`: the exact bytes the installer would write, with no root and
/// no side effect, so an operator (or a test) can lint the file before
/// authorizing anything.
pub fn print_plist(exe: &Path) -> Result<(), String> {
    let bin = installed_binary(exe)?;
    let publish = publish_path()?;
    print!("{}", plist_xml(&bin, &publish));
    Ok(())
}

/// The whole of `smartvpn boot` on macOS: install, reverse, or report.
///
/// A `boot` run without root is not a refusal with nothing to say — the status
/// it prints first is the answer to the half of the question the operator can
/// still have answered.
pub fn boot_command(exe: &Path, uninstall: bool, report_only: bool) -> Result<(), String> {
    if report_only {
        status(exe).report();
        return Ok(());
    }
    if uninstall {
        return install_command(exe, true);
    }
    if let Err(why) = require_root("install") {
        status(exe).report();
        return Err(why);
    }
    install(exe).map(|summary| summary.report())
}

/// `smartvpn install` / `install --uninstall` on macOS: the same two operations
/// as `boot` and `boot --uninstall`, because the existing verb is the one
/// operators already know.
pub fn install_command(exe: &Path, remove: bool) -> Result<(), String> {
    if remove {
        uninstall().map(|summary| summary.report())
    } else {
        install(exe).map(|summary| summary.report())
    }
}

/// Install the job and bootstrap the engine. Must run as root; nothing has been
/// touched when the refusal comes back.
pub fn install(app_binary: &Path) -> Result<Summary, String> {
    require_root("install")?;
    let mut summary = Summary::default();
    let bin = installed_binary(app_binary)?;
    let publish = publish_path()?;
    summary.note(format!("engine binary: {}", bin.display()));
    summary.note(format!("engine log: {ENGINE_LOG}"));

    ensure_log_dir(&mut summary)?;

    // Write first, bootstrap last: a plist that is on disk but not loaded is a
    // half-installed engine, so the gap between the two stays as short as the
    // ordering allows. A previous job is taken out before the new file is
    // loaded, never after: launchd would otherwise keep the old program.
    let plist = PathBuf::from(DAEMON_PLIST);
    write_plist(&plist, &plist_xml(&bin, &publish))?;
    summary.written.push(plist.clone());
    bootout("system", DAEMON_LABEL, &mut summary);

    // A hand-started engine keeps the routes and the `flock`; the daemon would
    // never get either. Ask it to leave through its own quit path, which is the
    // path that removes its routes and managed hosts section.
    if let Some(engine) = crate::published_engine() {
        crate::stop_external_engine(&engine)
            .map_err(|why| format!("an engine is already running and did not stop: {why}"))?;
        summary.note("stopped the engine that was already running (/api/quit)");
    }

    bootstrap("system", &plist, &mut summary)?;
    summary.pid = wait_for_engine_pid()?;
    if let Some(url) = wait_for_panel() {
        summary.note(format!("panel: {url}"));
    } else {
        summary.note(
            "panel: not published yet — the engine writes it once the control \
             plane is up (see the engine log above)",
        );
    }
    Ok(summary)
}

/// What `bootout` and its confirming `print` proved about the job. A successful
/// `bootout` alone is not enough: `print` must stop listing the job before
/// anything is removed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JobGone {
    /// launchd has no such job (it left, or was never loaded).
    Gone,
    /// launchd refused the bootout; the string is its own stderr.
    Refused(String),
    /// `print` still names the job after [`BOOTOUT_WAIT`]; this is what it said.
    Lingering(String),
}

/// What uninstall may do after `bootout`. Pure: `uninstall` only executes this
/// decision, and a test can check the order without root, `launchctl`, or an
/// engine.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    remove_plist: bool,
    stop_engine: bool,
    /// Set when launchd still owns the job: the run reports and exits non-zero.
    detail: Option<String>,
}

fn plan_after_bootout(gone: &JobGone, plist_present: bool) -> Plan {
    match gone {
        JobGone::Gone => Plan {
            remove_plist: plist_present,
            stop_engine: true,
            detail: None,
        },
        // A `KeepAlive` job still owned by launchd restarts the engine the
        // moment it is stopped, and the plist is the only handle the next
        // attempt has. Nothing after `bootout` is allowed in this case.
        JobGone::Refused(detail) | JobGone::Lingering(detail) => Plan {
            remove_plist: false,
            stop_engine: false,
            detail: Some(detail.clone()),
        },
    }
}

/// The hosts block and the endpoint files belong to whoever is running: sweep
/// them only when no engine is left to own them.
fn may_sweep(engine_left: bool) -> bool {
    !engine_left
}

/// Reverse the install: the job out of launchd, its plist gone, any engine still
/// running stopped, the endpoint files removed, and the managed hosts section
/// cleared when no engine is left to own it. Every step is gated by the one
/// before it: a job that launchd refuses to release keeps its plist.
pub fn uninstall() -> Result<Summary, String> {
    require_root("uninstall")?;
    let mut summary = Summary::default();
    // Read the pid while the job still exists: after `bootout` there is no
    // `launchctl print` to ask, and a process that ignores launchd's signal
    // needs a name to signal itself.
    let daemon_pid = engine_pid("system");
    let plist = PathBuf::from(DAEMON_PLIST);
    let plan = plan_after_bootout(&bootout("system", DAEMON_LABEL, &mut summary), plist.exists());

    if let Some(detail) = plan.detail {
        summary.pid = engine_pid("system");
        summary.report();
        return Err(format!("launchd did not release {DAEMON_LABEL}: {detail}"));
    }

    if plan.remove_plist {
        match fs::remove_file(&plist) {
            Ok(()) => summary.removed.push(plist),
            Err(why) if why.kind() == ErrorKind::NotFound => {}
            Err(why) => summary.note(format!("cannot remove {}: {why}", plist.display())),
        }
    }

    if plan.stop_engine {
        stop_engine(daemon_pid, &mut summary);
    }

    // Only when nothing is left running: a live engine rebuilds the section on
    // its next sync, and sweeping under it would delete records it still owns.
    let engine_left = crate::published_engine().is_some() || engine_pid("system").is_some();
    if may_sweep(engine_left) {
        let outcome = sv_net::hosts_sync::clear_now();
        match &outcome.error {
            Some(error) => summary.note(format!("hosts cleanup: {error}")),
            None => summary.note(format!("hosts cleanup: applied={}", outcome.applied)),
        }
        remove_published_endpoint(&mut summary);
    } else {
        summary.note(
            "an engine is still running; the managed hosts section and the endpoint are left to it",
        );
    }
    summary.pid = engine_pid("system");
    if engine_left {
        summary.report();
        return Err(format!(
            "an engine is still running after {DAEMON_LABEL} was removed; the managed hosts section and the endpoint were left to it"
        ));
    }
    Ok(summary)
}

/// `boot --status`: report the job's presence and the engine's pid without
/// writing anything. `exe` is only used for the command that would install it.
pub fn status(exe: &Path) -> Summary {
    let mut summary = Summary::default();
    let present = Path::new(DAEMON_PLIST).exists();
    summary.plist = Some(present);

    let (code, text) = run_launchctl(&["print", &format!("system/{DAEMON_LABEL}")], "print");
    if code == 0 {
        summary
            .launchd
            .push(format!("print system/{DAEMON_LABEL}: loaded"));
        summary.pid = engine_pid("system");
    } else if is_absent(&text) {
        summary
            .launchd
            .push(format!("print system/{DAEMON_LABEL}: not loaded"));
    } else {
        summary.note(format!("launchctl print system/{DAEMON_LABEL}: {text}"));
    }

    if summary.pid.is_some() {
        if let Some(url) = crate::published_engine() {
            summary.note(format!("panel: {url}"));
        }
    }
    if !present {
        summary.note(format!("install: {}", install_hint(exe)));
    }
    summary
}

/// The one command that installs the daemon, named in full: an operator reading
/// a status report should not have to guess where the binary is.
pub fn install_hint(exe: &Path) -> String {
    format!("sudo {} boot", exe.display())
}

/// Refuse before a file, a job or a process is touched. The wording names
/// `sudo` because that is the only thing that fixes it.
fn require_root(what: &str) -> Result<(), String> {
    guard_root(geteuid(), what)
}

fn guard_root(euid: u32, what: &str) -> Result<(), String> {
    match refusal(euid, what) {
        None => Ok(()),
        Some(why) => Err(why),
    }
}

fn refusal(euid: u32, what: &str) -> Option<String> {
    (euid != 0).then(|| {
        format!(
            "{what} needs root (the LaunchDaemon lives in /Library/LaunchDaemons); re-run with sudo"
        )
    })
}

fn geteuid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and touches no memory we own.
    unsafe { libc::geteuid() as u32 }
}

/// The absolute, symlink-free path of the bundle's binary. launchd execs this
/// string with no shell and no `PATH`, and a missing file here is a better
/// answer than a job that exits 78 forever.
fn installed_binary(path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path)
        .map_err(|why| format!("no engine binary to install at {}: {why}", path.display()))
}

/// The log directory, `0700 root:wheel` when this run creates it. An existing
/// one is left exactly as it is: the engine made it first on every machine that
/// has one, and its mode is the engine's business.
fn ensure_log_dir(summary: &mut Summary) -> Result<(), String> {
    let existed = Path::new(LOG_DIR).is_dir();
    fs::create_dir_all(LOG_DIR).map_err(|why| format!("cannot create {LOG_DIR}: {why}"))?;
    if !existed {
        fs::set_permissions(LOG_DIR, fs::Permissions::from_mode(0o700))
            .map_err(|why| format!("cannot set the mode of {LOG_DIR}: {why}"))?;
        summary.note(format!("created {LOG_DIR} (0700 root:wheel)"));
    }
    Ok(())
}

/// The endpoint files the engine published. Only the two this build's install
/// path creates are removed; the profile, policy and CN table are the machine's
/// data, not the job's, and uninstall leaves them alone.
fn remove_published_endpoint(summary: &mut Summary) {
    let Some(endpoint) = crate::publish_path() else {
        return;
    };
    let mut paths = vec![endpoint.clone()];
    if let Some(token) = crate::token_file(&endpoint) {
        paths.push(token);
    }
    for path in paths {
        match fs::remove_file(&path) {
            Ok(()) => summary.removed.push(path),
            Err(why) if why.kind() == ErrorKind::NotFound => {}
            Err(why) => summary.note(format!("cannot remove {}: {why}", path.display())),
        }
    }
}

/// Write the plist. Temp-then-rename: a plist launchd read half-written is a job
/// with a missing key, and `launchctl` accepts that file and reports a
/// successful bootstrap.
fn write_plist(path: &Path, xml: &str) -> Result<(), String> {
    write_bytes(path, xml.as_bytes(), 0o644, 0, 0)
}

/// The same writer with the owner handed over, so a test can write to its own
/// temp directory without asking for a `chown` it is not allowed to make.
#[cfg(test)]
fn write_plist_at(path: &Path, xml: &str, uid: u32, gid: u32) -> Result<(), String> {
    write_bytes(path, xml.as_bytes(), 0o644, uid, gid)
}

/// The writer for any file this module owns: an exclusive temp name in the
/// target's own directory, the final mode at create time, the owner before the
/// rename, an fsync on both file and directory, and the temp name gone on every
/// failure path.
fn write_bytes(path: &Path, bytes: &[u8], mode: u32, uid: u32, gid: u32) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "plist".to_string());
    let temp = dir.join(format!(".{stem}.{}.tmp", std::process::id()));
    // Only a temp file this call opened is ever removed: deleting a name
    // someone else pre-created (a planted file, or their symlink) would be this
    // run destroying a file it never owned.
    let mut opened = false;
    let result = (|| -> Result<(), String> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temp)
            .map_err(|why| format!("cannot create {}: {why}", temp.display()))?;
        opened = true;
        file.write_all(bytes)
            .map_err(|why| format!("cannot write {}: {why}", temp.display()))?;
        file.sync_all()
            .map_err(|why| format!("cannot flush {}: {why}", temp.display()))?;
        // `chown` is a path call on the temp name this process just created, so
        // there is no race with another writer, and the mode is already the
        // final one — nothing here depends on the caller's umask.
        chown(&temp, uid, gid)?;
        fs::rename(&temp, path).map_err(|why| {
            format!(
                "cannot move {} to {}: {why}",
                temp.display(),
                path.display()
            )
        })?;
        sync_dir(dir)
    })();
    if result.is_err() && opened {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn chown(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    // A root run creates its temp file in the target directory, so the common
    // case is already `0:0`; asking the kernel to set what is already true is
    // both pointless and, for an unprivileged test, refused.
    if let Ok(meta) = fs::metadata(path) {
        if meta.uid() == uid && meta.gid() == gid {
            return Ok(());
        }
    }
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return Err(format!("{} has an embedded NUL", path.display()));
    };
    // SAFETY: `c_path` outlives the call and is a valid C string; `chown` reads
    // only that path and the two ids.
    if unsafe { libc::chown(c_path.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) } != 0 {
        return Err(format!(
            "cannot make {} owned by {uid}:{gid}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// The rename lives in the directory entry, not in the file: without this a
/// crash could leave the old name pointing at the old bytes.
fn sync_dir(dir: &Path) -> Result<(), String> {
    fs::File::open(dir)
        .map_err(|why| format!("cannot open {}: {why}", dir.display()))?
        .sync_all()
        .map_err(|why| format!("{} written but fsync failed: {why}", dir.display()))
}

/// Take a job out of launchd, then require `print` to stop listing it. Not
/// being loaded is success: `install` calls this before its own bootstrap, and
/// `uninstall` calls it on machines where the engine was never booted. A
/// refusal is returned instead of noted away: the caller keeps the plist.
fn bootout(domain: &str, label: &str, summary: &mut Summary) -> JobGone {
    let (code, text) = run_launchctl(&["bootout", &format!("{domain}/{label}")], label);
    match code {
        0 => summary.launchd.push(format!("bootout {domain}/{label}")),
        _ if is_absent(&text) => summary
            .launchd
            .push(format!("bootout {domain}/{label}: not loaded")),
        _ => {
            summary
                .launchd
                .push(format!("bootout {domain}/{label}: failed"));
            summary.note(format!("launchctl bootout {domain}/{label} failed: {text}"));
            return JobGone::Refused(text);
        }
    }
    wait_until_gone(domain, label, summary)
}

/// What `launchctl print` says about a job: a loaded job is printed whether or
/// not it has a pid — that distinction is why `engine_pid` cannot confirm a
/// bootout.
enum JobState {
    Loaded,
    Gone,
    Unknown(String),
}

fn job_state(domain: &str, label: &str) -> JobState {
    let (code, text) = run_launchctl(&["print", &format!("{domain}/{label}")], "print");
    if code == 0 {
        JobState::Loaded
    } else if is_absent(&text) {
        JobState::Gone
    } else {
        JobState::Unknown(text)
    }
}

/// `bootout` can return before a `KeepAlive` job has finished leaving. Wait out
/// that short window, then report the job as still owned unless `print` no
/// longer lists it.
fn wait_until_gone(domain: &str, label: &str, summary: &mut Summary) -> JobGone {
    let deadline = Instant::now() + BOOTOUT_WAIT;
    loop {
        let text = match job_state(domain, label) {
            JobState::Gone => {
                summary
                    .launchd
                    .push(format!("print {domain}/{label}: not loaded"));
                return JobGone::Gone;
            }
            JobState::Loaded => "job is still listed by launchctl print".to_string(),
            JobState::Unknown(text) => text,
        };
        if Instant::now() >= deadline {
            summary.launchd.push(format!(
                "print {domain}/{label}: still listed after {}s",
                BOOTOUT_WAIT.as_secs()
            ));
            summary.note(format!("launchctl print {domain}/{label}: {text}"));
            return JobGone::Lingering(text);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn bootstrap(domain: &str, plist: &Path, summary: &mut Summary) -> Result<(), String> {
    let (code, text) = run_launchctl(
        &["bootstrap", domain, &plist.to_string_lossy()],
        "bootstrap",
    );
    if code != 0 {
        return Err(format!(
            "launchctl bootstrap {domain} {} failed: {text}",
            plist.display()
        ));
    }
    summary
        .launchd
        .push(format!("bootstrap {domain} {}", plist.display()));
    Ok(())
}

/// `launchctl print` for the engine, then wait out the moment RunAtLoad takes to
/// produce a pid. A job that boots without ever getting a process is refused
/// here rather than reported as installed.
fn wait_for_engine_pid() -> Result<Option<u32>, String> {
    let deadline = Instant::now() + BOOT_WAIT;
    loop {
        if let Some(pid) = engine_pid("system") {
            return Ok(Some(pid));
        }
        if Instant::now() >= deadline {
            let (_, text) = run_launchctl(&["print", &format!("system/{DAEMON_LABEL}")], "print");
            return Err(format!(
                "bootstrapped {DAEMON_LABEL} but no pid appeared in {}s: {text}",
                BOOT_WAIT.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The panel URL, once the engine has published it. The address is piped back
/// to the terminal that installed the daemon because that is the one place the
/// operator will look for it. An engine with no console session to hand its token
/// to publishes the address alone, so what is printed here is the address it has.
fn wait_for_panel() -> Option<String> {
    let deadline = Instant::now() + PANEL_WAIT;
    loop {
        if let Some(engine) = crate::published_engine() {
            return Some(engine.url());
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The pid launchd reports for the engine, or `None` when the domain has no such
/// job. `print` answers with an indented `pid = 1234` line for a running job.
fn engine_pid(domain: &str) -> Option<u32> {
    let (code, text) = run_launchctl(&["print", &format!("{domain}/{DAEMON_LABEL}")], "print");
    if code != 0 {
        return None;
    }
    parse_pid(&text)
}

/// The shape of `launchctl print` this build reads: a line that begins (after
/// indentation) with `pid = <number>`. A job that is loaded but not running has
/// no such line, which is exactly the `None` the caller needs.
fn parse_pid(text: &str) -> Option<u32> {
    text.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("pid = "))
        .and_then(|pid| pid.trim().parse::<u32>().ok())
}

/// Stop an engine that is still up after its job is gone. A published endpoint
/// means the engine can be asked nicely — `/api/quit` is the path that removes
/// its own routes, exemptions and managed hosts section — and only a process
/// with no endpoint to answer for gets a signal.
fn stop_engine(daemon_pid: Option<u32>, summary: &mut Summary) {
    if let Some(url) = crate::published_engine() {
        match crate::stop_external_engine(&url) {
            Ok(()) => {
                summary.note("engine stopped through /api/quit");
                return;
            }
            Err(why) => summary.note(format!("engine did not stop through /api/quit: {why}")),
        }
    }
    let Some(pid) = daemon_pid else {
        return;
    };
    if !crate::pid_alive(pid) {
        return;
    }
    // SAFETY: `kill` takes a pid read from launchd for this job and SIGTERM; the
    // process is this program's own engine, and SIGTERM is the signal its quit
    // handler already answers.
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
        summary.note(format!(
            "cannot signal engine pid {pid}: {}",
            std::io::Error::last_os_error()
        ));
        return;
    }
    let deadline = Instant::now() + STOP_WAIT;
    while crate::pid_alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if crate::pid_alive(pid) {
        summary.note(format!(
            "engine pid {pid} is still alive after {}s",
            STOP_WAIT.as_secs()
        ));
    } else {
        summary.note(format!("engine pid {pid} terminated on SIGTERM"));
    }
}

/// Run one `launchctl` call and return its exit code with both streams joined.
fn run_launchctl(args: &[&str], what: &str) -> (i32, String) {
    let out = match Command::new(LAUNCHCTL).args(args).output() {
        Ok(out) => out,
        Err(why) => return (-1, format!("cannot run {LAUNCHCTL} {what}: {why}")),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let text = format!("{} {}", stdout.trim(), stderr.trim());
    (out.status.code().unwrap_or(-1), text.trim().to_string())
}

/// launchd's own wording for "there was nothing by that name".
fn is_absent(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("could not find")
        || text.contains("no such process")
        || text.contains("not found")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bin() -> PathBuf {
        PathBuf::from("/Applications/SmartVPN.app/Contents/MacOS/smartvpn")
    }

    fn publish() -> PathBuf {
        PathBuf::from("/Library/Application Support/SmartVPN/engine.json")
    }

    /// The plist for a fixed input, exact. `boot --print` and the installed file
    /// come from this same builder, so this is the installed file: Root job,
    /// `serve --tun --idle 0`, the endpoint the CLI reads, and the scope the
    /// takeover dispatch accepts.
    #[test]
    fn the_daemon_plist_is_the_exact_file_that_gets_installed() {
        let xml = plist_xml(&bin(), &publish());
        assert_eq!(
            xml,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.smartvpn.engine</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Applications/SmartVPN.app/Contents/MacOS/smartvpn</string>
        <string>serve</string>
        <string>--tun</string>
        <string>--idle</string>
        <string>0</string>
        <string>--publish</string>
        <string>/Library/Application Support/SmartVPN/engine.json</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>/var/log/smartvpn-engine.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/smartvpn-engine.log</string>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>EnvironmentVariables</key>
    <dict>
        <key>SMARTVPN_LOG</key>
        <string>info</string>
        <key>SMARTVPN_SCOPE</key>
        <string>all</string>
    </dict>
</dict>
</plist>
"#
        );
    }

    /// The engine command has to be one this build accepts, because launchd
    /// restarts a refused start every `ThrottleInterval` seconds forever:
    /// `--boot` is not an argument of `serve`, `serve --tun` without a scope
    /// refuses, and `--idle 0` is what keeps a `KeepAlive` job from exiting
    /// with the panel's default five-minute idle timeout.
    #[test]
    fn the_engine_job_runs_the_takeover_this_build_accepts() {
        let xml = plist_xml(&bin(), &publish());
        let args: Vec<&str> = xml
            .lines()
            .filter_map(|line| line.trim().strip_prefix("<string>"))
            .filter_map(|line| line.strip_suffix("</string>"))
            .collect();
        let serve_at = args.iter().position(|arg| *arg == "serve").expect("serve");
        assert_eq!(
            &args[serve_at..serve_at + 6],
            [
                "serve",
                "--tun",
                "--idle",
                "0",
                "--publish",
                "/Library/Application Support/SmartVPN/engine.json"
            ]
        );
        assert!(
            !args.contains(&"--boot"),
            "clap refuses `--boot` after `serve`: {args:?}"
        );
        assert!(
            !args.contains(&"--tray"),
            "a system daemon has no menu bar: {args:?}"
        );
        assert!(
            xml.contains("<key>SMARTVPN_SCOPE</key>\n        <string>all</string>"),
            "{xml}"
        );
        assert_eq!(
            sv_net::relay_mac::capture("all"),
            Ok(sv_net::relay_mac::Capture::All),
            "the scope the plist names is the one the takeover dispatch requires"
        );
    }

    /// The `--publish` argument is the file the rest of the program reads the
    /// engine back from; a second spelling would install a daemon nobody can
    /// find.
    #[test]
    fn the_plist_publishes_the_endpoint_the_cli_reads() {
        let plist_path = publish_path().expect("macOS always has a machine-wide base");
        // The daemon's endpoint is machine-wide by definition: it must be the
        // same file whatever account renders the plist. (A user-level `serve`
        // publishes into that user's own store instead, which is why the test
        // compares against the machine path rather than the CLI default.)
        assert_eq!(
            plist_path,
            sv_model::paths::machine_file("engine.json").expect("machine file")
        );

    }

    /// `plutil` is the same reader launchd uses: if it refuses the file, the
    /// bootstrap would too.
    #[cfg(target_os = "macos")]
    #[test]
    fn plutil_lints_the_rendered_plist() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("com.smartvpn.engine.plist");
        std::fs::write(&path, plist_xml(&bin(), &publish())).unwrap();
        let out = std::process::Command::new("/usr/bin/plutil")
            .args(["-lint"])
            .arg(&path)
            .output()
            .expect("plutil");
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A path with an XML metacharacter in it must not be able to close the
    /// element it sits in.
    #[test]
    fn a_path_with_markup_is_escaped() {
        let xml = plist_xml(
            Path::new("/Applications/A & B</string><x.app/Contents/MacOS/smartvpn"),
            &publish(),
        );
        assert!(
            xml.contains("/Applications/A &amp; B&lt;/string&gt;&lt;x.app"),
            "{xml}"
        );
        assert_eq!(
            xml.matches("<string>").count(),
            xml.matches("</string>").count(),
            "{xml}"
        );
    }

    /// The plist writer leaves exactly one file, at the mode and owner asked
    /// for, with no temp name behind — and it overwrites an older copy in place.
    #[test]
    fn the_plist_is_written_at_the_final_mode_with_no_temp_left() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("com.smartvpn.engine.plist");
        std::fs::write(&path, b"an older install").unwrap();
        let meta = fs::metadata(dir.path()).unwrap();
        write_plist_at(
            &path,
            &plist_xml(&bin(), &publish()),
            meta.uid(),
            meta.gid(),
        )
        .expect("write");
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o644,
            "umask does not decide the mode"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            plist_xml(&bin(), &publish())
        );
        let litter: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(
            litter.is_empty(),
            "the temp name went away with the rename: {litter:?}"
        );
    }

    /// The temp name is chosen exclusively, so a pre-created file at that name —
    /// someone else's symlink into a root-owned file — is refused rather than
    /// written through.
    #[test]
    fn a_pre_created_temp_name_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("com.smartvpn.engine.plist");
        let temp = dir.path().join(format!(
            ".com.smartvpn.engine.plist.{}.tmp",
            std::process::id()
        ));
        std::fs::write(&temp, b"a planted file").unwrap();
        let why = write_plist_at(&path, &plist_xml(&bin(), &publish()), geteuid(), geteuid())
            .unwrap_err();
        assert!(why.contains("cannot create"), "{why}");
        assert!(!path.exists(), "nothing was written to the target");
        assert_eq!(fs::read_to_string(&temp).unwrap(), "a planted file");
    }

    /// The refusal every unelevated `boot`/`install` and `--uninstall` answers
    /// with: it names the fix, and it is reached before anything is touched.
    #[test]
    fn an_unelevated_install_names_sudo() {
        let why = guard_root(501, "install").unwrap_err();
        assert!(why.contains("sudo"), "{why}");
        assert!(why.contains("/Library/LaunchDaemons"), "{why}");
        assert!(guard_root(0, "install").is_ok(), "root gets through");
    }

    #[test]
    fn an_unelevated_uninstall_names_sudo_too() {
        let why = guard_root(501, "uninstall").unwrap_err();
        assert!(why.starts_with("uninstall needs root"), "{why}");
        assert!(why.contains("sudo"), "{why}");
    }

    /// "Already gone" is not a failure: `install` boots out a job that may not be
    /// loaded, and `uninstall` says so on a machine that never had one.
    #[test]
    fn an_absent_job_is_not_a_bootout_failure() {
        assert!(is_absent(
            "Bad request. Could not find service \"com.smartvpn.engine\" in domain for system"
        ));
        assert!(is_absent("Boot-out failed: 3: No such process"));
        assert!(!is_absent("launchctl: unknown domain"));
    }

    /// The pid line `launchctl print` produces, and the shape that must not
    /// answer one: a job that is loaded but not running has no pid.
    #[test]
    fn the_pid_is_read_from_the_print_output() {
        let print = r#"system/com.smartvpn.engine = 5241
	pid = 5241
	job state = running
	last exit code = (never exited)"#;
        assert_eq!(parse_pid(print), Some(5241));
        let loaded_only = "job state = not running\n\tlast exit code = 78";
        assert!(parse_pid(loaded_only).is_none());
    }

    /// The command a human runs, in full. A status report that says "run boot"
    /// and leaves the path out is one the operator has to finish themselves.
    #[test]
    fn the_install_hint_names_the_binary_and_sudo() {
        assert_eq!(
            install_hint(Path::new(
                "/Applications/SmartVPN.app/Contents/MacOS/smartvpn"
            )),
            "sudo /Applications/SmartVPN.app/Contents/MacOS/smartvpn boot"
        );
    }

    /// `--status` reads the machine and writes nothing; the plist's presence is
    /// reported from disk, not from this run.
    #[test]
    fn status_reports_the_machine_without_touching_it() {
        let before = Path::new(DAEMON_PLIST).exists();
        let summary = status(Path::new(
            "/Applications/SmartVPN.app/Contents/MacOS/smartvpn",
        ));
        assert_eq!(summary.plist, Some(before));
        assert_eq!(
            Path::new(DAEMON_PLIST).exists(),
            before,
            "status wrote nothing"
        );
        if !before {
            assert!(
                summary
                    .notes
                    .iter()
                    .any(|note| note.contains("sudo") && note.contains("boot")),
                "a not-installed machine is told how to install it: {:?}",
                summary.notes
            );
        }
    }

    /// The binary launchd will exec is the resolved one, not the path the
    /// operator happened to type: a relative path or a symlink would be a job
    /// launchd cannot start.
    #[test]
    fn the_installed_binary_is_canonical() {
        let dir = tempfile::TempDir::new().unwrap();
        let exe = dir.path().join("smartvpn");
        std::fs::write(&exe, b"fake binary").unwrap();
        let bin = installed_binary(&exe).expect("canonicalize");
        assert!(bin.is_absolute(), "{bin:?}");
        assert_eq!(bin, fs::canonicalize(&exe).unwrap());
        assert!(
            plist_xml(&bin, &publish()).contains(&format!("<string>{}</string>", bin.display())),
            "the plist names the resolved path"
        );
    }

    /// The teardown order is a decision, not a side effect: a refused bootout
    /// keeps the plist and skips the later steps, because `KeepAlive` would
    /// restart the engine under a deleted file. Pure, so this needs no root,
    /// `launchctl`, or running engine.
    #[test]
    fn a_refused_bootout_keeps_the_plist_and_skips_every_later_step() {
        let stderr = "Boot-out failed: 5: Input/output error";
        assert_eq!(
            plan_after_bootout(&JobGone::Refused(stderr.into()), true),
            Plan {
                remove_plist: false,
                stop_engine: false,
                detail: Some(stderr.into()),
            },
            "the job is still launchd's: keep the plist, stop nothing, report the stderr"
        );
        let lingering = plan_after_bootout(
            &JobGone::Lingering("job is still listed by launchctl print".into()),
            true,
        );
        assert!(!lingering.remove_plist, "a lingering job is still loaded");
        assert!(!lingering.stop_engine, "there is nothing to gain by stopping it");
        assert!(lingering.detail.is_some(), "the wait's evidence is reported");

        assert_eq!(
            plan_after_bootout(&JobGone::Gone, true),
            Plan {
                remove_plist: true,
                stop_engine: true,
                detail: None,
            },
            "a released job lets the plist go first, then the engine"
        );
        assert_eq!(
            plan_after_bootout(&JobGone::Gone, false),
            Plan {
                remove_plist: false,
                stop_engine: true,
                detail: None,
            },
            "an already absent plist does not block the engine stop"
        );

        assert!(may_sweep(false), "with no engine left the records are ours");
        assert!(!may_sweep(true), "a live engine owns its hosts block and endpoint");
    }
}
