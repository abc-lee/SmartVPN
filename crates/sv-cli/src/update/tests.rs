//! The rollback matrix, on a temp directory: every failure path has to leave
//! the build the machine already had, and nothing here touches a real exe.

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;
use sv_update::staging::Pending;
use tempfile::TempDir;

use super::*;

const OLD_EXE: &[u8] = b"MZ the image that is running now";
const NEW_EXE: &[u8] = b"MZ the image we staged";
/// A driver an older build parked next to the exe while it swapped.
const PARKED_DLL: &[u8] = b"MZ the dll an older build parked";
const VERSION: &str = "0.2.0";

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// An exe directory with the running exe, a staged v0.2.0 package and the
/// marker that points at it: the exact shape `sv-update` leaves behind.
fn staged_root() -> TempDir {
    let root = TempDir::new().expect("temp dir");
    let package = root.path().join("updates").join(VERSION).join("package");
    fs::create_dir_all(&package).unwrap();
    fs::write(root.path().join("smartvpn.exe"), OLD_EXE).unwrap();
    fs::write(package.join("smartvpn.exe"), NEW_EXE).unwrap();
    fs::write(package.join("VERSION.json"), "{}").unwrap();
    let marker = json!({
        "version": VERSION,
        "commit": "9ee4e93268c6",
        "staged_dir": format!("updates/{VERSION}/package"),
        "exe_sha256": sha256(NEW_EXE),
        "created_at": "2026-11-25T05:47:32Z",
    });
    fs::write(root.path().join("pending.json"), marker.to_string()).unwrap();
    root
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_default()
}

fn live(root: &Path, name: &str) -> Vec<u8> {
    read(&root.join(name))
}

fn pending(root: &Path) -> Pending {
    sv_update::staging::read_pending(root)
        .expect("the marker reads")
        .expect("a staged package is pending")
}

fn slot_of(root: &Path) -> (Slot, Pending) {
    let p = pending(root);
    let slot = install_slot(root, &root.join("smartvpn.exe"), &p)
        .expect("the fixture marker is well shaped");
    (slot, p)
}

/// The plan parks the running exe before the staged one takes its place, so a
/// copy that dies halfway always has the previous image to go back to.
#[test]
fn the_plan_parks_the_running_exe_before_the_new_one_is_installed() {
    let root = staged_root();
    let (slot, _) = slot_of(root.path());
    assert_eq!(plan(&slot), vec![Step::Backup, Step::Install]);
    assert_eq!(slot.backup.file_name().unwrap(), "smartvpn_old.exe");
    assert!(slot.live_existed, "the fixture has a running exe");
}

/// The name may be unoccupied — a rollback that deleted the copy it had just
/// installed, or a run from a directory where the exe went missing. There is
/// nothing to park then, so the only undo of a failed install is removing what
/// was copied in.
#[test]
fn a_missing_exe_has_nothing_to_park_and_is_removed_again_when_the_copy_fails() {
    let root = staged_root();
    fs::remove_file(root.path().join("smartvpn.exe")).unwrap();
    let (slot, p) = slot_of(root.path());
    assert!(!slot.live_existed);
    assert_eq!(plan(&slot), vec![Step::Install]);
    let calls = Cell::new(0usize);
    let step = |slot: &Slot, s: Step| -> Result<(), String> {
        let n = calls.get();
        calls.set(n + 1);
        if n == 0 {
            // A copy that dies halfway leaves half a file under the live name.
            fs::write(&slot.live, b"half an exe").unwrap();
            return Err("simulated failure at step 0".to_string());
        }
        fs_step(slot, s)
    };
    let fx = Effects {
        step: &step,
        spawn: &|_exe, _args| Ok(4321),
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    let why = install(&slot, &p, &[], &root.path().join("engine.json"), false, &fx)
        .expect_err("a failed copy is a failed install");
    assert!(why.contains("simulated failure"), "{why}");
    let root = root.path();
    assert!(!root.join("smartvpn.exe").exists(), "the half-copied exe went back out");
    assert!(!root.join("smartvpn_old.exe").exists(), "there was never anything to park");
}

/// The same shape with a healthy engine: the exe that was never there is simply
/// there afterwards, with no parked copy of a file that never existed.
#[test]
fn a_missing_exe_is_installed_from_the_package() {
    let root = staged_root();
    fs::remove_file(root.path().join("smartvpn.exe")).unwrap();
    let (slot, p) = slot_of(root.path());
    let fx = Effects {
        step: &fs_step,
        spawn: &|_exe, _args| Ok(4321),
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    install(&slot, &p, &[], &root.path().join("engine.json"), false, &fx)
        .expect("a healthy install");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), NEW_EXE, "the staged exe is the live one now");
    assert!(!root.join("smartvpn_old.exe").exists());
}

/// The healthy path: the new exe is in place, the old one is parked beside it,
/// nothing was stopped, and a driver an older release left next to the exe is
/// left exactly where it was — the swap's business is the image, not the DLL.
#[test]
fn a_healthy_new_engine_leaves_the_new_exe_installed() {
    let root = staged_root();
    fs::write(root.path().join("wintun.dll"), PARKED_DLL).unwrap();
    let (slot, p) = slot_of(root.path());
    let killed = RefCell::new(Vec::new());
    let fx = Effects {
        step: &fs_step,
        spawn: &|_exe, _args| Ok(4321),
        health: &|_publish, pid, want, want_tun| {
            assert_eq!(pid, 4321);
            assert_eq!(want, VERSION);
            assert!(!want_tun, "this start did not ask for takeover");
            Ok(())
        },
        kill: &|_exe, pid| {
            killed.borrow_mut().push(pid);
            Ok(())
        },
    };
    install(&slot, &p, &[], &root.path().join("engine.json"), false, &fx)
        .expect("a healthy install");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), NEW_EXE);
    assert_eq!(live(root, "smartvpn_old.exe"), OLD_EXE);
    assert_eq!(live(root, "wintun.dll"), PARKED_DLL, "the driver is not the swap to move");
    assert!(killed.borrow().is_empty(), "a healthy engine is never stopped");
}

/// A swap that only moved the exe is a swap an unhealthy engine can put back in
/// one step: the installed exe is removed and the parked one renamed back.
#[test]
fn an_unhealthy_swap_of_a_missing_exe_removes_it_again() {
    let root = staged_root();
    fs::remove_file(root.path().join("smartvpn.exe")).unwrap();
    let (slot, p) = slot_of(root.path());
    let fx = Effects {
        step: &fs_step,
        spawn: &|_exe, _args| Ok(std::process::id()),
        health: &|_publish, _pid, _want, _tun| Err("the new engine never took over traffic".to_string()),
        kill: &|_exe, _pid| Ok(()),
    };
    install(&slot, &p, &[], &root.path().join("engine.json"), true, &fx)
        .expect_err("an unhealthy engine is a failed install");
    let root = root.path();
    assert!(!root.join("smartvpn.exe").exists());
    assert!(!root.join("smartvpn_old.exe").exists());
}

/// A copy that fails halfway: everything already moved goes back, so the
/// machine keeps the build it had and the package stays retryable.
#[test]
fn a_failed_copy_puts_the_old_exe_back() {
    let root = staged_root();
    let (slot, p) = slot_of(root.path());
    let calls = Cell::new(0usize);
    let step = |slot: &Slot, s: Step| -> Result<(), String> {
        let n = calls.get();
        calls.set(n + 1);
        if n == 1 {
            return Err(format!("simulated failure at step {n}"));
        }
        fs_step(slot, s)
    };
    let fx = Effects {
        step: &step,
        spawn: &|_exe, _args| Ok(4321),
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    let why = install(&slot, &p, &[], &root.path().join("engine.json"), false, &fx)
        .expect_err("a failed copy is a failed install");
    assert!(why.contains("simulated failure"), "{why}");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), OLD_EXE, "the running build is back");
    assert!(!root.join("smartvpn_old.exe").exists(), "nothing stays parked");
    // The staged package is untouched, so the next start can retry.
    assert_eq!(
        read(&root.join("updates").join(VERSION).join("package").join("smartvpn.exe")),
        NEW_EXE
    );
}

/// The new process runs, but never answers as the version we installed: it is
/// stopped by pid, and the previous build goes back.
#[test]
fn an_unhealthy_new_engine_is_stopped_and_the_old_exe_returns() {
    let root = staged_root();
    let (slot, p) = slot_of(root.path());
    let me = std::process::id();
    let killed = RefCell::new(Vec::new());
    let fx = Effects {
        step: &fs_step,
        spawn: &|_exe, _args| Ok(me),
        health: &|_publish, _pid, _want, want_tun| {
            // A `serve --tun` start must reach the gate asking for takeover.
            assert!(want_tun, "the install must pass serve's own tun flag on");
            Err("the new engine reports version 0.1.0, not version 0.2.0".to_string())
        },
        kill: &|_exe, pid| {
            killed.borrow_mut().push(pid);
            Ok(())
        },
    };
    let why = install(&slot, &p, &[], &root.path().join("engine.json"), true, &fx)
        .expect_err("an unhealthy engine is a failed install");
    assert!(why.contains("the new process was stopped"), "{why}");
    assert_eq!(*killed.borrow(), vec![me], "the pid we started is the pid we stop");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), OLD_EXE);
    assert!(!root.join("smartvpn_old.exe").exists());
}

/// A process that will not start at all must not leave the exe missing.
#[test]
fn a_new_process_that_will_not_start_leaves_the_old_one_in_place() {
    let root = staged_root();
    let (slot, p) = slot_of(root.path());
    let fx = Effects {
        step: &fs_step,
        spawn: &|exe, _args| Err(format!("cannot start {}", exe.display())),
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    let why = install(&slot, &p, &[], &root.path().join("engine.json"), false, &fx)
        .expect_err("no process, no update");
    assert!(why.contains("the previous build was restored"), "{why}");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), OLD_EXE);
}

/// The install writes next to the running exe, so a marker that names anything
/// else — an absolute path, or one that walks out — is refused outright.
#[cfg(windows)]
#[test]
fn a_marker_that_walks_out_of_the_exe_directory_is_refused() {
    let root = staged_root();
    let marker = |staged_dir: &str| Pending {
        version: VERSION.into(),
        commit: "9ee4e93268c6".into(),
        staged_dir: staged_dir.into(),
        exe_sha256: sha256(NEW_EXE),
        created_at: "2026-11-25T05:47:32Z".into(),
    };
    for bad in ["..", r"..\", r"C:\Windows", "/etc", "updates/../0.2.0/package"] {
        let why = install_slot(root.path(), &root.path().join("smartvpn.exe"), &marker(bad))
            .expect_err("{bad} must not be installable");
        assert!(why.contains("not a directory under"), "{bad}: {why}");
    }
    // A well-shaped marker for some other directory is refused too: the success
    // path deletes the directory it names.
    for wrong in ["updates", "updates/0.2.0", "updates/9.9.9/package"] {
        let why = install_slot(root.path(), &root.path().join("smartvpn.exe"), &marker(wrong))
            .expect_err("{wrong} must not be installable");
        assert!(why.contains("not the updates/0.2.0/package directory"), "{wrong}: {why}");
    }
    assert!(
        install_slot(root.path(), &root.path().join("smartvpn.exe"), &pending(root.path())).is_ok()
    );
}

/// A build that swapped a pair parked the exe and the driver it moved. The
/// single-exe build only ever parks the exe, but an upgrade from that build can
/// start in a directory where an interrupted swap left `wintun_old.dll`, and
/// nothing else would ever clear it. The parked exe is only ever removed when
/// this process is not running from it.
#[test]
fn the_files_a_previous_build_parked_are_swept() {
    let root = staged_root();
    let root = root.path();
    fs::write(root.join("smartvpn_old.exe"), OLD_EXE).unwrap();
    fs::write(root.join("wintun_old.dll"), PARKED_DLL).unwrap();
    sweep_leftovers(root, &root.join("smartvpn.exe"));
    assert!(!root.join("smartvpn_old.exe").exists());
    assert!(!root.join("wintun_old.dll").exists());
    // A rollback that failed to rename the parked exe back leaves this process
    // running from it: deleting it would delete the running image's own name.
    fs::write(root.join("smartvpn_old.exe"), OLD_EXE).unwrap();
    sweep_leftovers(root, &root.join("smartvpn_old.exe"));
    assert!(root.join("smartvpn_old.exe").exists(), "it never removes its own image");
}

#[test]
fn the_write_probe_only_passes_for_a_directory_we_can_create_in() {
    let root = staged_root();
    assert!(dir_is_writable(root.path()));
    assert!(!dir_is_writable(&root.path().join("no-such-directory")));
    // The probe leaves nothing behind, or every start would litter the exe folder.
    let leftovers: Vec<_> = fs::read_dir(root.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".smartvpn-write-test"))
        .collect();
    assert!(leftovers.is_empty());
}

/// The health check trusts `engine.json` only for the pid it started: a stale
/// entry from an earlier boot describes a different process.
#[test]
fn only_the_process_we_started_can_answer_for_the_new_engine() {
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let root = TempDir::new().unwrap();
    let path = root.path().join("engine.json");
    let me = std::process::id();
    let token = "t".repeat(20);
    fs::write(
        &path,
        json!({ "url": "http://127.0.0.1:1/#t=x", "port": port, "token": token, "pid": me }).to_string(),
    )
    .unwrap();
    assert_eq!(published_child(&path, me), Some((port, token.clone())));
    assert_eq!(published_child(&path, me + 1), None, "another pid is not ours");
    // A port nobody listens on is not an engine, whoever published it.
    fs::write(&path, json!({ "port": 1, "token": token, "pid": me }).to_string()).unwrap();
    assert_eq!(published_child(&path, me), None);
    assert_eq!(published_child(&path.join("missing"), me), None);
}

/// `/api/state` answers with a chunked body; the version and the takeover flag
/// in it are what decide whether the new engine is the one we installed.
#[test]
fn the_state_document_is_read_whether_the_body_is_chunked_or_not() {
    let plain = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 30\r\n\r\n{\"version\":\"0.2.0\",\"tun\":true}";
    assert_eq!(
        parse_report(plain),
        Some(Report { version: "0.2.0".into(), tun: true, note: String::new() })
    );
    // `1e` hex is the 30-byte body: the framing, not just the text, has to work.
    let chunked =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n1e\r\n{\"version\":\"0.2.0\",\"tun\":true}\r\n0\r\n\r\n";
    assert_eq!(
        parse_report(chunked),
        Some(Report { version: "0.2.0".into(), tun: true, note: String::new() })
    );
    // A document that never says it took over has not taken over.
    let no_tun = b"HTTP/1.1 200 OK\r\n\r\n{\"version\":\"0.2.0\",\"tun\":false}";
    assert_eq!(
        parse_report(no_tun),
        Some(Report { version: "0.2.0".into(), tun: false, note: String::new() })
    );
    let no_field = b"HTTP/1.1 200 OK\r\n\r\n{\"version\":\"0.2.0\"}";
    assert_eq!(
        parse_report(no_field),
        Some(Report { version: "0.2.0".into(), tun: false, note: String::new() })
    );
    // The engine's own reason travels with the flag: the app's menu shows it
    // when the control plane is up but the capture is not.
    let refused = b"HTTP/1.1 200 OK\r\n\r\n{\"version\":\"0.2.0\",\"tun\":false,\"tun_note\":\"utun open failed: Operation not permitted\"}";
    assert_eq!(
        parse_report(refused),
        Some(Report {
            version: "0.2.0".into(),
            tun: false,
            note: "utun open failed: Operation not permitted".into(),
        })
    );
    assert_eq!(parse_report(b"HTTP/1.1 401 Unauthorized\r\n\r\n"), None);
    assert_eq!(parse_report(b""), None);
    assert_eq!(parse_report(b"HTTP/1.1 200 OK\r\n\r\nno json here"), None);
}

/// A stand-in control plane on loopback: it answers `/api/state` with a state
/// document naming `version` and the `tun` answers in `tuns`, in order, the last
/// one repeating. It answers at all only for a request that carries the
/// published token and the right `Host` header.
fn fake_engine(token: String, version: &str, tuns: Vec<bool>) -> u16 {
    let server = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let port = server.local_addr().unwrap().port();
    let version = version.to_string();
    let asks = AtomicUsize::new(0);
    std::thread::spawn(move || {
        for mut stream in server.incoming().filter_map(|s| s.ok()) {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let asked = String::from_utf8_lossy(&head).into_owned();
            let authorized = asked.starts_with("GET /api/state")
                && asked.contains(&format!("Host: 127.0.0.1:{port}"))
                && asked.contains(&format!("Authorization: Bearer {token}"));
            let n = asks.fetch_add(1, Ordering::Relaxed);
            let tun = tuns[n.min(tuns.len() - 1)];
            let body = format!("{{\"version\":\"{version}\",\"tun\":{tun}}}");
            let reply = if authorized {
                format!("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len())
            } else {
                "HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n".to_string()
            };
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    port
}

fn published(port: u16, token: &str) -> (TempDir, std::path::PathBuf) {
    let root = TempDir::new().expect("temp dir");
    let path = root.path().join("engine.json");
    fs::write(
        &path,
        json!({ "url": "http://127.0.0.1:1/#t=x", "port": port, "token": token, "pid": std::process::id() })
            .to_string(),
    )
    .unwrap();
    (root, path)
}

/// The gate is the version, not the port: an engine that answers as the build
/// we already run is not the update.
#[test]
fn an_engine_that_reports_another_version_fails_the_health_check() {
    let token = "t".repeat(20);
    let port = fake_engine(token.clone(), "0.1.0", vec![true]);
    let (_root, path) = published(port, &token);
    let why = wait_healthy(&path, std::process::id(), "0.2.0", true, Duration::from_secs(30))
        .expect_err("a 0.1.0 engine is not a 0.2.0 engine");
    assert!(why.contains("reports version 0.1.0, not version 0.2.0"), "{why}");
}

/// A start that was asked to capture traffic is not healthy while the new
/// engine answers `tun:false`: the wait runs out and the install rolls back,
/// instead of leaving the machine uncaptured on a build that is no longer on
/// disk under it.
#[test]
fn an_engine_that_never_takes_over_traffic_fails_the_health_check() {
    let token = "t".repeat(20);
    let port = fake_engine(token.clone(), "0.2.0", vec![false]);
    let (_root, path) = published(port, &token);
    let why = wait_healthy(&path, std::process::id(), "0.2.0", true, Duration::from_millis(1200))
        .expect_err("tun:false is not a captured machine");
    assert!(why.contains("has not taken over traffic"), "{why}");
    // The very same engine is healthy for a start that never asked for TUN.
    wait_healthy(&path, std::process::id(), "0.2.0", false, Duration::from_secs(30))
        .expect("a panel-only start needs no takeover");
}

/// The control port opens before the adapter does, so a takeover that lands a
/// second late is a healthy handoff, not a rollback.
#[test]
fn a_takeover_that_arrives_late_still_passes_the_health_check() {
    let token = "t".repeat(20);
    let port = fake_engine(token.clone(), "0.2.0", vec![false, false, true]);
    let (_root, path) = published(port, &token);
    wait_healthy(&path, std::process::id(), "0.2.0", true, Duration::from_secs(30))
        .expect("the adapter came up inside the wait");
}

/// And the ask is authorized: the published token and `Host` go out, or the
/// control plane answers 401 and the install is rolled back.
#[test]
fn the_health_check_asks_the_published_port_with_the_published_token() {
    let token = "t".repeat(20);
    let port = fake_engine(token.clone(), "0.2.0", vec![true]);
    let (_root, path) = published(port, &token);
    wait_healthy(&path, std::process::id(), "0.2.0", true, Duration::from_secs(30))
        .expect("the new engine answers as v0.2.0 with the takeover up");
    // A token that is not the published one gets a 401, and a 401 is not health:
    // the wait runs out with that as the last reason.
    let (_other, wrong) = published(port, &"x".repeat(20));
    let why = wait_healthy(&wrong, std::process::id(), "0.2.0", true, Duration::from_millis(300))
        .expect_err("an unauthorized ask is not health");
    assert!(why.contains("did not answer with a state document"), "{why}");
}

/// A swap that fails on every start must stop being retried: the marker goes
/// away after the third attempt instead of looping forever.
#[test]
fn three_failed_attempts_drop_the_marker() {
    let root = staged_root();
    assert_eq!(attempts(root.path()), 0);
    assert_eq!(bump_attempts(root.path()), 1);
    assert_eq!(bump_attempts(root.path()), 2);
    assert_eq!(bump_attempts(root.path()), 3);
    assert!(root.path().join("pending.json").exists(), "three failures are the last try");
    give_up(root.path(), &pending(root.path()), "every attempt failed");
    assert!(!root.path().join("pending.json").exists());
    assert!(!root.path().join("pending.retry").exists());
    assert_eq!(sv_update::staging::read_pending(root.path()).unwrap(), None);
}

/// The arguments the engine was started with survive the handoff: a task that
/// launched `serve --tun --port 17890 --publish ...` gets the same engine back.
#[test]
fn the_new_process_is_started_with_this_process_s_own_arguments() {
    let root = staged_root();
    let (slot, p) = slot_of(root.path());
    let seen = RefCell::new(Vec::new());
    let fx = Effects {
        step: &|_slot, _step| Ok(()),
        spawn: &|exe: &Path, args: &[OsString]| {
            let mut called = vec![exe.to_path_buf()];
            called.extend(args.iter().map(PathBuf::from));
            *seen.borrow_mut() = called;
            Ok(1)
        },
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    let args = vec![OsString::from("--tun"), OsString::from("--port")];
    install(&slot, &p, &args, &root.path().join("engine.json"), false, &fx).unwrap();
    let seen = seen.borrow();
    assert_eq!(seen[0], slot.live);
    assert_eq!(&seen[1..], &[Path::new("--tun"), Path::new("--port")]);
}
