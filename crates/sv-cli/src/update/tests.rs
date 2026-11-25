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
const OLD_DLL: &[u8] = b"MZ the dll that is loaded now";
const NEW_EXE: &[u8] = b"MZ the image we staged";
const NEW_DLL: &[u8] = b"MZ the dll we staged";
const VERSION: &str = "0.2.0";

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// An exe directory with a live pair, a staged v0.2.0 package and the marker
/// that points at it: the exact shape `sv-update` leaves behind.
fn staged_root() -> TempDir {
    let root = TempDir::new().expect("temp dir");
    let package = root.path().join("updates").join(VERSION).join("package");
    fs::create_dir_all(&package).unwrap();
    fs::write(root.path().join("smartvpn.exe"), OLD_EXE).unwrap();
    fs::write(root.path().join("wintun.dll"), OLD_DLL).unwrap();
    fs::write(package.join("smartvpn.exe"), NEW_EXE).unwrap();
    fs::write(package.join("wintun.dll"), NEW_DLL).unwrap();
    fs::write(package.join("VERSION.json"), "{}").unwrap();
    let marker = json!({
        "version": VERSION,
        "commit": "9ee4e93268c6",
        "staged_dir": format!("updates/{VERSION}/package"),
        "exe_sha256": sha256(NEW_EXE),
        "dll_sha256": sha256(NEW_DLL),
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

fn slots_of(root: &Path) -> (Vec<Slot>, Pending) {
    let p = pending(root);
    let list = slots(root, &root.join("smartvpn.exe"), &p).expect("the fixture marker is well shaped");
    (list, p)
}

/// The plan parks every live file before it installs any, so a failed copy can
/// never leave the exe new and the dll old.
#[test]
fn the_plan_parks_every_file_before_it_installs_any() {
    let root = staged_root();
    let (list, _) = slots_of(root.path());
    assert_eq!(
        plan(&list),
        vec![
            (0, Step::Backup),
            (1, Step::Backup),
            (0, Step::Install),
            (1, Step::Install),
        ]
    );
    assert_eq!(list[0].backup.file_name().unwrap(), "smartvpn_old.exe");
    assert_eq!(list[1].backup.file_name().unwrap(), "wintun_old.dll");
    assert!(list[0].live_existed && list[1].live_existed, "the fixture has both");
}

/// The exe directory may never have had a `wintun.dll` of its own — a build can
/// find the machine's copy in ProgramData. The staged dll is installed anyway,
/// and when the swap fails it has to be deleted again: there is no parked copy
/// of a file that was never there to put back.
#[test]
fn a_missing_wintun_dll_is_installed_and_removed_again_when_the_swap_fails() {
    let root = staged_root();
    fs::remove_file(root.path().join("wintun.dll")).unwrap();
    let (list, p) = slots_of(root.path());
    assert_eq!(list.len(), 2, "the dll is a slot even with no live file");
    assert!(!list[1].live_existed);
    assert_eq!(list[1].backup.file_name().unwrap(), "wintun_old.dll");
    // No Backup for a name that was never occupied, so its only undo is the
    // removal of what was copied in.
    assert_eq!(
        plan(&list),
        vec![(0, Step::Backup), (0, Step::Install), (1, Step::Install)]
    );
    let calls = Cell::new(0usize);
    let step = |slot: &Slot, s: Step| -> Result<(), String> {
        let n = calls.get();
        calls.set(n + 1);
        if n == 2 {
            // A copy that dies halfway leaves half a file under the live name.
            fs::write(&slot.live, b"half a dll").unwrap();
            return Err("simulated failure at step 2".to_string());
        }
        fs_step(slot, s)
    };
    let fx = Effects {
        step: &step,
        spawn: &|_exe, _args| Ok(4321),
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    let why = install(&list[0].live, &p, &list, &[], &root.path().join("engine.json"), false, &fx)
        .expect_err("a failed dll copy is a failed install");
    assert!(why.contains("simulated failure"), "{why}");
    let root = root.path();
    assert!(!root.join("wintun.dll").exists(), "the half-copied dll went back out");
    assert!(!root.join("wintun_old.dll").exists(), "there was never anything to park");
    assert_eq!(live(root, "smartvpn.exe"), OLD_EXE, "the exe is back");
}

/// And when the swap works, the missing dll is simply there afterwards — with
/// no parked copy of a file that never existed.
#[test]
fn a_missing_wintun_dll_is_installed_from_the_package() {
    let root = staged_root();
    fs::remove_file(root.path().join("wintun.dll")).unwrap();
    let (list, p) = slots_of(root.path());
    let fx = Effects {
        step: &fs_step,
        spawn: &|_exe, _args| Ok(4321),
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    install(&list[0].live, &p, &list, &[], &root.path().join("engine.json"), false, &fx)
        .expect("a healthy install");
    let root = root.path();
    assert_eq!(live(root, "wintun.dll"), NEW_DLL, "the staged dll is the live one now");
    assert!(!root.join("wintun_old.dll").exists());
    assert_eq!(live(root, "smartvpn.exe"), NEW_EXE);
}

/// A healthy swap that then fails its health gate rolls the missing-dll case
/// back the same way: the installed dll is removed, not renamed.
#[test]
fn an_unhealthy_swap_that_installed_a_missing_dll_removes_it() {
    let root = staged_root();
    fs::remove_file(root.path().join("wintun.dll")).unwrap();
    let (list, p) = slots_of(root.path());
    let fx = Effects {
        step: &fs_step,
        spawn: &|_exe, _args| Ok(std::process::id()),
        health: &|_publish, _pid, _want, _tun| Err("the new engine never took over traffic".to_string()),
        kill: &|_exe, _pid| Ok(()),
    };
    install(&list[0].live, &p, &list, &[], &root.path().join("engine.json"), true, &fx)
        .expect_err("an unhealthy engine is a failed install");
    let root = root.path();
    assert!(!root.join("wintun.dll").exists());
    assert!(!root.join("wintun_old.dll").exists());
    assert_eq!(live(root, "smartvpn.exe"), OLD_EXE);
}

/// The happy path: the new pair is in place, the old one is parked beside it,
/// and nothing was stopped.
#[test]
fn a_healthy_new_engine_leaves_the_new_pair_installed() {
    let root = staged_root();
    let (list, p) = slots_of(root.path());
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
    install(&list[0].live, &p, &list, &[], &root.path().join("engine.json"), false, &fx)
        .expect("a healthy install");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), NEW_EXE);
    assert_eq!(live(root, "wintun.dll"), NEW_DLL);
    assert_eq!(live(root, "smartvpn_old.exe"), OLD_EXE);
    assert_eq!(live(root, "wintun_old.dll"), OLD_DLL);
    assert!(killed.borrow().is_empty(), "a healthy engine is never stopped");
}

/// A copy that fails halfway: everything already moved goes back, so the
/// machine keeps the build it had and the package stays retryable.
#[test]
fn a_failed_copy_puts_the_old_pair_back() {
    for fail_at in [2usize, 3] {
        let root = staged_root();
        let (list, p) = slots_of(root.path());
        let calls = Cell::new(0usize);
        let step = |slot: &Slot, s: Step| -> Result<(), String> {
            let n = calls.get();
            calls.set(n + 1);
            if n == fail_at {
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
        let why = install(&list[0].live, &p, &list, &[], &root.path().join("engine.json"), false, &fx)
            .expect_err("a failed copy is a failed install");
        assert!(why.contains("simulated failure"), "{why}");
        let root = root.path();
        assert_eq!(live(root, "smartvpn.exe"), OLD_EXE, "step {fail_at}");
        assert_eq!(live(root, "wintun.dll"), OLD_DLL, "step {fail_at}");
        assert!(!root.join("smartvpn_old.exe").exists(), "step {fail_at}");
        assert!(!root.join("wintun_old.dll").exists(), "step {fail_at}");
        // The staged package is untouched, so the next start can retry.
        assert_eq!(
            read(&root.join("updates").join(VERSION).join("package").join("smartvpn.exe")),
            NEW_EXE
        );
    }
}

/// The new process runs, but never answers as the version we installed: it is
/// stopped by pid, and the previous build goes back.
#[test]
fn an_unhealthy_new_engine_is_stopped_and_the_old_pair_returns() {
    let root = staged_root();
    let (list, p) = slots_of(root.path());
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
    let why = install(&list[0].live, &p, &list, &[], &root.path().join("engine.json"), true, &fx)
        .expect_err("an unhealthy engine is a failed install");
    assert!(why.contains("the new process was stopped"), "{why}");
    assert_eq!(*killed.borrow(), vec![me], "the pid we started is the pid we stop");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), OLD_EXE);
    assert_eq!(live(root, "wintun.dll"), OLD_DLL);
    assert!(!root.join("smartvpn_old.exe").exists());
    assert!(!root.join("wintun_old.dll").exists());
}

/// A process that will not start at all must not leave the exe missing.
#[test]
fn a_new_process_that_will_not_start_leaves_the_old_one_in_place() {
    let root = staged_root();
    let (list, p) = slots_of(root.path());
    let fx = Effects {
        step: &fs_step,
        spawn: &|exe, _args| Err(format!("cannot start {}", exe.display())),
        health: &|_publish, _pid, _want, _tun| Ok(()),
        kill: &|_exe, _pid| Ok(()),
    };
    let why = install(&list[0].live, &p, &list, &[], &root.path().join("engine.json"), false, &fx)
        .expect_err("no process, no update");
    assert!(why.contains("the previous build was restored"), "{why}");
    let root = root.path();
    assert_eq!(live(root, "smartvpn.exe"), OLD_EXE);
    assert_eq!(live(root, "wintun.dll"), OLD_DLL);
}

/// The install writes next to the running exe, so a marker that names anything
/// else — an absolute path, or one that walks out — is refused outright.
#[test]
fn a_marker_that_walks_out_of_the_exe_directory_is_refused() {
    let root = staged_root();
    for bad in ["..", r"..\", r"C:\Windows", "/etc", "updates/../0.2.0/package"] {
        let p = Pending {
            version: VERSION.into(),
            commit: "9ee4e93268c6".into(),
            staged_dir: bad.into(),
            exe_sha256: sha256(NEW_EXE),
            dll_sha256: sha256(NEW_DLL),
            created_at: "2026-11-25T05:47:32Z".into(),
        };
        let why = slots(root.path(), &root.path().join("smartvpn.exe"), &p)
            .expect_err("{bad} must not be installable");
        assert!(why.contains("not a directory under"), "{bad}: {why}");
    }
    // A well-shaped marker for some other directory is refused too: the success
    // path deletes the directory it names.
    for wrong in ["updates", "updates/0.2.0", "updates/9.9.9/package"] {
        let p = Pending {
            version: VERSION.into(),
            commit: "9ee4e93268c6".into(),
            staged_dir: wrong.into(),
            exe_sha256: sha256(NEW_EXE),
            dll_sha256: sha256(NEW_DLL),
            created_at: "2026-11-25T05:47:32Z".into(),
        };
        let why = slots(root.path(), &root.path().join("smartvpn.exe"), &p)
            .expect_err("{wrong} must not be installable");
        assert!(why.contains("not the updates/0.2.0/package directory"), "{wrong}: {why}");
    }
    assert!(slots(root.path(), &root.path().join("smartvpn.exe"), &pending(root.path())).is_ok());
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
        Some(Report { version: "0.2.0".into(), tun: true })
    );
    // `1e` hex is the 30-byte body: the framing, not just the text, has to work.
    let chunked =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n1e\r\n{\"version\":\"0.2.0\",\"tun\":true}\r\n0\r\n\r\n";
    assert_eq!(
        parse_report(chunked),
        Some(Report { version: "0.2.0".into(), tun: true })
    );
    // A document that never says it took over has not taken over.
    let no_tun = b"HTTP/1.1 200 OK\r\n\r\n{\"version\":\"0.2.0\",\"tun\":false}";
    assert_eq!(
        parse_report(no_tun),
        Some(Report { version: "0.2.0".into(), tun: false })
    );
    let no_field = b"HTTP/1.1 200 OK\r\n\r\n{\"version\":\"0.2.0\"}";
    assert_eq!(
        parse_report(no_field),
        Some(Report { version: "0.2.0".into(), tun: false })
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
    let (list, p) = slots_of(root.path());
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
    install(&list[0].live, &p, &list, &args, &root.path().join("engine.json"), false, &fx).unwrap();
    let seen = seen.borrow();
    assert_eq!(seen[0], list[0].live);
    assert_eq!(&seen[1..], &[Path::new("--tun"), Path::new("--port")]);
}
