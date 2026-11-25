//! Public-API test: the production entry points honour SMARTVPN_HOSTS in a
//! debug build, so the real `apply`/`clear` path is exercised without touching
//! the system hosts file.
//!
//! Release builds ignore SMARTVPN_HOSTS, and non-Windows builds have no writer,
//! so this test only exists where the seam is real.
#![cfg(all(debug_assertions, windows))]

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use sv_net::hosts_file::{apply, clear, PinRequest};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_hosts() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sv-hosts-public-{}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir.join("hosts")
}

/// Restores the process environment and removes the managed section even when
/// an assertion panics, so a failed run cannot leave the temp hosts file dirty
/// or leak SMARTVPN_HOSTS into another test process.
struct Restore {
    path: PathBuf,
    old_env: Option<OsString>,
}

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = clear();
        match &self.old_env {
            Some(value) => std::env::set_var("SMARTVPN_HOSTS", value),
            None => std::env::remove_var("SMARTVPN_HOSTS"),
        }
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[test]
fn the_public_apply_writes_the_block_and_clear_removes_it() {
    let path = temp_hosts();
    std::fs::write(&path, "127.0.0.1 localhost\r\n").expect("seed");
    let old_env = std::env::var_os("SMARTVPN_HOSTS");
    std::env::set_var("SMARTVPN_HOSTS", &path);
    let _restore = Restore {
        path: path.clone(),
        old_env,
    };

    let outcome = apply(&[PinRequest {
        names: vec!["a.example.com".to_string()],
        ips: vec!["203.0.113.9".to_string()],
    }]);
    assert!(outcome.applied, "{outcome:?}");
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(text.contains("203.0.113.9\ta.example.com"), "{text}");
    assert_eq!(outcome.written_pins.len(), 1);

    let outcome = clear();
    assert!(outcome.applied, "{outcome:?}");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "127.0.0.1 localhost\r\n"
    );
}
