//! Write-through-temp helper.
//!
//! A fixed temp name (`.tmp`) in a user-writable profile directory is a
//! hardlink target: an unelevated process can pre-create it pointing at a file
//! the elevated engine may write, and the engine then overwrites that file
//! through the link. Every write therefore uses a fresh, exclusively-created
//! name and renames it over the destination.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

pub fn write(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(dir)?;
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let mut last = std::io::Error::other("no temp name");
    for _ in 0..8 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(
            ".{stem}.{}.{}.tmp",
            std::process::id(),
            n ^ (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u64)
                .unwrap_or(0))
        ));
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true) // refuses a pre-created link/symlink
            .open(&candidate)
        {
            Ok(f) => f,
            Err(e) => {
                last = e;
                continue;
            }
        };
        match f.write_all(data).and_then(|_| f.sync_all()) {
            Ok(()) => {}
            Err(e) => {
                let _ = std::fs::remove_file(&candidate);
                return Err(e);
            }
        }
        return std::fs::rename(&candidate, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&candidate);
        });
    }
    Err(last)
}
