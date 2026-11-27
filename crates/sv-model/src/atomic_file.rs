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
    // A missing parent is engine state even when the caller forgot to create
    // it first: `0700` on unix, so a baseline or store written before the
    // engine's publish block cannot leave the base world-readable. Windows
    // keeps plain `create_dir_all`.
    crate::paths::ensure_private_dir(dir)?;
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
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true); // refuses a pre-created link/symlink
        // The temp carries the destination's bytes and `rename` preserves the
        // mode, so the mode has to be right here: `sub-cache.yaml` (provider
        // URL and passwords) would otherwise sit `0644` — the umask default —
        // from the moment it is renamed until the next credential-seal tick.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = match options.open(&candidate) {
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

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;

    /// The temp is renamed, never re-created with the final name, and `rename`
    /// preserves the mode: this is the only place a refreshed `sub-cache.yaml`
    /// (provider URL and passwords) can be made private. A `0644` here would
    /// stay world-readable until the engine's credential-seal tick caught up.
    #[test]
    fn a_temp_is_born_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sv-atomic-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("sub-cache.yaml");
        write(&path, b"url: https://provider\npassword: p\n").expect("write");
        let mode = std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode, 0o600, "the renamed file is the temp's mode");
    }
}
