//! Background update check. It only stages a verified package; the swap
//! happens on the next start, before the engine takes over traffic.

use std::path::PathBuf;
use std::time::Duration;

use tracing::{debug, info, warn};

const DEFAULT_FEED: &str =
    "https://github.com/abc-lee/SmartVPN/releases/latest/download/latest.json";
const TARGET: &str = "win-x64";
const FIRST_CHECK: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

pub fn spawn() {
    if std::env::var("SMARTVPN_UPDATE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false"))
        .unwrap_or(false)
    {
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
