//! A read-only "a newer release exists" check for the macOS menu bar.
//!
//! The Windows updater stages and swaps binaries; this module never installs
//! anything. It asks GitHub's releases API ([`RELEASES_API`]) for the newest
//! tag, compares it with the running build with the same comparator the updater
//! uses ([`sv_update::is_newer`]), and the menu bar shows a marker plus one row
//! that opens the download page in the browser.
//!
//! It deliberately does not read `SMARTVPN_UPDATE_FEED`. That variable names the
//! updater's signed manifest - version, assets and hashes, verified against the
//! compiled-in key - which is what you need in order to install something, not
//! what this asks: the marker wants the newest published *tag*, and it never
//! installs anything. A manifest URL is not a release tag, so pointing the
//! notice at the feed would make one switch mean two different things. The feed
//! stays the updater's alone; the notice asks the releases API above.
//!
//! `SMARTVPN_UPDATE_LATEST` overrides what the check would report. It is a
//! debug-only diagnostic - a release build never reads it - so it can
//! demonstrate the marker, or show a release candidate on a machine whose
//! releases API is not reachable, without ever making a shipped build claim a
//! release the API does not publish.

use std::sync::Mutex;

/// Where the marker's row sends the browser. The release page lists the DMG.
pub const DOWNLOAD_URL: &str = "https://github.com/abc-lee/SmartVPN/releases/latest";

/// Where the check asks for the newest published tag - the API form of
/// [`DOWNLOAD_URL`], which is the same "newest release" answer in the form a
/// browser wants. Not `SMARTVPN_UPDATE_FEED`: see the module doc.
const RELEASES_API: &str = "https://api.github.com/repos/abc-lee/SmartVPN/releases/latest";

/// How often the check repeats. Releases are rare; an hourly poll would be
/// noise against a public API.
const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);

/// The first check waits for the machine to settle: the tunnel and routes come
/// up around this process, and a failed check must never look like a failure.
const FIRST_CHECK: std::time::Duration = std::time::Duration::from_secs(20);

/// A failed check is retried a few times soon, because the first one lands at
/// [`FIRST_CHECK`] - exactly while the routes are still coming up, which is the
/// one moment the feed is most likely to be unreachable for a reason that
/// clears. A feed that is still down after this settles to [`CHECK_EVERY`].
const RETRY_EVERY: std::time::Duration = std::time::Duration::from_secs(2 * 60);
const RETRY_ATTEMPTS: usize = 3;

/// The tag this build already is.
const CURRENT: &str = env!("CARGO_PKG_VERSION");

static LATEST: Mutex<Option<String>> = Mutex::new(None);
static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The newer tag, when one is known. `None` means "nothing newer, or not
/// checked yet" - the menu bar must not invent a marker either way.
pub fn available() -> Option<String> {
    LATEST.lock().ok().and_then(|slot| slot.clone())
}

/// The row the menu shows while a newer release exists.
pub fn row_title(tag: &str) -> String {
    format!("发现新版本 {tag} — 点此下载")
}

/// One check, then a sleep-and-repeat on a detached thread. Repeated calls are
/// no-ops: the menu bar asks once per process.
pub fn start() {
    if STARTED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    // The one switch for both: `SMARTVPN_UPDATE=0` says "this machine never
    // follows releases", so it says that to the marker as well as to the
    // updater. There is no second policy here to disagree with it.
    if crate::update::opted_out() {
        return;
    }
    std::thread::Builder::new()
        .name("update-notice".into())
        .spawn(|| {
            std::thread::sleep(FIRST_CHECK);
            loop {
                for attempt in 0..RETRY_ATTEMPTS {
                    let fetched = latest_tag();
                    if let Ok(mut slot) = LATEST.lock() {
                        *slot = next_slot(fetched.as_deref(), CURRENT, slot.take());
                    }
                    if fetched.is_some() || attempt + 1 == RETRY_ATTEMPTS {
                        break;
                    }
                    std::thread::sleep(RETRY_EVERY);
                }
                std::thread::sleep(CHECK_EVERY);
            }
        })
        .ok();
}

/// What the slot holds after one check.
///
/// A tag newer than `running` sets the marker; a tag that is the same or older
/// withdraws it, because a marker the user already acted on (or a build that was
/// replaced by hand) must not stay lit forever. A check that never answered
/// leaves the previous answer alone: a failed request is not evidence that a
/// published release went away.
fn next_slot(fetched: Option<&str>, running: &str, previous: Option<String>) -> Option<String> {
    let Some(tag) = fetched else {
        return previous;
    };
    is_newer(tag, running).then(|| tag.to_string())
}

/// The newest published tag. `SMARTVPN_UPDATE_LATEST` short-circuits the
/// network in a debug build only (see the module doc).
fn latest_tag() -> Option<String> {
    if cfg!(debug_assertions) {
        if let Some(tag) = tag_from_env(std::env::var("SMARTVPN_UPDATE_LATEST").ok().as_deref()) {
            return Some(tag);
        }
    }
    let output = std::process::Command::new("/usr/bin/curl")
        .args([
            "-sS",
            "--max-time",
            "10",
            "-H",
            "Accept: application/vnd.github+json",
            RELEASES_API,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let body = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()?
        .get("tag_name")?
        .as_str()
        .map(str::to_string)
}

/// The override as a tag: set to something, empty or all whitespace is "not
/// set", and surrounding space is not part of the tag.
fn tag_from_env(raw: Option<&str>) -> Option<String> {
    let tag = raw?.trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

/// `v0.5.0` is newer than `0.4.8`. The answer is the updater's
/// ([`sv_update::is_newer`], semver), so the menu and the updater never say two
/// different things about the same pair. A tag that is not a version is never
/// "newer": guessing would show a marker the user cannot act on. GitHub tags
/// carry the `v` prefix semver refuses, so it comes off first, either case.
pub fn is_newer(tag: &str, current: &str) -> bool {
    sv_update::is_newer(version(tag), version(current)).unwrap_or(false)
}

fn version(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix('v')
        .or_else(|| text.strip_prefix('V'))
        .unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::{
        available, is_newer, next_slot, row_title, tag_from_env, CURRENT, DOWNLOAD_URL,
        RELEASES_API,
    };

    #[test]
    fn nothing_is_claimed_before_a_check_has_answered() {
        assert_eq!(
            available(),
            None,
            "the menu bar must not invent a marker either way"
        );
    }

    /// The comparator is the updater's, so what it says is what this shows -
    /// including that a prerelease or build tag ranks by its numbers: 0.5.0-rc1
    /// and 0.5.0+20261201 both sit above 0.4.8, and a prerelease of the same
    /// numbers sits below the release. The feed's `releases/latest` skips
    /// prereleases, so in practice the marker only lights for a real release.
    #[test]
    fn suffixed_tags_answer_the_way_the_updater_answers() {
        assert!(is_newer("v0.5.0-rc1", "0.4.8"), "0.5.0 outranks 0.4.8");
        assert!(
            is_newer("v0.5.0+20261201", "0.4.8"),
            "the numbers still decide when the numbers differ"
        );
        assert!(
            !is_newer("v0.4.8-rc1", "0.4.8"),
            "same numbers: the prerelease is not newer"
        );
        // The shared comparator's answer, and it is `true`: semver ignores
        // build metadata in precedence but breaks the sort tie on it, so a tag
        // that differs only in build metadata reads as newer. Published tags are
        // `vX.Y.Z` - `sv_update::validate` requires `tag == v{version}` - so this
        // tie-breaker never reaches the menu bar.
        assert!(is_newer("v0.4.8+20261201", "0.4.8"));
    }

    #[test]
    fn numeric_order_not_lexical() {
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(is_newer("0.4.10", "0.4.9"), "a string compare would say no");
        assert!(!is_newer("v0.4.8", "0.4.8"));
        assert!(!is_newer("v0.4.7", "0.4.8"));
        assert!(is_newer("V0.4.9", "v0.4.8"), "the prefix is either case");
        assert!(!is_newer("nightly", "0.4.8"), "unparseable is never newer");
        assert!(!is_newer("v0.4.9", "nightly"), "neither side may guess");
    }

    /// A crate version the comparator would refuse would leave the checker
    /// permanently silent, and nothing downstream would notice.
    #[test]
    fn the_running_version_is_one_the_comparator_reads() {
        // `Err` here means the comparator cannot read this build's version, and
        // the marker would stay dark for every release from now on.
        assert!(
            sv_update::is_newer(CURRENT, CURRENT).is_ok_and(|newer| !newer),
            "{CURRENT} must parse, or the marker can never light"
        );
    }

    #[test]
    fn an_answered_check_moves_the_marker_either_way() {
        assert_eq!(
            next_slot(Some("v0.5.0"), "0.4.8", None),
            Some("v0.5.0".to_string())
        );
        assert_eq!(
            next_slot(Some("v0.4.8"), "0.4.8", Some("v0.5.0".to_string())),
            None,
            "the user updated by hand: the marker comes off"
        );
        assert_eq!(
            next_slot(Some("v0.4.7"), "0.4.8", Some("v0.5.0".to_string())),
            None,
            "the release moved back: the marker comes off"
        );
    }

    #[test]
    fn a_failed_check_keeps_the_previous_answer() {
        assert_eq!(
            next_slot(None, "0.4.8", Some("v0.5.0".to_string())),
            Some("v0.5.0".to_string()),
            "a dead network is not evidence the release went away"
        );
        assert_eq!(next_slot(None, "0.4.8", None), None);
    }

    #[test]
    fn the_override_needs_a_value_to_mean_anything() {
        assert_eq!(tag_from_env(None), None);
        assert_eq!(tag_from_env(Some("")), None);
        assert_eq!(tag_from_env(Some("   ")), None);
        assert_eq!(tag_from_env(Some(" v0.5.0-rc1 ")).as_deref(), Some("v0.5.0-rc1"));
        assert_eq!(tag_from_env(Some("0")).as_deref(), Some("0"));
    }

    /// The check asks the releases API, never `SMARTVPN_UPDATE_FEED`: that
    /// variable names the updater's signed manifest (version, assets, hashes),
    /// and a manifest URL cannot answer "which tag is the newest release" - the
    /// one question the marker asks, for a marker that installs nothing. The
    /// endpoint is a constant so the exemption above and the URL the fetch uses
    /// are the same fact, and both rows point at the newest release rather than
    /// at a pinned tag that could drift apart silently.
    #[test]
    fn the_notice_asks_the_releases_api_not_the_updater_feed() {
        assert_eq!(
            RELEASES_API,
            "https://api.github.com/repos/abc-lee/SmartVPN/releases/latest"
        );
        assert!(
            RELEASES_API.ends_with("/releases/latest"),
            "the newest published release, not a pinned tag"
        );
        assert!(
            DOWNLOAD_URL.ends_with("/releases/latest"),
            "the browser row lands on the same newest release"
        );
    }

    #[test]
    fn the_row_names_the_tag() {
        assert_eq!(row_title("v0.5.0"), "发现新版本 v0.5.0 — 点此下载");
    }
}
