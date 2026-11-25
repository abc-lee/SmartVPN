//! Staging a downloaded package on disk before the elevated installer swaps it
//! in. Nothing here talks to the network: the caller has already checked the
//! manifest signature, so this module's only job is to make sure the archive
//! cannot write outside its own directory, and that a stale or tampered
//! staging tree can never be mistaken for an installable update.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, MAX_ASSET_SIZE, PRODUCT};

/// Marker in `root`: "a package is staged and waiting to be installed".
pub const PENDING_FILE: &str = "pending.json";
/// Directory under `root` that holds every staged version.
pub const UPDATES_DIR: &str = "updates";
/// Directory under `root/updates/<version>` that holds the unpacked package.
pub const PACKAGE_DIR: &str = "package";

/// Decompressed bytes for the whole archive. A release zip is at most
/// [`MAX_ASSET_SIZE`] compressed, so this is the same ceiling unpacked.
pub const MAX_TOTAL_UNCOMPRESSED: u64 = MAX_ASSET_SIZE;
/// Decompressed bytes for one entry. The shipped exe is ~11 MiB; anything
/// past this is a zip bomb.
pub const MAX_ENTRY_UNCOMPRESSED: u64 = 256 * 1024 * 1024;

/// The exact paths `scripts/package-release.ps1` puts in a release zip. An
/// entry that is not one of these is rejected, whatever it claims to be.
pub const ALLOWED_PATHS: [&str; 7] = [
    "smartvpn.exe",
    "wintun.dll",
    "wintun-LICENSE.txt",
    "README.md",
    "skill/SKILL.md",
    "THIRD-PARTY-NOTICES.txt",
    "VERSION.json",
];

/// A package without these cannot run, so it is not worth installing.
pub const REQUIRED_PATHS: [&str; 3] = ["smartvpn.exe", "wintun.dll", "VERSION.json"];

/// What `stage_package` put on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    pub version: String,
    pub commit: String,
    /// Absolute path of `root/updates/<version>/package`.
    pub staged_dir: PathBuf,
    pub exe_sha256: String,
    pub dll_sha256: String,
    pub total_bytes: u64,
}

/// The `pending.json` marker. `staged_dir` is deliberately relative to the
/// root that was handed to [`stage_package`]: a marker that names an absolute
/// path could point the installer anywhere on the machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub version: String,
    pub commit: String,
    pub staged_dir: String,
    pub exe_sha256: String,
    pub dll_sha256: String,
    pub created_at: String,
}

/// `VERSION.json` as written by `scripts/package-release.ps1`.
#[derive(Debug, Deserialize)]
struct VersionFile {
    product: String,
    version: String,
    #[serde(default)]
    commit: String,
}

/// Verify the package bytes, unpack them into `root/updates/<version>/package`
/// and write the `pending.json` marker.
///
/// The size and digest come from the signed manifest, so they are checked
/// before a single byte is written. A rejected archive leaves no marker and no
/// staging directory behind.
pub fn stage_package(
    root: &Path,
    version: &str,
    zip: &[u8],
    expected_sha256: &str,
    expected_size: u64,
) -> Result<Staged, Error> {
    // The version becomes a directory name, so it has to be semver and
    // nothing else: `0.1.0` normalises, `../evil` never gets here.
    let version = semver::Version::parse(version)
        .map_err(|_| Error::StagedVersion { version: version.to_string() })?
        .to_string();

    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Hash);
    }
    if zip.len() as u64 != expected_size {
        return Err(Error::PackageSize { expected: expected_size, actual: zip.len() as u64 });
    }
    let digest = hex::encode(Sha256::digest(zip));
    if !digest.eq_ignore_ascii_case(expected_sha256) {
        return Err(Error::PackageHash);
    }

    let version_dir = root.join(UPDATES_DIR).join(&version);
    let package_dir = version_dir.join(PACKAGE_DIR);
    // Never reuse a previous attempt: a half-written or tampered tree would
    // otherwise let `create_new` fail on files we did not write.
    clear_dir(&version_dir)?;
    fs::create_dir_all(&package_dir)
        .map_err(|e| Error::Io { context: "create", path: package_dir.clone(), source: e })?;

    let staged = match extract(
        &package_dir,
        zip,
        &version,
        MAX_ENTRY_UNCOMPRESSED,
        MAX_TOTAL_UNCOMPRESSED,
    ) {
        Ok(staged) => staged,
        Err(err) => {
            clear_dir(&version_dir).ok();
            fs::remove_dir(root.join(UPDATES_DIR)).ok();
            return Err(err);
        }
    };

    if let Err(err) = write_pending(root, &staged) {
        // No marker means nothing will ever install this tree; do not leave it
        // behind for the next run to trip over.
        clear_dir(&version_dir).ok();
        return Err(err);
    }
    Ok(staged)
}

/// Read the marker and prove the staged package is still the one we wrote.
///
/// Anything wrong with it - unreadable JSON, a `staged_dir` that does not
/// match the version, a missing or modified exe/dll - deletes the marker and
/// reports "no update pending", so a corrupt staging tree can never brick
/// startup.
pub fn read_pending(root: &Path) -> Result<Option<Pending>, Error> {
    let path = root.join(PENDING_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io { context: "read", path, source: e }),
    };
    match check_pending(root, &bytes) {
        Ok(pending) => Ok(Some(pending)),
        Err(_) => {
            clear_pending(root)?;
            Ok(None)
        }
    }
}

/// Drop the marker. The package itself is removed by the installer once the
/// swap has succeeded, so a cancelled update can be retried.
pub fn clear_pending(root: &Path) -> Result<(), Error> {
    let path = root.join(PENDING_FILE);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Io { context: "remove", path, source: e }),
    }
}

fn check_pending(root: &Path, bytes: &[u8]) -> Result<Pending, Error> {
    let pending: Pending = serde_json::from_slice(bytes)?;
    let version = semver::Version::parse(&pending.version)
        .map_err(|_| Error::StagedVersion { version: pending.version.clone() })?
        .to_string();
    if pending.version != version {
        return Err(Error::PendingPath { version, staged_dir: pending.staged_dir });
    }
    for digest in [&pending.exe_sha256, &pending.dll_sha256] {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Hash);
        }
    }

    // The marker may only name the one directory this version was staged in.
    let expected = format!("{UPDATES_DIR}/{version}/{PACKAGE_DIR}");
    if pending.staged_dir != expected {
        return Err(Error::PendingPath { version, staged_dir: pending.staged_dir });
    }
    let package_dir = root.join(&pending.staged_dir);
    for (name, expected_sha) in [
        ("smartvpn.exe", &pending.exe_sha256),
        ("wintun.dll", &pending.dll_sha256),
    ] {
        let path = package_dir.join(name);
        let actual = sha256_of(&path)?;
        if &actual != expected_sha {
            return Err(Error::PendingHash { path });
        }
    }
    Ok(pending)
}

fn write_pending(root: &Path, staged: &Staged) -> Result<(), Error> {
    let pending = Pending {
        version: staged.version.clone(),
        commit: staged.commit.clone(),
        staged_dir: format!("{UPDATES_DIR}/{}/{PACKAGE_DIR}", staged.version),
        exe_sha256: staged.exe_sha256.clone(),
        dll_sha256: staged.dll_sha256.clone(),
        created_at: rfc3339_utc(SystemTime::now()),
    };
    let path = root.join(PENDING_FILE);
    let json = serde_json::to_vec(&pending)?;
    // Exclusively-created temp name plus rename: never a fixed `.tmp` an
    // unelevated process could pre-create as a link.
    sv_model::atomic_file::write(&path, &json)
        .map_err(|e| Error::Io { context: "write", path, source: e })
}

/// Unpack `zip` into `package_dir`, then prove the required files are there.
pub(crate) fn extract(
    package_dir: &Path,
    zip: &[u8],
    version: &str,
    max_entry: u64,
    max_total: u64,
) -> Result<Staged, Error> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(zip)).map_err(|e| Error::Zip(e.to_string()))?;
    // The crate indexes entries by name, so a duplicate is invisible to
    // iteration: ask for it before trusting anything we unpack.
    if archive.has_duplicate_names() {
        return Err(Error::DuplicateEntry);
    }
    let mut digests: HashMap<String, String> = HashMap::new();
    let mut total = 0u64;

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|e| Error::Zip(format!("entry {index}: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| Error::Zip(format!("entry {index}: undecodable name: {e}")))?
            .to_string();
        validate_name(&name)?;
        if entry.encrypted() {
            return Err(Error::Encrypted { name });
        }
        if entry.is_dir() || entry.is_symlink() || !entry.is_file() {
            return Err(Error::NotAFile { name });
        }
        if !ALLOWED_PATHS.contains(&name.as_str()) {
            return Err(Error::NotAllowed { name });
        }
        if entry.size() > max_entry {
            return Err(Error::EntryTooLarge { name, limit: max_entry });
        }

        let digest =
            unpack_entry(package_dir, &name, &mut entry, &mut total, max_entry, max_total)?;
        digests.insert(name, digest);
    }

    for required in REQUIRED_PATHS {
        if !digests.contains_key(required) {
            return Err(Error::MissingEntry { name: required.to_string() });
        }
    }
    let exe_sha256 = digests["smartvpn.exe"].clone();
    let dll_sha256 = digests["wintun.dll"].clone();

    let version_file: VersionFile =
        serde_json::from_slice(&fs::read(package_dir.join("VERSION.json")).map_err(|e| Error::Io {
            context: "read",
            path: package_dir.join("VERSION.json"),
            source: e,
        })?)
            .map_err(|_| Error::VersionMismatch)?;
    if version_file.product != PRODUCT || version_file.version != version {
        return Err(Error::VersionMismatch);
    }

    Ok(Staged {
        version: version.to_string(),
        commit: version_file.commit,
        staged_dir: package_dir.to_path_buf(),
        exe_sha256,
        dll_sha256,
        total_bytes: total,
    })
}

/// A name is only usable if it is one of the fixed release paths, spelled
/// exactly. The structural checks come first so the error says *why* a name
/// is hostile instead of just "not allowed".
fn validate_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.contains('\0') || name.contains('\\') || name.contains(':') {
        return Err(Error::EntryPath { name: name.to_string() });
    }
    // A trailing slash marks a directory entry; the type check rejects it.
    let body = name.strip_suffix('/').unwrap_or(name);
    if body.is_empty() {
        return Err(Error::EntryPath { name: name.to_string() });
    }
    for component in body.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(Error::EntryPath { name: name.to_string() });
        }
    }
    Ok(())
}

/// Stream one entry to disk with `create_new`, hashing as it goes so a
/// zip bomb is caught while it is still streaming.
fn unpack_entry(
    package_dir: &Path,
    name: &str,
    entry: &mut impl Read,
    total: &mut u64,
    max_entry: u64,
    max_total: u64,
) -> Result<String, Error> {
    let path = package_dir.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| Error::Io { context: "create", path: parent.to_path_buf(), source: e })?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| Error::Io { context: "create", path: path.clone(), source: e })?;

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let read = match entry.read(&mut buffer) {
            Ok(read) => read,
            Err(e) => {
                drop(file);
                fs::remove_file(&path).ok();
                return Err(Error::Io { context: "read entry", path, source: e });
            }
        };
        if read == 0 {
            break;
        }
        written += read as u64;
        if written > max_entry {
            return Err(Error::EntryTooLarge { name: name.to_string(), limit: max_entry });
        }
        *total += read as u64;
        if *total > max_total {
            return Err(Error::TotalTooLarge { limit: max_total });
        }
        hasher.update(&buffer[..read]);
        file.write_all(&buffer[..read])
            .map_err(|e| Error::Io { context: "write", path: path.clone(), source: e })?;
    }
    file.flush()
        .and_then(|_| file.sync_all())
        .map_err(|e| Error::Io { context: "sync", path, source: e })?;
    Ok(hex::encode(hasher.finalize()))
}

fn sha256_of(path: &Path) -> Result<String, Error> {
    let bytes = fs::read(path)
        .map_err(|e| Error::Io { context: "read", path: path.to_path_buf(), source: e })?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn clear_dir(path: &Path) -> Result<(), Error> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Io { context: "remove", path: path.to_path_buf(), source: e }),
    }
}

/// `2026-11-25T05:47:32Z`, the same shape `VERSION.json` uses.
fn rfc3339_utc(now: SystemTime) -> String {
    let seconds = now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, clock) = (seconds / 86_400, seconds % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3600,
        clock % 3600 / 60,
        clock % 60
    )
}
