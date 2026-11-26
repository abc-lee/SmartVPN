//! Local staging tests: hostile archives must never leave a marker or a
//! half-written package behind.

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::staging::*;
use crate::{Error, PRODUCT};

const EXE: &[u8] = b"MZ\x90\x00 fake smartvpn image";
const DLL: &[u8] = b"MZ\x90\x00 fake wintun image";
const VERSION: &str = "0.1.0";
const COMMIT: &str = "9ee4e93268c6";

#[derive(Clone, Copy)]
enum Kind {
    File,
    Dir,
    Symlink,
}

struct Entry {
    name: String,
    body: Vec<u8>,
    kind: Kind,
}

fn f(name: &str, body: &[u8]) -> Entry {
    Entry { name: name.into(), body: body.to_vec(), kind: Kind::File }
}

fn dir(name: &str) -> Entry {
    Entry { name: name.into(), body: Vec::new(), kind: Kind::Dir }
}

fn link(name: &str, target: &str) -> Entry {
    Entry { name: name.into(), body: target.as_bytes().to_vec(), kind: Kind::Symlink }
}

fn version_json(version: &str, product: &str) -> String {
    format!(
        "{{\n  \"product\": \"{product}\",\n  \"version\": \"{version}\",\n  \
         \"target\": \"win-x64\",\n  \"commit\": \"{COMMIT}\",\n  \
         \"built_at\": \"2026-11-25T05:47:32Z\"\n}}\n"
    )
}

/// The six paths `scripts/package-release.ps1` puts in a release zip: one
/// executable plus the text that documents it. The wintun driver the exe
/// carries never appears as a package entry.
fn valid_entries() -> Vec<Entry> {
    vec![
        f("skill/SKILL.md", b"# skill"),
        f("README.md", b"# readme"),
        f("smartvpn.exe", EXE),
        f("THIRD-PARTY-NOTICES.txt", b"notices"),
        f("VERSION.json", version_json(VERSION, PRODUCT).as_bytes()),
        f("wintun-LICENSE.txt", b"license"),
    ]
}

fn zip_from(entries: &[Entry]) -> Vec<u8> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for entry in entries {
        match entry.kind {
            Kind::File => {
                zip.start_file(&entry.name, options).unwrap();
                zip.write_all(&entry.body).unwrap();
            }
            Kind::Dir => {
                zip.add_directory(&entry.name, options).unwrap();
            }
            Kind::Symlink => {
                let target = std::str::from_utf8(&entry.body).unwrap();
                zip.add_symlink(&entry.name, target, options).unwrap();
            }
        }
    }
    zip.finish().unwrap().into_inner()
}

/// Rename the last (central-directory) copy of `from` to `to`, so the archive
/// carries two entries with the same name. The writer itself refuses to emit a
/// duplicate, and the central directory is written after every local header.
fn rename_last_entry(zip: &mut Vec<u8>, from: &str, to: &str) {
    assert_eq!(from.len(), to.len(), "the name swap must keep offsets intact");
    let at = zip
        .windows(from.len())
        .rposition(|w| w == from.as_bytes())
        .expect("the name is in the archive");
    zip[at..at + to.len()].copy_from_slice(to.as_bytes());
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn stage(root: &Path, zip: &[u8]) -> Result<Staged, Error> {
    stage_package(root, VERSION, zip, &sha256_hex(zip), zip.len() as u64)
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A rejected package must leave neither a marker nor a staging directory.
fn assert_no_trace(root: &Path) {
    assert!(!root.join(PENDING_FILE).exists(), "pending.json must not exist");
    assert!(!root.join(UPDATES_DIR).exists(), "no staging directory must survive");
}

#[test]
fn a_valid_package_stages_and_writes_pending() {
    let root = TempDir::new().unwrap();
    let zip = zip_from(&valid_entries());

    let staged = stage(root.path(), &zip).unwrap();

    let package = root.path().join(UPDATES_DIR).join(VERSION).join(PACKAGE_DIR);
    assert_eq!(staged.staged_dir, package);
    assert_eq!(staged.version, VERSION);
    assert_eq!(staged.commit, COMMIT);
    for entry in valid_entries() {
        assert_eq!(
            read(&package.join(entry.name.replace('/', "\\"))),
            entry.body,
            "{}",
            entry.name
        );
    }
    assert_eq!(staged.exe_sha256, sha256_hex(EXE));
    assert!(
        !package.join("wintun.dll").exists(),
        "a single-exe package never carries a driver of its own"
    );

    let pending = read_pending(root.path()).unwrap().expect("pending marker");
    assert_eq!(pending.version, VERSION);
    assert_eq!(pending.commit, COMMIT);
    assert_eq!(pending.exe_sha256, sha256_hex(EXE));
    assert!(!pending.created_at.is_empty());
    assert_eq!(pending.staged_dir, format!("{UPDATES_DIR}/{VERSION}/{PACKAGE_DIR}"));
}

#[test]
fn a_hash_that_does_not_match_never_touches_the_disk() {
    let root = TempDir::new().unwrap();
    let zip = zip_from(&valid_entries());
    let tampered = sha256_hex(&[0u8]);

    let err = stage_package(root.path(), VERSION, &zip, &tampered, zip.len() as u64).unwrap_err();

    assert!(matches!(err, Error::PackageHash), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_size_that_does_not_match_never_touches_the_disk() {
    let root = TempDir::new().unwrap();
    let zip = zip_from(&valid_entries());

    let err = stage_package(root.path(), VERSION, &zip, &sha256_hex(&zip), zip.len() as u64 + 1)
        .unwrap_err();

    assert!(matches!(err, Error::PackageSize { .. }), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_digest_that_is_not_hex_is_rejected() {
    let root = TempDir::new().unwrap();
    let zip = zip_from(&valid_entries());

    let err =
        stage_package(root.path(), VERSION, &zip, "not-a-digest", zip.len() as u64).unwrap_err();

    assert!(matches!(err, Error::Hash), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_traversal_entry_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.push(f("../evil", b"evil"));

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::EntryPath { .. }), "{err:?}");
    assert_no_trace(root.path());
    assert!(!root.path().join("..").join("evil").exists());
}

#[test]
fn an_absolute_entry_is_rejected() {
    for name in ["/etc/passwd", "C:\\Windows\\evil.dll", "\\\\server\\share\\evil.dll"] {
        let root = TempDir::new().unwrap();
        let mut entries = valid_entries();
        entries.push(f(name, b"evil"));

        let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

        assert!(matches!(err, Error::EntryPath { .. }), "{name}: {err:?}");
        assert_no_trace(root.path());
    }
}

#[test]
fn an_alternate_data_stream_entry_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.push(f("smartvpn.exe:evil", b"evil"));

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::EntryPath { .. }), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_path_outside_the_allow_list_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.push(f("extra/tool.exe", b"evil"));

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::NotAllowed { .. }), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_case_variant_of_an_allowed_path_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.push(f("readme.md", b"evil"));

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::NotAllowed { .. }), "{err:?}");
    assert!(
        err.to_string().contains("case"),
        "the message should name the case collision: {err}"
    );
    assert_no_trace(root.path());
}

#[test]
fn a_duplicate_entry_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    // Same byte length as README.md; renamed in the central directory below.
    entries.push(f("readme-md", b"evil"));
    let mut zip = zip_from(&entries);
    rename_last_entry(&mut zip, "readme-md", "README.md");

    let err = stage(root.path(), &zip).unwrap_err();

    assert!(matches!(err, Error::DuplicateEntry), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_directory_entry_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.push(dir("skill"));

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::NotAFile { .. }), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_symlink_entry_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.retain(|e| e.name != "smartvpn.exe");
    entries.push(link("smartvpn.exe", "C:\\Windows\\System32\\evil.dll"));

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::NotAFile { .. }), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_package_without_an_exe_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.retain(|e| e.name != "smartvpn.exe");

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::MissingEntry { .. }), "{err:?}");
    assert_no_trace(root.path());
}

/// A release is one executable. A package that still carries a `wintun.dll` is
/// the old layout — either built by an old script or tampered with — and the
/// driver inside the exe is the only one this build may run with.
#[test]
fn a_package_that_carries_wintun_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut entries = valid_entries();
    entries.push(f("wintun.dll", DLL));

    let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

    assert!(matches!(err, Error::NotAllowed { .. }), "{err:?}");
    assert_no_trace(root.path());
}

#[test]
fn a_version_json_that_disagrees_is_rejected() {
    for (version, product) in [("9.9.9", PRODUCT), (VERSION, "OtherVPN")] {
        let root = TempDir::new().unwrap();
        let mut entries = valid_entries();
        for entry in &mut entries {
            if entry.name == "VERSION.json" {
                entry.body = version_json(version, product).into_bytes();
            }
        }

        let err = stage(root.path(), &zip_from(&entries)).unwrap_err();

        assert!(matches!(err, Error::VersionMismatch), "{version}/{product}: {err:?}");
        assert_no_trace(root.path());
    }
}

#[test]
fn a_version_that_is_not_a_safe_directory_name_is_rejected() {
    let root = TempDir::new().unwrap();
    let zip = zip_from(&valid_entries());

    for version in ["../evil", "..", "0.1.0/../../x", "C:", ""] {
        let err =
            stage_package(root.path(), version, &zip, &sha256_hex(&zip), zip.len() as u64)
                .unwrap_err();
        assert!(matches!(err, Error::StagedVersion { .. }), "{version}: {err:?}");
    }
    assert_no_trace(root.path());
}

#[test]
fn restaging_replaces_the_previous_attempt() {
    let root = TempDir::new().unwrap();
    stage(root.path(), &zip_from(&valid_entries())).unwrap();

    let mut entries = valid_entries();
    for entry in &mut entries {
        if entry.name == "smartvpn.exe" {
            entry.body = b"MZ\x90\x00 second image".to_vec();
        }
    }
    let staged = stage(root.path(), &zip_from(&entries)).unwrap();

    assert_eq!(staged.exe_sha256, sha256_hex(b"MZ\x90\x00 second image"));
    assert_eq!(read_pending(root.path()).unwrap().unwrap().exe_sha256, staged.exe_sha256);
}

#[test]
fn an_entry_past_the_uncompressed_limits_is_refused() {
    let zip = zip_from(&valid_entries());

    let too_big = TempDir::new().unwrap();
    fs::create_dir_all(too_big.path()).unwrap();
    let err = extract(too_big.path(), &zip, VERSION, 8, MAX_TOTAL_UNCOMPRESSED).unwrap_err();
    assert!(matches!(err, Error::EntryTooLarge { .. }), "{err:?}");

    let too_many = TempDir::new().unwrap();
    fs::create_dir_all(too_many.path()).unwrap();
    let err = extract(too_many.path(), &zip, VERSION, MAX_ENTRY_UNCOMPRESSED, 8).unwrap_err();
    assert!(matches!(err, Error::TotalTooLarge { .. }), "{err:?}");
}

#[test]
fn a_missing_marker_is_not_an_error() {
    let root = TempDir::new().unwrap();
    assert!(read_pending(root.path()).unwrap().is_none());
    clear_pending(root.path()).unwrap();
}

#[test]
fn a_corrupt_marker_self_heals() {
    let root = TempDir::new().unwrap();
    stage(root.path(), &zip_from(&valid_entries())).unwrap();
    fs::write(root.path().join(PENDING_FILE), "{ not json").unwrap();

    assert!(read_pending(root.path()).unwrap().is_none());
    assert!(!root.path().join(PENDING_FILE).exists(), "the marker must be removed");
}

#[test]
fn a_marker_that_lies_about_its_staged_dir_self_heals() {
    let root = TempDir::new().unwrap();
    stage(root.path(), &zip_from(&valid_entries())).unwrap();
    let marker = root.path().join(PENDING_FILE);
    let text = fs::read_to_string(&marker).unwrap();
    let lying = text.replace(
        &format!("\"staged_dir\":\"{UPDATES_DIR}/{VERSION}/{PACKAGE_DIR}\""),
        "\"staged_dir\":\"updates/0.2.0/package\"",
    );
    assert_ne!(text, lying, "the marker must carry the staged_dir field");
    fs::write(&marker, lying).unwrap();

    assert!(read_pending(root.path()).unwrap().is_none());
    assert!(!marker.exists(), "the marker must be removed");
}

#[test]
fn a_marker_pointing_outside_the_update_tree_self_heals() {
    let root = TempDir::new().unwrap();
    stage(root.path(), &zip_from(&valid_entries())).unwrap();
    let marker = root.path().join(PENDING_FILE);
    let text = fs::read_to_string(&marker).unwrap();
    let lying = text.replace(
        &format!("\"staged_dir\":\"{UPDATES_DIR}/{VERSION}/{PACKAGE_DIR}\""),
        "\"staged_dir\":\"../../Windows\"",
    );
    assert_ne!(text, lying);
    fs::write(&marker, lying).unwrap();

    assert!(read_pending(root.path()).unwrap().is_none());
    assert!(!marker.exists(), "the marker must be removed");
}

#[test]
fn a_deleted_staged_exe_self_heals() {
    let root = TempDir::new().unwrap();
    let staged = stage(root.path(), &zip_from(&valid_entries())).unwrap();
    fs::remove_file(staged.staged_dir.join("smartvpn.exe")).unwrap();

    assert!(read_pending(root.path()).unwrap().is_none());
    assert!(!root.path().join(PENDING_FILE).exists(), "the marker must be removed");
}

#[test]
fn a_modified_staged_exe_self_heals() {
    let root = TempDir::new().unwrap();
    let staged = stage(root.path(), &zip_from(&valid_entries())).unwrap();
    fs::write(staged.staged_dir.join("smartvpn.exe"), b"swapped").unwrap();

    assert!(read_pending(root.path()).unwrap().is_none());
    assert!(!root.path().join(PENDING_FILE).exists(), "the marker must be removed");
}

/// A marker written by a build that staged a pair names a `dll_sha256` this
/// build has no use for. It is discarded, not half-understood: the old package
/// is left for the next start to re-stage as a single exe.
#[test]
fn an_old_marker_that_still_names_a_dll_self_heals() {
    let root = TempDir::new().unwrap();
    stage(root.path(), &zip_from(&valid_entries())).unwrap();
    let marker = root.path().join(PENDING_FILE);
    let text = fs::read_to_string(&marker).unwrap();
    let old = text.replace(
        "\"created_at\":",
        &format!("\"dll_sha256\":\"{}\",\"created_at\":", sha256_hex(DLL)),
    );
    assert_ne!(text, old, "the marker must carry the created_at field");
    fs::write(&marker, old).unwrap();

    assert!(read_pending(root.path()).unwrap().is_none());
    assert!(!marker.exists(), "the marker must be removed");
}

#[test]
fn clearing_the_marker_keeps_the_package_for_the_installer() {
    let root = TempDir::new().unwrap();
    let staged = stage(root.path(), &zip_from(&valid_entries())).unwrap();

    clear_pending(root.path()).unwrap();

    assert!(!root.path().join(PENDING_FILE).exists());
    assert!(staged.staged_dir.join("smartvpn.exe").exists());
    assert!(read_pending(root.path()).unwrap().is_none());
}
