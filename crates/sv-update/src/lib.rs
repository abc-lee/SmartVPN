//! Signed update manifests: the bytes are signed before they are parsed, so a
//! valid signature covers the URL, hash and size of the package, not just a
//! version string.

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand_core::OsRng;
use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PRODUCT: &str = "SmartVPN";
/// Keep in sync with the largest package the updater will ever stage.
pub const MAX_ASSET_SIZE: u64 = 512 * 1024 * 1024;

/// Compiled-in release key. The private half never enters this repository.
const PUBLIC_KEY_B64: &str = include_str!("../pubkey.b64");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub product: String,
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub published_at: String,
    pub assets: BTreeMap<String, Asset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("signature is not valid base64 or has the wrong length")]
    SignatureEncoding,
    #[error("manifest signature does not verify")]
    Signature,
    #[error("manifest JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("manifest is not a {PRODUCT} manifest")]
    Product,
    #[error("manifest version is not semver: {0}")]
    Version(#[from] semver::Error),
    #[error("manifest tag must be v<version>")]
    Tag,
    #[error("manifest has no assets")]
    NoAssets,
    #[error("asset target or name is invalid")]
    AssetName,
    #[error("asset hash is not a 64-character hex digest")]
    Hash,
    #[error("asset size is zero or above the {MAX_ASSET_SIZE}-byte limit")]
    Size,
    #[error("update version {version:?} is not a usable directory name")]
    StagedVersion { version: String },
    #[error("package is {actual} bytes, the manifest promised {expected}")]
    PackageSize { expected: u64, actual: u64 },
    #[error("package bytes do not match the signed sha256")]
    PackageHash,
    #[error("package archive is not a readable zip: {0}")]
    Zip(String),
    #[error("archive entry {name:?} is not a safe relative path")]
    EntryPath { name: String },
    #[error(
        "archive entry {name:?} is not one of the fixed package paths spelled exactly (case counts)"
    )]
    NotAllowed { name: String },
    #[error("archive entry {name:?} is not a regular file")]
    NotAFile { name: String },
    #[error("the archive names the same path twice")]
    DuplicateEntry,
    #[error("archive entry {name:?} is encrypted")]
    Encrypted { name: String },
    #[error("package is missing {name}")]
    MissingEntry { name: String },
    #[error("archive entry {name:?} unpacks past the {limit}-byte per-entry limit")]
    EntryTooLarge { name: String, limit: u64 },
    #[error("package unpacks past the {limit}-byte total limit")]
    TotalTooLarge { limit: u64 },
    #[error("VERSION.json does not name this product and version")]
    VersionMismatch,
    #[error("pending marker names {staged_dir:?}, not updates/{version}/package")]
    PendingPath { version: String, staged_dir: String },
    #[error("staged file {path} no longer matches the pending marker")]
    PendingHash { path: PathBuf },
    #[error("not a valid URL")]
    BadUrl,
    #[error("feed and package URLs must be https")]
    InsecureUrl,
    #[error("the server answered http status {status}")]
    HttpStatus { status: u16 },
    #[error("network error: {0}")]
    Network(String),
    #[error("response is larger than the {limit}-byte limit")]
    ResponseTooLarge { limit: usize },
    #[error("the signature is not valid UTF-8")]
    NotUtf8,
    #[error("manifest has no asset for target {target:?}")]
    NoTarget { target: String },
    #[error("the redirect policy refused the server's redirect; the final URL is required")]
    Redirect,
    #[error("io error while {context} {path}: {source}")]
    Io {
        context: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Verify the exact bytes of `latest.json` with the compiled-in release key,
/// then parse and validate them.
pub fn verify(bytes: &[u8], signature_b64: &str) -> Result<Manifest, Error> {
    verify_and_parse(bytes, signature_b64, PUBLIC_KEY_B64.trim())
}

/// Test/release entry point with an explicit public key.
pub fn verify_and_parse(
    bytes: &[u8],
    signature_b64: &str,
    public_key_b64: &str,
) -> Result<Manifest, Error> {
    let signature = decode_signature(signature_b64)?;
    let public_bytes = STANDARD
        .decode(public_key_b64.trim())
        .map_err(|_| Error::SignatureEncoding)?;
    let public_bytes: [u8; 32] = public_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::SignatureEncoding)?;
    let key = VerifyingKey::from_bytes(&public_bytes).map_err(|_| Error::SignatureEncoding)?;
    key.verify_strict(bytes, &signature)
        .map_err(|_| Error::Signature)?;

    let manifest: Manifest = serde_json::from_slice(bytes)?;
    validate(&manifest)?;
    Ok(manifest)
}

/// Sign the exact bytes written to `latest.json`.
pub fn sign_bytes(bytes: &[u8], secret_key_b64: &str) -> Result<String, Error> {
    let secret_bytes = STANDARD
        .decode(secret_key_b64.trim())
        .map_err(|_| Error::SignatureEncoding)?;
    let secret_bytes: [u8; 32] = secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::SignatureEncoding)?;
    let key = SigningKey::from_bytes(&secret_bytes);
    Ok(STANDARD.encode(key.sign(bytes).to_bytes()))
}

/// Derive the public key that must be compiled into the app.
pub fn public_key_from_secret(secret_key_b64: &str) -> Result<String, Error> {
    let secret_bytes = STANDARD
        .decode(secret_key_b64.trim())
        .map_err(|_| Error::SignatureEncoding)?;
    let secret_bytes: [u8; 32] = secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::SignatureEncoding)?;
    let key = SigningKey::from_bytes(&secret_bytes);
    Ok(STANDARD.encode(key.verifying_key().to_bytes()))
}

/// Generate a fresh keypair as base64: `(secret seed, public key)`.
pub fn generate_keypair() -> (String, String) {
    let key = SigningKey::generate(&mut OsRng);
    (
        STANDARD.encode(key.to_bytes()),
        STANDARD.encode(key.verifying_key().to_bytes()),
    )
}

pub fn is_newer(candidate: &str, current: &str) -> Result<bool, semver::Error> {
    let candidate = Version::parse(candidate)?;
    let current = Version::parse(current)?;
    Ok(candidate > current)
}

fn decode_signature(signature_b64: &str) -> Result<Signature, Error> {
    let bytes = STANDARD
        .decode(signature_b64.trim())
        .map_err(|_| Error::SignatureEncoding)?;
    Signature::from_slice(&bytes).map_err(|_| Error::SignatureEncoding)
}

fn validate(manifest: &Manifest) -> Result<(), Error> {
    if manifest.product != PRODUCT {
        return Err(Error::Product);
    }
    let version = Version::parse(&manifest.version)?;
    if manifest.tag != format!("v{version}") {
        return Err(Error::Tag);
    }
    if manifest.assets.is_empty() {
        return Err(Error::NoAssets);
    }
    for (target, asset) in &manifest.assets {
        if target.is_empty()
            || target == "."
            || target == ".."
            || target.contains(['/', '\\', ':'])
            || !target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || asset.name.is_empty()
            || asset.name == "."
            || asset.name == ".."
            || asset.name.contains(['/', '\\', ':'])
        {
            return Err(Error::AssetName);
        }
        if asset.sha256.len() != 64 || !asset.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Hash);
        }
        if asset.size == 0 || asset.size > MAX_ASSET_SIZE {
            return Err(Error::Size);
        }
    }
    Ok(())
}

pub mod net;
pub mod staging;

#[cfg(test)]
mod tests;
