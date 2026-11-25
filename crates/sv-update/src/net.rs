//! The network half of the updater: fetch the signed feed, verify it before a
//! single byte of it is parsed, then stream the package it points at into the
//! staging tree.
//!
//! Three rules hold everywhere in this module:
//!
//! * Nothing is trusted before the signature over the exact bytes has been
//!   checked, so the URL, digest and size are as trustworthy as the release key.
//! * Every response is capped while it streams, never just from the length the
//!   server declared.
//! * No error message carries the URL it came from. The feed URL can embed a
//!   token and these strings end up in logs and in the panel, so reqwest errors
//!   go through [`reqwest::Error::without_url`] and our own variants name a
//!   status or a limit, never an address.

use std::path::Path;
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::{Client, Response, Url};

use crate::staging::{self, Staged};
use crate::{Asset, Error, Manifest, MAX_ASSET_SIZE};

/// `latest.json` is a few hundred bytes; 64 KiB is a generous ceiling.
pub const MAX_FEED_BYTES: usize = 64 * 1024;
/// A base64 Ed25519 signature is 88 bytes; 4 KiB is generous.
pub const MAX_SIG_BYTES: usize = 4 * 1024;
/// Connect timeout and whole-request timeout. A hung update check must not sit
/// in front of the panel's startup.
pub const TIMEOUT_SECS: u64 = 15;
/// GitHub hands a release download off to its blob host, so a hop is normal;
/// five is more than any real chain and fewer than an attacker would like.
pub const MAX_REDIRECTS: usize = 5;

/// What a verified feed says about this machine: the manifest, the asset for
/// one target, and which target that was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo {
    pub manifest: Manifest,
    pub asset: Asset,
    pub target: String,
}

/// Knobs that separate production from tests. The defaults are the production
/// settings; every test that needs a local server opts out explicitly.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Tests only: accept an `http://` first hop. It never permits an
    /// `https` to `http` downgrade mid-chain, and [`check`] /
    /// [`download_and_stage`] never set it.
    pub allow_insecure: bool,
    /// Tests only: verify the feed against this key instead of the compiled
    /// release key.
    pub public_key_b64: Option<String>,
    /// Tests only: a client that trusts the local TLS server. Build it with
    /// [`redirect_policy`] so an injected client still carries the production
    /// redirect rules instead of replacing them.
    pub client: Option<Client>,
}

/// Ask the feed whether there is a newer release for `target`.
///
/// `Ok(None)` means "up to date", not "failed": a feed that is unreachable is
/// an error, a feed that names the version we already run is not.
pub async fn check(
    feed_url: &str,
    target: &str,
    current_version: &str,
) -> Result<Option<UpdateInfo>, Error> {
    check_with(feed_url, target, current_version, &Options::default()).await
}

/// [`check`] with explicit test knobs.
pub async fn check_with(
    feed_url: &str,
    target: &str,
    current_version: &str,
    options: &Options,
) -> Result<Option<UpdateInfo>, Error> {
    let feed = parse_url(feed_url, options.allow_insecure)?;
    // The signature lives next to the manifest. Append to the *path*, not the
    // whole URL: a feed with `?token=…` would otherwise request
    // `latest.json?token=…sig`, which is not the signature file.
    let sig_url = signature_url(&feed);
    let client = http(options);
    let bytes = get_bytes(&client, &feed, MAX_FEED_BYTES).await?;
    let signature = get_bytes(&client, &sig_url, MAX_SIG_BYTES).await?;
    let signature = std::str::from_utf8(&signature).map_err(|_| Error::NotUtf8)?;

    let manifest = match &options.public_key_b64 {
        Some(key) => crate::verify_and_parse(&bytes, signature, key)?,
        None => crate::verify(&bytes, signature)?,
    };
    let asset = manifest
        .assets
        .get(target)
        .cloned()
        .ok_or_else(|| Error::NoTarget { target: target.to_string() })?;
    // The URL is inside the signed bytes, but the scheme is still checked here:
    // a release that was signed years ago must not be fetched in the clear.
    parse_url(&asset.url, options.allow_insecure)?;

    if !crate::is_newer(&manifest.version, current_version)? {
        return Ok(None);
    }
    Ok(Some(UpdateInfo { manifest, asset, target: target.to_string() }))
}

/// Download the package behind `info` and stage it under `root`.
///
/// The download is capped by the size the signed manifest promised, so a hostile
/// or broken host cannot fill the disk or the heap. Anything that goes wrong
/// before the digest matches leaves no `pending.json` behind.
pub async fn download_and_stage(root: &Path, info: &UpdateInfo) -> Result<Staged, Error> {
    download_and_stage_with(root, info, &Options::default()).await
}

/// [`download_and_stage`] with explicit test knobs.
pub async fn download_and_stage_with(
    root: &Path,
    info: &UpdateInfo,
    options: &Options,
) -> Result<Staged, Error> {
    let url = parse_url(&info.asset.url, options.allow_insecure)?;
    let bytes = get_package(&http(options), &url, info.asset.size).await?;
    staging::stage_package(
        root,
        &info.manifest.version,
        &bytes,
        &info.asset.sha256,
        info.asset.size,
    )
}

/// The redirect rule, shared by the production client and by the test client.
///
/// GitHub's `releases/download` URLs answer 302, so refusing every redirect
/// would break the shipped release; following every redirect would let a signed
/// GitHub URL walk to any host on the internet. This policy follows only when
/// the hop keeps the scheme and stays either on the same host or inside the
/// GitHub namespace that owns the release.
pub fn redirect_policy(allow_insecure: bool) -> Policy {
    Policy::custom(move |attempt| {
        let previous = attempt.previous();
        // previous[0] is the URL we asked for; each later entry is a hop taken.
        if previous.len() > MAX_REDIRECTS {
            return attempt.stop();
        }
        let Some(from) = previous.last() else {
            return attempt.stop();
        };
        if redirect_allowed(from, attempt.url(), allow_insecure) {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// May one hop go from `from` to `to`?
///
/// A scheme downgrade is always refused, even in insecure test mode: `allow_insecure`
/// exists to let a test start on `http://127.0.0.1`, not to let a chain fall out
/// of TLS. The host has to stay put or stay inside GitHub's own namespaces, which
/// is what the release URL in a signed manifest actually needs.
pub fn redirect_allowed(from: &Url, to: &Url, allow_insecure: bool) -> bool {
    if from.scheme() == "https" && to.scheme() != "https" {
        return false;
    }
    if !allow_insecure && to.scheme() != "https" {
        return false;
    }
    let (Some(from_host), Some(to_host)) = (from.host_str(), to.host_str()) else {
        return false;
    };
    from_host == to_host || (github_host(from_host) && github_host(to_host))
}

/// The namespaces a GitHub release download can legitimately walk through.
fn github_host(host: &str) -> bool {
    host == "github.com"
        || host.ends_with(".github.com")
        || host == "githubusercontent.com"
        || host.ends_with(".githubusercontent.com")
}

fn parse_url(raw: &str, allow_insecure: bool) -> Result<Url, Error> {
    let url = Url::parse(raw).map_err(|_| Error::BadUrl)?;
    if url.scheme() == "https" || (allow_insecure && url.scheme() == "http") {
        Ok(url)
    } else {
        Err(Error::InsecureUrl)
    }
}

pub(crate) fn signature_url(feed: &Url) -> Url {
    let mut url = feed.clone();
    let path = format!("{}.sig", feed.path());
    url.set_path(&path);
    url
}

fn http(options: &Options) -> Client {
    options.client.clone().unwrap_or_else(|| {
        Client::builder()
            .timeout(Duration::from_secs(TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(TIMEOUT_SECS))
            .user_agent(concat!("SmartVPN/", env!("CARGO_PKG_VERSION")))
            .redirect(redirect_policy(options.allow_insecure))
            .build()
            .expect("reqwest client builds")
    })
}

async fn send(client: &Client, url: &Url) -> Result<Response, Error> {
    let response = client
        .get(url.clone())
        .send()
        .await
        // reqwest's Display appends "for url (…)", which would put a token
        // that lives in the feed path into every log line.
        .map_err(net_err)?;
    let status = response.status();
    // A 3xx that got this far is one the redirect policy refused to follow.
    if status.is_redirection() {
        return Err(Error::Redirect);
    }
    if !status.is_success() {
        return Err(Error::HttpStatus { status: status.as_u16() });
    }
    Ok(response)
}

async fn get_bytes(client: &Client, url: &Url, cap: usize) -> Result<Vec<u8>, Error> {
    let mut response = send(client, url).await?;
    if response.content_length().is_some_and(|len| len as usize > cap) {
        return Err(Error::ResponseTooLarge { limit: cap });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(net_err)? {
        if body.len() + chunk.len() > cap {
            return Err(Error::ResponseTooLarge { limit: cap });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Stream the package, refusing anything past the size the manifest promised.
/// The promise is checked twice: on the declared length, so a lie costs no
/// bandwidth, and again on every chunk, so a hidden length costs no disk.
async fn get_package(client: &Client, url: &Url, promised: u64) -> Result<Vec<u8>, Error> {
    let cap = promised.min(MAX_ASSET_SIZE);
    let mut response = send(client, url).await?;
    if let Some(len) = response.content_length() {
        if len > cap {
            return Err(Error::PackageSize { expected: promised, actual: len });
        }
    }
    let mut body = Vec::with_capacity(cap.min(1 << 20) as usize);
    while let Some(chunk) = response.chunk().await.map_err(net_err)? {
        let arrived = body.len() as u64 + chunk.len() as u64;
        if arrived > cap {
            return Err(Error::PackageSize { expected: promised, actual: arrived });
        }
        body.extend_from_slice(&chunk);
    }
    if body.len() as u64 != promised {
        return Err(Error::PackageSize { expected: promised, actual: body.len() as u64 });
    }
    Ok(body)
}

fn net_err(error: reqwest::Error) -> Error {
    Error::Network(error.without_url().to_string())
}
