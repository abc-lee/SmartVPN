//! Network tests against hand-rolled HTTP/1.1 servers on 127.0.0.1: the whole
//! check → verify → download → stage loop runs with no outbound traffic, and
//! every way a server can lie (bad signature, oversized body, fake
//! Content-Length, dropped connection, a redirect out of the allowed set) has
//! to end in an error and no marker.
//!
//! The plain server speaks `http://` and is only reachable through
//! `Options::allow_insecure`; the TLS server speaks real `https://` with a
//! self-signed certificate for `127.0.0.1` and `localhost`, so the production
//! scheme and host rules can be exercised without leaving the machine.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::net::*;
use crate::staging::{self, Staged};
use crate::{Asset, Error, Manifest, PRODUCT};

const VERSION: &str = "0.2.0";
const EXE: &[u8] = b"MZ\x90\x00 fake smartvpn image";
const DLL: &[u8] = b"MZ\x90\x00 fake wintun image";

// ------------------------------------------------------------- fake servers

/// Each path maps to the exact bytes written back, so a test can declare a
/// Content-Length it does not honour, stream a body in chunks, or hang up
/// halfway through. Unknown paths get a 404.
type Routes = BTreeMap<String, Vec<u8>>;

async fn serve<S>(sock: &mut S, routes: &Routes)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match sock.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 16 * 1024 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
    let reply = routes.get(&path).map(Vec::as_slice).unwrap_or(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let _ = sock.write_all(reply).await;
    let _ = sock.shutdown().await;
}

struct Server {
    addr: SocketAddr,
    task: JoinHandle<()>,
    /// The self-signed certificate, when this server speaks TLS.
    root_pem: Option<Vec<u8>>,
}

impl Server {
    async fn plain(routes: Routes) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = Arc::new(routes);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let routes = Arc::clone(&routes);
                tokio::spawn(async move { serve(&mut sock, &routes).await });
            }
        });
        Server { addr, task, root_pem: None }
    }

    /// Real TLS on an ephemeral 127.0.0.1 port. The certificate names both
    /// `127.0.0.1` and `localhost`, so a hop between those two hostnames is a
    /// genuine cross-host redirect that still terminates locally.
    async fn tls(routes: Routes) -> Server {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .expect("rcgen");
        let root_pem = certified.cert.pem().into_bytes();
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
        );
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .expect("rustls");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let routes = Arc::new(routes);
        let task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut sock = match acceptor.accept(sock).await {
                        Ok(sock) => sock,
                        Err(_) => return,
                    };
                    serve(&mut sock, &routes).await;
                });
            }
        });
        Server { addr, task, root_pem: Some(root_pem) }
    }

    fn url(&self, scheme: &str, path: &str) -> String {
        format!("{scheme}://{}{path}", self.addr)
    }

    /// A client that trusts this server and carries the production redirect
    /// policy, so an injected client tests the policy rather than replacing it.
    fn client(&self, allow_insecure: bool) -> reqwest::Client {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(TIMEOUT_SECS))
            .redirect(redirect_policy(allow_insecure));
        if let Some(pem) = &self.root_pem {
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(pem).unwrap());
        }
        builder.build().unwrap()
    }

    async fn stop(self) {
        self.task.abort();
    }
}

// ------------------------------------------------------------- http fixtures

fn response(status: &str, body: &[u8]) -> Vec<u8> {
    let mut out =
        format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
            .into_bytes();
    out.extend_from_slice(body);
    out
}

fn redirect(location: &str) -> Vec<u8> {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// A response whose declared length is `declared` but of which only `body` is
/// actually sent: the connection ends before the promise is kept.
fn truncated(declared: usize, body: &[u8]) -> Vec<u8> {
    let mut out =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    out.extend_from_slice(body);
    out
}

/// The same body framed as chunked, so the client cannot learn the length up
/// front and has to stop while it is still streaming.
fn chunked(body: &[u8], frame: usize) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let mut rest = body;
    while !rest.is_empty() {
        let n = rest.len().min(frame);
        out.extend(format!("{:x}\r\n", n).into_bytes());
        out.extend_from_slice(&rest[..n]);
        out.extend(b"\r\n");
        rest = &rest[n..];
    }
    out.extend(b"0\r\n\r\n");
    out
}

/// A signed feed for `asset_url` / `sha256` / `size`, plus the public key that
/// has to be handed to [`Options`] because the compiled release key is not ours.
fn feed(version: &str, asset_url: &str, sha256: &str, size: u64) -> (Vec<u8>, String, String) {
    let (secret, public) = crate::generate_keypair();
    let body = format!(
        r#"{{
  "product": "SmartVPN",
  "version": "{version}",
  "tag": "v{version}",
  "commit": "0123456789ab",
  "published_at": "2026-11-25T00:00:00Z",
  "assets": {{
    "win-x64": {{
      "name": "SmartVPN-v{version}-win-x64.zip",
      "url": "{asset_url}",
      "sha256": "{sha256}",
      "size": {size}
    }}
  }}
}}"#
    );
    let sig = crate::sign_bytes(body.as_bytes(), &secret).unwrap();
    (body.into_bytes(), sig, public)
}

fn feed_routes(body: &[u8], sig: &str) -> Routes {
    Routes::from([
        ("/latest.json".to_string(), response("200 OK", body)),
        ("/latest.json.sig".to_string(), response("200 OK", sig.as_bytes())),
    ])
}

/// Test knobs for the plain `http://` server.
fn insecure(public: &str) -> Options {
    Options { allow_insecure: true, public_key_b64: Some(public.to_string()), client: None }
}

/// Test knobs for the TLS server: production scheme rules, only the trust
/// anchor and the release key are swapped.
fn trusted(server: &Server, public: &str) -> Options {
    Options {
        allow_insecure: false,
        public_key_b64: Some(public.to_string()),
        client: Some(server.client(false)),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The smallest archive `stage_package` accepts: the three required paths,
/// spelled exactly, with a VERSION.json that names this product and version.
fn package_zip(version: &str) -> Vec<u8> {
    let version_json =
        format!(r#"{{"product":"{PRODUCT}","version":"{version}","commit":"0123456789ab"}}"#);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, body) in
        [("smartvpn.exe", EXE), ("wintun.dll", DLL), ("VERSION.json", version_json.as_bytes())]
    {
        zip.start_file(name, options).unwrap();
        std::io::Write::write_all(&mut zip, body).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// Serve `asset_reply` at `/pkg.zip` under a feed that promises `promised_sha`
/// and `promised_size`, then run the download half of the loop. The promises
/// are deliberately independent so a test can make the manifest lie.
async fn download_serving(
    root: &Path,
    promised_sha: &str,
    promised_size: u64,
    asset_reply: Vec<u8>,
) -> Result<Staged, Error> {
    let server = Server::plain(Routes::from([("/pkg.zip".to_string(), asset_reply)])).await;
    let (body, _, public) = feed(VERSION, &server.url("http", "/pkg.zip"), promised_sha, promised_size);
    let manifest: Manifest = serde_json::from_slice(&body).unwrap();
    let info = UpdateInfo {
        asset: manifest.assets["win-x64"].clone(),
        manifest,
        target: "win-x64".to_string(),
    };
    let outcome = download_and_stage_with(root, &info, &insecure(&public)).await;
    server.stop().await;
    outcome
}

fn pending(root: &Path) -> Option<staging::Pending> {
    staging::read_pending(root).unwrap()
}

// ----------------------------------------------------------------- check: ok

#[tokio::test]
async fn a_signed_feed_reports_the_newer_release() {
    let asset = "https://github.com/example/smartvpn/releases/download/v0.2.0/pkg.zip";
    let (body, sig, public) = feed(VERSION, asset, &"ab".repeat(32), 1234);
    let server = Server::plain(feed_routes(&body, &sig)).await;

    let info = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap()
        .expect("0.2.0 is newer than 0.1.0");

    assert_eq!(info.target, "win-x64");
    assert_eq!(info.manifest.version, VERSION);
    assert_eq!(info.asset.url, asset);
    assert_eq!(info.asset.name, "SmartVPN-v0.2.0-win-x64.zip");
    server.stop().await;
}

#[tokio::test]
async fn the_same_version_is_not_an_update() {
    let (body, sig, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let server = Server::plain(feed_routes(&body, &sig)).await;

    let info = check_with(&server.url("http", "/latest.json"), "win-x64", VERSION, &insecure(&public))
        .await
        .unwrap();
    assert!(info.is_none());
    server.stop().await;
}

#[tokio::test]
async fn an_older_version_is_not_an_update() {
    let (body, sig, public) = feed("0.1.0", "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let server = Server::plain(feed_routes(&body, &sig)).await;

    let info = check_with(&server.url("http", "/latest.json"), "win-x64", "0.2.0", &insecure(&public))
        .await
        .unwrap();
    assert!(info.is_none());
    server.stop().await;
}

#[tokio::test]
async fn a_feed_without_an_asset_for_this_target_is_an_error() {
    let (body, sig, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let server = Server::plain(feed_routes(&body, &sig)).await;

    let err = check_with(&server.url("http", "/latest.json"), "linux-arm64", "0.1.0", &insecure(&public))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NoTarget { .. }), "{err}");
    server.stop().await;
}

// ------------------------------------------------------------ check: refusals

#[tokio::test]
async fn a_feed_signed_by_someone_else_is_rejected() {
    let (body, foreign_sig, _) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let (secret, our_key) = crate::generate_keypair();
    let our_sig = crate::sign_bytes(&body, &secret).unwrap();

    // A valid signature under the wrong key: the bytes never get parsed.
    let routes = Routes::from([
        ("/latest.json".to_string(), response("200 OK", &body)),
        ("/latest.json.sig".to_string(), response("200 OK", foreign_sig.as_bytes())),
    ]);
    let server = Server::plain(routes).await;
    let err = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&our_key))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Signature), "{err}");
    server.stop().await;

    // The same bytes under our key do parse, so the refusal was the key.
    let routes = Routes::from([
        ("/latest.json".to_string(), response("200 OK", &body)),
        ("/latest.json.sig".to_string(), response("200 OK", our_sig.as_bytes())),
    ]);
    let server = Server::plain(routes).await;
    let info = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&our_key))
        .await
        .unwrap();
    assert!(info.is_some());
    server.stop().await;
}

#[tokio::test]
async fn a_missing_feed_is_an_http_error() {
    let server = Server::plain(Routes::new()).await;
    let (_, _, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);

    let err = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::HttpStatus { status: 404 }), "{err}");
    server.stop().await;
}

#[tokio::test]
async fn an_oversized_feed_is_rejected() {
    let huge = vec![b'x'; MAX_FEED_BYTES + 1];
    let server =
        Server::plain(Routes::from([("/latest.json".to_string(), response("200 OK", &huge))])).await;
    let (_, _, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);

    let err = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::ResponseTooLarge { limit } if limit == MAX_FEED_BYTES),
        "{err}"
    );
    server.stop().await;
}

#[tokio::test]
async fn an_oversized_feed_that_hides_its_length_is_rejected() {
    let huge = chunked(&vec![b'x'; MAX_FEED_BYTES + 4096], 8192);
    let server = Server::plain(Routes::from([("/latest.json".to_string(), huge)])).await;
    let (_, _, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);

    let err = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::ResponseTooLarge { limit } if limit == MAX_FEED_BYTES),
        "{err}"
    );
    server.stop().await;
}

#[tokio::test]
async fn an_oversized_signature_is_rejected() {
    let (body, _, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let huge = vec![b'A'; MAX_SIG_BYTES + 1];
    let routes = Routes::from([
        ("/latest.json".to_string(), response("200 OK", &body)),
        ("/latest.json.sig".to_string(), response("200 OK", &huge)),
    ]);
    let server = Server::plain(routes).await;

    let err = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::ResponseTooLarge { limit } if limit == MAX_SIG_BYTES),
        "{err}"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_plain_http_feed_is_refused_without_touching_the_network() {
    let err = check("http://127.0.0.1:1/latest.json", "win-x64", "0.1.0").await.unwrap_err();
    assert!(matches!(err, Error::InsecureUrl), "{err}");
}

#[tokio::test]
async fn a_plain_http_asset_is_refused_without_touching_the_network() {
    let info = UpdateInfo {
        manifest: Manifest {
            product: PRODUCT.to_string(),
            version: VERSION.to_string(),
            tag: format!("v{VERSION}"),
            commit: "0123456789ab".to_string(),
            published_at: "2026-11-25T00:00:00Z".to_string(),
            assets: BTreeMap::new(),
        },
        asset: Asset {
            name: "pkg.zip".to_string(),
            url: "http://127.0.0.1:1/pkg.zip".to_string(),
            sha256: "ab".repeat(32),
            size: 10,
        },
        target: "win-x64".to_string(),
    };
    let root = TempDir::new().unwrap();
    let err = download_and_stage(root.path(), &info).await.unwrap_err();
    assert!(matches!(err, Error::InsecureUrl), "{err}");
    assert!(pending(root.path()).is_none());
}

#[tokio::test]
async fn an_error_never_names_the_url_it_came_from() {
    // A feed path that doubles as a bearer token must not reach a log line.
    let (body, sig, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let server = Server::plain(feed_routes(&body, &sig)).await;
    let url = server.url("http", "/private-token/latest.json");

    let err = check_with(&url, "win-x64", "0.1.0", &insecure(&public)).await.unwrap_err();
    let shown = err.to_string();
    assert!(matches!(err, Error::HttpStatus { status: 404 }), "{shown}");
    assert!(!shown.contains("private-token"), "{shown}");
    assert!(!shown.contains(&server.addr.ip().to_string()), "{shown}");
    server.stop().await;

    // Nothing is listening on this port: the failure is a connect error, and
    // reqwest's own text carries the address unless it is stripped.
    let dead = Server::plain(Routes::new()).await;
    let addr = dead.addr;
    dead.stop().await;
    let err = check_with(
        &format!("http://{addr}/latest.json"),
        "win-x64",
        "0.1.0",
        &insecure(&"A".repeat(43)),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::Network(_)), "{err}");
    assert!(!err.to_string().contains(&addr.to_string()), "{err}");
}

// -------------------------------------------------------------- redirects

#[tokio::test]
async fn an_https_feed_that_redirects_on_the_same_host_is_followed() {
    let asset = "https://github.com/example/smartvpn/releases/download/v0.2.0/pkg.zip";
    let (body, sig, public) = feed(VERSION, asset, &"ab".repeat(32), 1234);
    // Both the manifest and its signature hop once, to a path on the same host.
    let routes = Routes::from([
        ("/latest.json".to_string(), redirect("/feed.json")),
        ("/latest.json.sig".to_string(), redirect("/feed.json.sig")),
        ("/feed.json".to_string(), response("200 OK", &body)),
        ("/feed.json.sig".to_string(), response("200 OK", sig.as_bytes())),
    ]);
    let server = Server::tls(routes).await;

    let info = check_with(&server.url("https", "/latest.json"), "win-x64", "0.1.0", &trusted(&server, &public))
        .await
        .unwrap()
        .expect("the redirect is allowed, so the feed is found");
    assert_eq!(info.manifest.version, VERSION);
    server.stop().await;
}

#[tokio::test]
async fn an_https_feed_that_downgrades_to_http_is_refused() {
    let routes =
        Routes::from([("/latest.json".to_string(), redirect("http://127.0.0.1/latest.json"))]);
    let server = Server::tls(routes).await;
    let (_, _, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);

    let err = check_with(&server.url("https", "/latest.json"), "win-x64", "0.1.0", &trusted(&server, &public))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Redirect), "{err}");
    server.stop().await;
}

#[tokio::test]
async fn an_https_redirect_to_a_foreign_host_is_refused() {
    // 127.0.0.1 and localhost are different hosts and neither is GitHub, so a
    // signed GitHub-shaped feed may not walk between them.
    let routes =
        Routes::from([("/latest.json".to_string(), redirect("https://localhost/latest.json"))]);
    let server = Server::tls(routes).await;
    let (_, _, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);

    let err = check_with(&server.url("https", "/latest.json"), "win-x64", "0.1.0", &trusted(&server, &public))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Redirect), "{err}");
    server.stop().await;
}

#[tokio::test]
async fn a_redirect_chain_of_max_hops_is_followed() {
    let (body, sig, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let mut routes = Routes::from([
        ("/final.json".to_string(), response("200 OK", &body)),
        // The signature is fetched from the URL we asked for, not the one the
        // chain ended on, so it needs its own route.
        ("/hop1.sig".to_string(), response("200 OK", sig.as_bytes())),
    ]);
    for hop in 1..MAX_REDIRECTS {
        routes.insert(format!("/hop{hop}"), redirect(&format!("/hop{}", hop + 1)));
    }
    routes.insert(format!("/hop{MAX_REDIRECTS}"), redirect("/final.json"));
    let server = Server::plain(routes).await;

    let info = check_with(&server.url("http", "/hop1"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap()
        .expect("exactly MAX_REDIRECTS hops is inside the policy");
    assert_eq!(info.manifest.version, VERSION);
    server.stop().await;
}

#[tokio::test]
async fn a_redirect_chain_past_the_limit_is_refused() {
    let (body, sig, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);
    let mut routes = Routes::from([
        ("/final.json".to_string(), response("200 OK", &body)),
        ("/hop1.sig".to_string(), response("200 OK", sig.as_bytes())),
    ]);
    for hop in 1..=MAX_REDIRECTS + 1 {
        routes.insert(format!("/hop{hop}"), redirect(&format!("/hop{}", hop + 1)));
    }
    let server = Server::plain(routes).await;

    let err = check_with(&server.url("http", "/hop1"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Redirect), "{err}");
    server.stop().await;
}

#[tokio::test]
async fn a_redirect_the_policy_refuses_is_reported() {
    let routes =
        Routes::from([("/latest.json".to_string(), redirect("https://example.invalid/latest.json"))]);
    let server = Server::plain(routes).await;
    let (_, _, public) = feed(VERSION, "https://example.invalid/p.zip", &"ab".repeat(32), 10);

    let err = check_with(&server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&public))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Redirect), "{err}");
    server.stop().await;
}

#[test]
fn the_redirect_rule_keeps_the_scheme_and_the_github_namespace() {
    let url = |s: &str| reqwest::Url::parse(s).unwrap();
    let strict = |from: &str, to: &str| redirect_allowed(&url(from), &url(to), false);
    let loose = |from: &str, to: &str| redirect_allowed(&url(from), &url(to), true);

    // The shipped release URL: github.com hands off to the blob host.
    assert!(strict(
        "https://github.com/o/r/releases/download/v1/p.zip",
        "https://objects.githubusercontent.com/x/p.zip"
    ));
    assert!(strict(
        "https://github.com/o/r/releases/download/v1/p.zip",
        "https://lfs01.objects.githubusercontent.com/p.zip"
    ));
    assert!(strict(
        "https://objects.githubusercontent.com/p.zip",
        "https://github.com/o/r/p.zip"
    ));
    // Staying on the host the manifest named is always fine.
    assert!(strict("https://127.0.0.1:8443/a", "https://127.0.0.1:8443/b"));
    // Anything that leaves GitHub's own namespaces is not.
    assert!(!strict("https://github.com/o/r/p.zip", "https://evil.com/p.zip"));
    assert!(!strict("https://github.com.evil.invalid/o/r", "https://objects.githubusercontent.com/p.zip"));
    assert!(!strict("https://127.0.0.1:8443/a", "https://localhost:8443/b"));
    // A scheme downgrade is refused even when the test knobs allow http.
    assert!(!strict("https://github.com/o/r/p.zip", "http://objects.githubusercontent.com/p.zip"));
    assert!(!loose("https://127.0.0.1:8080/a", "http://127.0.0.1:8080/b"));
    // Only the first hop of a local test chain may be plain http.
    assert!(loose("http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b"));
    assert!(!strict("http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b"));
}

// ----------------------------------------------------------------- download

#[tokio::test]
async fn a_downloaded_package_stages_and_writes_the_marker() {
    let zip = package_zip(VERSION);
    let root = TempDir::new().unwrap();
    let staged = download_serving(
        root.path(),
        &sha256_hex(&zip),
        zip.len() as u64,
        response("200 OK", &zip),
    )
    .await
    .unwrap();

    assert_eq!(staged.version, VERSION);
    assert_eq!(staged.exe_sha256, sha256_hex(EXE));
    let marker = pending(root.path()).expect("the marker is written");
    assert_eq!(marker.version, VERSION);
    assert_eq!(marker.staged_dir, format!("updates/{VERSION}/package"));
    let on_disk = std::fs::read_to_string(root.path().join(staging::PENDING_FILE)).unwrap();
    assert_eq!(serde_json::from_str::<staging::Pending>(&on_disk).unwrap(), marker);
}

#[tokio::test]
async fn a_hash_mismatch_never_leaves_a_marker() {
    let zip = package_zip(VERSION);
    let root = TempDir::new().unwrap();
    let err =
        download_serving(root.path(), &"cd".repeat(32), zip.len() as u64, response("200 OK", &zip))
            .await
            .unwrap_err();

    assert!(matches!(err, Error::PackageHash), "{err}");
    assert!(pending(root.path()).is_none());
    assert!(!root.path().join(staging::UPDATES_DIR).exists());
}

#[tokio::test]
async fn a_body_bigger_than_the_promise_is_refused_before_it_lands() {
    let zip = package_zip(VERSION);
    let root = TempDir::new().unwrap();
    // The manifest promises 8 bytes; the server sends the real archive.
    let err = download_serving(root.path(), &sha256_hex(&zip), 8, response("200 OK", &zip))
        .await
        .unwrap_err();

    assert!(
        matches!(err, Error::PackageSize { expected: 8, actual } if actual == zip.len() as u64),
        "{err}"
    );
    assert!(pending(root.path()).is_none());
}

#[tokio::test]
async fn a_chunked_body_bigger_than_the_promise_is_refused_mid_stream() {
    let zip = package_zip(VERSION);
    let root = TempDir::new().unwrap();
    let promised = (zip.len() / 2) as u64;
    let err =
        download_serving(root.path(), &sha256_hex(&zip), promised, chunked(&zip, 16)).await.unwrap_err();

    assert!(
        matches!(err, Error::PackageSize { expected, .. } if expected == promised),
        "{err}"
    );
    assert!(pending(root.path()).is_none());
}

#[tokio::test]
async fn a_short_body_is_refused() {
    let zip = package_zip(VERSION);
    let root = TempDir::new().unwrap();
    // A complete response that simply stops early.
    let err = download_serving(
        root.path(),
        &sha256_hex(&zip),
        zip.len() as u64,
        response("200 OK", &zip[..zip.len() / 2]),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, Error::PackageSize { expected, actual }
            if expected == zip.len() as u64 && actual == (zip.len() / 2) as u64),
        "{err}"
    );
    assert!(pending(root.path()).is_none());
}

#[tokio::test]
async fn a_dropped_connection_never_leaves_a_marker() {
    let zip = package_zip(VERSION);
    let root = TempDir::new().unwrap();
    let err = download_serving(
        root.path(),
        &sha256_hex(&zip),
        zip.len() as u64,
        truncated(zip.len(), &zip[..zip.len() / 2]),
    )
    .await
    .unwrap_err();

    assert!(matches!(err, Error::Network(_)), "{err}");
    assert!(pending(root.path()).is_none());
    assert!(!root.path().join(staging::UPDATES_DIR).exists());
}

#[tokio::test]
async fn the_whole_loop_runs_from_feed_to_marker() {
    let zip = package_zip(VERSION);
    let root = TempDir::new().unwrap();
    // The package server binds first so the signed feed can name its port.
    let package_server =
        Server::plain(Routes::from([("/pkg.zip".to_string(), response("200 OK", &zip))])).await;
    let (body, sig, public) = feed(
        VERSION,
        &package_server.url("http", "/pkg.zip"),
        &sha256_hex(&zip),
        zip.len() as u64,
    );
    let feed_server = Server::plain(feed_routes(&body, &sig)).await;

    let info =
        check_with(&feed_server.url("http", "/latest.json"), "win-x64", "0.1.0", &insecure(&public))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(info.asset.url, package_server.url("http", "/pkg.zip"));
    let staged = download_and_stage_with(root.path(), &info, &insecure(&public)).await.unwrap();
    feed_server.stop().await;
    package_server.stop().await;

    assert_eq!(staged.version, VERSION);
    assert!(pending(root.path()).is_some());
}

#[test]
fn the_signature_url_appends_to_the_path_and_keeps_the_query() {
    let feed = Url::parse("https://example.invalid/latest.json?token=abc").unwrap();

    let sig = signature_url(&feed);

    assert_eq!(sig.as_str(), "https://example.invalid/latest.json.sig?token=abc");
}
