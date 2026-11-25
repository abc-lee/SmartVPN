use crate::parse::{parse_subscription, ParseError};
use crate::source::{FetchError, Source};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use sv_model::Subscription;

pub struct HttpFetcher {
    client: reqwest::Client,
}

impl Default for HttpFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpFetcher {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent("SmartVPN/0.1")
            // The engine runs elevated; a 302 into 127.0.0.1 or a LAN address
            // would be a blind SSRF from SYSTEM. Providers that move must be
            // re-saved by the user, which also updates the stored address.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client builds");
        Self { client }
    }

    pub async fn fetch(&self, url: &str) -> Result<String, FetchError> {
        let resp = self
            .client
            .get(url)
            .send()
            .await
            // reqwest's Display appends "for url (…)", which would put the
            // subscription token into logs and /api/state.
            .map_err(|e| FetchError::Network(e.without_url().to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            if status.is_redirection() {
                return Err(FetchError::Network(
                    "订阅地址跳转了（已禁用跟随重定向），请保存最终地址".into(),
                ));
            }
            return Err(FetchError::Http(status.as_u16()));
        }
        // A malicious or broken provider must not be able to stream gigabytes
        // into the engine's memory.
        const MAX_BODY: usize = 8 * 1024 * 1024;
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_BODY {
                return Err(FetchError::Network(format!(
                    "订阅响应过大：{len} 字节（上限 {MAX_BODY}）"
                )));
            }
        }
        let mut body = Vec::new();
        let mut stream = resp;
        while let Some(chunk) = stream
            .chunk()
            .await
            .map_err(|e| FetchError::Network(e.without_url().to_string()))?
        {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(FetchError::Network(format!(
                    "订阅响应超过 {MAX_BODY} 字节"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        String::from_utf8(body)
            .map_err(|e| FetchError::Network(format!("订阅不是 UTF-8：{e}")))
    }
}

#[derive(Debug)]
pub enum RefreshOutcome {
    Applied(Subscription),
    Failed(FetchError),
    /// The ten-minute gate refused this attempt; nothing hit the network.
    Skipped { next_in: u64 },
}

/// Fetch once and feed the result into the scheduler. No sleeping happens here;
/// callers schedule the next attempt with `Source::next_at()`.
pub async fn refresh(
    src: &mut Source,
    fetcher: &HttpFetcher,
    url: &str,
    now: Instant,
) -> RefreshOutcome {
    // Single choke point: no caller can fetch inside the window, because the
    // gate lives here rather than in each entry point.
    if !src.is_due(now) {
        return RefreshOutcome::Skipped {
            next_in: src.next_at().saturating_duration_since(now).as_secs(),
        };
    }
    if let Some(dir) = src.cache_dir() {
        let _ = crate::cache::mark_attempt(dir);
    }
    match fetcher.fetch(url).await {
        Ok(body) => match parse_subscription(&body, &stamp()) {
            Ok(sub) => {
                // Cache only what parsed: a throttled reply must never replace
                // the last good copy (that is how Clash Verge's cache died).
                if let Some(dir) = src.cache_dir() {
                    let _ = crate::cache::store_in(dir, &body);
                }
                src.on_success(sub.clone(), now);
                RefreshOutcome::Applied(sub)
            }
            Err(e) => {
                let mapped = match e {
                    ParseError::NoNodes => FetchError::NoNodes,
                    ParseError::NotYaml(m) => FetchError::NotYaml(m),
                };
                src.on_failure(mapped.clone(), now);
                RefreshOutcome::Failed(mapped)
            }
        },
        Err(e) => {
            src.on_failure(e.clone(), now);
            RefreshOutcome::Failed(e)
        }
    }
}

fn stamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::RefreshPolicy;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const FIXTURE: &str = include_str!("../tests/fixtures/clash_sanitized.yaml");

    async fn serve_once(status: u16, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Read until the request head is complete; closing early can RST the
            // client on Windows and turn a 503 into a transport error.
            let mut buf = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                match sock.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let resp = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        format!("http://{addr}/sub")
    }

    #[tokio::test]
    async fn applies_valid_subscription() {
        let url = serve_once(200, FIXTURE).await;
        let now = Instant::now();
        let mut src = Source::new(RefreshPolicy::default(), now);
        let outcome = refresh(&mut src, &HttpFetcher::new(), &url, now).await;
        assert!(matches!(outcome, RefreshOutcome::Applied(_)));
        assert_eq!(src.last_good().unwrap().nodes.len(), 3);
        assert_eq!(src.next_at(), now + Duration::from_secs(60 * 60));
    }

    #[tokio::test]
    async fn empty_body_keeps_last_good() {
        let good = serve_once(200, FIXTURE).await;
        let now = Instant::now();
        let mut src = Source::new(RefreshPolicy::default(), now);
        refresh(&mut src, &HttpFetcher::new(), &good, now).await;

        let bad = serve_once(200, "No nodes were found!").await;
        let t2 = now + Duration::from_secs(60 * 60);
        let outcome = refresh(&mut src, &HttpFetcher::new(), &bad, t2).await;
        assert!(
            matches!(
                outcome,
                RefreshOutcome::Failed(FetchError::NoNodes | FetchError::NotYaml(_))
            ),
            "an HTTP 200 shell must be treated as an invalid body"
        );
        assert_eq!(src.last_good().unwrap().nodes.len(), 3);
        assert_eq!(src.next_at(), t2 + Duration::from_secs(600));
    }

    #[tokio::test]
    async fn gate_blocks_the_second_fetch_path_entirely() {
        let url = serve_once(200, FIXTURE).await;
        let now = Instant::now();
        let mut src = Source::new(RefreshPolicy::default(), now);
        let first = refresh(&mut src, &HttpFetcher::new(), &url, now).await;
        assert!(matches!(first, RefreshOutcome::Applied(_)));
        // Same minute, same process: refresh must refuse before any socket.
        let second = refresh(&mut src, &HttpFetcher::new(), &url, now + Duration::from_secs(59)).await;
        match second {
            RefreshOutcome::Skipped { next_in } => assert_eq!(next_in, 60 * 60 - 59),
            other => panic!("expected Skipped, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn http_error_is_clamped_to_floor() {
        let url = serve_once(503, "nope").await;
        let now = Instant::now();
        let mut src = Source::new(RefreshPolicy::default(), now);
        let outcome = refresh(&mut src, &HttpFetcher::new(), &url, now).await;
        assert!(matches!(outcome, RefreshOutcome::Failed(FetchError::Http(503))));
        // Failures keep the short retry cadence; only a successful body earns
        // the 24-hour gate.
        assert_eq!(src.next_at(), now + Duration::from_secs(600));
    }
}
