//! Local stand-in for a trojan node.
//!
//! Tests must not depend on the provider's servers, its subscription URL or its
//! quota, so the relay can be exercised end to end against this server instead.
//! It speaks just enough trojan: accept TLS, parse the CONNECT header, check the
//! password hash, answer `204 No Content` and close — which is exactly what the
//! proxy leg asserts. What it parsed is both logged and exposed
//! ([`spawn_recorded`]), so a test can prove *which* destination a client asked
//! for instead of settling for "some byte came back".

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub const PASSWORD: &str = "fake";
pub const SNI: &str = "localhost";

/// One trojan CONNECT, as this server parsed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The hash the client sent, verbatim (`sv_out::password_hex`'s output for
    /// the right password).
    pub password_hex: String,
    /// The destination the client asked the node to reach.
    pub target: sv_out::Target,
    /// False when the hash is not this server's password: the connection is
    /// closed without an answer, the way a node refuses bad credentials.
    pub accepted: bool,
}

impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let target = match &self.target {
            sv_out::Target::Ip(addr) => addr.to_string(),
            sv_out::Target::Domain(host, port) => format!("{host}:{port}"),
        };
        write!(
            f,
            "target={target} password_hex={} accepted={}",
            self.password_hex, self.accepted
        )
    }
}

/// The last request this server parsed; `None` until one arrives.
pub type Recorded = Arc<Mutex<Option<Request>>>;

fn server_config() -> io::Result<rustls::ServerConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec![SNI.to_string()])
        .map_err(|e| io::Error::other(format!("rcgen: {e}")))?;
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        cert.key_pair.serialize_der(),
    ));
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .map_err(|e| io::Error::other(format!("rustls: {e}")))
}

/// Binds a fake trojan server on 127.0.0.1 and returns its port. The listener
/// lives on its own runtime thread for the rest of the process.
pub fn spawn() -> io::Result<u16> {
    Ok(spawn_recorded()?.0)
}

/// [`spawn`], plus the slot holding the last parsed request, so a test can
/// assert what the node was asked to reach instead of trusting the answer alone.
pub fn spawn_recorded() -> io::Result<(u16, Recorded)> {
    let cfg = Arc::new(server_config()?);
    let expected = sv_out::password_hex(PASSWORD);
    let recorded: Recorded = Arc::new(Mutex::new(None));
    let slot = recorded.clone();
    // Bind synchronously so the caller learns the port without a runtime, and
    // so this can be called from inside an async test.
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    std_listener.set_nonblocking(true)?;
    let port = std_listener.local_addr()?.port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("fake node runtime");
        let acceptor = TlsAcceptor::from(cfg);
        rt.block_on(async move {
            let Ok(listener) = TcpListener::from_std(std_listener) else {
                return;
            };
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let expected = expected.clone();
                let slot = slot.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    // A trojan CONNECT is `hex CRLF CMD ATYP ADDR PORT CRLF`;
                    // payload may follow in the same read, so the parse stops at
                    // the header and never waits for the request body. A header
                    // that cannot be one is answered at once with its own
                    // reason — waiting the whole budget for a client that will
                    // never finish it is a timeout pretending to be a slow
                    // client. Only a client that stays silent reaches the 5 s
                    // bound, instead of pinning a task for the process's
                    // lifetime.
                    let header = tokio::time::timeout(Duration::from_secs(5), async {
                        let mut buf = vec![0u8; 8192];
                        let mut filled = 0;
                        loop {
                            match parse_header(&buf[..filled]) {
                                Ok(Some(parsed)) => return Ok(parsed),
                                Ok(None) => {}
                                Err(why) => return Err(why),
                            }
                            if filled == buf.len() {
                                return Err("header longer than any CONNECT");
                            }
                            match tls.read(&mut buf[filled..]).await {
                                Ok(0) => return Err("closed before the header ended"),
                                Err(_) => return Err("read failed mid-header"),
                                Ok(n) => filled += n,
                            }
                        }
                    })
                    .await;
                    let (password_hex, target) = match header {
                        Ok(Ok(parsed)) => parsed,
                        Ok(Err(why)) => {
                            tracing::info!("fake-node: rejected: {why}");
                            let _ = tls.shutdown().await;
                            return;
                        }
                        // Silence: the budget ran out with a prefix that could
                        // still become a header.
                        Err(_) => {
                            tracing::info!("fake-node: rejected: no complete header in 5 s");
                            let _ = tls.shutdown().await;
                            return;
                        }
                    };
                    let accepted = password_hex.eq_ignore_ascii_case(&expected);
                    let request = Request {
                        password_hex,
                        target,
                        accepted,
                    };
                    // The acceptance and the report read this line; the tests
                    // read the slot.
                    tracing::info!("fake-node: CONNECT {request}");
                    if let Ok(mut last) = slot.lock() {
                        *last = Some(request);
                    }
                    if accepted {
                        let _ = tls
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        })
    });
    Ok((port, recorded))
}

/// Parses `hex CRLF CMD ATYP ADDR PORT CRLF`.
///
/// `Ok(None)` means "not yet": the bytes so far could still become a header, so
/// the caller reads more. `Err` is a header that cannot become one — the reason
/// is what the log names, and the connection is answered now instead of after
/// the read budget, which would report a timeout for something that was never
/// going to arrive.
fn parse_header(buf: &[u8]) -> Result<Option<(String, sv_out::Target)>, &'static str> {
    let Some(hash_end) = buf.windows(2).position(|w| w == &b"\r\n"[..]) else {
        return Ok(None);
    };
    let password_hex = std::str::from_utf8(&buf[..hash_end])
        .map_err(|_| "password hash is not ASCII")?
        .to_string();
    let mut i = hash_end + 2;
    let Some(command) = buf.get(i) else {
        return Ok(None);
    };
    if *command != 0x01 {
        return Err("not a CONNECT");
    }
    i += 1;
    let Some(atyp) = buf.get(i) else {
        return Ok(None);
    };
    let port_at = |i: usize| -> Option<u16> {
        Some(u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]))
    };
    let target = match *atyp {
        0x01 => {
            i += 1;
            let Some(octets) = buf.get(i..i + 4) else {
                return Ok(None);
            };
            let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
            i += 4;
            let Some(port) = port_at(i) else {
                return Ok(None);
            };
            i += 2;
            sv_out::Target::Ip(SocketAddr::from((ip, port)))
        }
        0x03 => {
            i += 1;
            let Some(len) = buf.get(i).copied() else {
                return Ok(None);
            };
            let len = len as usize;
            i += 1;
            let Some(host) = buf.get(i..i + len) else {
                return Ok(None);
            };
            let host = std::str::from_utf8(host)
                .map_err(|_| "domain is not UTF-8")?
                .to_string();
            i += len;
            let Some(port) = port_at(i) else {
                return Ok(None);
            };
            i += 2;
            sv_out::Target::Domain(host, port)
        }
        0x04 => {
            i += 1;
            let Some(octets) = buf.get(i..i + 16) else {
                return Ok(None);
            };
            let mut raw = [0u8; 16];
            raw.copy_from_slice(octets);
            i += 16;
            let Some(port) = port_at(i) else {
                return Ok(None);
            };
            i += 2;
            sv_out::Target::Ip(SocketAddr::from((Ipv6Addr::from(raw), port)))
        }
        _ => return Err("unknown address type"),
    };
    let Some(end) = buf.get(i..i + 2) else {
        return Ok(None);
    };
    if end != b"\r\n" {
        return Err("header does not end with CRLF");
    }
    Ok(Some((password_hex, target)))
}

/// The one node a `--fake-node` run installs: the fake server's address in the
/// shape the live list and the node leg expect. The list holds only this node,
/// so `tunnel 0` names it and no provider entry or subscription is involved.
pub fn node(port: u16) -> sv_model::Node {
    sv_model::Node::new(
        0,
        "fake".to_string(),
        "127.0.0.1".to_string(),
        port,
        PASSWORD.to_string(),
        SNI.to_string(),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header parser separates "not yet" from "cannot be one": only the
    /// former may wait for more bytes, or a client that will never finish its
    /// header holds the task for the whole 5 s budget and reads as a timeout.
    #[test]
    fn a_malformed_connect_is_named_at_once() {
        assert_eq!(
            parse_header(b"abc\r\n\x02\x01\x7f\x00\x00\x01\x00\x50\r\n"),
            Err("not a CONNECT")
        );
        assert_eq!(
            parse_header(b"abc\r\n\x01\x09\x7f\x00\x00\x01\x00\x50\r\n"),
            Err("unknown address type")
        );
        assert_eq!(
            parse_header(b"abc\r\n\x01\x01\x7f\x00\x00\x01\x00\x50XY"),
            Err("header does not end with CRLF")
        );
        assert_eq!(
            parse_header(&[0xff, 0xfe, b'\r', b'\n']),
            Err("password hash is not ASCII")
        );
        // A prefix that can still become a header keeps the read going.
        assert_eq!(parse_header(b""), Ok(None));
        assert_eq!(parse_header(b"abc\r\n"), Ok(None));
        assert_eq!(parse_header(b"abc\r\n\x01\x01\x7f\x00"), Ok(None));
        // And a complete one parses, which the legs above rely on.
        assert!(matches!(
            parse_header(b"abc\r\n\x01\x01\x7f\x00\x00\x01\x00\x50\r\n"),
            Ok(Some((_, sv_out::Target::Ip(_))))
        ));
    }

    #[tokio::test]
    async fn fake_node_answers_a_trojan_connect() {
        let port = spawn().expect("start fake node");
        let ep = sv_out::Endpoint {
            server: "127.0.0.1",
            addr: Some(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
            port,
            sni: SNI,
            password: PASSWORD,
            skip_cert_verify: true,
        };
        let target = sv_out::Target::Domain("203.0.113.9".into(), 80);
        let resp = sv_out::roundtrip(&ep, &target, b"GET /generate_204 HTTP/1.0\r\n\r\n")
            .await
            .expect("roundtrip");
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 204"),
            "got {:?}",
            String::from_utf8_lossy(&resp)
        );
    }
}
