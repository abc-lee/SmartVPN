use sha2::{Digest, Sha224};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

/// `hex(SHA224(password))`: the first field of a trojan request header, and the
/// only place the password is visible on the wire. Split out so a server-side
/// check (the fake node) compares the same bytes a client sends.
pub fn password_hex(password: &str) -> String {
    let mut h = Sha224::new();
    h.update(password.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// trojan request header: hex(SHA224(password)) CRLF cmd atyp addr port CRLF
pub fn request_header(password: &str, target: &Target) -> Vec<u8> {
    let hex = password_hex(password);

    let mut out = Vec::with_capacity(hex.len() + 32);
    out.extend_from_slice(hex.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(0x01); // CONNECT
    match target {
        Target::Ip(addr) => match addr {
            SocketAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        },
        Target::Domain(host, port) => {
            out.push(0x03);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

pub struct Endpoint<'a> {
    pub server: &'a str,
    /// The address to dial, already resolved by the caller. During a TUN
    /// takeover the caller has also put a /32 host route behind the physical NIC
    /// for exactly this address; dialing a *re-resolved* name instead can pick a
    /// different A record that has no such route, and the SYN then lands in our
    /// own TUN. `None` means "resolve `server` here", which is only safe when no
    /// capture is installed.
    pub addr: Option<SocketAddr>,
    pub port: u16,
    pub sni: &'a str,
    pub password: &'a str,
    pub skip_cert_verify: bool,
}

pub async fn roundtrip(
    ep: &Endpoint<'_>,
    target: &Target,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    // The caller's address wins when it has one: resolving the name again here is
    // exactly how a node SYN ends up inside our own TUN under a takeover — the
    // second lookup can return a different A record, and only the first one got a
    // /32 host route on the physical NIC. TLS still verifies `sni`, so pinning
    // the address changes nothing about the handshake's identity.
    let tcp = match ep.addr {
        Some(addr) => TcpStream::connect(addr).await?,
        None => TcpStream::connect((ep.server, ep.port)).await?,
    };
    tcp.set_nodelay(true)?;

    let cfg = if ep.skip_cert_verify {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls_pki_types::ServerName::try_from(ep.sni.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut tls = connector.connect(name, tcp).await?;

    tls.write_all(&request_header(ep.password, target)).await?;
    tls.write_all(payload).await?;
    tls.flush().await?;

    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await?;
    Ok(buf)
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn hex_sha224(p: &str) -> String {
        let mut h = Sha224::new();
        h.update(p.as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn header_matches_verified_format() {
        let target = Target::Ip("1.1.1.1:80".parse::<SocketAddr>().unwrap());
        let got = request_header("FAKE-node-password-1", &target);
        let mut want = hex_sha224("FAKE-node-password-1").into_bytes();
        want.extend_from_slice(b"\r\n\x01\x01");
        want.extend_from_slice(&[1, 1, 1, 1]);
        want.extend_from_slice(&80u16.to_be_bytes());
        want.extend_from_slice(b"\r\n");
        assert_eq!(got, want);
    }

    #[test]
    fn domain_target_uses_atyp_3() {
        let got = request_header("pw", &Target::Domain("example.com".into(), 443));
        let tail = &got[got.len() - 18..];
        assert_eq!(tail[0], 0x01, "cmd CONNECT");
        assert_eq!(tail[1], 0x03, "ATYP domain");
        assert_eq!(tail[2], 11u8, "len(example.com)");
        assert_eq!(&tail[3..14], b"example.com");
        assert_eq!(&tail[14..16], &443u16.to_be_bytes());
        assert_eq!(&tail[16..18], b"\r\n");
    }

    #[tokio::test]
    async fn roundtrip_through_fake_trojan_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(
                    rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
                ),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();

            let mut head = Vec::new();
            loop {
                let mut b = [0u8; 1];
                tls.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
                if head.ends_with(b"\r\n") {
                    break;
                }
            }
            let mut at = [0u8; 2];
            tls.read_exact(&mut at).await.unwrap();
            let mut addr = Vec::new();
            match at[1] {
                0x03 => {
                    let mut l = [0u8; 1];
                    tls.read_exact(&mut l).await.unwrap();
                    let mut d = vec![0u8; l[0] as usize];
                    tls.read_exact(&mut d).await.unwrap();
                    addr.extend_from_slice(&d);
                }
                0x01 => {
                    let mut d = [0u8; 4];
                    tls.read_exact(&mut d).await.unwrap();
                    addr.extend_from_slice(&d);
                }
                0x04 => {
                    let mut d = [0u8; 16];
                    tls.read_exact(&mut d).await.unwrap();
                    addr.extend_from_slice(&d);
                }
                other => panic!("bad atyp {other}"),
            }
            let mut p = [0u8; 2];
            tls.read_exact(&mut p).await.unwrap();
            addr.extend_from_slice(&p);
            let mut crlf = [0u8; 2];
            tls.read_exact(&mut crlf).await.unwrap();
            assert_eq!(&crlf, b"\r\n");
            let mut payload = Vec::new();
            let _ = tls.read(&mut payload).await;

            tx.send((
                String::from_utf8_lossy(&head).trim_end().to_string(),
                at,
            ))
            .unwrap();
            tls.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
        });

        let ep = Endpoint {
            // Unresolvable on purpose: the pinned address is the one that must be
            // dialled. If the dialer ever resolves the name again, this test fails
            // instead of quietly dialling something nobody exempted.
            server: "no-such-node.invalid",
            addr: Some(SocketAddr::from(([127, 0, 0, 1], port))),
            port,
            sni: "localhost",
            password: "secret",
            skip_cert_verify: true,
        };
        let out = roundtrip(
            &ep,
            &Target::Domain("cp.cloudflare.com".into(), 80),
            b"GET /generate_204 HTTP/1.0\r\n\r\n",
        )
        .await
        .unwrap();
        let (pw_hex, atype) = rx.await.unwrap();

        assert_eq!(pw_hex, hex_sha224("secret"));
        assert_eq!(atype, [0x01, 0x03]);
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 204"));
    }
}

/// Opens a trojan tunnel: TLS to the node, header for `target`, nothing else.
/// The caller pumps bytes in both directions.
pub async fn open_tunnel(
    ep: &Endpoint<'_>,
    target: &Target,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    // Same rule as `roundtrip`: dial the address the caller already resolved and
    // exempted, never a fresh lookup of the name.
    let tcp = match ep.addr {
        Some(addr) => TcpStream::connect(addr).await?,
        None => TcpStream::connect((ep.server, ep.port)).await?,
    };
    tcp.set_nodelay(true)?;

    let cfg = if ep.skip_cert_verify {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls_pki_types::ServerName::try_from(ep.sni.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut tls = connector.connect(name, tcp).await?;
    tls.write_all(&request_header(ep.password, target)).await?;
    tls.flush().await?;
    Ok(tls)
}
