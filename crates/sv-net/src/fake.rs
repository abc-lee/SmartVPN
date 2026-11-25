//! Local stand-in for a trojan node.
//!
//! Tests must not depend on the provider's servers, its subscription URL or its
//! quota, so the relay can be exercised end to end against this server instead.
//! It speaks just enough trojan: accept TLS, read the CONNECT handshake, answer
//! `204 No Content` and close — which is exactly what the proxy leg asserts.

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub const PASSWORD: &str = "fake";
pub const SNI: &str = "localhost";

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
    let cfg = Arc::new(server_config()?);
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
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    // A trojan CONNECT is `hex CRLF CMD ATYP ADDR PORT CRLF`, so
                    // the header ends with a single CRLF and payload follows in
                    // the same write. Any first chunk is enough to answer.
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        })
    });
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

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
