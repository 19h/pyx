//! HTTP/3 end to end, with a real QUIC client.
mod common;
use bytes::{Buf, Bytes};
use common::*;
use rustls::pki_types::CertificateDer;
use std::sync::Arc;

struct Site {
    port: u16,
    certs: [Vec<u8>; 2],
    backend: Backend,
    _dir: tempfile::TempDir,
    _pyx: Pyx,
}

fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let (ca, ka, da) = cert(dir.path(), "a", &["a.test"]);
    let (cb, kb, db) = cert(dir.path(), "b", &["b.test"]);
    let (port, backend) = (free_port(), Backend::ok("from backend"));
    let pyx = Pyx::start(
        &format!(
            r#"
http3-enabled: ON
limit-request-body: 1000
hosts:
  "a.test:{port}":
    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: "{}", key-file: "{}"}}}}
    paths:
      "/": {{status: ON}}
      "/private": {{status: ON, basic-auth: {{users: {{alice: secret}}}}}}
      "/up":
        proxy.reverse.url: "http://127.0.0.1:{}"
        proxy.header.set: "X-Trusted: yes"
        header.set: "X-Response: only"
  "b.test:{port}":
    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: "{}", key-file: "{}"}}}}
    paths: {{"/": {{redirect: "https://b.example/"}}}}
"#,
            ca.display(), ka.display(), backend.port, cb.display(), kb.display()
        ),
        &[port],
    );
    Site { port, certs: [da, db], backend, _dir: dir, _pyx: pyx }
}

impl Site {
    /// Send one request, trusting only the certificate of `name`.
    async fn send(&self, name: &str, method: &str, path: &str, body: &[u8]) -> Reply {
        let der = &self.certs[usize::from(name == "b.test")];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));

        let conn = endpoint.connect(addr(self.port), name).unwrap().await.expect("QUIC handshake");
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

        let request = http::Request::builder()
            .method(method)
            .uri(format!("https://{name}:{}{path}", self.port))
            .body(())
            .unwrap();
        let mut stream = send.send_request(request).await.unwrap();
        if !body.is_empty() {
            let _ = stream.send_data(Bytes::copy_from_slice(body)).await;
        }
        let _ = stream.finish().await;
        let response = stream.recv_response().await.unwrap();
        let mut out = Vec::new();
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            out.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        Reply {
            status: response.status().as_u16(),
            headers: response
                .headers()
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_str().unwrap().to_string()))
                .collect(),
            body: out,
        }
    }
}

#[tokio::test]
async fn h4_routes_on_authority() {
    assert_eq!(site().send("a.test", "GET", "/", b"").await.status, 200);
}

#[tokio::test]
async fn h7_each_name_gets_its_own_certificate() {
    let s = site();
    assert_eq!(s.send("a.test", "GET", "/", b"").await.status, 200);
    let b = s.send("b.test", "GET", "/", b"").await;
    assert_eq!((b.status, b.header("location")), (301, Some("https://b.example/")));
}

#[tokio::test]
async fn h5_body_limit_is_enforced_not_emptied() {
    let s = site();
    let ok = s.send("a.test", "POST", "/up", &[b'x'; 1000]).await;
    assert_eq!((ok.status, ok.text().as_str()), (200, "from backend"));
    assert!(s.backend.requests()[0].ends_with(&"x".repeat(1000)));
    assert_eq!(s.send("a.test", "POST", "/up", &[b'x'; 1001]).await.status, 413);
    assert_eq!(s.backend.requests().len(), 1, "oversized request reached the backend");
}

#[tokio::test]
async fn h6_request_and_response_rules_are_not_mixed_up() {
    let s = site();
    let reply = s.send("a.test", "GET", "/up", b"").await;
    assert_eq!(reply.header("x-response"), Some("only"));
    let seen = s.backend.requests()[0].to_lowercase();
    assert!(seen.contains("x-trusted: yes"), "{seen}");
    assert!(!seen.contains("x-response") && !seen.contains("x-frame-options"), "{seen}");
    assert!(seen.contains("x-forwarded-proto: https"), "{seen}");
}

#[tokio::test]
async fn auth_holds_for_every_spelling() {
    let s = site();
    for path in ["/private", "//private", "/%70rivate/x", "/x/../private"] {
        assert_eq!(s.send("a.test", "GET", path, b"").await.status, 401, "{path}");
    }
    assert_eq!(s.send("a.test", "GET", "/x/..%2fprivate", b"").await.status, 400);
}
