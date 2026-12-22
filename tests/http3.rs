//! HTTP/3 end to end, with a real QUIC client.
mod common;
use common::*;
use rustls::pki_types::CertificateDer;
use std::sync::Arc;
use std::time::Duration;

struct Site {
    port: u16,
    certs: [Vec<u8>; 2],
    backend: Backend,
    _dir: tempfile::TempDir,
    _files: Tree,
    _pyx: Pyx,
}

fn site() -> Site {
    site_with(Backend::ok("from backend"))
}

fn site_with(backend: Backend) -> Site {
    let dir = tempfile::tempdir().unwrap();
    let (ca, ka, da) = cert(dir.path(), "a", &["a.test"]);
    let (cb, kb, db) = cert(dir.path(), "b", &["b.test"]);
    let port = free_port();
    let files = Tree::new(&[("f.txt", "0123456789")]);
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
      "/files": {{file.dir: "{}", file.dirlisting: ON}}
      "/up":
        proxy.reverse.url: "http://127.0.0.1:{}"
        proxy.header.set: "X-Trusted: yes"
        header.set: "X-Response: only"
  "b.test:{port}":
    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: "{}", key-file: "{}"}}}}
    paths: {{"/": {{redirect: "https://b.example/"}}}}
"#,
            ca.display(), ka.display(), files.path().display(), backend.port, cb.display(), kb.display()
        ),
        &[port],
    );
    Site { port, certs: [da, db], backend, _dir: dir, _files: files, _pyx: pyx }
}

impl Site {
    /// Send one request, trusting only the certificate of `name`.
    async fn send(&self, name: &str, method: &str, path: &str, body: &[u8]) -> Reply {
        self.try_send(name, method, path, body).await.expect("incomplete response")
    }

    /// None if the response body was cut short.
    async fn try_send(&self, name: &str, method: &str, path: &str, body: &[u8]) -> Option<Reply> {
        let der = &self.certs[usize::from(name == "b.test")];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(der.clone())).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Client::http3(tls, self.port, name).await.send(method, path, &[], body).await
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

#[tokio::test]
async fn large_responses_are_streamed_whole() {
    // Far over limit-request-body, which is about requests only.
    let s = site_with(Backend::ok(&"r".repeat(5_000_000)));
    let reply = s.send("a.test", "GET", "/up", b"").await;
    assert_eq!((reply.status, reply.body.len()), (200, 5_000_000));
}

#[tokio::test]
async fn truncated_responses_are_not_presented_as_complete() {
    let cut = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
    let s = site_with(Backend::new(Script::RespondClose(cut.to_vec())));
    assert!(s.try_send("a.test", "GET", "/up", b"").await.is_none());
}

#[tokio::test]
async fn static_files_match_http1() {
    let s = site();
    for (method, path, status, body) in [
        ("GET", "/files/f.txt", 200, "0123456789"),
        ("HEAD", "/files/f.txt", 200, ""),
        ("GET", "/files/missing", 404, "file not found"),
        ("POST", "/files/f.txt", 405, ""),
    ] {
        let reply = s.send("a.test", method, path, b"").await;
        assert_eq!(reply.status, status, "{method} {path}");
        if method != "POST" {
            assert_eq!(reply.text(), body, "{method} {path}");
        }
    }
    let head = s.send("a.test", "HEAD", "/files/f.txt", b"").await;
    assert_eq!(head.header("content-length"), Some("10"));
    assert!(s.send("a.test", "GET", "/files/", b"").await.text().contains("f.txt"));
}

/// Pass UDP packets on in both directions after 10 ms, except every 50th to the client.
async fn lossy_link(to: u16) -> u16 {
    use tokio::net::UdpSocket;
    let outside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let inside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    inside.connect(addr(to)).await.unwrap();
    let port = outside.local_addr().unwrap().port();
    let client = Arc::new(std::sync::Mutex::new(None));
    let delay = Duration::from_millis(10);
    {
        let (outside, inside, client) = (outside.clone(), inside.clone(), client.clone());
        tokio::spawn(async move {
            let mut buffer = vec![0; 65_536];
            while let Ok((n, from)) = outside.recv_from(&mut buffer).await {
                *client.lock().unwrap() = Some(from);
                let (packet, inside) = (buffer[..n].to_vec(), inside.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = inside.send(&packet).await;
                });
            }
        });
    }
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        let mut count = 0;
        while let Ok(n) = inside.recv(&mut buffer).await {
            count += 1;
            let client = *client.lock().unwrap();
            if let Some(client) = client
                && count % 50 != 0
            {
                let (packet, outside) = (buffer[..n].to_vec(), outside.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = outside.send_to(&packet, client).await;
                });
            }
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn lossy_links_stay_usable() {
    // Other processes can delay packets enough to spoil a measurement.
    let mut attempts = Vec::new();
    while attempts.len() < 3 {
        let [adaptive, cubic] = lossy_link_times().await;
        attempts.push((adaptive, cubic));
        if adaptive * 2.0 < cubic {
            return;
        }
    }
    panic!("adaptive is not faster: {attempts:?}");
}

/// Seconds per byte with each congestion control
async fn lossy_link_times() -> [f64; 2] {
    let tree = Tree::new(&[]);
    let content: Vec<u8> = (0..12_000_000u32).map(|i| (i ^ (i >> 8)) as u8).collect();
    tree.file("big", &content);
    let mut times = [0.0; 2];
    for (time, control) in times.iter_mut().zip(["adaptive", "cubic"]) {
        let port = free_port();
        let (cert, key, _) = cert(tree.path(), control, &["a.test"]);
        let _pyx = Pyx::start(
            &format!(
                "http3-enabled: ON\nhttp3-congestion-control: {control}\nhosts:\n  \"a.test\":\n    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: \"{}\", key-file: \"{}\"}}}}\n    paths: {{\"/\": {{file.dir: \"{}\"}}}}\n",
                cert.display(), key.display(), tree.path().display()
            ),
            &[port],
        );
        let client = Client::connect(Protocol::Http3, lossy_link(port).await, "a.test").await;
        let start = std::time::Instant::now();
        // Cubic would need much longer, so it gets a smaller part.
        let size = if control == "cubic" { 1_000_000 } else { content.len() };
        let range = format!("bytes=0-{}", size - 1);
        let reply = client.send("GET", "/big", &[("range", &range)], b"").await.unwrap();
        assert!(reply.status == 206 && reply.body == content[..size], "{control}");
        *time = start.elapsed().as_secs_f64() / size as f64;
    }
    times
}

#[test]
fn one_listener_serves_ipv4_and_ipv6() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6");
        return;
    }
    let backend = Backend::ok("hello");
    let tree = Tree::new(&[]);
    let (certificate, key, _) = cert(tree.path(), "c", &["a.test"]);
    let port = free_port();
    let _pyx = Pyx::start(
        &format!(
            "http3-enabled: ON\nhosts:\n  \"a.test:{port}\":\n    listen: {{host: \"::\", port: {port}, ssl: {{certificate-file: \"{}\", key-file: \"{}\"}}}}\n    paths: {{\"/\": {{proxy.reverse.url: \"http://127.0.0.1:{}\"}}}}\n",
            certificate.display(), key.display(), backend.port
        ),
        &[port],
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    for ip in ["127.0.0.1", "::1"] {
        let target = std::net::SocketAddr::new(ip.parse().unwrap(), port);
        let status = runtime.block_on(http3_status(target));
        assert_eq!(status, 200, "HTTP/3 over {ip}");
        let seen = backend.requests().pop().unwrap().to_lowercase();
        assert!(seen.contains(&format!("x-forwarded-for: {ip}\r\n")), "{seen}");

        let tls = trusting_client(rustls::DEFAULT_VERSIONS);
        let mut tls = rustls::ClientConnection::new(Arc::new(tls), "a.test".try_into().unwrap()).unwrap();
        let mut tcp = std::net::TcpStream::connect(target).unwrap();
        let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
        use std::io::{Read, Write};
        write!(stream, "GET / HTTP/1.1\r\nHost: a.test:{port}\r\nConnection: close\r\n\r\n").unwrap();
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        assert_eq!(parse_reply(&reply).status, 200, "TCP over {ip}");
        let seen = backend.requests().pop().unwrap().to_lowercase();
        assert!(seen.contains(&format!("x-forwarded-for: {ip}\r\n")), "{seen}");
    }
}

async fn http3_status(target: std::net::SocketAddr) -> u16 {
    let mut tls = trusting_client(&[&rustls::version::TLS13]);
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let any = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let mut endpoint = quinn::Endpoint::client(any.parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(config)));
    let connection = endpoint.connect(target, "a.test").unwrap().await.unwrap();
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection)).await.unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let uri = format!("https://a.test:{}/", target.port());
    let mut stream = sender.send_request(http::Request::get(uri).body(()).unwrap()).await.unwrap();
    stream.finish().await.unwrap();
    stream.recv_response().await.unwrap().status().as_u16()
}
