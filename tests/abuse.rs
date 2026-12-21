//! Hostile clients. Afterwards a normal request must work and nothing may have leaked.
mod common;
use common::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn start(extra: &str) -> (Pyx, u16, Tree) {
    let tree = Tree::new(&[("small", "ok")]);
    tree.file("big", &vec![b'x'; 20_000_000]);
    let port = free_port();
    let root = tree.path().display();
    let pyx = Pyx::start(
        &format!(
            "hosts:\n  \"a.test:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}{extra}}}\n    \
             paths: {{\"/\": {{file.dir: \"{root}\"}}}}\n"
        ),
        &[port],
    );
    (pyx, port, tree)
}

fn open_files(pyx: &Pyx) -> usize {
    std::fs::read_dir(format!("/proc/{}/fd", pyx.pid())).unwrap().count()
}

fn wait_for_files(pyx: &Pyx, limit: usize) {
    let deadline = Instant::now() + IO_TIMEOUT;
    while open_files(pyx) > limit {
        assert!(Instant::now() < deadline, "{} files open, expected {limit}", open_files(pyx));
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn normal_request_works(port: u16) {
    let reply = request(port, "GET", "/small", &format!("a.test:{port}"), "", b"");
    assert_eq!((reply.status, reply.text().as_str()), (200, "ok"));
}

#[test]
fn floods_and_slow_clients_leave_nothing_behind() {
    let (pyx, port, _tree) = start("");
    normal_request_works(port);
    std::thread::sleep(Duration::from_millis(200));
    let baseline = open_files(&pyx);

    // Clients that send part of a request, or do not read the response
    let head = format!("GET /big HTTP/1.1\r\nHost: a.test:{port}\r\n\r\n");
    let slow: Vec<TcpStream> = (0..80)
        .map(|i| {
            let mut s = TcpStream::connect(addr(port)).unwrap();
            let part = if i % 2 == 0 { &head[..20] } else { &head };
            s.write_all(part.as_bytes()).unwrap();
            s
        })
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    normal_request_works(port);

    // More connections than one address may have
    let flood: Vec<_> = (0..500).filter_map(|_| TcpStream::connect(addr(port)).ok()).collect();
    std::thread::sleep(Duration::from_millis(200));
    let open = open_files(&pyx);
    assert!(open <= baseline + 100 + 40, "{open} files open"); // 40 open big files
    drop((slow, flood));

    wait_for_files(&pyx, baseline);
    normal_request_works(port);
}

#[test]
fn garbage_is_survived() {
    let (_pyx, port, _tree) = start("");
    let long = "a".repeat(1_000_000);
    let many = "X-A: b\r\n".repeat(20_000);
    for bytes in [
        b"\0\0\0\0".to_vec(),
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc".to_vec(),
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(),
        b"GET\r\n\r\n".to_vec(),
        b"GET / HTTP/9.9\r\n\r\n".to_vec(),
        b"\r\n\r\n\r\n\r\n".to_vec(),
        format!("GET /{long} HTTP/1.1\r\nHost: a.test\r\n\r\n").into_bytes(),
        format!("GET / HTTP/1.1\r\nHost: a.test\r\n{many}\r\n").into_bytes(),
        format!("GET / HTTP/1.1\r\nHost: a.test\r\nX: {long}\r\n\r\n").into_bytes(),
        (0..100_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect(),
    ] {
        let mut s = TcpStream::connect(addr(port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.write_all(&bytes);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut reply = Vec::new();
        let _ = s.read_to_end(&mut reply);
        assert!(!reply.starts_with(b"HTTP/1.1 2"), "{:?}", String::from_utf8_lossy(&reply[..60]));
        normal_request_works(port);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_rapid_reset() {
    let dir = tempfile::tempdir().unwrap();
    let (c, k, _) = cert(dir.path(), "a", &["a.test"]);
    let ssl = format!(", ssl: {{certificate-file: {}, key-file: {}}}", c.display(), k.display());
    let (pyx, port, _tree) = start(&ssl);
    std::thread::sleep(Duration::from_millis(200));
    let baseline = open_files(&pyx);

    let connect = || async {
        let mut config = trusting_client(rustls::DEFAULT_VERSIONS);
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr(port)).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("a.test".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let (sender, connection) = hyper::client::conn::http2::handshake::<_, _, pyx::Body>(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tls),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        sender
    };
    let request = |path: &str| {
        let uri = format!("https://a.test:{port}{path}");
        http::Request::get(uri).body(pyx::full_body("")).unwrap()
    };

    let mut attacker = connect().await;
    for _ in 0..5_000 {
        if attacker.ready().await.is_err() {
            break; // Cut off, which is fine
        }
        // Dropping the response future resets the stream.
        let response = attacker.send_request(request("/big"));
        let _ = tokio::time::timeout(Duration::from_micros(50), response).await;
    }
    assert_eq!(connect().await.send_request(request("/small")).await.unwrap().status(), 200);
    drop(attacker);
    tokio::task::spawn_blocking(move || wait_for_files(&pyx, baseline)).await.unwrap();
}
