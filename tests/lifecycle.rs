//! Startup, shutdown and idle connections.
mod common;
use common::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn sigterm_finishes_requests_in_progress() {
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = backend.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in backend.incoming().flatten() {
            read_request(&mut stream, &mut Vec::new());
            std::thread::sleep(Duration::from_millis(700));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nfirst");
            std::thread::sleep(Duration::from_millis(700));
            let _ = stream.write_all(b"two");
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("pid");
    let (port, tcp) = (free_port(), free_port());
    let mut pyx = Pyx::start(
        &format!(
            "pid-file: {}\nhosts:\n  \"localhost:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}}}\n    \
             paths: {{\"/\": {{proxy.reverse.url: \"http://127.0.0.1:{upstream}\"}}, \"/ok\": {{status: ON}}}}\n  \
             \"tcp:{tcp}\":\n    listen: {{host: 127.0.0.1, port: {tcp}, type: tcp}}\n    \
             backends: [{{host: 127.0.0.1, port: {upstream}}}]\n",
            pid_file.display()
        ),
        &[port, tcp],
    );
    assert_eq!(std::fs::read_to_string(&pid_file).unwrap(), pyx.pid().to_string());

    // Neither an idle connection nor one that never sent anything may delay the exit.
    let mut idle = TcpStream::connect(addr(port)).unwrap();
    write!(idle, "GET /ok HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").unwrap();
    assert!(idle.read(&mut [0; 4096]).unwrap() > 0);
    let _silent = TcpStream::connect(addr(port)).unwrap();

    let request = std::thread::spawn(move || get(port, "/slow"));
    std::thread::sleep(Duration::from_millis(300));
    pyx.terminate();
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(200));
    assert!(TcpStream::connect(addr(port)).is_err(), "still accepting");
    assert!(TcpStream::connect(addr(tcp)).is_err(), "still accepting TCP");

    let reply = request.join().unwrap();
    assert_eq!((reply.status, reply.text().as_str()), (200, "firsttwo"));
    let status = pyx.wait_exit(IO_TIMEOUT).expect("did not exit");
    assert!(status.success(), "{status}");
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    assert!(!pid_file.exists());
}

#[tokio::test]
async fn idle_http2_connections_are_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (c, k, _) = cert(dir.path(), "a", &["a.test"]);
    let port = free_port();
    let _p = Pyx::start(
        &format!(
            "http2-idle-timeout: 1\nhosts:\n  \"a.test:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}, \
             ssl: {{certificate-file: {}, key-file: {}}}}}\n    paths: {{\"/\": {{status: ON}}}}\n",
            c.display(),
            k.display()
        ),
        &[port],
    );
    let mut config = trusting_client(rustls::DEFAULT_VERSIONS);
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr(port)).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("a.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, pyx::Body>(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tls),
    )
    .await
    .unwrap();
    let start = Instant::now();
    let connection = tokio::spawn(connection);
    // Requests keep it open beyond the timeout.
    for _ in 0..4 {
        let uri = format!("https://a.test:{port}/");
        let request = http::Request::get(uri).body(pyx::full_body("")).unwrap();
        assert_eq!(sender.send_request(request).await.unwrap().status(), 200);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), connection).await.expect("still open");
    assert!(start.elapsed() > Duration::from_millis(2400), "{:?}", start.elapsed());
}

#[test]
fn connection_limits_are_configurable() {
    let port = free_port();
    let _p = Pyx::start(
        &format!(
            "max-connections-per-ip: 3\nhosts:\n  \"localhost:{port}\":\n    \
             listen: {{host: 127.0.0.1, port: {port}}}\n    paths: {{\"/\": {{status: ON}}}}\n"
        ),
        &[port],
    );
    std::thread::sleep(Duration::from_millis(200)); // The harness's own probe has to go away
    let held: Vec<_> = (0..3).map(|_| TcpStream::connect(addr(port)).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(raw(port, b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"), b"");
    drop(held);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(get(port, "/").status, 200);
}
