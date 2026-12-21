//! One end-to-end proof per critical/high finding from the review.
//! `#[ignore = "<ID>"]` marks a bug that is still open.
mod common;
use common::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const CANARY: &str = "CANARY-PROTECTED";

fn auth_site(tree: &Tree, port: u16) -> String {
    let root = tree.path().display();
    format!(
        r#"
hosts:
  "localhost:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths:
      "/": {{file.dir: "{root}", file.dirlisting: ON}}
      "/private":
        file.dir: "{root}/private"
        basic-auth: {{users: {{alice: secret}}}}
"#
    )
}

#[test]
fn c0_harness_auth_control() {
    let tree = Tree::new(&[("private/x", CANARY), ("open", "hello")]);
    let port = free_port();
    let _pyx = Pyx::start(&auth_site(&tree, port), &[port]);
    assert_eq!(get(port, "/open").text(), "hello");
    assert_eq!(get(port, "/private/x").status, 401);
    let auth = "Authorization: Basic YWxpY2U6c2VjcmV0\r\n";
    let ok = request(port, "GET", "/private/x", &format!("localhost:{port}"), auth, b"");
    assert_eq!((ok.status, ok.text().as_str()), (200, CANARY));
}

#[test]
#[ignore = "C1"]
fn c1_auth_not_bypassed_by_path_spelling() {
    let tree = Tree::new(&[("private/x", CANARY), ("a/y", "y")]);
    let port = free_port();
    let _pyx = Pyx::start(&auth_site(&tree, port), &[port]);
    let mut leaks = Vec::new();
    for target in [
        "//private/x", "///private/x", "/%70rivate/x", "/a/../private/x", "/./private/x",
        "/a/%2e%2e/private/x", "/a/.%2E/%70rivate/x", "/%2e/private/x",
    ] {
        if get(port, target).text().contains(CANARY) {
            leaks.push(target);
        }
    }
    assert!(leaks.is_empty(), "served without credentials: {leaks:?}");
}

#[test]
#[ignore = "C2"]
fn c2_host_header_cannot_select_another_listener() {
    let (public, internal) = (free_port(), free_port());
    let secret = Tree::new(&[("index.html", CANARY)]);
    let _pyx = Pyx::start(
        &format!(
            r#"
hosts:
  "localhost:{public}":
    listen: {{host: 127.0.0.1, port: {public}}}
    paths: {{"/": {{status: ON}}}}
  "admin.test:{internal}":
    listen: {{host: 127.0.0.1, port: {internal}}}
    paths: {{"/": {{file.dir: "{}"}}}}
"#,
            secret.path().display()
        ),
        &[public, internal],
    );
    assert_eq!(request(internal, "GET", "/", &format!("admin.test:{internal}"), "", b"").text(), CANARY);
    for host in [format!("admin.test:{internal}"), "admin.test".into(), "admin.test:1".into()] {
        let reply = request(public, "GET", "/", &host, "", b"");
        assert!(!reply.text().contains(CANARY), "Host {host} reached the internal listener");
    }
}

fn banner_server(listener: TcpListener, text: &'static [u8]) {
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let _ = s.write_all(text);
        }
    });
}

#[test]
#[ignore = "C3"]
fn c3_dns_backend_is_not_replaced_by_localhost() {
    // A name that cannot resolve must never fall back to 127.0.0.1.
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let bport = backend.local_addr().unwrap().port();
    banner_server(backend, b"WRONG BACKEND");
    let port = free_port();
    let web = free_port();
    let _pyx = Pyx::start(
        &format!(
            r#"
hosts:
  "localhost:{web}":
    listen: {{host: 127.0.0.1, port: {web}}}
    paths: {{"/": {{status: ON}}}}
  "tcp:{port}":
    listen: {{host: 127.0.0.1, port: {port}, type: tcp}}
    backends: [{{host: db1.invalid, port: {bport}}}]
"#
        ),
        &[web, port],
    );
    assert_eq!(raw(port, b""), b"", "traffic went to localhost");
}

#[test]
#[ignore = "C4"]
fn c4_boolean_in_ssl_block_does_not_drop_tls() {
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let (c, k, _) = cert(dir.path(), "a", &["localhost"]);
    let mut pyx = Pyx::spawn(&format!(
        r#"
hosts:
  "localhost:{port}":
    listen:
      host: 127.0.0.1
      port: {port}
      ssl: {{certificate-file: "{}", key-file: "{}", sni-fallback: true}}
    paths: {{"/": {{status: ON}}}}
"#,
        c.display(), k.display()
    ));
    std::thread::sleep(Duration::from_millis(700));
    assert!(pyx.is_running(), "{}", pyx.logs());
    assert!(pyx.logs().contains(&format!("127.0.0.1:{port} (TLS)")), "{}", pyx.logs());
}

#[test]
#[ignore = "C4"]
fn c4_invalid_listen_is_a_startup_error() {
    for listen in ["{host: not-an-ip!, port: 18080}", "{host: 127.0.0.1, port: 99999}", "{port: 18081, type: udp}"] {
        let mut pyx = Pyx::spawn(&format!(
            "hosts:\n  \"a:80\":\n    listen: {listen}\n    paths: {{\"/\": {{status: ON}}}}\n"
        ));
        let status = pyx.wait_exit(Duration::from_secs(2));
        assert!(status.is_some_and(|s| !s.success()), "{listen}: {status:?}\n{}", pyx.logs());
        assert!(!pyx.logs().contains("Listening on"), "{listen}\n{}", pyx.logs());
    }
}

fn proxy_site(port: u16, upstream: u16, extra: &str) -> String {
    format!(
        r#"
{extra}
hosts:
  "localhost:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths: {{"/": {{proxy.reverse.url: "http://127.0.0.1:{upstream}", proxy.header.set: "X-Trusted: yes"}}}}
"#
    )
}

#[test]
#[ignore = "C5"]
fn c5_websocket_handshake_and_echo() {
    use tokio_tungstenite::tungstenite::{Message, accept, connect};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let mut ws = accept(s).unwrap();
            while let Ok(m) = ws.read() {
                if m.is_text() && ws.send(m).is_err() {
                    break;
                }
            }
        }
    });
    let port = free_port();
    let _pyx = Pyx::start(&proxy_site(port, upstream, ""), &[port]);
    let (mut ws, _) = connect(format!("ws://localhost:{port}/chat")).expect("handshake");
    ws.send(Message::Text("ping".into())).unwrap();
    assert_eq!(ws.read().unwrap(), Message::Text("ping".into()));
}

#[test]
#[ignore = "C7"]
fn c7_tcp_only_config_stays_up() {
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let bport = backend.local_addr().unwrap().port();
    banner_server(backend, b"hi");
    let port = free_port();
    let mut pyx = Pyx::spawn(&format!(
        "hosts:\n  \"tcp:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}, type: tcp}}\n    backends: [{{host: 127.0.0.1, port: {bport}}}]\n"
    ));
    std::thread::sleep(Duration::from_millis(700));
    assert!(pyx.is_running(), "exited:\n{}", pyx.logs());
    assert_eq!(raw(port, b""), b"hi");
}

#[test]
#[ignore = "C7"]
fn c7_bind_failure_exits_nonzero() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let mut pyx = Pyx::spawn(&proxy_site(port, 1, ""));
    let status = pyx.wait_exit(Duration::from_secs(3)).expect("should exit");
    assert!(!status.success(), "exit status was {status}");
}

#[test]
#[ignore = "H1"]
fn h1_no_public_cache_control_is_invented() {
    let backend = Backend::ok("private page");
    let port = free_port();
    let _pyx = Pyx::start(&proxy_site(port, backend.port, ""), &[port]);
    assert_eq!(get(port, "/").header("cache-control"), None);
}

#[test]
#[ignore = "H2"]
fn h2_connection_header_cannot_strip_trusted_headers() {
    let backend = Backend::ok("ok");
    let port = free_port();
    let _pyx = Pyx::start(&proxy_site(port, backend.port, ""), &[port]);
    let reply = parse_reply(&raw(
        port,
        format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close, x-forwarded-for, X-Trusted\r\n\r\n").as_bytes(),
    ));
    assert_eq!(reply.status, 200);
    let seen = backend.requests()[0].to_ascii_lowercase();
    assert!(seen.contains("x-forwarded-for: 127.0.0.1"), "{seen}");
    assert!(seen.contains("x-trusted: yes"), "{seen}");
}

#[test]
#[ignore = "H3"]
fn h3_body_limit_applies_to_large_uploads() {
    let backend = Backend::ok("ok");
    let port = free_port();
    let _pyx = Pyx::start(&proxy_site(port, backend.port, "limit-request-body: 1048576"), &[port]);
    let body = vec![b'x'; 2 * 1024 * 1024];
    let extra = format!("Content-Length: {}\r\n", body.len());
    let reply = request(port, "POST", "/", &format!("localhost:{port}"), &extra, &body);
    assert_eq!(reply.status, 413);
    assert!(backend.requests().is_empty(), "oversized body reached the backend");
}

#[test]
#[ignore = "H9"]
fn h9_one_way_tcp_transfer_outlives_idle_timeout() {
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let bport = backend.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in backend.incoming().flatten() {
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
                for _ in 0..20 {
                    // A backend that stops when the client half-closes, as databases do.
                    if matches!(s.read(&mut [0; 8]), Ok(0)) || s.write_all(b"x").is_err() {
                        return;
                    }
                }
            });
        }
    });
    let (port, web) = (free_port(), free_port());
    let _pyx = Pyx::start(
        &format!(
            r#"
hosts:
  "localhost:{web}":
    listen: {{host: 127.0.0.1, port: {web}}}
    paths: {{"/": {{status: ON}}}}
  "tcp:{port}":
    listen: {{host: 127.0.0.1, port: {port}, type: tcp}}
    health: {{io-timeout: 300}}
    backends: [{{host: 127.0.0.1, port: {bport}}}]
"#
        ),
        &[web, port],
    );
    let mut s = TcpStream::connect(addr(port)).unwrap();
    s.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert_eq!(out.len(), 20);
}
