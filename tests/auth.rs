//! Basic authentication: parsing, inheritance and secrecy.
mod common;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::*;

fn start() -> (Pyx, u16, Backend) {
    let port = free_port();
    let b = Backend::ok("secret-page");
    let proxy = format!("proxy.reverse.url: \"http://127.0.0.1:{}\"", b.port);
    let yaml = format!(
        r#"
basic-auth: {{users: {{global: "g:l,o b"}}}}
hosts:
  "inherit.test":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths:
      "/": {{{proxy}}}
      "/open": {{{proxy}, basic-auth: {{enabled: OFF}}}}
      "/path": {{{proxy}, basic-auth: {{realm: "a\"b", users: {{path: p, empty: ""}}}}}}
  "own.test":
    listen: {{host: 127.0.0.1, port: {port}}}
    basic-auth: {{users: {{host: h}}}}
    paths: {{"/": {{{proxy}}}}}
"#
    );
    (Pyx::start(&yaml, &[port]), port, b)
}

fn basic(user_password: &str) -> String {
    format!("Authorization: Basic {}\r\n", STANDARD.encode(user_password))
}

#[test]
fn nearest_scope_wins() {
    let (pyx, port, b) = start();
    let users = ["global:g:l,o b", "host:h", "path:p", "empty:"];
    for (host, path, allowed) in [
        ("inherit.test", "/", &[0][..]),
        ("inherit.test", "/open", &[0, 1, 2, 3]),
        ("inherit.test", "/open/x", &[0, 1, 2, 3]),
        ("inherit.test", "/path", &[2, 3]),
        ("inherit.test", "/path/x", &[2, 3]),
        ("own.test", "/", &[1]),
    ] {
        for (i, user) in users.iter().enumerate() {
            let want = if allowed.contains(&i) { 200 } else { 401 };
            let got = request(port, "GET", path, host, &basic(user), b"").status;
            assert_eq!(got, want, "{user} at {host}{path}");
        }
    }
    let challenge = request(port, "GET", "/path", "inherit.test", "", b"");
    assert_eq!(challenge.header("www-authenticate"), Some(r#"Basic realm="a\"b""#));

    // Passwords stay between client and pyx, unless pyx does not use them.
    for sent in b.requests().iter().filter(|r| !r.starts_with("GET /open")) {
        assert!(!sent.to_ascii_lowercase().contains("authorization"), "{sent}");
    }
    let encoded = STANDARD.encode(users[0]);
    assert!(!pyx.logs().contains(&encoded) && !pyx.logs().contains("g:l,o b"));
}

#[test]
fn malformed_credentials_are_refused() {
    let (_p, port, b) = start();
    let good = STANDARD.encode("host:h");
    let mut cases: Vec<String> = [
        "", "Basic", "Basic ", "Basic !!!", "Basic aG9zdA==", "Basic Og==", "Basic aG9zdDpo====",
        "Basic /w==", "Basic aG9zdDo=", "Basic aG9zdDpoAA==", "Bearer aG9zdDpo", "Digest aG9zdDpo",
        "aG9zdDpo", "host:h", "Basic host:h", "Basic aG9zdDpo x", "Basic, aG9zdDpo",
    ]
    .iter()
    .map(|v| format!("Authorization: {v}\r\n"))
    .collect();
    cases.push(basic("Host:h"));
    cases.push(basic("host:H"));
    cases.push(basic("host:h "));
    cases.push(basic(&format!("host:{}", "h".repeat(5000))));
    cases.push(format!("Proxy-Authorization: Basic {good}\r\n"));
    cases.push(String::new());
    for lines in &cases {
        let reply = request(port, "GET", "/", "own.test", lines, b"");
        assert_eq!(reply.status, 401, "{lines:?}");
        assert!(!reply.text().contains("secret-page"));
    }
    assert!(b.requests().is_empty());
    for lines in [format!("authorization: basic {good}\r\n"), format!("Authorization:  BASIC   {good} \r\n")] {
        assert_eq!(request(port, "GET", "/", "own.test", &lines, b"").status, 200, "{lines:?}");
    }
}

#[test]
fn every_method_needs_the_password() {
    let (_p, port, b) = start();
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "FOO"] {
        assert_eq!(request(port, method, "/", "own.test", "", b"").status, 401, "{method}");
    }
    let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let request = format!("GET / HTTP/1.1\r\nHost: own.test\r\n{upgrade}\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert_eq!(parse_reply(&raw(port, request.as_bytes())).status, 401);
    assert!(b.requests().is_empty());
}
