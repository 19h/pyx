//! Reverse proxy behaviour against scripted backends.
mod common;
use common::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn start(upstream: &str, path_extra: &str, global: &str) -> (Pyx, u16) {
    let port = free_port();
    let pyx = Pyx::start(&format!(
        r#"
{global}
proxy.timeout.io: 700
hosts:
  "localhost:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths: {{"/": {{proxy.reverse.url: "{upstream}"{path_extra}}}}}
"#), &[port]);
    (pyx, port)
}

fn url(b: &Backend) -> String { format!("http://127.0.0.1:{}", b.port) }
fn head(port: u16) -> String { format!("Host: localhost:{port}\r\n") }

#[test]
fn preserve_host_sends_exact_target() {
    let b = Backend::ok("ok");
    let (_p, port) = start(&url(&b), ", proxy.preserve-host: ON", "");
    for t in ["/", "/a%20b", "/a%2Fb?x=%26&y", "/w/index.php?title=A:B&action=raw", "/%E2%9C%93", "/a//b", "/?"] {
        assert_eq!(get(port, t).status, 200);
        let seen = b.requests().pop().unwrap();
        assert_eq!(seen.lines().next().unwrap(), format!("GET {t} HTTP/1.1"));
        assert!(seen.to_lowercase().contains(&format!("host: localhost:{port}\r\n")), "{seen}");
    }
}

#[test]
fn without_preserve_host_the_target_is_still_a_path() {
    let b = Backend::ok("ok");
    let (_p, port) = start(&url(&b), "", "");
    get(port, "/a?b=c");
    let seen = b.requests().pop().unwrap();
    assert_eq!(seen.lines().next().unwrap(), "GET /a?b=c HTTP/1.1");
    assert!(seen.to_lowercase().contains(&format!("host: 127.0.0.1:{}\r\n", b.port)), "{seen}");
}

#[test]
fn upstream_base_path_respects_segment_boundary() {
    let b = Backend::ok("ok");
    let (_p, port) = start(&format!("{}/api", url(&b)), ", proxy.preserve-host: ON", "");
    for (t, want) in [("/x", "/api/x"), ("/api/x", "/api/x"), ("/apifoo", "/api/apifoo")] {
        get(port, t);
        assert_eq!(b.requests().pop().unwrap().split(' ').nth(1).unwrap(), want, "{t}");
    }
}

#[test]
fn spoofed_forwarding_headers_are_replaced() {
    let b = Backend::ok("ok");
    let (_p, port) = start(&url(&b), "", "");
    let spoof = "X-Forwarded-For: 6.6.6.6\r\nx-FORWARDED-for: 7.7.7.7\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: evil\r\nX-Forwarded-Port: 1\r\nX-Real-IP: 6.6.6.6\r\nForwarded: for=6.6.6.6\r\n";
    request(port, "GET", "/", &format!("localhost:{port}"), spoof, b"");
    let seen = b.requests()[0].to_lowercase();
    assert!(!seen.contains("6.6.6.6") && !seen.contains("7.7.7.7") && !seen.contains("evil"), "{seen}");
    assert!(seen.contains("x-forwarded-for: 127.0.0.1") && seen.contains("x-forwarded-proto: http\r\n"), "{seen}");
}

/// The backend must see at most the one legitimate request, never the smuggled one.
#[test]
fn request_smuggling_is_refused() {
    let evil = "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n";
    let n = evil.len();
    for (name, h, body) in [
        ("cl+te", format!("Content-Length: {}\r\nTransfer-Encoding: chunked\r\n", n + 5), format!("0\r\n\r\n{evil}")),
        ("two cl", format!("Content-Length: 0\r\nContent-Length: {n}\r\n"), evil.into()),
        ("cl list", format!("Content-Length: 0, {n}\r\n"), evil.into()),
        ("cl plus", format!("Content-Length: +{n}\r\n"), evil.into()),
        ("te space", format!("Transfer-Encoding : chunked\r\nContent-Length: {n}\r\n"), evil.into()),
        ("te junk", format!("Transfer-Encoding: xchunked\r\nContent-Length: {n}\r\n"), evil.into()),
        ("te twice", format!("Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\nContent-Length: {n}\r\n"), evil.into()),
        ("folded", format!("X: a\r\n Transfer-Encoding: chunked\r\nContent-Length: {n}\r\n"), evil.into()),
        ("bare lf", format!("X: a\nContent-Length: {n}\r\n"), evil.into()),
        ("bad chunk", "Transfer-Encoding: chunked\r\n".into(), format!("0x5\r\nhello\r\n0\r\n\r\n{evil}")),
        ("huge chunk", "Transfer-Encoding: chunked\r\n".into(), format!("ffffffffffffffff1\r\n{evil}")),
    ] {
        let b = Backend::ok("ok");
        let (_p, port) = start(&url(&b), ", proxy.preserve-host: ON", "");
        raw(port, format!("POST /first HTTP/1.1\r\n{}Connection: close\r\n{h}\r\n{body}", head(port)).as_bytes());
        let seen = b.requests();
        assert!(seen.len() <= 1 && seen.iter().all(|r| r.starts_with("POST /first ")), "{name}: {seen:#?}");
    }
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for c in body.chunks(50_000) { v.extend(format!("{:x}\r\n", c.len()).bytes()); v.extend(c); v.extend(b"\r\n"); }
    v.extend(b"0\r\n\r\n");
    v
}

#[test]
fn body_limit_is_exact_for_every_framing() {
    for limit in [1000usize, 1024 * 1024, 1024 * 1024 + 500] {
        let b = Backend::ok("ok");
        let (_p, port) = start(&url(&b), "", &format!("limit-request-body: {limit}"));
        for (size, want) in [(limit - 1, 200), (limit, 200), (limit + 1, 413)] {
            let body = vec![b'z'; size];
            let host = format!("localhost:{port}");
            let a = request(port, "POST", "/", &host, &format!("Content-Length: {size}\r\n"), &body);
            let c = request(port, "POST", "/", &host, "Transfer-Encoding: chunked\r\n", &chunked(&body));
            assert_eq!((a.status, c.status), (want, want), "limit {limit}, size {size}");
        }
        for r in b.requests() { assert!(r.len() < limit + 100_000); }
    }
}

#[test]
fn broken_backends_give_clean_errors() {
    let closed = free_port();
    let mut wrong = Vec::new();
    for (name, script, want) in [
        ("refused", None, 502),
        ("close before reply", Some(Script::RespondClose(vec![])), 502),
        ("close in headers", Some(Script::RespondClose(b"HTTP/1.1 200 OK\r\nContent-Le".to_vec())), 502),
        ("garbage", Some(Script::RespondClose(b"\x00\xff not http\r\n\r\n".to_vec())), 502),
        ("bad length", Some(Script::RespondClose(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n".to_vec())), 502),
        ("stall", Some(Script::Stall), 504),
    ] {
        let b = script.map(Backend::new);
        let up = b.as_ref().map_or(closed, |b| b.port);
        let (_p, port) = start(&format!("http://127.0.0.1:{up}"), "", "");
        let r = get(port, "/");
        let t = r.text().to_lowercase();
        if r.status != want || t.contains("127.0.0.1") || t.contains("os error") || t.contains("upstream error") {
            wrong.push((name, r.status, want, r.text()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn truncated_backend_body_is_not_reported_as_complete() {
    let b = Backend::new(Script::RespondClose(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_vec()));
    let (_p, port) = start(&url(&b), "", "");
    let r = get(port, "/");
    assert!(r.status == 502 || r.body.len() < 100 && r.header("content-length") == Some("100"));
}

fn connections_for_20_requests(size: usize) -> usize {
    let b = Backend::ok(&"h".repeat(size));
    let (_p, port) = start(&url(&b), "", "");
    for _ in 0..20 {
        assert_eq!(get(port, "/").body.len(), size);
        std::thread::sleep(Duration::from_millis(5));
    }
    b.connections()
}

#[test]
fn small_responses_reuse_a_connection() {
    let n = connections_for_20_requests(5);
    assert!(n <= 2, "{n} connections");
}

#[test]
fn large_responses_reuse_a_connection() {
    let n = connections_for_20_requests(1024 * 1024);
    assert!(n <= 2, "{n} connections");
}

#[test]
fn post_is_never_delivered_twice() {
    let b = Backend::new(Script::RespondClose(vec![]));
    let (_p, port) = start(&url(&b), "", "");
    request(port, "POST", "/pay", &format!("localhost:{port}"), "Content-Length: 1\r\n", b"x");
    assert_eq!(b.requests().len(), 1);
}

#[test]
fn concurrent_responses_never_cross() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap().port();
    std::thread::spawn(move || for mut s in l.incoming().flatten() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            while let Some(r) = read_request(&mut s, &mut buf) {
                let t = String::from_utf8_lossy(&r).split(' ').nth(1).unwrap().rsplit('/').next().unwrap().to_string();
                if s.write_all(&ok_response(&t.repeat(50))).is_err() { return; }
            }
        });
    });
    let (_p, port) = start(&format!("http://127.0.0.1:{up}"), "", "");
    // Stay under the 100-connections-per-IP limit.
    std::thread::scope(|s| for w in 0..40 {
        s.spawn(move || for i in 0..25 {
            let id = format!("id-{w}-{i}");
            assert_eq!(get(port, &format!("/{id}")).text(), id.repeat(50));
        });
    });
}

#[test]
fn statuses_and_bodyless_responses_pass_through() {
    for code in [200, 201, 204, 206, 299, 301, 304, 400, 404, 418, 451, 500, 503, 599] {
        let body = if [204, 304].contains(&code) { "" } else { "Content-Length: 2\r\n\r\nhi" };
        let sep = if body.is_empty() { "\r\n" } else { "" };
        let b = Backend::new(Script::Respond(format!("HTTP/1.1 {code} X\r\nX-Up: 1\r\n{body}{sep}").into_bytes()));
        let (_p, port) = start(&url(&b), "", "");
        let r = get(port, "/");
        assert_eq!((r.status, r.text().as_str(), r.header("x-up")), (code, if body.is_empty() { "" } else { "hi" }, Some("1")));
    }
}

#[test]
fn minifier_leaves_encoded_partial_and_head_responses_alone() {
    let html = "<html>  <body>   <p> a </p>   </body>  </html>";
    let mut wrong = Vec::new();
    for (name, method, status, extra) in [
        ("gzip", "GET", 200, "Content-Encoding: gzip\r\n"), ("partial", "GET", 206, "Content-Range: bytes 0-46/99\r\n"), ("head", "HEAD", 200, ""),
    ] {
        let body = if method == "HEAD" { "" } else { html };
        let b = Backend::new(Script::RespondClose(format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: text/html\r\nETag: \"v1\"\r\n{extra}Content-Length: {}\r\n\r\n{body}", html.len()).into_bytes()));
        let (_p, port) = start(&url(&b), ", minify: {html: true}", "");
        let r = request(port, method, "/", &format!("localhost:{port}"), "", b"");
        if r.text() != body || r.header("content-length") != Some(html.len().to_string().as_str()) { wrong.push((name, r)); }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn slow_but_steady_upload_is_not_cut_off() {
    let b = Backend::ok("ok");
    let (_p, port) = start(&url(&b), "", "");
    let mut s = TcpStream::connect(addr(port)).unwrap();
    s.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    let piece = vec![b'u'; 200 * 1024];
    write!(s, "POST / HTTP/1.1\r\n{}Connection: close\r\nContent-Length: {}\r\n\r\n", head(port), piece.len() * 10).unwrap();
    for _ in 0..10 { std::thread::sleep(Duration::from_millis(150)); if s.write_all(&piece).is_err() { break; } }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(parse_reply(&out).status, 200);
}

#[test]
fn client_disconnect_mid_body_is_survivable() {
    let b = Backend::ok("ok");
    let (_p, port) = start(&url(&b), "", "");
    for size in [500, 5_000_000] {
        let mut s = TcpStream::connect(addr(port)).unwrap();
        write!(s, "POST / HTTP/1.1\r\n{}Content-Length: {size}\r\n\r\npartial", head(port)).unwrap();
    }
    assert_eq!(get(port, "/after").status, 200);
}

#[test]
fn header_rules_follow_scope_and_add_appends() {
    let b = Backend::ok("x");
    let (_p, port) = start(
        &url(&b),
        ", proxy.header.set: \"X-Set: pyx\", proxy.header.add: \"X-Add: pyx\", header.setifempty: \"X-Scope: path\"",
        "header.setifempty: [\"X-Frame-Options: DENY\", \"X-Scope: global\"]\nheader.unset: Referrer-Policy\n",
    );
    let r = request(port, "GET", "/", &format!("localhost:{port}"), "X-Set: client\r\nX-Add: client\r\n", b"");
    assert_eq!(r.header("x-frame-options"), Some("DENY"), "built-in default beats the user");
    assert_eq!(r.header("referrer-policy"), None, "built-in default cannot be removed");
    assert_eq!(r.header("x-scope"), Some("path"));
    let sent = b.requests()[0].to_ascii_lowercase();
    assert!(sent.contains("x-set: pyx") && !sent.contains("x-set: client"), "{sent}");
    assert!(sent.contains("x-add: client") && sent.contains("x-add: pyx"), "{sent}");
}

#[test]
fn asterisk_target_cannot_change_the_upstream_host() {
    let b = Backend::ok("x");
    let (_p, port) = start(&url(&b), "", "");
    let reply = request(port, "OPTIONS", "*", &format!("localhost:{port}"), "", b"");
    assert_eq!(reply.status, 400);
    assert!(b.requests().is_empty());
}

#[test]
fn html_the_minifier_cannot_handle_is_passed_through() {
    let page = b"<html><style>a{b:\"\xff\"}</style>  <p>x</p></html>";
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n", page.len()).into_bytes();
    response.extend_from_slice(page);
    let b = Backend::new(Script::Respond(response));
    // The harness also fails if pyx panics.
    let (_p, port) = start(&url(&b), ", minify: {html: true}", "");
    assert_eq!(get(port, "/").body, page);
}

#[test]
fn https_upstreams_must_have_a_trusted_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let (c, k, _) = cert(dir.path(), "u", &["localhost"]);
    let upstream = free_port();
    let _upstream = Pyx::start(
        &format!(
            "hosts:\n  \"localhost:{upstream}\":\n    listen: {{host: 127.0.0.1, port: {upstream}, ssl: \
             {{certificate-file: {}, key-file: {}}}}}\n    paths: {{\"/\": {{status: ON}}}}\n",
            c.display(),
            k.display()
        ),
        &[upstream],
    );
    let (pyx, port) = start(&format!("https://localhost:{upstream}"), "", "");
    let reply = get(port, "/");
    assert_eq!((reply.status, reply.text().contains("ertificate")), (502, false), "{}", reply.text());
    assert!(pyx.logs().to_lowercase().contains("certificate"), "reason must be logged");
}
