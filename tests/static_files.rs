//! Static file semantics: ranges, conditional requests, compression, indexes.
mod common;
use common::*;
use proptest::prelude::*;

struct Site { tree: Tree, port: u16, _pyx: Pyx }

fn site(files: &[(&str, &str)]) -> Site {
    let (tree, port) = (Tree::new(files), free_port());
    let pyx = Pyx::start(&format!(
        r#"
file.send-gzip: ON
hosts:
  "localhost:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths: {{"/": {{file.dir: "{}", file.index: [index.html, second.html]}}}}
"#, tree.path().display()), &[port]);
    Site { tree, port, _pyx: pyx }
}

impl Site {
    fn get(&self, target: &str, headers: &str) -> Reply {
        request(self.port, "GET", target, &format!("localhost:{}", self.port), headers, b"")
    }
}

/// RFC 9110 single-range semantics. None means unsatisfiable.
fn expected(first: Option<u64>, last: Option<u64>, len: u64) -> Option<(u64, u64)> {
    match (first, last) {
        (Some(f), l) if f < len => Some((f, l.unwrap_or(u64::MAX).min(len - 1))),
        (None, Some(n)) if n > 0 && len > 0 => Some((len.saturating_sub(n), len - 1)),
        _ => None,
    }
}

#[test]
fn ranges_match_reference_slice() {
    let s = site(&[]);
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        failure_persistence: None, ..ProptestConfig::default()
    });
    let num = || prop_oneof![0u64..40, Just(u64::MAX)];
    let range = prop_oneof![
        num().prop_map(|first| (Some(first), None)),
        num().prop_map(|suffix| (None, Some(suffix))),
        (num(), num()).prop_map(|(a, b)| (Some(a.min(b)), Some(a.max(b)))),
    ];
    runner.run(&(0usize..30, range), |(len, (a, b))| {
        let data: Vec<u8> = (0..len as u8).map(|i| b'A' + i).collect();
        let name = format!("f{len}");
        if !s.tree.path().join(&name).exists() { s.tree.file(&name, &data); }
        let f = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_default();
        let r = s.get(&format!("/{name}"), &format!("Range: bytes={}-{}\r\n", f(a), f(b)));
        match expected(a, b, len as u64) {
            Some((x, y)) => {
                prop_assert_eq!(r.status, 206);
                prop_assert_eq!(&r.body, &data[x as usize..=y as usize]);
                let want = format!("bytes {x}-{y}/{len}");
                prop_assert_eq!(r.header("content-range"), Some(want.as_str()));
            }
            None => prop_assert_eq!(r.status, 416),
        }
        Ok(())
    }).unwrap();
}

#[test]
fn malformed_or_multi_ranges_return_the_whole_file() {
    let s = site(&[("f", "0123456789")]);
    for v in ["bytes=", "bytes=a-b", "bytes=5-2", "items=0-1", "bytes=0-1,3-4", "bytes 0-1", "bytes=0-1-2", "bytes=99999999999999999999-"] {
        let r = s.get("/f", &format!("Range: {v}\r\n"));
        assert_eq!((r.status, r.text().as_str()), (200, "0123456789"), "{v}");
    }
}

#[test]
fn stale_if_range_returns_the_whole_file() {
    let s = site(&[("f", "0123456789")]);
    assert_eq!(s.get("/f", "Range: bytes=0-1\r\nIf-Range: \"stale\"\r\n").status, 200);
    let etag = s.get("/f", "").header("etag").unwrap().to_string();
    assert_eq!(s.get("/f", &format!("Range: bytes=0-1\r\nIf-Range: {etag}\r\n")).status, 206);
}

#[test]
fn conditional_requests() {
    let s = site(&[("f", "data")]);
    let first = s.get("/f", "");
    let (etag, date) = (first.header("etag").unwrap(), first.header("last-modified").unwrap());
    let mut wrong = Vec::new();
    for (h, want) in [
        (format!("If-None-Match: {etag}\r\n"), 304), ("If-None-Match: *\r\n".into(), 304),
        (format!("If-None-Match: \"a\", {etag}\r\n"), 304), (format!("If-None-Match: W/{etag}\r\n"), 304),
        ("If-None-Match: \"a\"\r\n".into(), 200), (format!("If-Modified-Since: {date}\r\n"), 304),
        ("If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n".into(), 200),
        ("If-Modified-Since: garbage\r\n".into(), 200),
        (format!("If-None-Match: \"a\"\r\nIf-Modified-Since: {date}\r\n"), 200),
    ] {
        let got = s.get("/f", &h).status;
        if got != want { wrong.push((h, got, want)); }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn gzip_negotiation() {
    let s = site(&[("a.js", "PLAIN"), ("a.js.gz", "GZIPPED"), ("t.tar.gz", "TARBALL")]);
    for (accept, want) in [("gzip", "GZIPPED"), ("br, gzip;q=0.5", "GZIPPED"), ("gzip;q=0", "PLAIN"), ("identity", "PLAIN")] {
        let r = s.get("/a.js", &format!("Accept-Encoding: {accept}\r\n"));
        assert_eq!(r.text(), want, "{accept}");
        assert!(r.header("vary").is_some_and(|v| v.eq_ignore_ascii_case("accept-encoding")), "{accept}");
        assert_eq!(r.header("content-encoding").is_some(), want == "GZIPPED");
    }
    let t = s.get("/t.tar.gz", "");
    assert_eq!((t.header("content-type"), t.header("content-encoding")), (Some("application/gzip"), None));
}

#[test]
fn head_matches_get() {
    let s = site(&[("f.txt", "hello"), ("index.html", "idx")]);
    for t in ["/f.txt", "/", "/missing"] {
        let g = s.get(t, "");
        let h = request(s.port, "HEAD", t, &format!("localhost:{}", s.port), "", b"");
        assert_eq!((h.status, h.body.len()), (g.status, 0), "{t}");
        assert_eq!(h.header("content-length"), g.header("content-length"), "{t}");
        assert_eq!(h.header("content-type"), g.header("content-type"), "{t}");
    }
}

#[test]
fn index_precedence_listing_off_and_methods() {
    let s = site(&[("both/index.html", "first"), ("both/second.html", "second"), ("two/second.html", "second"), ("none/x", "")]);
    assert_eq!(s.get("/both/", "").text(), "first");
    assert_eq!(s.get("/two/", "").text(), "second");
    let none = s.get("/none/", "");
    assert!(none.status == 404 || none.status == 403);
    for m in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "FOO"] {
        assert_eq!(request(s.port, m, "/both/", &format!("localhost:{}", s.port), "", b"").status, 405, "{m}");
    }
}

#[test]
fn index_that_is_a_directory_is_skipped() {
    let s = site(&[("d/index.html/x", ""), ("d/second.html", "second")]);
    assert_eq!(s.get("/d/", "").text(), "second");
}

#[test]
fn directory_without_slash_redirects() {
    let s = site(&[("d/index.html", "x")]);
    let r = s.get("/d?q=1", "");
    assert_eq!((r.status, r.header("location")), (301, Some("/d/?q=1")));
}

#[test]
fn truncating_or_deleting_a_file_mid_download_is_survivable() {
    use std::io::{Read, Write};
    let s = site(&[("ok", "fine")]);
    s.tree.file("big", &vec![b'x'; 32 * 1024 * 1024]);
    for step in 0..2 {
        let mut c = std::net::TcpStream::connect(addr(s.port)).unwrap();
        c.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        write!(c, "GET /big HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n", s.port).unwrap();
        c.read_exact(&mut [0; 1024]).unwrap();
        let p = s.tree.path().join("big");
        if step == 0 { std::fs::File::options().write(true).open(&p).unwrap().set_len(10).unwrap(); }
        else { std::fs::remove_file(&p).unwrap(); }
        let _ = c.read_to_end(&mut Vec::new());
        assert_eq!(s.get("/ok", "").text(), "fine");
        s.tree.file("big", &vec![b'x'; 32 * 1024 * 1024]);
    }
}

#[test]
fn slash_redirect_stays_on_this_site() {
    let s = site(&[("evil.test/index.html", "x"), ("a b/index.html", "x")]);
    for (target, want) in [("//evil.test", "/evil.test/"), ("/a%20b", "/a%20b/"), ("///evil.test?x", "/evil.test/?x")] {
        assert_eq!(s.get(target, "").header("location"), Some(want), "{target}");
    }
}

#[test]
fn not_modified_keeps_validators_and_405_names_methods() {
    let s = site(&[("a.js", "PLAIN"), ("a.js.gz", "GZIPPED")]);
    let plain = s.get("/a.js", "");
    let gzip = s.get("/a.js", "Accept-Encoding: gzip\r\n");
    assert_ne!(plain.header("etag"), gzip.header("etag"));
    let again = s.get("/a.js", &format!("If-None-Match: {}\r\n", plain.header("etag").unwrap()));
    assert_eq!((again.status, again.header("etag")), (304, plain.header("etag")));
    assert!(again.header("vary").is_some());
    let host = format!("localhost:{}", s.port);
    assert_eq!(request(s.port, "PUT", "/a.js", &host, "", b"").header("allow"), Some("GET, HEAD"));
}

#[test]
fn pipes_and_files_with_a_slash_are_not_served() {
    let s = site(&[("f.txt", "x")]);
    let pipe = s.tree.path().join("pipe");
    assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
    assert_eq!(s.get("/pipe", "").status, 404);
    assert_eq!(s.get("/f.txt/", "").status, 404);
}

#[test]
fn unreadable_directories_are_forbidden() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new(&[("locked/file", "secret")]);
    let locked = tree.path().join("locked");
    let mode = |m| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    if std::fs::read_dir(&locked).is_ok() {
        return mode(0o700); // root ignores permissions
    }
    let port = free_port();
    let root = tree.path().display();
    let _pyx = Pyx::start(
        &format!(
            "hosts:\n  \"localhost:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}}}\n    \
             paths: {{\"/\": {{file.dir: \"{root}\", file.dirlisting: ON}}}}\n"
        ),
        &[port],
    );
    let status = ["/locked/file", "/locked/"].map(|path| get(port, path).status);
    mode(0o700);
    assert_eq!(status, [403, 403]);
}
