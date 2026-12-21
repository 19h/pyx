//! Path parsing: every spelling of a path must be routed, authorised and served consistently.
mod common;
use common::*;
use proptest::prelude::*;

const PROTECTED: &str = "CANARY-PROTECTED";
const OUTSIDE: &str = "CANARY-OUTSIDE";

/// Spellings built from traversal x separator x position.
fn attacks(target: &str) -> Vec<String> {
    let dots = [
        "..", "%2e%2e", "%2E%2E", ".%2e", "%2e.", "%252e%252e", "..;", "%c0%ae%c0%ae", "..%00", ".", "%2e",
    ];
    let seps = ["/", "//", "///", "/./", "%2f", "%2F", "%5c", "\\"];
    let mut out = Vec::new();
    for d in dots {
        for s in seps {
            out.push(format!("/{d}{s}{target}"));
            out.push(format!("/pub{s}{d}{s}{target}"));
            out.push(format!("/pub/deep{s}{d}{s}{d}{s}{target}"));
            out.push(format!("/{target}{s}{d}{s}{target}"));
        }
    }
    let first = target.as_bytes()[0];
    for s in ["/", "//", "/./", "///"] {
        out.push(format!("{s}{target}"));
        out.push(format!("{s}%{first:02x}{}", &target[1..]));
        out.push(format!("{s}%{first:02X}{}", &target[1..]));
        out.push(format!("{s}%25{first:02x}{}", &target[1..]));
    }
    for tail in ["%", "%2", "%zz", "%+f", "%00", "%0d%0a", "/.", "/..", "/", ";a=b", "?x=/../"] {
        out.push(format!("/{target}{tail}"));
        out.push(format!("//{target}{tail}"));
    }
    out
}

fn site(tree: &Tree, port: u16, upstream: u16) -> String {
    let root = tree.path().join("root");
    let root = root.display();
    format!(
        r#"
file.send-gzip: ON
hosts:
  "localhost:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths:
      "/": {{file.dir: "{root}", file.dirlisting: ON}}
      "/private":
        file.dir: "{root}/private"
        basic-auth: {{users: {{alice: secret}}}}
  "proxy.test:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths:
      "/": {{proxy.reverse.url: "http://127.0.0.1:{upstream}"}}
      "/private":
        proxy.reverse.url: "http://127.0.0.1:{upstream}"
        basic-auth: {{users: {{alice: secret}}}}
"#
    )
}

fn tree() -> Tree {
    Tree::new(&[
        ("root/private/x", PROTECTED),
        ("root/pub/deep/y", "y"),
        ("root/pub/index.html", "pub"),
        ("outside/x", OUTSIDE),
        ("outside/index.html", OUTSIDE),
    ])
}

/// Independent model of what a normalising backend would do with a path.
fn backend_view(target: &str) -> String {
    let path = target.split('?').next().unwrap();
    let mut bytes = path.as_bytes().to_vec();
    let mut i = 0;
    while i + 2 < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if let (b'%', Some(h), Some(l)) = (bytes[i], hex(bytes[i + 1]), hex(bytes[i + 2])) {
            bytes.splice(i..i + 3, [(h * 16 + l) as u8]);
        }
        i += 1;
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let mut out: Vec<&str> = Vec::new();
    for seg in text.split('/') {
        match seg {
            "" | "." => {}
            ".." => { out.pop(); }
            s => out.push(s),
        }
    }
    out.join("/")
}

#[test]
#[ignore = "C1"]
fn static_protected_file_never_leaks() {
    let (tree, port) = (tree(), free_port());
    let _pyx = Pyx::start(&site(&tree, port, 1), &[port]);
    let all = attacks("private/x");
    assert!(all.len() > 350);
    let leaks: Vec<_> = all.iter().filter(|t| get(port, t).text().contains(PROTECTED)).collect();
    assert!(leaks.is_empty(), "{} leaks: {leaks:#?}", leaks.len());
}

#[test]
#[ignore = "C1"]
fn proxied_protected_path_never_reaches_backend() {
    let (tree, port, backend) = (tree(), free_port(), Backend::ok("ok"));
    let _pyx = Pyx::start(&site(&tree, port, backend.port), &[port]);
    for t in attacks("private/x") {
        request(port, "GET", &t, &format!("proxy.test:{port}"), "", b"");
    }
    let leaks: Vec<String> = backend
        .requests()
        .iter()
        .map(|r| r.split(' ').nth(1).unwrap().replace(&format!("http://127.0.0.1:{}", backend.port), ""))
        .filter(|t| { let v = backend_view(t); v == "private" || v.starts_with("private/") })
        .collect();
    assert!(leaks.is_empty(), "{} leaks: {leaks:#?}", leaks.len());
}

#[test]
fn nothing_outside_the_root_is_served() {
    let (tree, port) = (tree(), free_port());
    let _pyx = Pyx::start(&site(&tree, port, 1), &[port]);
    for t in attacks("outside/x").iter().chain(&attacks("../outside/x")) {
        let reply = get(port, t);
        assert!(!reply.text().contains(OUTSIDE), "{t} escaped the root");
        assert!(reply.status < 500, "{t} -> {}", reply.status);
    }
}

#[test]
#[ignore = "M-static: index and .gz symlinks escape the root"]
fn symlinks_cannot_leave_the_root() {
    use std::os::unix::fs::symlink;
    let (tree, port) = (tree(), free_port());
    let root = tree.path().join("root");
    let out = tree.path().join("outside");
    symlink(out.join("x"), root.join("file-link")).unwrap();
    symlink(&out, root.join("dir-link")).unwrap();
    symlink(root.join("file-link"), root.join("chain")).unwrap();
    symlink(root.join("loop"), root.join("loop")).unwrap();
    std::fs::create_dir(root.join("idx")).unwrap();
    symlink(out.join("x"), root.join("idx/index.html")).unwrap();
    tree.file("root/plain.txt", b"plain");
    symlink(out.join("x"), root.join("plain.txt.gz")).unwrap();
    let _pyx = Pyx::start(&site(&tree, port, 1), &[port]);
    let mut leaks = Vec::new();
    for t in ["/file-link", "/dir-link/", "/dir-link/x", "/chain", "/loop", "/idx/", "/idx/index.html", "/plain.txt"] {
        let r = request(port, "GET", t, &format!("localhost:{port}"), "Accept-Encoding: gzip\r\n", b"");
        assert!(r.status < 500, "{t} -> {}", r.status);
        if r.text().contains(OUTSIDE) { leaks.push(t); }
    }
    assert!(leaks.is_empty(), "{leaks:?}");
}

#[test]
fn size_limits_do_not_break_the_server() {
    let (tree, port) = (tree(), free_port());
    let _pyx = Pyx::start(&site(&tree, port, 1), &[port]);
    for t in [
        format!("/{}", "a".repeat(255)), format!("/{}", "a".repeat(256)),
        format!("/{}", "b".repeat(8 * 1024)), format!("/{}", "c".repeat(65_000)),
        "/d".repeat(10_000), "/..".repeat(10_000), "/%2e%2e".repeat(5_000), "/".repeat(20_000),
    ] {
        let r = get(port, &t);
        assert!(r.status < 500, "{}... ({} bytes) -> {}", &t[..8.min(t.len())], t.len(), r.status);
    }
    assert_eq!(get(port, "/pub/deep/y").text(), "y");
}

#[test]
#[ignore = "M-static: %+f accepted as an escape"]
fn only_two_hex_digits_form_an_escape() {
    let (tree, port) = (tree(), free_port());
    tree.file("root/n%+fx", b"literal");
    let _pyx = Pyx::start(&site(&tree, port, 1), &[port]);
    assert_eq!(get(port, "/n%+fx").text(), "literal");
}

/// Reference model for longest-prefix routing.
fn model<'a>(routes: &'a [String], path: &str) -> Option<&'a String> {
    routes.iter().filter(|r| {
        let base = r.trim_end_matches('/');
        path == base || path.starts_with(&format!("{base}/"))
    }).max_by_key(|r| r.trim_end_matches('/').len())
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn router_agrees_with_reference_model(
        routes in proptest::collection::btree_set("(/[ab]{1,2}){1,3}", 1..6),
        path in "(/[ab]{1,3}){1,4}/?",
    ) {
        use pyx::config::*;
        let routes: Vec<String> = routes.into_iter().collect();
        let host = ResolvedHost {
            headers: HeaderRules::default(),
            routes: routes.iter().map(|p| ResolvedRoute {
                path: p.clone(), action: RouteAction::Status, headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(), auth: None, expires: None, minify: None,
            }).collect(),
        };
        let got = pyx::routing::RouteMatcher::new(&host).match_path(&path).map(|m| m.matched_path);
        prop_assert_eq!(got.as_ref(), model(&routes, &path));
    }
}
