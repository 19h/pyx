//! File, folder, route and upstream names with special characters, over every protocol.
mod common;
use common::*;
use futures_util::StreamExt;
use proptest::prelude::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

fn escape(name: &[u8], keep: impl Fn(u8) -> bool, lower: bool) -> String {
    name.iter()
        .map(|b| match (keep(*b), lower) {
            (true, _) => (*b as char).to_string(),
            (false, true) => format!("%{b:02x}"),
            (false, false) => format!("%{b:02X}"),
        })
        .collect()
}

fn encode(name: &[u8]) -> String {
    escape(name, |b| b.is_ascii_alphanumeric() || b"-._~".contains(&b), false)
}

/// Every way a client may write a name
fn spellings(name: &[u8]) -> Vec<String> {
    vec![
        encode(name),
        escape(name, |b| b.is_ascii_alphanumeric(), true),
        escape(name, |_| false, false),
        // Only what cannot be sent as it is
        escape(name, |b| b.is_ascii_graphic() && !b"%?#<>`".contains(&b), false),
    ]
}

fn special_names() -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    for b in (1..=0x7f).filter(|b| *b != b'/' && !u8::is_ascii_alphanumeric(b)) {
        if b != b'.' {
            names.push([&[b], &b"start"[..]].concat());
        }
        names.push([b"mid", &[b][..], b"dle"].concat());
        names.push([&b"end"[..], &[b]].concat());
    }
    for name in [
        "+", "%", "!", ";", "-", "$", "#", "&", "=", "~", " ", "\\", "100%", "100%25", "%25", "%2F", "%2e%2e",
        "a%2Fb", "a+b%2Bc", "v1.0;x=$y!#z", "a b", "a+b", "a%20b", "a\\.", "a\\..", "a\\..;b", "a\\..\\b", "a;..",
        "a..", "a.;b", "$HOME", "${x}", "$(id)", "%s%n", "%%", "a%", "a%2", "%zz", "a?b#c", "?sort=size", "-rf",
        "--", "!important", "a,b", "é", "e\u{301}", "🦀", "\u{202e}x", "+.gz", "a#b.tar.gz", "&amp;", "&#39;",
    ] {
        names.push(name.as_bytes().to_vec());
    }
    names.push(b"latin\xe9".to_vec());
    names.push(b"\xff\xfe".to_vec());
    names.push([b"%".repeat(100), b"#".repeat(100), b"+".repeat(50)].concat());
    names
}

struct Site {
    plain: u16,
    tls: u16,
    backend: Backend,
    _dir: tempfile::TempDir,
    pyx: Pyx,
}

/// Serve the same paths with and without TLS. `paths` is YAML; `{UP}` is the backend's address.
fn site(paths: &str) -> Site {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key, _) = cert(dir.path(), "a", &["a.test"]);
    let (plain, tls, backend) = (free_port(), free_port(), Backend::ok("from backend"));
    let paths = paths.replace("{UP}", &format!("127.0.0.1:{}", backend.port));
    let yaml = format!(
        r#"
http3-enabled: ON
file.send-gzip: ON
hosts:
  "a.test:{plain}":
    listen: {{host: 127.0.0.1, port: {plain}}}
    paths: {{{paths}}}
  "a.test:{tls}":
    listen: {{host: 127.0.0.1, port: {tls}, ssl: {{certificate-file: "{}", key-file: "{}"}}}}
    paths: {{{paths}}}
"#,
        cert.display(),
        key.display()
    );
    let pyx = Pyx::start(&yaml, &[plain, tls]);
    Site { plain, tls, backend, _dir: dir, pyx }
}

impl Site {
    async fn client(&self, protocol: Protocol) -> Client {
        let port = if protocol == Protocol::Http1 { self.plain } else { self.tls };
        Client::connect(protocol, port, "a.test").await
    }
}

fn files_at(prefix: &str, tree: &Tree) -> String {
    let dir = tree.path().display();
    format!("{}: {{file.dir: \"{dir}\", file.dirlisting: ON}}", yaml_string(prefix))
}

/// JSON strings are valid YAML.
fn yaml_string(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

/// GET many targets at once; panics with a list of all mismatches.
async fn expect_all(client: &Client, wanted: Vec<(String, u16, Vec<u8>)>) {
    let wrong: Vec<String> = futures_util::stream::iter(wanted)
        .map(|(target, status, body)| async move {
            let reply = client.get(&target).await;
            (reply.status != status || (status == 200 && reply.body != body))
                .then(|| format!("{target:?}: {} {:?}", reply.status, reply.text().chars().take(40).collect::<String>()))
        })
        .buffer_unordered(32)
        .filter_map(|wrong| async { wrong })
        .collect()
        .await;
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn files_and_folders_with_any_name_are_served() {
    let tree = Tree::new(&[]);
    let names = special_names();
    for (i, name) in names.iter().enumerate() {
        let name = OsStr::from_bytes(name);
        tree.file(PathBuf::from("files").join(name), format!("file {i}").as_bytes());
        tree.file(PathBuf::from("dirs").join(name).join("leaf"), format!("leaf {i}").as_bytes());
        tree.file(PathBuf::from("idx").join(name).join("index.html"), format!("index {i}").as_bytes());
    }
    let site = site(&files_at("/", &tree));
    let site = &site;
    futures_util::future::join_all(PROTOCOLS.map(|protocol| {
        let mut wanted = Vec::new();
        for (i, name) in names.iter().enumerate() {
            for name in spellings(name) {
                wanted.push((format!("/files/{name}"), 200, format!("file {i}").into_bytes()));
                wanted.push((format!("/files/{name}?a=%2F&b+c"), 200, format!("file {i}").into_bytes()));
                wanted.push((format!("/dirs/{name}/leaf"), 200, format!("leaf {i}").into_bytes()));
                wanted.push((format!("/idx/{name}/"), 200, format!("index {i}").into_bytes()));
                wanted.push((format!("/files/{name}-missing"), 404, vec![]));
            }
        }
        async move { expect_all(&site.client(protocol).await, wanted).await }
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn names_that_look_alike_stay_distinct() {
    let tree = Tree::new(&[
        ("a+b", "plus"), ("a b", "space"), ("a%20b", "literal %20"), ("a%2Bb", "literal %2B"),
        ("c/d", "nested"), ("c%2Fd", "literal %2F"), ("e;f", "semicolon"), ("e", "plain e"),
        ("g#h", "hash"), ("g", "plain g"), ("i?j", "question"), ("i", "plain i"), ("k%", "percent"), ("k%25", "percent 25"),
    ]);
    let site = site(&files_at("/", &tree));
    for protocol in PROTOCOLS {
        let wanted = [
            ("/a+b", "plus"), ("/a%2Bb", "plus"), ("/a%20b", "space"), ("/a%2520b", "literal %20"),
            ("/a%252Bb", "literal %2B"), ("/c/d", "nested"), ("/c%252Fd", "literal %2F"),
            ("/e;f", "semicolon"), ("/e%3Bf", "semicolon"), ("/e", "plain e"),
            ("/g%23h", "hash"), ("/i%3Fj", "question"), ("/i?j", "plain i"),
            ("/k%25", "percent"), ("/k%2525", "percent 25"),
        ];
        let mut wanted: Vec<_> =
            wanted.map(|(t, body)| (t.to_string(), 200, body.as_bytes().to_vec())).into();
        // An encoded slash separates nothing.
        wanted.push(("/c%2Fd".into(), 403, vec![]));
        expect_all(&site.client(protocol).await, wanted).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_keep_name_and_query() {
    let tree = Tree::new(&[]);
    let names = special_names();
    for name in &names {
        tree.file(PathBuf::from(OsStr::from_bytes(name)).join("leaf"), b"x");
    }
    let site = site(&files_at("/", &tree));
    for protocol in PROTOCOLS {
        let client = site.client(protocol).await;
        for name in &names {
            let want = format!("/{}/?q=%23+&x", encode(name));
            for spelling in spellings(name) {
                let reply = client.get(&format!("/{spelling}?q=%23+&x")).await;
                assert_eq!(reply.status, 301, "{spelling}");
                assert_eq!(reply.header("location"), Some(want.as_str()), "{protocol:?}");
            }
        }
    }
}

/// Direct links to the entries of a listing
fn links(html: &str) -> Vec<String> {
    let all: Vec<_> = html.split("<a href=\"").skip(1).filter_map(|a| a.split_once("\" class=\"")).collect();
    let entries = all.iter().enumerate().filter(|(_, (_, rest))| rest.starts_with("entry "));
    // The link to a preview is followed by the one to the file.
    entries.map(|(i, (href, _))| if href.starts_with('?') { all[i + 1].0 } else { href }.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_and_parent_links_work() {
    let tree = Tree::new(&[]);
    for (i, name) in special_names().iter().enumerate() {
        tree.file(PathBuf::from(OsStr::from_bytes(name)).join(OsStr::from_bytes(name)), format!("{i}").as_bytes());
    }
    let site = site(&files_at("/", &tree));
    for protocol in PROTOCOLS {
        let client = site.client(protocol).await;
        let top = client.get("/").await.text();
        let mut seen = std::collections::HashSet::new();
        for folder in links(&top) {
            let page = client.get(&folder).await.text();
            assert!(page.contains("<a href=\"/\" rel=\"up\">"), "{folder}");
            let inner = links(&page);
            assert_eq!(inner.len(), 1, "{folder}");
            // The file has the name of its folder.
            assert_eq!(inner[0], format!("{folder}{}", folder.trim_matches('/')));
            seen.insert(client.get(&inner[0]).await.text().parse::<usize>().unwrap());
        }
        assert_eq!(seen.len(), special_names().len(), "{protocol:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn variants_ranges_and_types() {
    let tree = Tree::new(&[]);
    let stems = ["a+b", "a%b", "a;b", "a!b", "a$b", "a#b", "a-b", "a.b", "a b", "é", "a\\b", "a?b"];
    for stem in stems {
        tree.file(format!("{stem}.css"), b"0123456789");
        tree.file(format!("{stem}.css.gz"), b"compressed");
    }
    let site = site(&files_at("/", &tree));
    for protocol in PROTOCOLS {
        let client = site.client(protocol).await;
        for stem in stems {
            let target = format!("/{}.css", encode(stem.as_bytes()));
            let send = |method, headers| {
                let (client, target) = (&client, &target);
                async move { client.send(method, target, headers, b"").await.unwrap() }
            };
            let gz = send("GET", &[("accept-encoding", "gzip")]).await;
            assert_eq!((gz.text().as_str(), gz.header("content-encoding")), ("compressed", Some("gzip")));
            let part = send("GET", &[("range", "bytes=2-4")]).await;
            assert_eq!((part.status, part.text().as_str()), (206, "234"));
            assert_eq!(part.header("content-range"), Some("bytes 2-4/10"));
            let head = send("HEAD", &[]).await;
            assert_eq!((head.status, head.header("content-length")), (200, Some("10")));
            for reply in [&gz, &part, &head] {
                assert_eq!(reply.header("content-type"), Some("text/css"), "{target}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn route_patterns_and_directories() {
    let names = ["a+b", "a%b", "100%25", "a;b=c", "a!b", "a$b", "a#b", "a-b", "a.b", "a b", "é", "a?b", "a&b", "a'b", "\"q\"", "a\\b", "~x", "{x}", "[x]"];
    let tree = Tree::new(&[]);
    let mut paths = Vec::new();
    for (i, name) in names.iter().enumerate() {
        tree.file(format!("{name}/f+f"), format!("{i}").as_bytes());
        let dir = tree.path().join(name);
        let dir = yaml_string(dir.to_str().unwrap());
        // Route patterns are written like URLs, so a literal % is %25.
        for (kind, pattern) in [("plain", name.replace('%', "%25")), ("enc", encode(name.as_bytes()))] {
            let pattern = yaml_string(&format!("/{kind}/{pattern}"));
            paths.push(format!("{pattern}: {{file.dir: {dir}, file.dirlisting: ON}}"));
        }
        let private = yaml_string(&format!("/private/{}", encode(name.as_bytes())));
        paths.push(format!("{private}: {{file.dir: {dir}, basic-auth: {{users: {{alice: secret}}}}}}"));
    }
    paths.push(files_at("/private", &tree));
    let site = site(&paths.join(", "));
    for protocol in PROTOCOLS {
        let client = site.client(protocol).await;
        let mut wanted = Vec::new();
        for (i, name) in names.iter().enumerate() {
            for s in spellings(name.as_bytes()) {
                for kind in ["plain", "enc"] {
                    wanted.push((format!("/{kind}/{s}/f+f"), 200, format!("{i}").into_bytes()));
                }
                for path in [format!("{s}/f+f"), format!("{s}/"), s.clone(), format!("/{s}//f%2Bf"), format!("x/../{s}/f+f")] {
                    wanted.push((format!("/private/{path}"), 401, vec![]));
                }
            }
            let listing = client.get(&format!("/enc/{}/", encode(name.as_bytes()))).await.text();
            let link = links(&listing).pop().unwrap();
            wanted.push((link, 200, format!("{i}").into_bytes()));
        }
        expect_all(&client, wanted).await;
        let reply = client.send("GET", "/private/a%2Bb/f+f", &[("authorization", "Basic YWxpY2U6c2VjcmV0")], b"").await;
        assert_eq!(reply.unwrap().text(), "0");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn upstreams_get_the_path_the_client_sent() {
    let site = site(
        r#""/": {proxy.reverse.url: "http://{UP}"},
           "/my-app": {proxy.reverse.url: "http://{UP}/my%2Dapp"},
           "/caf%c3%a9": {proxy.reverse.url: "http://{UP}/caf%C3%A9/"},
           "/x": {proxy.reverse.url: "http://{UP}/a+b;c=$d%20e"}"#,
    );
    let mut cases: Vec<(String, String)> = Vec::new();
    for b in (0x21..=0x7eu8).filter(|b| !b.is_ascii_alphanumeric() && *b != b'/') {
        let escaped = format!("%{b:02X}");
        // Characters that never need escapes lose them; all others stay as they are.
        let want = if b"-._~".contains(&b) { (b as char).to_string() } else { escaped.clone() };
        cases.push((format!("/p/a{escaped}b?q={escaped}"), format!("/p/a{want}b?q={escaped}")));
        if !b"%?#<>`".contains(&b) {
            let c = b as char;
            // A raw quote is not valid in a query.
            let query = if c == '"' { ' ' } else { c }.to_string().replace(' ', "%22");
            cases.push((format!("/p/a{c}b?q={query}+"), format!("/p/a{c}b?q={query}+")));
        }
    }
    for (sent, want) in [
        ("/p/%2b%c3%a9%20", "/p/%2b%c3%a9%20"),
        ("/p/100%?100%", "/p/100%25?100%"),
        ("/p/%zz", "/p/%25zz"),
        ("/p/a%2Fb", "/p/a%2Fb"),
        ("/p/a//b;v=1/", "/p/a//b;v=1/"),
        ("/p/?", "/p/?"),
        ("/my-app/a+b", "/my-app/a+b"),
        ("/my%2Dapp/a+b", "/my-app/a+b"),
        ("/caf%C3%A9/x", "/caf%C3%A9/x"),
        ("/caf%c3%a9/x", "/caf%c3%a9/x"),
        ("/x/y#z", "/a+b;c=$d%20e/x/y"),
        ("/x/y%23z", "/a+b;c=$d%20e/x/y%23z"),
    ] {
        cases.push((sent.into(), want.into()));
    }
    for protocol in PROTOCOLS {
        let client = site.client(protocol).await;
        for (sent, want) in &cases {
            let before = site.backend.requests().len();
            assert_eq!(client.get(sent).await.status, 200, "{sent}");
            let seen = site.backend.requests()[before].clone();
            assert_eq!(seen.split(' ').nth(1), Some(want.as_str()), "{protocol:?} {sent}");
        }
        // Some upstreams would read these as "..".
        let before = site.backend.requests().len();
        for sent in ["/p/..%5cx", "/p/..\\x", "/p/a%5C../x", "/p/..;/x", "/p/..%2fx"] {
            assert_eq!(client.get(sent).await.status, 400, "{sent}");
        }
        assert_eq!(site.backend.requests().len(), before);
    }
}

#[test]
fn quick_server_mode() {
    let tree = Tree::new(&[]);
    let names = special_names();
    let root = tree.path().join("root +%#;$!");
    for (i, name) in names.iter().enumerate() {
        tree.file(root.join(OsStr::from_bytes(name)), format!("{i}").as_bytes());
    }
    let port = free_port();
    let mut child = std::process::Command::new(bin())
        .arg("--serve").arg(&root).args(["--port", &port.to_string()])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    while std::net::TcpStream::connect(addr(port)).is_err() {
        assert!(child.try_wait().unwrap().is_none());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let result = std::panic::catch_unwind(|| {
        for (i, name) in names.iter().enumerate() {
            for spelling in spellings(name) {
                assert_eq!(get(port, &format!("/{spelling}")).text(), i.to_string(), "{spelling}");
            }
        }
        assert_eq!(links(&get(port, "/").text()).len(), names.len());
    });
    child.kill().unwrap();
    child.wait().unwrap();
    result.unwrap();
}

/// Any name Linux allows, except hidden ones
fn any_name() -> impl Strategy<Value = Vec<u8>> {
    let special = proptest::sample::select(b"+%!;-.$#?&=\\ \"'<>`~@:,[]{}|^*()\n\t25Fe".to_vec());
    let byte = prop_oneof![3 => special, 1 => any::<u8>()];
    proptest::collection::vec(byte, 1..40)
        .prop_filter("not a visible name", |n| n[0] != b'.' && !n.contains(&0) && !n.contains(&b'/'))
}

#[test]
fn any_visible_name_is_listed_and_served() {
    let tree = Tree::new(&[]);
    let site = site(&files_at("/", &tree));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let clients = PROTOCOLS.map(|p| runtime.block_on(site.client(p)));
    let config = ProptestConfig { failure_persistence: None, ..ProptestConfig::default() };
    proptest!(config, |(folder in any_name(), name in any_name())| {
        let path = PathBuf::from(OsStr::from_bytes(&folder)).join(OsStr::from_bytes(&name));
        tree.file(&path, &name);
        runtime.block_on(async {
            for client in &clients {
                let url = format!("/{}/", encode(&folder));
                let listed = links(&client.get(&url).await.text());
                prop_assert_eq!(listed.len(), 1);
                let reply = client.get(&listed[0]).await;
                prop_assert_eq!((reply.status, &reply.body), (200, &name), "{}", &listed[0]);
            }
            Ok(())
        })?;
        std::fs::remove_dir_all(tree.path().join(OsStr::from_bytes(&folder))).unwrap();
    });
    drop(site.pyx);
}
