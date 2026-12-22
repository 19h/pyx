//! Listing styles: settings, previews, filters, and what previews may not reveal.
mod common;
use common::*;
use std::time::{Duration, SystemTime};

const STYLES: [&str; 5] = ["halves", "axis", "lattice", "mosaic", "months"];

/// Text that only the page of this style contains
fn style_of(html: &str) -> &'static str {
    let marks = ["<main class=\"ls\">", "<div class=\"ax th\">", "<main class=\"la six\">", "<main class=\"mo\"", "<nav class=\"mt\""];
    let found: Vec<_> = (0..5).filter(|i| html.contains(marks[*i])).collect();
    assert_eq!(found.len(), 1, "{html}");
    STYLES[found[0]]
}

fn start(global: &str, host: &str, paths: &str) -> (Pyx, u16) {
    let port = free_port();
    let yaml = format!(
        "{global}\nhosts:\n  \"localhost:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}}}\n    {host}\n    paths: {{{paths}}}\n"
    );
    (Pyx::start(&yaml, &[port]), port)
}

fn files(path: &str, tree: &Tree, more: &str) -> String {
    format!("\"{path}\": {{file.dir: \"{}\", file.dirlisting: ON{more}}}", tree.path().display())
}

#[test]
fn most_specific_style_wins() {
    let tree = Tree::new(&[("a/b/c/x", ""), ("ab/x", ""), ("p q/x", "")]);
    let paths = [
        files("/", &tree, ", file.dirlisting.style: {/a: lattice, /a/b/: Mosaic, '/p q': months}"),
        files("/one", &tree, ", file.dirlisting.style: months"),
        files("/two", &tree, ""),
    ].join(", ");
    let (_pyx, port) = start("file.dirlisting.style: {/two/a: halves, /: axis}", "file.dirlisting.style: {/two/ab: mosaic}", &paths);
    for (url, want) in [
        ("/", "axis"), ("/a/", "lattice"), ("/a/b/", "mosaic"), ("/a/b/c/", "mosaic"), ("/ab/", "axis"),
        ("/p%20q/", "months"), ("/one/", "months"), ("/one/a/", "months"),
        ("/two/", "axis"), ("/two/a/", "halves"), ("/two/ab/", "mosaic"),
        ("/?style=halves", "halves"), ("/one/?style=nonsense", "months"),
    ] {
        assert_eq!(style_of(&get(port, url).text()), want, "{url}");
    }
    let page = get(port, "/a/?style=mosaic&sort=size&dir=desc&q=b").text();
    assert!(page.contains("href=\"/a/b/?style=mosaic\"") && page.contains("href=\"/?style=mosaic\" rel=\"up\""));
    let (_pyx, port) = start("", "", &files("/", &tree, ""));
    assert_eq!(style_of(&get(port, "/").text()), "halves");
}

#[test]
fn invalid_styles_are_config_errors() {
    let tree = Tree::new(&[]);
    for (style, message) in [
        ("round", "expected one of: halves, axis, lattice, mosaic, months"),
        ("{/a: round}", "expected one of"),
        ("{a: axis}", "is not a path"),
        ("{/other: axis}", "is not below this path"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("pyx.yml");
        let path = files("/files", &tree, &format!(", file.dirlisting.style: {style}"));
        std::fs::write(&config, format!("hosts: {{\"x:1\": {{listen: {{port: 1}}, paths: {{{path}}}}}}}")).unwrap();
        let out = std::process::Command::new(bin()).arg("-t").arg("-c").arg(&config).output().unwrap();
        let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        assert!(!out.status.success() && text.contains(message), "{style}: {text}");
    }
}

#[test]
fn every_style_shows_previews_and_filters_without_scripts() {
    let tree = Tree::new(&[
        ("notes & <b>.txt", "first\n<script>alert(1)</script>"), ("photo.png", "x"), ("clip.mp4", "x"),
        ("song.mp3", "x"), ("pack.zip", "x"), ("binary.txt", "a\0b"), ("sub/x", ""),
    ]);
    std::fs::write(tree.path().join("long.log"), "é".repeat(200_000)).unwrap();
    let (_pyx, port) = start("", "", &files("/", &tree, ""));
    std::thread::scope(|s| for style in STYLES {
        s.spawn(move || {
            let page = |query: &str| {
                let reply = get(port, &format!("/?style={style}&{query}"));
                assert_eq!(reply.status, 200);
                assert_eq!(reply.header("content-length").unwrap(), reply.body.len().to_string());
                let text = reply.text();
                assert_eq!(style_of(&text), style);
                assert!(!text.contains("<script") && !text.contains("javascript:") && !text.contains(" on"), "{style} {query}");
                text
            };
            let text = page("view=notes+%26+%3Cb%3E.txt");
            assert!(text.contains("\nfirst\n&lt;script&gt;alert(1)&lt;/script&gt;</pre>"), "{style}");
            assert!(page("view=photo.png").contains("src=\"/photo.png\" alt=\"photo.png\""));
            assert!(page("view=clip.mp4").contains("<video src=\"/clip.mp4\" controls"));
            assert!(page("view=song.mp3").contains("<audio src=\"/song.mp3\" controls"));
            assert!(page("view=binary.txt").contains("No preview"));
            let long = page("view=long.log");
            assert!(long.contains("Only the beginning") && long.len() < 200_000);
            for query in ["view=pack.zip", "view=missing", "view=sub", "view=..%2Fx", "view="] {
                assert!(!page(query).contains("<pre"), "{style} {query}");
            }
            let filtered = page("q=PHO");
            assert!(filtered.contains("<mark>pho</mark>to.png") && !filtered.contains("pack.zip"));
            assert!(filtered.contains("name=\"q\" value=\"PHO\"") && filtered.contains("type=\"hidden\" name=\"style\""));
            assert!(page("q=nothing-like-it").contains("No match"));
        });
    });
}

/// The listing of a public folder must not show what needs a password on its own path.
#[test]
fn previews_and_sizes_respect_other_routes() {
    let tree = Tree::new(&[("secret.txt", "TOPSECRET"), ("private/README", "TOPSECRET"), ("open/deep/x", "12"), ("readme.md", "TOPSECRET")]);
    std::fs::write(tree.path().join("private/big"), vec![0; 5 << 20]).unwrap();
    std::fs::write(tree.path().join("open/deep/big"), vec![0; 5 << 20]).unwrap();
    std::fs::write(tree.path().join("open/seen"), vec![0; 3 << 20]).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", tree.path().join("passwd.txt")).unwrap();
    let auth = ", basic-auth: {users: {alice: secret}}";
    let paths = [
        files("/", &tree, ""), files("/secret%2Etxt", &tree, auth), files("/readme.md", &tree, auth),
        files("/private", &tree, auth), files("/open/deep", &tree, auth),
    ].join(", ");
    let (_pyx, port) = start("", "", &paths);
    assert_eq!(get(port, "/secret.txt").status, 401);
    assert_eq!(get(port, "/private/?style=axis&view=README").status, 401);
    for style in STYLES {
        for view in ["secret.txt", "readme.md", "private%2FREADME", "passwd.txt", ""] {
            let text = get(port, &format!("/?style={style}&view={view}")).text();
            assert!(!text.contains("TOPSECRET") && !text.contains("root:"), "{style} {view}");
            assert!(!text.contains("5.0 MB") && !text.contains("8.0 MB"), "{style} {view}");
        }
    }
    assert!(get(port, "/?style=mosaic").text().contains("3.0 MB"));
}

#[test]
fn months_select_and_step_within_the_selection() {
    let tree = Tree::new(&[]);
    let now = SystemTime::now();
    for (name, days) in [("a.txt", 0), ("b.txt", 0), ("old.txt", 2000), ("older.txt", 3000)] {
        tree.file(name, b"x");
        let file = std::fs::File::options().write(true).open(tree.path().join(name)).unwrap();
        file.set_modified(now - Duration::from_secs(days * 86_400)).unwrap();
    }
    let (_pyx, port) = start("file.dirlisting.style: months", "", &files("/", &tree, ""));
    let has = |text: &str, name: &str| text.contains(&format!("<span class=\"name\">{name}</span>"));
    let all = get(port, "/").text();
    assert!(has(&all, "a.txt") && has(&all, "old.txt") && all.contains("href=\"?month=earlier\""));
    let early = get(port, "/?month=earlier").text();
    assert!(!has(&early, "a.txt") && has(&early, "old.txt") && has(&early, "older.txt"));
    let view = get(port, "/?month=earlier&view=old.txt").text();
    assert!(view.contains("<span class=\"d\">Previous</span>"));
    assert!(view.contains("<a href=\"?month=earlier&amp;view=older.txt\">Next</a>"));
}

#[test]
fn large_folders_are_complete_in_every_style() {
    let tree = Tree::new(&[]);
    for i in 0..3000 { std::fs::write(tree.path().join(format!("{i:04}.txt")), "").unwrap(); }
    for i in 0..300 { std::fs::create_dir(tree.path().join(format!("d{i}"))).unwrap(); }
    let (_pyx, port) = start("", "", &files("/", &tree, ""));
    for style in STYLES {
        let started = std::time::Instant::now();
        let text = get(port, &format!("/?style={style}")).text();
        assert_eq!(text.matches("class=\"entry ").count(), 3300, "{style}");
        assert!(started.elapsed() < Duration::from_secs(5), "{style}: {:?}", started.elapsed());
    }
}
