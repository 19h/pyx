//! Directory listings: every link must work, and no file name may inject markup.
mod common;
use common::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

fn site(tree: &Tree, port: u16, prefix: &str) -> String {
    format!(
        r#"
hosts:
  "localhost:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths: {{"{prefix}": {{file.dir: "{}", file.dirlisting: ON}}}}
"#,
        tree.path().display()
    )
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
        .replace("&#39;", "'").replace("&#96;", "`").replace("&amp;", "&")
}

const STYLES: [&str; 5] = ["halves", "axis", "lattice", "mosaic", "months"];

/// Link to the parent folder
fn parent_link(html: &str) -> Option<String> {
    let before = html.split_once("\" rel=\"up\"")?.0;
    Some(unescape(before.rsplit_once("href=\"")?.1))
}

/// (class, link to the file or folder itself, visible name) of each entry.
fn entries(html: &str) -> Vec<(String, String, String)> {
    let links: Vec<_> = html.split("<a href=\"").skip(1).filter_map(|a| a.split_once('"')).collect();
    links.iter().enumerate().filter_map(|(i, (href, rest))| {
        let class = rest.split_once("class=\"")?.1.split('"').next()?;
        class.starts_with("entry").then(|| {
            let name = rest.split_once("class=\"name\">").unwrap().1.split("</span>").next().unwrap();
            // The link to a preview is followed by the one to the file.
            let href = if href.starts_with('?') {
                assert!(links[i + 1].1.starts_with(" class=\"raw"), "{href}");
                links[i + 1].0
            } else {
                href
            };
            (class.to_string(), unescape(href), unescape(name))
        })
    }).collect()
}

fn names(html: &str) -> Vec<String> {
    entries(html).into_iter().map(|e| e.2).collect()
}

fn hostile_names() -> Vec<String> {
    let mut v: Vec<String> = [
        "plain.txt", "with space", "it's", "say \"hi\"", "<script>alert(1)<", "a&b", "a&amp;b", "hash#tag",
        "q?x=1", "100%", "%20", "%2e%2e", "a+b", "back\\slash", "new\nline", "tab\there", "semi;colon", "emoji 🦀",
        "\u{202e}rtl", "e\u{301}", "é", "-rf", "..name", "name..", "a:b", "[x]", "{y}", "`tick`", "=", "@at", "~t",
    ].iter().map(|s| s.to_string()).collect();
    v.push("L".repeat(255));
    v
}

#[test]
fn crawl_every_link_matches_disk() {
    for (prefix, style) in [("/", 0), ("/files", 1), ("/files/", 2), ("/", 3), ("/", 4)] {
        let style = STYLES[style];
        let tree = Tree::new(&[]);
        for (i, n) in hostile_names().iter().enumerate() {
            tree.file(n, format!("content {i}").as_bytes());
            if n.len() < 200 { tree.file(format!("sub dir's/{n}-d/leaf"), format!("leaf {i}").as_bytes()); }
        }
        let port = free_port();
        let _pyx = Pyx::start(&site(&tree, port, prefix), &[port]);
        let mut queue = vec![(format!("{}/", prefix.trim_end_matches('/')), tree.path().to_path_buf())];
        let mut files = 0;
        while let Some((url, dir)) = queue.pop() {
            let page = get(port, &format!("{}?style={style}", url.split('?').next().unwrap()));
            assert_eq!(page.status, 200, "{url}");
            let listed = entries(&page.text());
            let on_disk = std::fs::read_dir(&dir).unwrap()
                .filter(|e| !e.as_ref().unwrap().file_name().as_bytes().starts_with(b".")).count();
            assert_eq!(listed.len(), on_disk, "{url}");
            for (class, href, name) in listed {
                let path = href.split('?').next().unwrap();
                assert!(href.is_ascii() && !path.contains([' ', '#', '\'', '"', '<']), "{href}");
                let disk = dir.join(&name);
                if class.contains("dir") {
                    queue.push((href, disk));
                } else {
                    let r = get(port, &href);
                    assert_eq!((r.status, r.body), (200, std::fs::read(&disk).unwrap()), "{href}");
                    files += 1;
                }
            }
        }
        assert!(files >= 2 * hostile_names().len() - 3, "crawled only {files}");
    }
}

#[test]
fn hostile_names_and_paths_add_no_markup() {
    let evil = "\"><img src=x onerror=alert(1)>";
    let tree = Tree::new(&[]);
    tree.file(evil, b"");
    tree.file(format!("{evil}-d/leaf"), b"");
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    let enc: String = format!("{evil}-d").bytes().map(|b| format!("%{b:02X}")).collect();
    for t in ["/".to_string(), format!("/{enc}/"), "/?sort=%22%3E%3Cimg%3E&dir='%3Cimg".into(),
        "/?q=%22%3E%3Cimg&month=%22%3E%3Cimg&style=%3Cimg&view=%22%3E%3Cimg".into()] {
        let r = get(port, &t);
        assert_eq!(r.status, 200, "{t}");
        assert!(!r.text().contains("<img"), "{t}");
        assert!(!r.text().contains("<script"), "{t}");
    }
}

#[test]
fn sorting_covers_every_key_and_direction() {
    let tree = Tree::new(&[("b", "1"), ("A", "333"), ("c", "22"), ("Zdir/x", ""), ("adir/x", "")]);
    for (n, t) in [("b", 300), ("A", 100), ("c", 200)] {
        let f = std::fs::File::options().write(true).open(tree.path().join(n)).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t)).unwrap();
    }
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    for (q, want) in [
        ("", "A b c"), ("?sort=name&dir=asc", "A b c"), ("?sort=name&dir=desc", "c b A"),
        ("?sort=size", "b c A"), ("?sort=size&dir=desc", "A c b"),
        ("?sort=modified", "A c b"), ("?sort=modified&dir=desc", "b c A"),
        ("?sort=bogus&dir=bogus", "A b c"), ("?&&=&sort", "A b c"),
    ] {
        let got = names(&get(port, &format!("/{q}")).text());
        assert!(got[..2].iter().all(|n| n.ends_with("dir")), "directories first: {got:?}");
        assert_eq!(got[2..].join(" "), want, "{q}");
    }
}

fn parent(port: u16, url: &str) -> Option<String> {
    parent_link(&get(port, url).text())
}

#[test]
fn parent_links() {
    let tree = Tree::new(&[("a/b/x", ""), ("b/x", "")]);
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    assert_eq!(parent(port, "/"), None);
    assert_eq!(parent(port, "/a/").as_deref(), Some("/"));
    let up = parent(port, "/a/b/").unwrap();
    assert_eq!(names(&get(port, &up).text()), ["b"]);
}

#[test]
fn dot_segments_do_not_confuse_the_listing() {
    let tree = Tree::new(&[("a/x", ""), ("b/y", "")]);
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    assert_eq!(parent(port, "/b/.."), None);
}

#[test]
fn symlinked_directory_is_listed_as_directory() {
    let tree = Tree::new(&[("real/x", "")]);
    std::os::unix::fs::symlink(tree.path().join("real"), tree.path().join("link")).unwrap();
    std::os::unix::fs::symlink("/nonexistent", tree.path().join("broken")).unwrap();
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    let list = entries(&get(port, "/").text());
    assert_eq!(list.iter().find(|e| e.2 == "link").unwrap().0, "entry dir");
}

#[test]
fn non_utf8_names_are_reachable() {
    let tree = Tree::new(&[]);
    tree.file(OsStr::from_bytes(b"caf\xe9.txt"), b"latin1");
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    let list = entries(&get(port, "/").text());
    assert_eq!(get(port, &list[0].1).text(), "latin1");
}

#[test]
fn dotfiles_are_neither_listed_nor_served() {
    let tree = Tree::new(&[(".env", "SECRET"), (".git/config", "SECRET"), ("ok", "")]);
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    assert_eq!(names(&get(port, "/").text()), ["ok"]);
    for t in ["/.env", "/.git/config", "/%2eenv", "/.git/"] {
        assert_eq!(get(port, t).status, 404, "{t}");
    }
}

#[test]
fn empty_large_and_unreadable_directories() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new(&[]);
    for d in ["empty", "big", "locked"] { std::fs::create_dir(tree.path().join(d)).unwrap(); }
    for i in 0..10_000 { std::fs::write(tree.path().join(format!("big/{i:05}")), "").unwrap(); }
    let locked = tree.path().join("locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let root_user = std::fs::read_dir(&locked).is_ok();
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    assert!(names(&get(port, "/empty/").text()).is_empty());
    assert_eq!(names(&get(port, "/big/").text()).len(), 10_000);
    let r = get(port, "/locked/");
    assert!(root_user || r.status >= 400);
    assert!(!r.text().contains(&*tree.path().to_string_lossy()), "leaks the disk path");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn listing_survives_concurrent_changes() {
    let tree = Tree::new(&[]);
    let port = free_port();
    let _pyx = Pyx::start(&site(&tree, port, "/"), &[port]);
    std::thread::scope(|s| {
        s.spawn(|| for i in 0..2000 {
            let p = tree.path().join(format!("f{}", i % 50));
            std::fs::write(&p, "x").unwrap();
            std::fs::remove_file(&p).unwrap();
        });
        for _ in 0..200 { assert_eq!(get(port, "/").status, 200); }
    });
}
