//! Many requests at once, over HTTP/2 and HTTP/3: nothing mixed up, lost or kept in memory.
mod common;
use bytes::Bytes;
use common::*;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const MULTIPLEXED: [Protocol; 2] = [Protocol::Http2, Protocol::Http3];

/// Backend that answers with the path and body of each request, a little later.
/// Returns its port and counts complete requests and received body bytes.
async fn echo_backend() -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (complete, received) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let counters = (complete.clone(), received.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counters = counters.clone();
            let service = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                let (complete, received) = counters.clone();
                async move {
                    let mut out = request.uri().path().as_bytes().to_vec();
                    let mut body = request.into_body();
                    while let Some(frame) = body.frame().await {
                        let data = frame?.into_data().unwrap_or_default();
                        received.fetch_add(data.len(), Ordering::SeqCst);
                        out.extend_from_slice(&data);
                    }
                    complete.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(out.len() as u64 % 7)).await;
                    Ok::<_, hyper::Error>(http::Response::new(pyx::full_body(out)))
                }
            });
            let io = hyper_util::rt::TokioIo::new(stream);
            tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(io, service));
        }
    });
    (port, complete, received)
}

struct Site {
    port: u16,
    plain: u16,
    tree: Tree,
    pyx: Pyx,
}

/// A TLS and a plain listener. `{T}` in `paths` is the directory of the tree.
fn site(settings: &str, paths: &str, tree: Tree) -> Site {
    let (port, plain) = (free_port(), free_port());
    let (cert, key, _) = cert(tree.path(), ".cert", &["a.test", "b.test"]);
    let ssl = format!("ssl: {{certificate-file: \"{}\", key-file: \"{}\"}}", cert.display(), key.display());
    let paths = paths.replace("{T}", &tree.path().display().to_string());
    let yaml = format!(
        r#"
http3-enabled: ON
{settings}
hosts:
  "a.test:{port}":
    listen: {{host: 127.0.0.1, port: {port}, {ssl}}}
    paths: {{{paths}}}
  "a.test:{plain}":
    listen: {{host: 127.0.0.1, port: {plain}}}
    paths: {{{paths}}}
"#
    );
    let pyx = Pyx::start(&yaml, &[port, plain]);
    Site { port, plain, tree, pyx }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_thousand_streams_get_their_own_answers() {
    let (backend, complete, _) = echo_backend().await;
    let tree = Tree::new(&[]);
    let content = |i: usize| format!("{i}|").repeat(1 + i * 40 % 30_000).into_bytes();
    for i in 0..500 {
        tree.file(format!("f{i}"), &content(i));
    }
    let site = site("", &format!("\"/\": {{file.dir: \"{{T}}\"}}, \"/up\": {{proxy.reverse.url: \"http://127.0.0.1:{backend}\"}}"), tree);
    for protocol in MULTIPLEXED {
        let mut clients = Vec::new();
        for _ in 0..5 {
            clients.push(Client::connect(protocol, site.port, "a.test").await);
        }
        let before = complete.load(Ordering::SeqCst);
        let results = (0..2_000usize).map(|i| {
            let client = clients[i % 5].clone();
            async move {
                if i % 2 == 0 {
                    let i = i / 2 % 500;
                    let reply = client.get(&format!("/f{i}")).await;
                    assert!(reply.status == 200 && reply.body == content(i), "/f{i}: {}", reply.status);
                } else {
                    let (path, body) = (format!("/up/{i}"), content(i));
                    let length = body.len().to_string();
                    // Announced and unannounced lengths
                    let headers = [("content-length", length.as_str())];
                    let headers = if i % 4 == 1 { &headers[..] } else { &[] };
                    let reply = client.send("POST", &path, headers, &body).await.unwrap();
                    assert_eq!(reply.status, 200);
                    assert!(reply.body == [path.into_bytes(), body].concat(), "wrong answer for {i}");
                }
            }
        });
        // Streams beyond the limit of a connection wait for others to finish.
        futures_util::stream::iter(results).buffer_unordered(1_000).collect::<Vec<()>>().await;
        assert_eq!(complete.load(Ordering::SeqCst) - before, 1_000, "{protocol:?}");
    }
}

fn memory_mb(pyx: &Pyx) -> usize {
    let status = std::fs::read_to_string(format!("/proc/{}/status", pyx.pid())).unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() / 1024
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_readers_do_not_fill_the_memory() {
    let tree = Tree::new(&[]);
    std::fs::File::create(tree.path().join("big")).unwrap().set_len(200 << 20).unwrap();
    let site = site("", "\"/\": {file.dir: \"{T}\"}", tree);
    let before = memory_mb(&site.pyx);
    let mut waiting = Vec::new();
    for _ in 0..4 {
        let client = Client::connect(Protocol::Http2, site.port, "a.test").await;
        let Client::Http2 { sender, authority } = &client else { unreachable!() };
        for _ in 0..50 {
            let request = http::Request::get(format!("https://{authority}/big")).body(pyx::full_body("")).unwrap();
            // Holding the response without reading it stops the flow.
            waiting.push(sender.clone().send_request(request).await.unwrap());
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let used = memory_mb(&site.pyx) - before.min(memory_mb(&site.pyx));
    assert!(used < 300, "{used} MB for 200 paused downloads of 200 MB");
    // Others are still served.
    assert_eq!(Client::connect(Protocol::Http3, site.port, "a.test").await.get("/missing").await.status, 404);
    // And a slow download is complete in the end.
    let body = waiting.pop().unwrap().into_body();
    drop(waiting);
    let size = body.into_data_stream().fold(0, |n, data| async move { n + data.unwrap().len() }).await;
    assert_eq!(size, 200 << 20);
}

type H3Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn start_upload(client: &Client, length: &[&str]) -> H3Stream {
    let Client::Http3 { sender, authority, .. } = client else { unreachable!() };
    let mut request = http::Request::post(format!("https://{authority}/up"));
    for value in length {
        request = request.header("content-length", *value);
    }
    sender.clone().send_request(request.body(()).unwrap()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_uploads_are_streamed_and_their_length_is_checked() {
    let (backend, complete, received) = echo_backend().await;
    let up = format!("\"/up\": {{proxy.reverse.url: \"http://127.0.0.1:{backend}\"}}, \"/\": {{status: ON}}");
    let site = site("limit-request-body: 3000000\nproxy.timeout.io: 3000", &up, Tree::new(&[]));
    let client = Client::connect(Protocol::Http3, site.port, "a.test").await;
    let half = Bytes::from(vec![b'x'; 1_000_000]);

    // The backend sees the first half before the second is sent.
    let mut stream = start_upload(&client, &["2000000"]).await;
    stream.send_data(half.clone()).await.unwrap();
    for _ in 0..200 {
        if received.load(Ordering::SeqCst) >= 900_000 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(received.load(Ordering::SeqCst) >= 900_000, "not streamed");
    assert_eq!(complete.load(Ordering::SeqCst), 0);
    stream.send_data(half.clone()).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    assert_eq!(complete.load(Ordering::SeqCst), 1);

    // Too short, too long in one or in two pieces: the backend never gets a complete request.
    for (length, pieces) in [("1000001", 1), ("999999", 1), ("1000000", 2), ("1500000", 2)] {
        let mut stream = start_upload(&client, &[length]).await;
        let mut sent = Ok(());
        for _ in 0..pieces {
            sent = sent.and(stream.send_data(half.clone()).await);
        }
        // pyx may refuse the rest. The client library cannot finish after that.
        if sent.is_ok() {
            let _ = stream.finish().await;
        }
        assert_eq!(stream.recv_response().await.unwrap().status(), 400, "{length} for {pieces}");
        assert_eq!(complete.load(Ordering::SeqCst), 1, "{length} for {pieces}");
    }
    // Malformed lengths end the request.
    for length in [&["1", "1"][..], &["+5"], &["1,1"]] {
        let mut stream = start_upload(&client, length).await;
        assert!(stream.recv_response().await.is_err(), "{length:?}");
    }
    // Over the limit: refused without reading the body.
    let mut stream = start_upload(&client, &["3000001"]).await;
    assert_eq!(stream.recv_response().await.unwrap().status(), 413);
    // A client that stops sending
    let mut stream = start_upload(&client, &["2000000"]).await;
    stream.send_data(half.clone()).await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 504);

    assert_eq!(complete.load(Ordering::SeqCst), 1);
    assert_eq!(client.get("/").await.status, 200, "the connection still works");
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_answers_before_the_request_ends_are_no_error() {
    let site = site("", "\"/up\": {status: ON}", Tree::new(&[]));
    let client = Client::connect(Protocol::Http3, site.port, "a.test").await;
    let mut stream = start_upload(&client, &[]).await;
    // The whole answer arrives while the client could still send a body.
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    while stream.recv_data().await.unwrap().is_some() {}
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.finish().await.expect("stopped although nothing was wrong");

    // A body that nobody wants is stopped soon.
    let mut stream = start_upload(&client, &[]).await;
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    let mut sent = 0;
    while stream.send_data(Bytes::from(vec![0; 100_000])).await.is_ok() {
        sent += 1;
        assert!(sent < 1_000, "still receiving");
    }
}

#[test]
fn sessions_resume_on_every_listener_after_many_others() {
    let tree = Tree::new(&[]);
    let (certificate, key, _) = cert(tree.path(), "c", &["a.test"]);
    let ports = [free_port(), free_port()];
    let host = |port, extra: &str| {
        format!(
            "  \"a.test:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: \"{}\", key-file: \"{}\"{extra}}}}}\n    paths: {{\"/\": {{status: ON}}}}\n",
            certificate.display(), key.display()
        )
    };
    let yaml = format!("hosts:\n{}{}", host(ports[0], ""), host(ports[1], ", minimum-version: TLSv1.3"));
    let _pyx = Pyx::start(&yaml, &ports);
    let connect = |config: &Arc<rustls::ClientConfig>, port: u16| {
        use std::io::{Read, Write};
        let mut tls = rustls::ClientConnection::new(config.clone(), "a.test".try_into().unwrap()).unwrap();
        let mut tcp = std::net::TcpStream::connect(addr(port)).unwrap();
        tcp.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
        // Reading the response also reads the session tickets.
        write!(stream, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        assert_eq!(parse_reply(&reply).status, 200);
        tls.handshake_kind().unwrap()
    };
    for (port, versions) in [
        (ports[0], rustls::DEFAULT_VERSIONS),
        (ports[0], &[&rustls::version::TLS12]),
        (ports[1], &[&rustls::version::TLS13]),
    ] {
        let client = Arc::new(trusting_client(versions));
        assert_eq!(connect(&client, port), rustls::HandshakeKind::Full);
        for _ in 0..300 {
            connect(&Arc::new(trusting_client(versions)), port);
        }
        assert_eq!(connect(&client, port), rustls::HandshakeKind::Resumed, "{port}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_is_advertised_where_it_is_served() {
    let paths = r#""/": {status: ON},
        "/own": {status: ON, header.set: "Alt-Svc: clear"},
        "/none": {status: ON, header.unset: "Alt-Svc"},
        "/secret": {status: ON, basic-auth: {users: {a: b}}},
        "/files": {file.dir: "{T}"}"#;
    let on = site("", paths, Tree::new(&[]));
    let want = format!("h3=\":{}\"; ma=86400", on.port);
    let client = Client::connect(Protocol::Http2, on.port, "a.test").await;
    for (path, status, value) in [
        ("/", 200, Some(want.as_str())),
        ("/secret", 401, Some(&want)),
        ("/files/missing", 404, Some(&want)),
        ("/own", 200, Some("clear")),
        ("/none", 200, None),
    ] {
        let reply = client.get(path).await;
        assert_eq!((reply.status, reply.header("alt-svc")), (status, value), "{path}");
    }
    let plain = Client::connect(Protocol::Http1, on.plain, "a.test").await;
    assert_eq!(plain.get("/").await.header("alt-svc"), None);



    let tree = Tree::new(&[]);
    let (certificate, key, _) = cert(tree.path(), "c", &["a.test"]);
    let port = free_port();
    let _pyx = Pyx::start(&format!(
        "hosts:\n  \"a.test:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: \"{}\", key-file: \"{}\"}}}}\n    paths: {{\"/\": {{status: ON}}}}\n",
        certificate.display(), key.display()), &[port]);
    let client = Client::connect(Protocol::Http2, port, "a.test").await;
    assert_eq!(client.get("/").await.header("alt-svc"), None);
}

#[test]
fn a_low_open_file_limit_is_raised() {
    let tree = Tree::new(&[("f", "x")]);
    let port = free_port();
    let config = tree.path().join("pyx.yaml");
    std::fs::write(&config, format!(
        "max-connections-per-ip: 0\nhosts:\n  \"localhost:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}}}\n    paths: {{\"/\": {{file.dir: \"{}\"}}}}\n",
        tree.path().display())).unwrap();
    let mut child = std::process::Command::new("sh")
        .args(["-c", "ulimit -Sn 64 && exec \"$0\" -c \"$1\""])
        .arg(bin()).arg(&config)
        .stdout(std::process::Stdio::null())
        .spawn().unwrap();
    for _ in 0..500 {
        if std::net::TcpStream::connect(addr(port)).is_ok() { break; }
        std::thread::sleep(Duration::from_millis(10));
    }
    let held: Vec<_> = (0..300).filter_map(|_| std::net::TcpStream::connect(addr(port)).ok()).collect();
    let result = std::panic::catch_unwind(|| get(port, "/f").text());
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!((held.len(), result.unwrap().as_str()), (300, "x"));
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_pages_are_minified_again() {
    let tree = Tree::new(&[("p.html", "<p>  one")]);
    let site = site("", "\"/\": {file.dir: \"{T}\", minify: {html: true}}", tree);
    let page = site.tree.path().join("p.html");
    let client = Client::connect(Protocol::Http2, site.port, "a.test").await;
    let old = std::time::SystemTime::now() - Duration::from_secs(100);
    for (i, text) in ["one", "two", "three"].iter().enumerate() {
        std::fs::write(&page, format!("<p>  {text}")).unwrap();
        std::fs::File::options().write(true).open(&page).unwrap()
            .set_modified(old + Duration::from_secs(i as u64)).unwrap();
        for _ in 0..3 {
            assert_eq!(client.get("/p.html").await.text(), format!("<p>{text}"));
        }
    }
}
