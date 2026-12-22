//! Clients that cancel responses or do not read them, as browsers do with paused downloads, and
//! clients on slow links. All responses on a connection share the amount of unread data that the
//! client allows, so some of them could keep all others from being sent.
mod common;
use bytes::Bytes;
use common::*;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MB: u64 = 1 << 20;

struct Site {
    port: u16,
    pyx: Pyx,
    _tree: Tree,
}

/// A site with files of any size, which take no space, and a proxied `/up`
fn site(files: &[(&str, u64)], backend: u16) -> Site {
    let tree = Tree::new(&[]);
    for (name, size) in files {
        std::fs::File::create(tree.path().join(name)).unwrap().set_len(*size).unwrap();
    }
    let (certificate, key, _) = cert(tree.path(), "c", &["a.test"]);
    let port = free_port();
    let pyx = Pyx::start(
        &format!(
            "http3-enabled: ON\nhosts:\n  \"a.test\":\n    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: \"{}\", key-file: \"{}\"}}}}\n    paths: {{\"/\": {{file.dir: \"{}\"}}, \"/up\": {{proxy.reverse.url: \"http://127.0.0.1:{backend}\"}}}}\n",
            certificate.display(), key.display(), tree.path().display()
        ),
        &[port],
    );
    Site { port, pyx, _tree: tree }
}

type Response = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

struct Browser {
    port: u16,
    quic: quinn::Connection,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    /// Closes the connection when dropped. Not running, which leaves the control stream to
    /// `last_request`.
    _driver: h3::client::Connection<h3_quinn::Connection, Bytes>,
    _endpoint: quinn::Endpoint,
}

async fn connect(port: u16, stream_window: u64, window: u64) -> (quinn::Connection, quinn::Endpoint) {
    let mut tls = trusting_client(&[&rustls::version::TLS13]);
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window((stream_window as u32).into());
    transport.receive_window((window as u32).into());
    transport.keep_alive_interval(Some(Duration::from_secs(1)));
    let mut config = quinn::ClientConfig::new(Arc::new(tls));
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client(addr(0)).unwrap();
    endpoint.set_default_client_config(config);
    let quic = endpoint.connect(addr(port), "a.test").unwrap().await.expect("QUIC handshake");
    (quic, endpoint)
}

impl Browser {
    /// Allows this much unread data for one response and for all together
    async fn new(port: u16, stream_window: u64, window: u64) -> Self {
        let (quic, _endpoint) = connect(port, stream_window, window).await;
        let (_driver, sender) =
            h3::client::new(h3_quinn::Connection::new(quic.clone())).await.unwrap();
        Self { port, quic, sender, _driver, _endpoint }
    }

    /// Request something without reading any of it.
    async fn click(&self, path: &str) -> Response {
        let request = http::Request::get(format!("https://a.test:{}{path}", self.port));
        let request = request.body(()).unwrap();
        let mut stream = self.sender.clone().send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        stream
    }

    /// Whether the server says that further requests need another connection. Ask only once.
    async fn retired(&self, limit: Duration) -> bool {
        tokio::time::timeout(limit, last_request(&self.quic)).await.is_ok()
    }

    fn resets(&self) -> u64 {
        self.quic.stats().frame_rx.reset_stream
    }

    /// Wait until the server sends no more.
    async fn settle(&self) {
        let mut before = u64::MAX;
        loop {
            let now = self.quic.stats().udp_rx.bytes;
            if now == before {
                return;
            }
            before = now;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

async fn until(limit: Duration, done: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while !done() {
        if start.elapsed() > limit {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    true
}

fn cancel(mut response: Response) {
    response.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
}

async fn length(response: &mut Response) -> u64 {
    use bytes::Buf;
    assert_eq!(response.recv_response().await.unwrap().status(), 200);
    let mut length = 0;
    while let Some(data) = response.recv_data().await.expect("cut short") {
        length += data.remaining() as u64;
    }
    length
}

/// Until the server resets a cancelled response, browsers count its data as unread. A server
/// that forgets to do so freezes the connection for good.
#[tokio::test(flavor = "multi_thread")]
async fn cancelled_responses_end_while_nothing_can_be_sent() {
    let s = site(&[("a", 12 * MB), ("b", 12 * MB), ("small", 5)], 1);
    for path in ["/b", "/small"] {
        let browser = Browser::new(s.port, MB, MB).await;
        let unread = browser.click("/a").await;
        browser.settle().await;
        let blocked = browser.click(path).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(browser.resets(), 0);
        cancel(blocked);
        assert!(until(Duration::from_secs(2), || browser.resets() == 1).await, "{path}: no reset");
        // Makes room again
        cancel(unread);
        let mut next = browser.click("/small").await;
        let answer = tokio::time::timeout(Duration::from_secs(2), length(&mut next)).await;
        assert_eq!(answer, Ok(5), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_reaches_an_upstream_that_has_not_answered() {
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let s = site(&[], upstream.local_addr().unwrap().port());
    let browser = Browser::new(s.port, MB, MB).await;
    let waiting = browser.click("/up").await;
    let (mut tcp, _) = tokio::task::spawn_blocking(move || upstream.accept().unwrap()).await.unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(tcp.read(&mut [0; 4096]).unwrap() > 0);
    cancel(waiting);
    let end = tokio::task::spawn_blocking(move || tcp.read(&mut [0; 1])).await.unwrap();
    assert!(matches!(end, Ok(0)), "still open: {end:?}");
}

/// Unread downloads must not take the connection from the requests that follow them.
#[tokio::test(flavor = "multi_thread")]
async fn large_responses_send_further_requests_to_a_new_connection() {
    let s = site(&[("huge", 12_000 * MB), ("small", 5)], 1);
    let (mut browsers, mut downloads) = (Vec::new(), Vec::new());
    // Far more than one connection could hold unread
    for _ in 0..8 {
        let browser = Browser::new(s.port, 6 * MB, 15 * MB).await;
        let clicked = Instant::now();
        for _ in 0..2 {
            let mut download = browser.click("/huge").await;
            assert_eq!(download.recv_response().await.unwrap().status(), 200);
            downloads.push(download);
        }
        let mut on_its_way = browser.click("/small").await;
        assert!(browser.retired(Duration::from_secs(2)).await);
        assert_eq!(length(&mut on_its_way).await, 5);
        assert!(clicked.elapsed() < Duration::from_secs(2), "{:?}", clicked.elapsed());
        browsers.push(browser);
    }
    for download in &mut downloads {
        assert!(download.recv_data().await.unwrap().is_some(), "a paused download was ended");
    }
}

/// On a slow link, it takes a while until a client knows that it should use a new connection.
#[tokio::test(flavor = "multi_thread")]
async fn retired_connections_answer_requests_that_are_on_their_way() {
    let s = site(&[("huge", 12_000 * MB), ("small", 5)], 1);
    let browser = Browser::new(s.port, 6 * MB, 15 * MB).await;
    let downloads = [browser.click("/huge").await, browser.click("/huge").await];
    assert!(browser.retired(Duration::from_secs(2)).await);
    downloads.into_iter().for_each(cancel);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(length(&mut browser.click("/small").await).await, 5);
    // Must not delay a stop of the server, which has to tell its clients
    let stopped = Instant::now();
    s.pyx.terminate();
    browser.quic.closed().await;
    assert!(stopped.elapsed() < Duration::from_secs(3), "{:?}", stopped.elapsed());
}

/// Each new connection starts slowly.
#[tokio::test(flavor = "multi_thread")]
async fn connections_are_kept_while_responses_are_read() {
    let s = site(&[("film", 30 * MB)], 1);
    let browser = Browser::new(s.port, 6 * MB, 15 * MB).await;
    for _ in 0..3 {
        assert_eq!(length(&mut browser.click("/film").await).await, 30 * MB);
    }
    assert!(!browser.retired(Duration::from_millis(500)).await);
}

/// Pass UDP packets on in both directions, to the client at a limited speed.
async fn slow_link(to: u16, bytes_per_second: f64) -> u16 {
    use tokio::net::UdpSocket;
    let outside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let inside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    inside.connect(addr(to)).await.unwrap();
    let port = outside.local_addr().unwrap().port();
    let (client, mut known) = tokio::sync::watch::channel(None);
    {
        let (outside, inside) = (outside.clone(), inside.clone());
        tokio::spawn(async move {
            let mut buffer = vec![0; 65_536];
            while let Ok((n, from)) = outside.recv_from(&mut buffer).await {
                client.send_replace(Some(from));
                let _ = inside.send(&buffer[..n]).await;
            }
        });
    }
    // The queue of a router. Packets that do not fit are lost.
    let (queue, mut queued) = tokio::sync::mpsc::channel::<Vec<u8>>(600);
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        while let Ok(n) = inside.recv(&mut buffer).await {
            let _ = queue.try_send(buffer[..n].to_vec());
        }
    });
    tokio::spawn(async move {
        let mut free = tokio::time::Instant::now();
        while let Some(packet) = queued.recv().await {
            let client = known.wait_for(Option::is_some).await.unwrap().unwrap();
            // Timers are not exact, so make up for short delays.
            free = free.max(tokio::time::Instant::now() - Duration::from_millis(10));
            free += Duration::from_secs_f64(packet.len() as f64 / bytes_per_second);
            tokio::time::sleep_until(free).await;
            let _ = outside.send_to(&packet, client).await;
        }
    });
    port
}

/// Closing a connection discards what the client has not received yet.
#[tokio::test(flavor = "multi_thread")]
async fn slow_links_get_complete_responses() {
    let s = site(&[("film", 9 * MB)], 1);
    let link = slow_link(s.port, 4e6).await;
    let browser = Browser::new(link, 6 * MB, 15 * MB).await;
    let (mut a, mut b) = (browser.click("/film").await, browser.click("/film").await);
    let (retired, a, b) =
        tokio::join!(browser.retired(Duration::from_secs(5)), length(&mut a), length(&mut b));
    assert_eq!((retired, a, b), (true, 9 * MB, 9 * MB));
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_links_get_complete_responses_when_the_server_stops() {
    let s = site(&[("film", 9 * MB)], 1);
    let browser = Browser::new(slow_link(s.port, 4e6).await, 6 * MB, 15 * MB).await;
    let mut film = browser.click("/film").await;
    let stop = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.pyx.terminate();
    };
    let (film, ()) = tokio::join!(length(&mut film), stop);
    assert_eq!(film, 9 * MB);
}

/// Running downloads must leave room for the server's note that it wants no more requests.
#[tokio::test(flavor = "multi_thread")]
async fn small_requests_are_answered_next_to_downloads_on_slow_links() {
    let s = site(&[("photo", 5 * MB), ("small", 5)], 1);
    let browser = Browser::new(slow_link(s.port, 4e6).await, 6 * MB, 15 * MB).await;
    let mut photos = Vec::new();
    for _ in 0..6 {
        photos.push(browser.click("/photo").await);
    }
    let photos = photos.iter_mut().map(length);
    let small = async {
        let mut slowest = Duration::ZERO;
        for _ in 0..20 {
            let start = Instant::now();
            assert_eq!(length(&mut browser.click("/small").await).await, 5);
            slowest = slowest.max(start.elapsed());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        slowest
    };
    let (photos, slowest) = tokio::join!(futures_util::future::join_all(photos), small);
    assert_eq!(photos, [5 * MB; 6]);
    assert!(slowest < Duration::from_secs(4), "{slowest:?}");
}

/// The request up to which the server still answers on this connection. Everything after it
/// counts as not processed, and browsers give up on it.
async fn last_request(quic: &quinn::Connection) -> u64 {
    let varint = async |stream: &mut quinn::RecvStream| {
        let mut bytes = [0; 8];
        stream.read_exact(&mut bytes[..1]).await.unwrap();
        let length = 1 << (bytes[0] >> 6);
        stream.read_exact(&mut bytes[1..length]).await.unwrap();
        bytes[0] &= 0x3f;
        bytes[..length].iter().fold(0, |n, byte| n << 8 | u64::from(*byte))
    };
    loop {
        let mut stream = quic.accept_uni().await.unwrap();
        if varint(&mut stream).await != 0 {
            continue; // Not the control stream
        }
        loop {
            let (kind, length) = (varint(&mut stream).await, varint(&mut stream).await);
            if kind == 7 {
                return varint(&mut stream).await;
            }
            stream.read_exact(&mut vec![0; length as usize]).await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn running_downloads_are_not_given_up() {
    for stop in [false, true] {
        let s = site(&[("huge", 12_000 * MB)], 1);
        let (quic, _endpoint) = connect(s.port, MB, 4 * MB).await;
        let mut downloads = Vec::new();
        // The second one makes the server want no more requests.
        for _ in 0..if stop { 1 } else { 2 } {
            let (mut send, mut recv) = quic.open_bi().await.unwrap();
            // GET, https, then the path and authority as literals
            let headers = b"\0\0\xd1\xd7\x51\x05/huge\x50\x06a.test";
            send.write_all(&[1, headers.len() as u8]).await.unwrap();
            send.write_all(headers).await.unwrap();
            send.finish().unwrap();
            let mut start = [0; 1];
            recv.read_exact(&mut start).await.unwrap();
            assert_eq!(start, [1], "no response");
            downloads.push(recv);
        }
        if stop {
            s.pyx.terminate();
        }
        let last = tokio::time::timeout(Duration::from_secs(2), last_request(&quic)).await;
        let last = last.expect("no GOAWAY");
        for mut download in downloads {
            assert!(last > u64::from(quinn::VarInt::from(download.id())), "{last}");
            download.read_exact(&mut vec![0; 3 << 20]).await.expect("the download was cut off");
        }
    }
}
