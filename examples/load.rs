//! Load generator for HTTP/1.1, HTTP/2 and HTTP/3, for comparing builds of pyx.
//!
//! `load backend 9000` runs an upstream: `/N` answers with N bytes, after reading the request.
//! `load run --protocol h2 --port 8443 /1k` prints one line of results.
//! Certificates are not checked.
use bytes::{Buf, Bytes};
use clap::{Parser, Subcommand, ValueEnum};
use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pyx::{Body, full_body};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Backend { port: u16 },
    /// Pass UDP packets on to other local ports, later or not at all
    Relay {
        /// FROM:TO ports. All pairs share the bandwidth.
        #[arg(required = true)]
        ports: Vec<String>,
        /// Delay in each direction
        #[arg(long, default_value_t = 20)]
        delay_ms: u64,
        /// Lost packets per 10,000 in each direction
        #[arg(long, default_value_t = 0)]
        loss: u64,
        /// Bandwidth towards the client in Mbit/s, shared by all connections (0: unlimited)
        #[arg(long, default_value_t = 0)]
        mbit: u64,
        /// Bytes that can wait for the bandwidth before packets are dropped
        #[arg(long, default_value_t = 500_000)]
        queue: u64,
    },
    Run(Run),
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Protocol {
    /// HTTP/1.1 without TLS
    H1,
    /// HTTP/1.1 with TLS
    H1s,
    H2,
    H3,
}

#[derive(Parser, Clone)]
struct Run {
    path: String,
    #[arg(long)]
    protocol: Protocol,
    #[arg(long)]
    port: u16,
    #[arg(long, default_value = "bench.test")]
    name: String,
    #[arg(long, default_value_t = 16)]
    connections: usize,
    /// Requests at a time on each connection (HTTP/1.1: always 1)
    #[arg(long, default_value_t = 1)]
    streams: usize,
    #[arg(long, default_value_t = 3.0)]
    seconds: f64,
    /// Send a body of this many bytes
    #[arg(long, default_value_t = 0)]
    upload: usize,
    /// Open a new connection for every request
    #[arg(long)]
    reconnect: bool,
    /// With --reconnect: do not resume TLS sessions
    #[arg(long)]
    no_resume: bool,
    /// Also report the CPU time used by this process
    #[arg(long)]
    pid: Option<u32>,
}

/// Send packets that `from` receives through `to`, `delay` later. `target` is None for a
/// connected socket.
async fn pass_on(
    mut packets: tokio::sync::mpsc::UnboundedReceiver<(Instant, Bytes)>,
    to: Arc<tokio::net::UdpSocket>,
    target: Option<SocketAddr>,
) {
    while let Some((due, packet)) = packets.recv().await {
        if due > Instant::now() {
            tokio::time::sleep_until(due.into()).await;
        }
        let _ = match target {
            Some(target) => to.send_to(&packet, target).await,
            None => to.send(&packet).await,
        };
    }
}

/// `free` is when the link to the clients has sent everything before.
async fn relay(
    (from, to): (u16, u16),
    delay: Duration,
    loss: u64,
    mbit: u64,
    queue: u64,
    free: Arc<std::sync::Mutex<Instant>>,
) -> Result<()> {
    use std::collections::hash_map::Entry;
    use tokio::{net::UdpSocket, sync::mpsc};
    let open = |port| -> Result<UdpSocket> {
        let socket = std::net::UdpSocket::bind(("127.0.0.1", port))?;
        #[cfg(unix)]
        rustix::net::sockopt::set_socket_recv_buffer_size(&socket, 8 << 20)?;
        socket.set_nonblocking(true)?;
        Ok(UdpSocket::from_std(socket)?)
    };
    // The same packets are lost in every run.
    let lost = move |random: &mut u64| {
        *random ^= *random << 13;
        *random ^= *random >> 7;
        *random ^= *random << 17;
        *random % 10_000 < loss
    };
    // When the link has sent a packet, or None if it does not fit into the queue
    let sent = move |bytes: usize| {
        let now = Instant::now();
        if mbit == 0 {
            return Some(now);
        }
        let mut free = free.lock().unwrap();
        let start = now.max(*free);
        if start - now > Duration::from_nanos(queue * 8_000 / mbit) {
            return None;
        }
        *free = start + Duration::from_nanos(bytes as u64 * 8_000 / mbit);
        Some(*free)
    };
    let outside = Arc::new(open(from)?);
    let mut clients = std::collections::HashMap::new();
    let (mut buffer, mut random) = (vec![0; 65_536], 0x9E37_79B9_7F4A_7C15);
    loop {
        let (n, client) = outside.recv_from(&mut buffer).await?;
        if let Entry::Vacant(entry) = clients.entry(client) {
            let inside = Arc::new(open(0)?);
            inside.connect(("127.0.0.1", to)).await?;
            let (send, packets) = mpsc::unbounded_channel();
            tokio::spawn(pass_on(packets, inside.clone(), None));
            entry.insert(send);
            let (send, packets) = mpsc::unbounded_channel();
            tokio::spawn(pass_on(packets, outside.clone(), Some(client)));
            let sent = sent.clone();
            tokio::spawn(async move {
                let (mut buffer, mut random) = (vec![0; 65_536], 0xD1B5_4A32_D192_ED03);
                while let Ok(n) = inside.recv(&mut buffer).await {
                    if !lost(&mut random) && let Some(sent) = sent(n) {
                        let _ = send.send((sent + delay, Bytes::copy_from_slice(&buffer[..n])));
                    }
                }
            });
        }
        if !lost(&mut random) {
            let _ = clients[&client].send((Instant::now() + delay, Bytes::copy_from_slice(&buffer[..n])));
        }
    }
}

#[derive(Debug)]
struct TrustAll(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for TrustAll {
    fn verify_server_cert(
        &self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config(run: &Run) -> rustls::ClientConfig {
    let provider = pyx::tls::crypto_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustAll(provider)))
        .with_no_client_auth();
    let alpn: &[u8] = match run.protocol {
        Protocol::H1 | Protocol::H1s => b"http/1.1",
        Protocol::H2 => b"h2",
        Protocol::H3 => b"h3",
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    if run.no_resume {
        config.resumption = rustls::client::Resumption::disabled();
    }
    config
}

struct Target {
    run: Run,
    addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    /// HTTP/3 connections share a few sockets, as QUIC allows.
    endpoints: Vec<quinn::Endpoint>,
    next: AtomicU64,
}

enum Sender {
    H1(hyper::client::conn::http1::SendRequest<Body>),
    H2(hyper::client::conn::http2::SendRequest<Body>),
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, quinn::Connection),
}

impl Target {
    fn new(run: Run) -> Result<Self> {
        let tls = tls_config(&run);
        let mut endpoints = Vec::new();
        if run.protocol == Protocol::H3 {
            let quic = Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls.clone())?);
            for _ in 0..run.connections.min(16) {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
                rustix::net::sockopt::set_socket_recv_buffer_size(&socket, 8 << 20)?;
                let mut endpoint = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(), None, socket, Arc::new(quinn::TokioRuntime),
                )?;
                endpoint.set_default_client_config(quinn::ClientConfig::new(quic.clone()));
                endpoints.push(endpoint);
            }
        }
        let addr = ([127, 0, 0, 1], run.port).into();
        Ok(Self { run, addr, tls: Arc::new(tls), endpoints, next: AtomicU64::new(0) })
    }

    async fn connect(&self) -> Result<Sender> {
        if self.run.protocol == Protocol::H3 {
            let index = self.next.fetch_add(1, Ordering::Relaxed) as usize % self.endpoints.len();
            let connection = self.endpoints[index].connect(self.addr, &self.run.name)?.await?;
            let (mut driver, sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
            return Ok(Sender::H3(sender, connection));
        }
        let tcp = tokio::net::TcpStream::connect(self.addr).await?;
        tcp.set_nodelay(true)?;
        if self.run.protocol == Protocol::H1 {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
            tokio::spawn(connection);
            return Ok(Sender::H1(sender));
        }
        let stream = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(self.run.name.clone().try_into()?, tcp)
            .await?;
        let io = TokioIo::new(stream);
        if self.run.protocol == Protocol::H1s {
            let (sender, connection) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(connection);
            return Ok(Sender::H1(sender));
        }
        let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(6 << 20)
            .initial_connection_window_size(15 << 20)
            .handshake(io)
            .await?;
        tokio::spawn(connection);
        Ok(Sender::H2(sender))
    }

    /// Reports the size of each part of the response body to `count`.
    async fn request(&self, sender: &mut Sender, upload: &Bytes, count: &(dyn Fn(usize) + Sync)) -> Result<()> {
        let Run { name, port, path, .. } = &self.run;
        let method = if upload.is_empty() { "GET" } else { "POST" };
        let mut request = http::Request::builder().method(method).header("accept", "*/*");
        request = match sender {
            Sender::H1(_) => request.uri(path).header("host", format!("{name}:{port}")),
            _ => request.uri(format!("https://{name}:{port}{path}")),
        };
        if !upload.is_empty() {
            request = request.header("content-length", upload.len());
        }
        let response = match sender {
            Sender::H1(sender) => {
                sender.ready().await?;
                sender.send_request(request.body(full_body(upload.clone()))?).await?
            }
            Sender::H2(sender) => {
                sender.ready().await?;
                sender.send_request(request.body(full_body(upload.clone()))?).await?
            }
            Sender::H3(sender, _) => {
                let mut stream = sender.send_request(request.body(())?).await?;
                if !upload.is_empty() {
                    stream.send_data(upload.clone()).await?;
                }
                stream.finish().await?;
                let response = stream.recv_response().await?;
                if !response.status().is_success() {
                    return Err(response.status().to_string().into());
                }
                while let Some(data) = stream.recv_data().await? {
                    count(data.remaining());
                }
                return Ok(());
            }
        };
        if !response.status().is_success() {
            return Err(response.status().to_string().into());
        }
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            count(frame?.data_ref().map_or(0, Bytes::len));
        }
        Ok(())
    }
}

/// CPU seconds and resident MB of a process
fn usage(pid: u32) -> (f64, f64) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let fields: Vec<&str> = stat.rsplit(')').next().unwrap().split_whitespace().collect();
    let number = |i: usize| fields.get(i).and_then(|f| f.parse::<f64>().ok()).unwrap_or(0.0);
    ((number(11) + number(12)) / 100.0, number(21) * 4096.0 / 1e6)
}

async fn run(run: Run) -> Result<()> {
    let target = Arc::new(Target::new(run.clone())?);
    let upload = Bytes::from(vec![b'u'; run.upload]);
    let bytes = Arc::new(AtomicU64::new(0));
    let streams = if matches!(run.protocol, Protocol::H1 | Protocol::H1s) || run.reconnect { 1 } else { run.streams };

    let mut first = Vec::new();
    if !run.reconnect {
        for _ in 0..run.connections {
            first.push(target.connect().await?);
        }
    }
    let mut first = first.into_iter();
    let warm_up = Duration::from_millis(300);
    let start = Instant::now() + warm_up;
    let end = start + Duration::from_secs_f64(run.seconds);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..run.connections {
        let connection = first.next();
        let senders: Vec<Option<Sender>> = match connection {
            None => vec![None],
            Some(Sender::H1(sender)) => vec![Some(Sender::H1(sender))],
            Some(Sender::H2(sender)) => (0..streams).map(|_| Some(Sender::H2(sender.clone()))).collect(),
            Some(Sender::H3(sender, c)) => {
                (0..streams).map(|_| Some(Sender::H3(sender.clone(), c.clone()))).collect()
            }
        };
        for mut sender in senders {
            let (target, upload, bytes) = (target.clone(), upload.clone(), bytes.clone());
            tasks.spawn(async move {
                let count = |n: usize| {
                    if (start..end).contains(&Instant::now()) {
                        bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                };
                let (mut latencies, mut errors, mut example) = (Vec::new(), 0u64, None);
                while Instant::now() < end {
                    let began = Instant::now();
                    let result = async {
                        if sender.is_none() {
                            sender = Some(target.connect().await?);
                        }
                        target.request(sender.as_mut().unwrap(), &upload, &count).await
                    };
                    let result = tokio::time::timeout_at((end + Duration::from_secs(5)).into(), result).await;
                    if target.run.reconnect {
                        if let Some(Sender::H3(_, c)) = &sender {
                            c.close(0x100u32.into(), b"");
                        }
                        sender = None;
                    }
                    match result {
                        Ok(Ok(())) => {
                            let done = Instant::now();
                            if done >= start && done < end {
                                latencies.push(began.elapsed().as_micros() as u32);
                                count(upload.len());
                            }
                        }
                        Ok(Err(e)) => {
                            errors += 1;
                            example.get_or_insert(e.to_string());
                            sender = None;
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        Err(_) => {
                            errors += 1;
                            example.get_or_insert("timeout".to_string());
                            break;
                        }
                    }
                }
                (latencies, errors, example)
            });
        }
    }

    tokio::time::sleep_until(start.into()).await;
    let before = run.pid.map(usage);
    tokio::time::sleep_until(end.into()).await;
    let after = run.pid.map(usage);
    let (mut latencies, mut errors, mut example) = (Vec::new(), 0, None);
    while let Some(result) = tasks.join_next().await {
        let (l, e, x) = result?;
        latencies.extend(l);
        errors += e;
        example = example.or(x);
    }
    latencies.sort_unstable();
    let at = |q: f64| {
        let index = (latencies.len() as f64 * q) as usize;
        latencies.get(index.min(latencies.len().saturating_sub(1))).copied().unwrap_or(0)
    };
    let requests = latencies.len() as f64;
    print!(
        "rps={:.0} MBps={:.1} p50_us={} p99_us={} p999_us={} errors={}",
        requests / run.seconds,
        bytes.load(Ordering::Relaxed) as f64 / 1e6 / run.seconds,
        at(0.5), at(0.99), at(0.999), errors
    );
    if let (Some(before), Some(after)) = (before, after) {
        let cpu = after.0 - before.0;
        print!(" cpu_us_per_req={:.1} cpu_ms_per_gb={:.0} cores={:.2} rss_mb={:.0}", cpu * 1e6 / requests.max(1.0), cpu * 1e12 / bytes.load(Ordering::Relaxed).max(1) as f64, cpu / run.seconds, after.1);
    }
    if let Some(example) = example {
        print!(" example={example:?}");
    }
    println!();
    Ok(())
}

async fn backend(port: u16) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let data = Bytes::from(vec![b'b'; 128 << 20]);
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let data = data.clone();
        let service = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
            let data = data.clone();
            async move {
                let size = request.uri().path().rsplit('/').next().unwrap_or("").parse().unwrap_or(0);
                let mut body = request.into_body();
                while let Some(frame) = body.frame().await {
                    frame?;
                }
                Ok::<_, hyper::Error>(http::Response::new(full_body(data.slice(..size))))
            }
        });
        tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service));
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Backend { port } => backend(port).await,
        Command::Relay { ports, delay_ms, loss, mbit, queue } => {
            let free = Arc::new(std::sync::Mutex::new(Instant::now()));
            let delay = Duration::from_millis(delay_ms);
            let mut relays = Vec::new();
            for pair in ports {
                let (from, to) = pair.split_once(':').ok_or("expected FROM:TO")?;
                let pair = (from.parse()?, to.parse()?);
                relays.push(relay(pair, delay, loss, mbit, queue, free.clone()));
            }
            futures_util::future::try_join_all(relays).await.map(drop)
        }
        Command::Run(args) => run(args).await,
    }
}
