//! Shared end-to-end harness. Tests drive the real `pyx` binary over sockets.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Path of the binary under test. `PYX_BIN` lets the suite run against a release build.
pub fn bin() -> PathBuf {
    std::env::var_os("PYX_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pyx")))
}

/// Held while probing ports and while spawning. A child inherits open sockets between fork
/// and exec, so a probe on another thread could otherwise stay open and look like pyx.
static SPAWN: Mutex<()> = Mutex::new(());

/// Pick a free port below the ephemeral range, so outgoing connections cannot take it.
///
/// Test binaries run in parallel, so each one claims whole blocks of ports by keeping the
/// first port of the block bound until it exits.
pub fn free_port() -> u16 {
    const BLOCK: u16 = 100;
    static CLAIMED: Mutex<Option<(TcpListener, u16)>> = Mutex::new(None);
    static GUARDS: Mutex<Vec<TcpListener>> = Mutex::new(Vec::new());

    let _spawn = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    let mut claimed = CLAIMED.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if let Some((guard, used)) = claimed.as_mut() {
            let first = guard.local_addr().unwrap().port();
            while *used + 1 < BLOCK {
                *used += 1;
                if TcpListener::bind(("0.0.0.0", first + *used)).is_ok() {
                    return first + *used;
                }
            }
        }
        let guard = (10_000..32_000)
            .step_by(BLOCK as usize)
            .find_map(|port| TcpListener::bind(("127.0.0.1", port)).ok())
            .expect("no free block of ports");
        if let Some((full, _)) = claimed.replace((guard, 0)) {
            GUARDS.lock().unwrap().push(full);
        }
    }
}

pub struct Pyx {
    child: Child,
    dir: tempfile::TempDir,
    expect_exit: bool,
}

impl Pyx {
    /// Start pyx with `yaml` and wait until every port in `ports` accepts connections.
    pub fn start(yaml: &str, ports: &[u16]) -> Self {
        Self::spawn(yaml).wait_ready(ports)
    }

    pub fn wait_ready(mut self, ports: &[u16]) -> Self {
        let deadline = Instant::now() + IO_TIMEOUT;
        for &port in ports {
            while TcpStream::connect(("127.0.0.1", port)).is_err() {
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("pyx exited early with {status}\n{}", self.logs());
                }
                assert!(Instant::now() < deadline, "port {port} never opened\n{}", self.logs());
                thread::sleep(Duration::from_millis(10));
            }
        }
        self
    }

    pub fn terminate(&self) {
        let pid = self.pid().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    }

    /// Start pyx without waiting for it to listen.
    pub fn spawn(yaml: &str) -> Self {
        Self::spawn_with(yaml, &[])
    }

    pub fn spawn_with(yaml: &str, env: &[(&str, &Path)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("pyx.yaml");
        std::fs::write(&config, yaml).unwrap();
        let log = std::fs::File::create(dir.path().join("log")).unwrap();
        let _spawn = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        let child = Command::new(bin())
            .args(["--log-level", "debug", "--workers", "2", "--config"])
            .arg(&config)
            .envs(env.iter().copied())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        Self { child, dir, expect_exit: false }
    }

    pub fn logs(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Wait for the process to exit by itself.
    pub fn wait_exit(&mut self, limit: Duration) -> Option<ExitStatus> {
        self.expect_exit = true;
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if Instant::now() > deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Pyx {
    fn drop(&mut self) {
        let died = self.child.try_wait().ok().flatten();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            eprintln!("--- pyx log ---\n{}", self.logs());
        } else if let (Some(status), false) = (died, self.expect_exit) {
            panic!("pyx died during the test: {status}\n{}", self.logs());
        } else if self.logs().contains("panicked at") {
            panic!("pyx panicked during the test\n{}", self.logs());
        }
    }
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Send exact bytes and return everything received until the peer closes.
pub fn raw(port: u16, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    // The server may reject and close before reading everything.
    let _ = stream.write_all(bytes);
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    out
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn parse_reply(raw: &[u8]) -> Reply {
    let end = find(raw, b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no complete response: {:?}", String::from_utf8_lossy(raw)));
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_string(), v.trim().to_string()))
        .collect();
    let mut body = raw[end + 4..].to_vec();
    if headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked")
    }) {
        body = dechunk(&body);
    }
    Reply { status, headers, body }
}

fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = find(raw, b"\r\n") {
        let size = std::str::from_utf8(&raw[..eol]).unwrap();
        let size = usize::from_str_radix(size.split(';').next().unwrap().trim(), 16).unwrap();
        if size == 0 || raw.len() < eol + 2 + size {
            break;
        }
        out.extend_from_slice(&raw[eol + 2..eol + 2 + size]);
        raw = &raw[(eol + 4 + size).min(raw.len())..];
    }
    out
}

/// One HTTP/1.1 request with an untouched target. `extra` is raw header lines ending in CRLF.
pub fn request(port: u16, method: &str, target: &str, host: &str, extra: &str, body: &[u8]) -> Reply {
    let mut bytes =
        format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}\r\n")
            .into_bytes();
    bytes.extend_from_slice(body);
    parse_reply(&raw(port, &bytes))
}

pub fn get(port: u16, target: &str) -> Reply {
    request(port, "GET", target, &format!("localhost:{port}"), "", b"")
}

/// What a scripted backend does with each connection, after reading one request.
#[derive(Clone)]
pub enum Script {
    /// Write these bytes, then keep serving requests on the connection.
    Respond(Vec<u8>),
    /// Write these bytes, then close.
    RespondClose(Vec<u8>),
    /// Never answer.
    Stall,
}

pub fn ok_response(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// HTTP/1.1 upstream that records the exact bytes of every request it receives.
pub struct Backend {
    pub port: u16,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    connections: Arc<AtomicUsize>,
}

impl Backend {
    pub fn new(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (reqs, conns) = (requests.clone(), connections.clone());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                conns.fetch_add(1, Ordering::SeqCst);
                let (reqs, script) = (reqs.clone(), script.clone());
                thread::spawn(move || serve(stream, script, reqs));
            }
        });
        Self { port, requests, connections }
    }

    pub fn ok(body: &str) -> Self {
        Self::new(Script::Respond(ok_response(body)))
    }

    pub fn requests(&self) -> Vec<String> {
        let reqs = self.requests.lock().unwrap();
        reqs.iter().map(|r| String::from_utf8_lossy(r).into_owned()).collect()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn serve(mut stream: TcpStream, script: Script, reqs: Arc<Mutex<Vec<Vec<u8>>>>) {
    let mut buf = Vec::new();
    while let Some(request) = read_request(&mut stream, &mut buf) {
        reqs.lock().unwrap().push(request);
        match &script {
            Script::Respond(bytes) => {
                if stream.write_all(bytes).is_err() {
                    return;
                }
            }
            Script::RespondClose(bytes) => {
                let _ = stream.write_all(bytes);
                return;
            }
            Script::Stall => {
                let _ = stream.read(&mut [0]);
                return;
            }
        }
    }
}

/// Read one request (Content-Length or chunked), leaving any following bytes in `buf`.
pub fn read_request(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        if let Some(end) = find(buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let value = |name: &str| {
                head.split("\r\n")
                    .filter_map(|l| l.split_once(':'))
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.trim().to_string())
            };
            let total = if value("transfer-encoding").is_some() {
                let body = &buf[end + 4..];
                if body.starts_with(b"0\r\n\r\n") {
                    Some(end + 4 + 5)
                } else {
                    find(body, b"\r\n0\r\n\r\n").map(|i| end + 4 + i + 7)
                }
            } else {
                Some(end + 4 + value("content-length").map_or(0, |v| v.parse().unwrap()))
            };
            if let Some(total) = total.filter(|t| buf.len() >= *t) {
                return Some(buf.drain(..total).collect());
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Temporary directory tree.
pub struct Tree(pub tempfile::TempDir);

impl Tree {
    pub fn new(files: &[(&str, &str)]) -> Self {
        let tree = Self(tempfile::tempdir().unwrap());
        for (name, content) in files {
            tree.file(name, content.as_bytes());
        }
        tree
    }
    pub fn path(&self) -> &Path {
        self.0.path()
    }
    pub fn file(&self, name: impl AsRef<Path>, content: &[u8]) {
        let path = self.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

/// Self-signed certificate and key files for `names`.
pub fn cert(dir: &Path, stem: &str, names: &[&str]) -> (PathBuf, PathBuf, Vec<u8>) {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let generated = rcgen::generate_simple_self_signed(names).unwrap();
    let (c, k) = (dir.join(format!("{stem}.pem")), dir.join(format!("{stem}.key")));
    std::fs::write(&c, generated.cert.pem()).unwrap();
    std::fs::write(&k, generated.signing_key.serialize_pem()).unwrap();
    (c, k, generated.cert.der().to_vec())
}

pub fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// TLS client settings that accept any certificate
pub fn trusting_client(versions: &[&'static rustls::SupportedProtocolVersion]) -> rustls::ClientConfig {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct TrustAll(Arc<rustls::crypto::CryptoProvider>);
    impl ServerCertVerifier for TrustAll {
        fn verify_server_cert(
            &self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    let provider = pyx::tls::crypto_provider();
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustAll(provider)))
        .with_no_client_auth()
}

/// Do a TLS handshake and return the server's certificate. An IP address as `name` sends no SNI.
pub fn served_cert(
    port: u16,
    name: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Vec<u8>, String> {
    let name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
    let mut tls = rustls::ClientConnection::new(Arc::new(trusting_client(versions)), name).unwrap();
    let mut tcp = TcpStream::connect(addr(port)).unwrap();
    tcp.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    Ok(tls.peer_certificates().unwrap()[0].to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Without TLS, so that the target reaches pyx exactly as written
    Http1,
    Http2,
    Http3,
}

pub const PROTOCOLS: [Protocol; 3] = [Protocol::Http1, Protocol::Http2, Protocol::Http3];

type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;

/// One client connection, usable for many requests.
#[derive(Clone)]
pub enum Client {
    Http1 { port: u16, name: String },
    Http2 { authority: String, sender: hyper::client::conn::http2::SendRequest<pyx::Body> },
    Http3 { authority: String, sender: H3Sender, _endpoint: quinn::Endpoint },
}

impl Client {
    /// Connect to a site whose certificate is not checked.
    pub async fn connect(protocol: Protocol, port: u16, name: &str) -> Self {
        let tls = trusting_client(rustls::DEFAULT_VERSIONS);
        match protocol {
            Protocol::Http1 => Self::Http1 { port, name: name.to_string() },
            Protocol::Http2 => Self::http2(tls, port, name).await,
            Protocol::Http3 => {
                Self::http3(trusting_client(&[&rustls::version::TLS13]), port, name).await
            }
        }
    }

    pub async fn http2(mut tls: rustls::ClientConfig, port: u16, name: &str) -> Self {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr(port)).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name.to_string().try_into().unwrap(), tcp)
            .await
            .expect("TLS handshake");
        let (sender, connection) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        Self::Http2 { authority: format!("{name}:{port}"), sender }
    }

    pub async fn http3(mut tls: rustls::ClientConfig, port: u16, name: &str) -> Self {
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client(addr(0)).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let connection = endpoint.connect(addr(port), name).unwrap().await.expect("QUIC handshake");
        let (mut driver, sender) =
            h3::client::new(h3_quinn::Connection::new(connection)).await.unwrap();
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Self::Http3 { authority: format!("{name}:{port}"), sender, _endpoint: endpoint }
    }

    pub async fn get(&self, target: &str) -> Reply {
        self.send("GET", target, &[], b"").await.expect("incomplete response")
    }

    /// None if the response was cut short.
    pub async fn send(
        &self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Option<Reply> {
        let build = |authority: &str| {
            let uri = http::Uri::builder()
                .scheme("https")
                .authority(authority)
                .path_and_query(target)
                .build()
                .unwrap_or_else(|e| panic!("{target:?}: {e}"));
            let mut request = http::Request::builder().method(method).uri(uri);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            request
        };
        match self {
            Self::Http1 { port, name } => {
                let mut extra: String =
                    headers.iter().map(|(n, v)| format!("{n}: {v}\r\n")).collect();
                if !body.is_empty() {
                    extra.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                let (port, method, target) = (*port, method.to_string(), target.to_string());
                let (host, body) = (format!("{name}:{port}"), body.to_vec());
                tokio::task::spawn_blocking(move || {
                    request(port, &method, &target, &host, &extra, &body)
                })
                .await
                .ok()
            }
            Self::Http2 { authority, sender } => {
                use http_body_util::BodyExt;
                let body = pyx::full_body(bytes::Bytes::copy_from_slice(body));
                let mut sender = sender.clone();
                sender.ready().await.ok()?;
                let response = sender.send_request(build(authority).body(body).unwrap()).await.ok()?;
                let (parts, body) = response.into_parts();
                let body = body.collect().await.ok()?.to_bytes().to_vec();
                Some(reply(parts.status, &parts.headers, body))
            }
            Self::Http3 { authority, sender, .. } => {
                use bytes::Buf;
                let request = build(authority).body(()).unwrap();
                let mut stream = sender.clone().send_request(request).await.ok()?;
                let data = bytes::Bytes::copy_from_slice(body);
                // pyx may refuse the body. The client library cannot finish after that.
                if body.is_empty() || stream.send_data(data).await.is_ok() {
                    let _ = stream.finish().await;
                }
                let response = stream.recv_response().await.ok()?;
                let mut out = Vec::new();
                while let Some(mut data) = stream.recv_data().await.ok()? {
                    out.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                }
                Some(reply(response.status(), response.headers(), out))
            }
        }
    }
}

fn reply(status: http::StatusCode, headers: &http::HeaderMap, body: Vec<u8>) -> Reply {
    let headers = headers
        .iter()
        .map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect();
    Reply { status: status.as_u16(), headers, body }
}
