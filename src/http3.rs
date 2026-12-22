//! HTTP/3 server implementation using Quinn and h3
//!
//! This module provides HTTP/3 support via QUIC transport, enabling
//! low-latency connections with built-in multiplexing and encryption.

use crate::BoxError;
use crate::config::{Http3Config, TlsListenerConfig};
use crate::congestion;
use crate::limits;
use crate::quic::{self, End};
use crate::server::executor::Tasks;
use crate::server::{ClientConnection, Server, Transport};

use bytes::{Buf, Bytes};
use futures_util::FutureExt;
use futures_util::future::FusedFuture;
use h3::server::{RequestResolver, RequestStream};
use http::{HeaderMap, Request, Response, header};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame, SizeHint};
use quinn::crypto::rustls::QuicServerConfig;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace};

/// ALPN protocol identifier for HTTP/3
pub const ALPN_H3: &[u8] = b"h3";

/// Most that one response can be assumed to hold unread
const RESPONSE_SHARE: u64 = 8 << 20;

/// Unread data that browsers allow on one connection, with some to spare. Chromium allows 15 MB
/// at first, and later 1.5 times as much as for a single response.
const CONNECTION_SHARE: u64 = 12 << 20;

/// How long a connection stays open for clients that have not yet seen that they should use a
/// new one. Requests on a connection that closes can fail.
const RETIRED: Duration = Duration::from_secs(30);

/// HTTP/3 server statistics
#[derive(Default)]
pub struct Http3Stats {
    /// Total requests handled
    pub requests: AtomicU64,
    /// Active connections
    pub active_connections: AtomicUsize,
    /// Request errors
    pub errors: AtomicU64,
    /// QUIC handshakes started
    pub handshakes_started: AtomicU64,
    /// QUIC handshakes completed
    pub handshakes_completed: AtomicU64,
    /// QUIC handshakes failed
    pub handshakes_failed: AtomicU64,
}

/// The QUIC endpoints of a running server
pub struct Listeners(Vec<quinn::Endpoint>);

impl Listeners {
    /// Close all connections before the program ends. Clients that are not told so wait for
    /// answers until they give up, which takes browsers 30 seconds.
    pub async fn close(self) {
        for endpoint in &self.0 {
            endpoint.close(quic::error_code(h3::error::Code::H3_NO_ERROR.value()), b"");
        }
        // Sent at once, but the endpoints also wait for late packets.
        let idle = async {
            for endpoint in &self.0 {
                endpoint.wait_idle().await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(500), idle).await;
    }
}

/// HTTP/3 server instance
pub struct Http3Server {
    /// Handles the requests, and shares its certificates and connection limits
    server: Arc<Server>,
    stats: Http3Stats,
}

impl Http3Server {
    pub fn new(server: Arc<Server>) -> Self {
        Self { server, stats: Http3Stats::default() }
    }

    fn config(&self) -> &Http3Config {
        &self.server.config.http3
    }

    /// Open HTTP/3 listeners for all TLS-enabled listeners (same ports as HTTPS) and serve
    /// them in the background. Fails if any of them cannot be opened.
    pub fn start(self: Arc<Self>) -> anyhow::Result<Listeners> {
        if !self.config().enabled {
            debug!("HTTP/3 is disabled, not starting QUIC listeners");
            return Ok(Listeners(Vec::new()));
        }

        let mut endpoints = Vec::new();
        for listener in &self.server.config.listeners {
            if let Some(tls_config) = &listener.tls_config {
                let server_config = self.build_quic_server_config(tls_config)?;
                let endpoint = open_endpoint(server_config, listener.addr).map_err(|e| {
                    anyhow::anyhow!("cannot listen on {} (UDP): {}", listener.addr, e)
                })?;
                info!("HTTP/3 listening on {} (UDP)", listener.addr);
                endpoints.push((listener.addr, endpoint));
            }
        }
        if endpoints.is_empty() {
            info!("No TLS listeners configured, HTTP/3 not available");
        }

        for (addr, endpoint) in &endpoints {
            tokio::spawn(Arc::clone(&self).serve(*addr, endpoint.clone()));
        }
        Ok(Listeners(endpoints.into_iter().map(|(_, endpoint)| endpoint).collect()))
    }

    /// Accept connections on a QUIC endpoint
    async fn serve(self: Arc<Self>, addr: SocketAddr, endpoint: quinn::Endpoint) {
        let shutdown = self.server.limits.shutdown();
        tokio::pin!(shutdown);
        loop {
            let incoming = tokio::select! {
                incoming = endpoint.accept() => incoming,
                _ = &mut shutdown => return endpoint.set_server_config(None),
            };
            let Some(incoming) = incoming else { return };
            let peer_addr = limits::canonical(incoming.remote_address());
            let guard = match self.server.limits.acquire(peer_addr.ip()) {
                Ok(guard) => guard,
                Err(e) => {
                    self.server.limits.log_rejection(peer_addr, e);
                    incoming.refuse();
                    continue;
                }
            };
            let server = Arc::clone(&self);
            server.stats.handshakes_started.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let client = ClientConnection::new(addr, peer_addr, Transport::Quic, guard);
                let stats = &server.stats;
                match incoming.await {
                    Ok(connection) => {
                        stats.handshakes_completed.fetch_add(1, Ordering::Relaxed);
                        stats.active_connections.fetch_add(1, Ordering::Relaxed);
                        if let Err(e) = server.handle_connection(connection, client).await {
                            trace!("HTTP/3 connection error: {}", e);
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                        }
                        stats.active_connections.fetch_sub(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        stats.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                        debug!("QUIC handshake failed: {}", e);
                    }
                }
            });
        }
    }

    /// Build QUIC server configuration
    fn build_quic_server_config(
        &self,
        tls_config: &TlsListenerConfig,
    ) -> anyhow::Result<quinn::ServerConfig> {
        let server_crypto = self.server.tls_manager.build_server_config(tls_config, &[ALPN_H3])?;

        // Convert to QUIC config
        let quic_server_config = QuicServerConfig::try_from(server_crypto)
            .map_err(|e| anyhow::anyhow!("Failed to create QUIC config: {}", e))?;

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server_config));

        // Configure transport settings
        let transport_config = Arc::get_mut(&mut server_config.transport).unwrap();

        // Set max concurrent bidirectional streams
        transport_config.max_concurrent_bidi_streams(self.config().max_concurrent_streams.into());

        // h3 needs unidirectional streams for control/QPACK
        transport_config.max_concurrent_uni_streams(3_u8.into());

        // Set idle timeout
        transport_config.max_idle_timeout(Some(
            Duration::from_secs(self.config().idle_timeout)
                .try_into()
                .unwrap_or(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))),
        ));

        // Set receive window sizes
        transport_config.stream_receive_window(self.config().stream_receive_window.into());
        transport_config.receive_window(self.config().connection_receive_window.into());
        transport_config.congestion_controller_factory(congestion::factory(
            self.config().congestion_control,
        ));

        Ok(server_config)
    }

    /// Handle a single QUIC connection
    async fn handle_connection(
        self: &Arc<Self>,
        connection: quinn::Connection,
        client: ClientConnection,
    ) -> anyhow::Result<()> {
        // Create h3 connection using builder pattern
        // Explicitly specify Bytes as the buffer type
        let mut h3_conn: h3::server::Connection<quic::Connection, Bytes> =
            h3::server::builder().build(quic::Connection::new(connection)).await?;

        // Dropped with the connection, which cancels what is still running when it breaks
        let mut requests = Tasks::default();
        let unread = Arc::new(Unread::default());
        let stop = async {
            tokio::select! {
                _ = self.server.limits.shutdown() => {}
                _ = unread.too_much.cancelled() => {}
            }
        };
        let shutdown = self.server.limits.shutdown();
        tokio::pin!(stop, shutdown);
        // Whether the client was asked to use another connection, and whether the server stops
        let (mut retired, mut stopping) = (false, false);

        // Accept requests
        loop {
            let accepted = tokio::select! {
                accepted = h3_conn.accept() => accepted,
                () = poll_fn(|cx| requests.poll_run(cx)), if !requests.is_empty() => continue,
                _ = &mut shutdown, if !stopping => {
                    stopping = true;
                    continue;
                }
                _ = &mut stop, if !retired => {
                    retired = true;
                    // Requests beyond this number are refused, so leave room for those already
                    // on their way.
                    let more = self.config().max_concurrent_streams as usize;
                    let mut goaway = pin!(h3_conn.shutdown(more));
                    poll_fn(|cx| {
                        // First, or the responses would use up all that may be sent.
                        let sent = goaway.as_mut().poll(cx);
                        if sent.is_pending() {
                            // Cancelling one of them can make room.
                            let _ = requests.poll_run(cx);
                        }
                        sent
                    })
                    .await?;
                    unread.told.cancel();
                    continue;
                }
                // Browsers close it themselves once they know and have everything.
                _ = tokio::time::sleep(if stopping { Duration::from_secs(1) } else { RETIRED }),
                    if retired && requests.is_empty() => return Ok(()),
            };
            match accepted {
                Ok(Some(resolver)) => {
                    self.stats.requests.fetch_add(1, Ordering::Relaxed);

                    let Some(ending) = h3_conn.inner.conn.ending() else { continue };
                    let (server, client) = (Arc::clone(self), client.clone());
                    let share = Share { unread: Arc::clone(&unread), bytes: 0 };
                    requests.spawn(async move {
                        if let Err(e) = server.answer(resolver, ending, share, &client).await {
                            debug!("HTTP/3 request error: {}", e);
                            server.stats.errors.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
                Ok(None) => {
                    // Connection closed gracefully
                    trace!("HTTP/3 connection closed gracefully");
                    break;
                }
                Err(e) => {
                    // Also how idle connections end
                    debug!("HTTP/3 connection ended: {}", e);
                    return Ok(());
                }
            }
        }

        poll_fn(|cx| requests.poll_run(cx)).await;
        Ok(())
    }

    /// Handle one request until the client has the whole response. The connection must stay open
    /// that long.
    async fn answer(
        &self,
        request: RequestResolver<quic::Connection, Bytes>,
        ending: impl Future<Output = End>,
        mut share: Share,
        client: &ClientConnection,
    ) -> anyhow::Result<()> {
        let mut ending = pin!(ending.fuse());
        {
            let handling = async {
                let (request, stream) = request.resolve_request().await?;
                handle_request(&self.server, request, stream, client, &mut share).await
            };
            let mut handling = pin!(handling);
            poll_fn(|cx| match handling.as_mut().poll(cx) {
                Poll::Pending if ending.as_mut().poll(cx) == Poll::Ready(End::Cancelled) => {
                    Poll::Ready(Err(anyhow::anyhow!("cancelled by the client")))
                }
                handled => handled,
            })
            .await?;
        }
        if !ending.is_terminated() {
            ending.await;
        }
        Ok(())
    }
}

/// What the client may not have read yet of the responses on one connection
#[derive(Default)]
struct Unread {
    bytes: AtomicU64,
    /// Further requests should use another connection.
    too_much: CancellationToken,
    /// The client knows that.
    told: CancellationToken,
}

/// The part of one response in [`Unread`]
struct Share {
    unread: Arc<Unread>,
    bytes: u64,
}

impl Share {
    /// To be called before sending the response up to `length`.
    ///
    /// Clients limit the unread data of all responses on a connection together. When paused
    /// downloads have used that up, nothing else can be sent, not even the headers of another
    /// response. So before it can happen, the client is asked to use a new connection from now
    /// on. One response alone cannot use up everything.
    ///
    /// Several paused downloads of a few MB can still do that: they have arrived completely, so
    /// nothing tells the server that nobody has read them. Closing such a connection is no way
    /// out. It looks the same when a client reads slowly, and browsers repeat requests whose
    /// connection was closed, even if they have already had an effect.
    async fn grow(&mut self, length: u64) {
        let more = length.min(RESPONSE_SHARE).saturating_sub(self.bytes);
        if more == 0 {
            return;
        }
        self.bytes += more;
        if self.unread.bytes.fetch_add(more, Ordering::Relaxed) + more > CONNECTION_SHARE {
            self.unread.too_much.cancel();
            self.unread.told.cancelled().await;
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.unread.bytes.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

fn open_endpoint(
    config: quinn::ServerConfig,
    addr: SocketAddr,
) -> std::io::Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(addr)?;
    #[cfg(unix)]
    {
        use rustix::net::sockopt;
        // One socket serves all connections, and a full buffer loses packets, which QUIC takes
        // for a slow network. The system may allow less.
        const SIZE: usize = 8 << 20;
        let _ = sockopt::set_socket_recv_buffer_size(&socket, SIZE);
        let _ = sockopt::set_socket_send_buffer_size(&socket, SIZE);
        if let Ok(size) = sockopt::socket_recv_buffer_size(&socket)
            && size < SIZE {
                info!(
                    "The UDP receive buffer is limited to {} KB. For more HTTP/3 throughput, raise \
                     net.core.rmem_max and net.core.wmem_max to {}",
                    size / 1024, SIZE
                );
            }
    }
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

/// Body of an HTTP/3 request, checked against its Content-Length
struct RequestBody<S>
where
    S: h3::quic::RecvStream,
{
    /// None only while being dropped
    stream: Option<RequestStream<S, Bytes>>,
    /// Takes back the stream if the body is dropped before its end
    unread: Option<oneshot::Sender<RequestStream<S, Bytes>>>,
    /// Bytes still to come, if announced
    remaining: Option<u64>,
    /// Held back until the end of the stream shows that nothing follows it
    last: Option<Bytes>,
    done: bool,
}

impl<S> RequestBody<S>
where
    S: h3::quic::RecvStream,
{
    fn finish(&mut self, error: &'static str) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.done = true;
        Poll::Ready(Some(Err(error.into())))
    }
}

impl<S> Drop for RequestBody<S>
where
    S: h3::quic::RecvStream,
{
    fn drop(&mut self) {
        // After an error, dropping the stream at once stops the client.
        if !self.done && let (Some(stream), Some(unread)) = (self.stream.take(), self.unread.take()) {
            let _ = unread.send(stream);
        }
    }
}

/// Wait briefly for the end of a request whose body nobody read. Dropping the stream tells the
/// client to stop sending, and some clients then fail although the response is complete.
async fn await_end<S: h3::quic::RecvStream>(mut stream: RequestStream<S, Bytes>) {
    // Any data means that there is a body, which is not worth receiving.
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.recv_data()).await;
}

impl<S> hyper::body::Body for RequestBody<S>
where
    S: h3::quic::RecvStream + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        while !self.done {
            let Some(stream) = &mut self.stream else { break };
            let data = match ready!(stream.poll_recv_data(cx)) {
                Ok(Some(mut data)) => data.copy_to_bytes(data.remaining()),
                Ok(None) => {
                    if self.remaining.is_some_and(|n| n > 0) {
                        return self.finish("body is shorter than Content-Length");
                    }
                    self.done = true;
                    return Poll::Ready(self.last.take().map(|data| Ok(Frame::data(data))));
                }
                Err(e) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(e.into())));
                }
            };
            if data.is_empty() {
                continue;
            }
            match self.remaining {
                Some(remaining) if data.len() as u64 > remaining => {
                    return self.finish("body is longer than Content-Length");
                }
                Some(remaining) if data.len() as u64 == remaining => {
                    self.remaining = Some(0);
                    self.last = Some(data);
                }
                Some(remaining) => {
                    self.remaining = Some(remaining - data.len() as u64);
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                None => return Poll::Ready(Some(Ok(Frame::data(data)))),
            }
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> SizeHint {
        let held = self.last.as_ref().map_or(0, |data| data.len() as u64);
        match self.remaining {
            Some(remaining) => SizeHint::with_exact(remaining + held),
            None => SizeHint::default(),
        }
    }
}

/// The announced body length. Unlike `hyper`, `h3` does not check it.
fn content_length(headers: &HeaderMap) -> Result<Option<u64>, &'static str> {
    let mut lines = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    let digits = line.to_str().ok().filter(|s| s.bytes().all(|b| b.is_ascii_digit()));
    match (digits.and_then(|s| s.parse().ok()), lines.next()) {
        (Some(length), None) => Ok(Some(length)),
        _ => Err("invalid Content-Length"),
    }
}

/// Handle a single HTTP/3 request
async fn handle_request<S>(
    server: &Server,
    request: Request<()>,
    stream: RequestStream<S, Bytes>,
    client: &ClientConnection,
    share: &mut Share,
) -> anyhow::Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
    S::RecvStream: Send + Sync + Unpin + 'static,
{
    let (mut stream, receiver) = stream.split();
    let remaining = match content_length(request.headers()) {
        Ok(length) => length,
        Err(message) => {
            stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
            anyhow::bail!(message);
        }
    };
    let is_head = request.method() == http::Method::HEAD;
    let (unread, mut returned) = oneshot::channel();
    let body = RequestBody {
        stream: Some(receiver),
        unread: Some(unread),
        remaining,
        last: None,
        done: false,
    };
    let response = server.handle_request(request.map(|()| body), client).await;

    let (parts, mut body) = response.into_parts();
    if !is_head {
        share.grow(body.size_hint().lower()).await;
    }
    stream.send_response(Response::from_parts(parts, ())).await?;

    let mut sent = 0;
    while !is_head && let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => {
                // Without a reset, the client would take the partial body as complete.
                stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                anyhow::bail!("response body error: {}", e);
            }
        };
        match frame.into_data() {
            Ok(data) => {
                sent += data.len() as u64;
                share.grow(sent).await;
                stream.send_data(data).await?;
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    stream.send_trailers(trailers).await?;
                }
            }
        }
    }

    stream.finish().await?;
    if let Ok(receiver) = returned.try_recv() {
        await_end(receiver).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;

    #[test]
    fn content_length_is_strict() {
        let parse = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::CONTENT_LENGTH, value.parse().unwrap());
            }
            content_length(&headers)
        };
        assert_eq!(parse(&[]), Ok(None));
        assert_eq!(parse(&["0"]), Ok(Some(0)));
        assert_eq!(parse(&["1000"]), Ok(Some(1000)));
        for bad in [&["+1"][..], &["-1"], &[""], &["1, 1"], &["0x1"], &["1", "1"], &["1", "2"], &["99999999999999999999"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    // =========================================================================
    // Http3Stats tests
    // =========================================================================

    #[test]
    fn test_http3_stats_default() {
        let stats = Http3Stats::default();
        assert_eq!(stats.requests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.active_connections.load(Ordering::Relaxed), 0);
        assert_eq!(stats.errors.load(Ordering::Relaxed), 0);
        assert_eq!(stats.handshakes_started.load(Ordering::Relaxed), 0);
        assert_eq!(stats.handshakes_completed.load(Ordering::Relaxed), 0);
        assert_eq!(stats.handshakes_failed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_http3_stats_atomic_operations() {
        let stats = Http3Stats::default();

        stats.requests.fetch_add(10, Ordering::Relaxed);
        stats.active_connections.fetch_add(5, Ordering::Relaxed);
        stats.errors.fetch_add(2, Ordering::Relaxed);

        assert_eq!(stats.requests.load(Ordering::Relaxed), 10);
        assert_eq!(stats.active_connections.load(Ordering::Relaxed), 5);
        assert_eq!(stats.errors.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_http3_stats_handshake_tracking() {
        let stats = Http3Stats::default();

        // Simulate handshake lifecycle
        stats.handshakes_started.fetch_add(100, Ordering::Relaxed);
        stats.handshakes_completed.fetch_add(95, Ordering::Relaxed);
        stats.handshakes_failed.fetch_add(5, Ordering::Relaxed);

        assert_eq!(stats.handshakes_started.load(Ordering::Relaxed), 100);
        assert_eq!(stats.handshakes_completed.load(Ordering::Relaxed), 95);
        assert_eq!(stats.handshakes_failed.load(Ordering::Relaxed), 5);

        // Verify started = completed + failed
        assert_eq!(
            stats.handshakes_started.load(Ordering::Relaxed),
            stats.handshakes_completed.load(Ordering::Relaxed)
                + stats.handshakes_failed.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn test_http3_stats_concurrent_updates() {
        use std::thread;

        let stats = Arc::new(Http3Stats::default());
        let mut handles = vec![];

        // Spawn multiple threads updating stats
        for _ in 0..10 {
            let stats_clone = Arc::clone(&stats);
            handles.push(thread::spawn(move || {
                for _ in 0..100 {
                    stats_clone.requests.fetch_add(1, Ordering::Relaxed);
                    stats_clone
                        .active_connections
                        .fetch_add(1, Ordering::Relaxed);
                    stats_clone
                        .active_connections
                        .fetch_sub(1, Ordering::Relaxed);
                }
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(stats.requests.load(Ordering::Relaxed), 1000);
        assert_eq!(stats.active_connections.load(Ordering::Relaxed), 0);
    }

    // =========================================================================
    // ALPN constant tests
    // =========================================================================

    #[test]
    fn test_alpn_h3_constant() {
        assert_eq!(ALPN_H3, b"h3");
    }

    #[test]
    fn test_alpn_h3_is_valid_utf8() {
        assert!(std::str::from_utf8(ALPN_H3).is_ok());
        assert_eq!(std::str::from_utf8(ALPN_H3).unwrap(), "h3");
    }

    // =========================================================================
    // Http3Config tests
    // =========================================================================

    #[test]
    fn test_http3_config_default() {
        let config = Http3Config::default();
        assert!(!config.enabled);
        assert_eq!(config.max_concurrent_streams, 256);
        assert_eq!(config.idle_timeout, 30);
        assert_eq!(config.stream_receive_window, 1024 * 1024);
        assert_eq!(config.connection_receive_window, 2 * 1024 * 1024);
    }

    #[test]
    fn test_http3_config_custom() {
        let config = Http3Config {
            enabled: true,
            max_concurrent_streams: 512,
            idle_timeout: 60,
            stream_receive_window: 2 * 1024 * 1024,
            connection_receive_window: 4 * 1024 * 1024,
            ..Default::default()
        };

        assert!(config.enabled);
        assert_eq!(config.max_concurrent_streams, 512);
        assert_eq!(config.idle_timeout, 60);
    }

    #[test]
    fn test_http3_config_clone() {
        let config1 = Http3Config {
            enabled: true,
            max_concurrent_streams: 100,
            idle_timeout: 45,
            stream_receive_window: 512 * 1024,
            connection_receive_window: 1024 * 1024,
            ..Default::default()
        };

        let config2 = config1.clone();

        assert_eq!(config1.enabled, config2.enabled);
        assert_eq!(
            config1.max_concurrent_streams,
            config2.max_concurrent_streams
        );
        assert_eq!(config1.idle_timeout, config2.idle_timeout);
    }

    // =========================================================================
    // Request/Response header tests
    // =========================================================================

    #[test]
    fn test_host_header_from_uri() {
        // In HTTP/3, the authority comes from the URI, not a header
        // The http crate doesn't allow pseudo-headers as regular headers
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("https://example.com/path")
            .body(())
            .unwrap();

        // Extract host from URI authority
        let host = request.uri().host().unwrap_or("");
        assert_eq!(host, "example.com");
    }

    #[test]
    fn test_host_header_fallback() {
        // Test fallback to Host header when :authority is missing
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/path")
            .header("host", "fallback.com")
            .body(())
            .unwrap();

        let host = request
            .headers()
            .get(http::header::HOST)
            .or_else(|| request.headers().get(":authority"))
            .and_then(|h| h.to_str().ok())
            .unwrap_or("");

        assert_eq!(host, "fallback.com");
    }

    #[test]
    fn test_empty_host_header() {
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/path")
            .body(())
            .unwrap();

        let host = request
            .headers()
            .get(http::header::HOST)
            .or_else(|| request.headers().get(":authority"))
            .and_then(|h| h.to_str().ok())
            .unwrap_or("default.host");

        assert_eq!(host, "default.host");
    }

    // =========================================================================
    // Integration-style tests
    // =========================================================================

    #[test]
    fn test_quic_transport_config_values() {
        let config = Http3Config {
            enabled: true,
            max_concurrent_streams: 100,
            idle_timeout: 60,
            stream_receive_window: 512 * 1024,
            connection_receive_window: 1024 * 1024,
            ..Default::default()
        };

        // Verify VarInt conversions work for all config values
        let _streams: quinn::VarInt = config.max_concurrent_streams.into();
        let _stream_window: quinn::VarInt = config.stream_receive_window.into();
        let _conn_window: quinn::VarInt = config.connection_receive_window.into();

        // Verify timeout conversion works
        let timeout = Duration::from_secs(config.idle_timeout);
        assert_eq!(timeout.as_secs(), 60);
    }

    #[test]
    fn test_response_building() {
        // Test that we can build responses correctly for HTTP/3
        let response = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain")
            .body(())
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/plain"
        );
    }

    #[test]
    fn test_error_response_building() {
        let statuses = vec![
            StatusCode::BAD_REQUEST,
            StatusCode::NOT_FOUND,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
        ];

        for status in statuses {
            let response = Response::builder()
                .status(status)
                .body(Bytes::from("error"))
                .unwrap();

            assert_eq!(response.status(), status);
            assert!(!response.body().is_empty());
        }
    }

    // =========================================================================
    // Bytes body handling tests
    // =========================================================================

    #[test]
    fn test_bytes_empty() {
        let body = Bytes::new();
        assert!(body.is_empty());
        assert_eq!(body.len(), 0);
    }

    #[test]
    fn test_bytes_from_static() {
        let body = Bytes::from("Hello, HTTP/3!");
        assert!(!body.is_empty());
        assert_eq!(body.len(), 14);
    }

    #[test]
    fn test_bytes_from_vec() {
        let data = vec![1u8, 2, 3, 4, 5];
        let body = Bytes::from(data);
        assert_eq!(body.len(), 5);
        assert_eq!(body.chunk(), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn test_response_with_bytes_body() {
        let body = Bytes::from("Test response body");
        let response = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain")
            .header("content-length", body.len().to_string())
            .body(body.clone())
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body().len(), 18);
    }
}
