//! HTTP server implementation
//!
//! This module contains the main HTTP/HTTPS server that handles incoming
//! connections, routes requests, and dispatches to appropriate handlers.

pub(crate) mod executor;
mod file_io;
pub mod listing;
pub mod static_files;

use crate::acme::AcmeManager;
use crate::config::ResolvedConfig;
use crate::limits::{self, ConnectionGuard, ConnectionLimits, accept};
use crate::minify::minify_html_response;
use crate::middleware::{
    apply_expires, basic_auth_challenge_response, default_security_headers,
    error_response, is_basic_auth_authorized, redirect_response, status_response,
};
use crate::proxy::{
    ProxyConfig, ProxyError, ProxyRoute, ReverseProxy, Upstream, WebSocketUpgradeResult, bidirectional_copy,
    is_websocket_upgrade,
};
use crate::request_path::normalize_uri;
use crate::routing::{MatchResult, Router, Target, request_host, split_host};
use crate::tls::{ALPN_H2, ALPN_HTTP11, NegotiatedProtocol, TlsManager};
use crate::{Body, BoxError, full_body};
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use executor::{ConnectionExecutor, WithTasks};
use hyper_util::rt::TokioIo;
use static_files::serve_static;
use parking_lot::Mutex;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, trace, warn};

/// Server statistics
#[derive(Default)]
pub struct ServerStats {
    /// Total requests handled
    pub requests: AtomicU64,
    /// Active connections
    pub active_connections: AtomicUsize,
    /// Request errors
    pub errors: AtomicU64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Plain,
    Tls,
    Quic,
}

/// What request handling needs to know about the client connection
#[derive(Clone)]
pub(crate) struct ClientConnection {
    /// Listener that accepted the connection
    listener: SocketAddr,
    peer: SocketAddr,
    transport: Transport,
    /// Alt-Svc header that tells the client about HTTP/3 on this port
    alt_svc: Option<HeaderValue>,
    /// Keeps the connection counted, also after it turns into a WebSocket tunnel
    guard: Arc<ConnectionGuard>,
    /// When the connection was opened or last used for a new request
    last_request: Arc<Mutex<Instant>>,
}

impl ClientConnection {
    pub(crate) fn new(
        listener: SocketAddr,
        peer: SocketAddr,
        transport: Transport,
        guard: ConnectionGuard,
    ) -> Self {
        Self {
            listener,
            peer,
            transport,
            alt_svc: None,
            guard: Arc::new(guard),
            last_request: Arc::new(Mutex::new(Instant::now())),
        }
    }

    /// Completes when no new request has come for `limit`
    async fn idle(&self, limit: Duration) {
        loop {
            let deadline = *self.last_request.lock() + limit;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline.into()).await;
        }
    }
}

/// Run a connection to its end. When `stop` completes, finish the requests in progress only.
async fn drive<C: Future>(
    connection: C,
    stop: impl Future<Output = ()>,
    graceful_shutdown: impl FnOnce(Pin<&mut C>),
) -> C::Output {
    tokio::pin!(connection);
    tokio::select! {
        result = &mut connection => return result,
        _ = stop => {}
    }
    graceful_shutdown(connection.as_mut());
    connection.await
}

fn boxed(response: Response<Full<Bytes>>) -> Response<Body> {
    response.map(|body| body.map_err(|e| match e {}).boxed())
}

/// Main HTTP server
pub struct Server {
    pub(crate) config: Arc<ResolvedConfig>,
    raw_config: Arc<crate::config::Config>,
    router: Router,
    proxy: Arc<ReverseProxy>,
    pub(crate) tls_manager: Arc<TlsManager>,
    acme_manager: Option<Arc<AcmeManager>>,
    stats: Arc<ServerStats>,
    /// Connection limits for DoS protection
    pub(crate) limits: Arc<ConnectionLimits>,
}

impl Server {
    /// Create a new server from configuration
    pub fn new(
        config: ResolvedConfig,
        raw_config: crate::config::Config,
        limits: Arc<ConnectionLimits>,
    ) -> Arc<Self> {
        // Merge global headers with security defaults
        let global_headers = default_security_headers().merge_with(&config.global_headers);
        let router = Router::with_global_headers(&config.hosts, &global_headers);

        let proxy_config = ProxyConfig {
            io_timeout: config.proxy_timeout_io,
            max_body_size: config.limit_request_body,
        };
        let proxy = ReverseProxy::new(proxy_config);

        let tls_manager = Arc::new(TlsManager::new());
        let acme_manager = AcmeManager::from_config(&raw_config, Arc::clone(&tls_manager));

        Arc::new(Self {
            config: Arc::new(config),
            raw_config: Arc::new(raw_config),
            router,
            proxy,
            tls_manager,
            acme_manager,
            stats: Arc::new(ServerStats::default()),
            limits,
        })
    }

    /// Load the certificates of every host with ssl settings, and those from Let's Encrypt that
    /// are already there. Call this before accepting connections.
    pub fn load_certificates(&self) {
        for (host_name, host) in &self.raw_config.hosts {
            let Some(ssl) = host.listen.as_ref().and_then(|l| l.ssl.as_ref()) else {
                continue;
            };
            let (hostname, _) = split_host(host_name);
            if ssl.letsencrypt.is_on() {
                debug!("Certificate for {} is managed by Let's Encrypt", hostname);
            } else if let (Some(cert), Some(key)) = (&ssl.certificate_file, &ssl.key_file)
                && let Err(e) = self.tls_manager.load_cert(&hostname, cert, key) {
                    error!("Failed to load TLS certificate for {}: {}", hostname, e);
                }
        }
        if let Some(acme_manager) = &self.acme_manager {
            acme_manager.load_cached_certificates();
        }
    }

    /// Run the server until shutdown. Fails if any listener cannot be opened; returns at once
    /// if there are none.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        info!("Starting pyx reverse proxy");

        let mut listeners = Vec::new();
        for config in &self.config.listeners {
            let listener = limits::listen(config.addr)
                .map_err(|e| anyhow::anyhow!("cannot listen on {}: {}", config.addr, e))?;
            listeners.push((listener, config));
        }

        let mut running = tokio::task::JoinSet::new();

        // Note: LRU cache automatically evicts old entries, no cleanup task needed

        // Start listeners
        for (listener, listener_config) in listeners {
            let server = Arc::clone(&self);
            let addr = listener_config.addr;
            let tls_config = listener_config.tls_config.clone();

            running.spawn(async move {
                server
                    .run_listener(listener, addr, tls_config)
                    .await
                    .map_err(|e| anyhow::anyhow!("listener {}: {}", addr, e))
            });
        }

        if let Some(acme_manager) = &self.acme_manager {
            Arc::clone(acme_manager).start();
        }

        // Wait for all listeners
        while let Some(result) = running.join_next().await {
            result??;
        }

        Ok(())
    }

    /// Run a single listener
    async fn run_listener(
        self: Arc<Self>,
        listener: TcpListener,
        addr: SocketAddr,
        tls_config: Option<Arc<crate::config::TlsListenerConfig>>,
    ) -> anyhow::Result<()> {
        let tls_label = match tls_config.as_ref() {
            Some(cfg) if cfg.letsencrypt => " (TLS, Let's Encrypt)",
            Some(_) => " (TLS)",
            None => "",
        };
        info!("Listening on {}{}", addr, tls_label);

        // Build TLS acceptor if needed
        let tls_acceptor = match &tls_config {
            Some(tls_config) => {
                let alpn: &[&[u8]] = if self.config.http2.enabled {
                    &[ALPN_H2, ALPN_HTTP11]
                } else {
                    &[ALPN_HTTP11]
                };
                let config = self.tls_manager.build_server_config(tls_config, alpn)?;
                Some(TlsAcceptor::from(Arc::new(config)))
            }
            None => None,
        };

        // HTTP/3 uses the same port as HTTPS.
        let alt_svc = (tls_acceptor.is_some() && self.config.http3.enabled)
            .then(|| HeaderValue::try_from(format!("h3=\":{}\"; ma=86400", addr.port())))
            .transpose()?;

        let shutdown = self.limits.shutdown();
        tokio::pin!(shutdown);
        loop {
            let (stream, peer_addr) = tokio::select! {
                connection = accept(&listener) => connection,
                _ = &mut shutdown => return Ok(()),
            };

            let guard = match self.limits.acquire(peer_addr.ip()) {
                Ok(guard) => guard,
                Err(e) => {
                    self.limits.log_rejection(peer_addr, e);
                    continue;
                }
            };

            self.stats
                .active_connections
                .fetch_add(1, Ordering::Relaxed);

            let server = Arc::clone(&self);
            let tls_acceptor = tls_acceptor.clone();
            let transport = if tls_acceptor.is_some() { Transport::Tls } else { Transport::Plain };
            let mut client = ClientConnection::new(addr, peer_addr, transport, guard);
            client.alt_svc = alt_svc.clone();

            tokio::spawn(async move {
                let result = if let Some(acceptor) = tls_acceptor {
                    server
                        .clone()
                        .handle_tls_connection(stream, client, acceptor)
                        .await
                } else {
                    server
                        .clone()
                        .handle_connection(stream, client)
                        .await
                };

                if let Err(e) = result {
                    trace!("Connection {} error: {}", peer_addr, e);
                    server.stats.errors.fetch_add(1, Ordering::Relaxed);
                }

                server
                    .stats
                    .active_connections
                    .fetch_sub(1, Ordering::Relaxed);
            });
        }
    }

    /// Handle a plain HTTP connection (with WebSocket upgrade support)
    async fn handle_connection(
        self: Arc<Self>,
        stream: TcpStream,
        client: ClientConnection,
    ) -> anyhow::Result<()> {
        stream.set_nodelay(true)?;

        let io = TokioIo::new(stream);
        let server = Arc::clone(&self);

        let mut builder = http1::Builder::new();
        builder.keep_alive(true);
        builder.timer(hyper_util::rt::TokioTimer::new());

        // Serve connection
        // Use with_upgrades() to support WebSocket upgrades
        let connection = builder
            .serve_connection(
                io,
                service_fn(move |req| {
                    Arc::clone(&server).serve(req, client.clone())
                }),
            )
            .with_upgrades();
        drive(connection, self.limits.shutdown(), |c| c.graceful_shutdown()).await?;

        Ok(())
    }

    /// Handle a TLS connection with HTTP/2 support via ALPN
    async fn handle_tls_connection(
        self: Arc<Self>,
        stream: TcpStream,
        client: ClientConnection,
        acceptor: TlsAcceptor,
    ) -> anyhow::Result<()> {
        stream.set_nodelay(true)?;

        self.tls_manager.record_handshake_start();

        // TLS handshake with timeout
        let tls_stream =
            match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                Ok(Ok(stream)) => {
                    self.tls_manager.record_handshake_complete();
                    stream
                }
                Ok(Err(e)) => {
                    self.tls_manager.record_handshake_failed();
                    return Err(anyhow::anyhow!("TLS handshake failed: {}", e));
                }
                Err(_) => {
                    self.tls_manager.record_handshake_failed();
                    return Err(anyhow::anyhow!("TLS handshake timeout"));
                }
            };

        // Check if HTTP/2 is enabled in config
        if !self.config.http2.enabled {
            // HTTP/2 disabled, always use HTTP/1.1
            return self
                .handle_http1_tls_connection(tls_stream, client)
                .await;
        }

        // Determine negotiated protocol from ALPN
        let protocol = {
            let (_, conn) = tls_stream.get_ref();
            NegotiatedProtocol::from_alpn(conn.alpn_protocol())
        };

        trace!("TLS connection from {} using {:?}", client.peer, protocol);

        match protocol {
            NegotiatedProtocol::H2 => self.handle_http2_connection(tls_stream, client).await,
            NegotiatedProtocol::Http1 => {
                self.handle_http1_tls_connection(tls_stream, client)
                    .await
            }
        }
    }

    /// Handle HTTP/1.1 over TLS (with WebSocket upgrade support)
    async fn handle_http1_tls_connection<S>(
        self: Arc<Self>,
        tls_stream: S,
        client: ClientConnection,
    ) -> anyhow::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(tls_stream);
        let server = Arc::clone(&self);

        let mut builder = http1::Builder::new();
        builder.keep_alive(true);
        builder.timer(hyper_util::rt::TokioTimer::new());

        // Serve connection
        // Use with_upgrades() to support WebSocket upgrades (wss://)
        let connection = builder
            .serve_connection(
                io,
                service_fn(move |req| {
                    Arc::clone(&server).serve(req, client.clone())
                }),
            )
            .with_upgrades();
        drive(connection, self.limits.shutdown(), |c| c.graceful_shutdown()).await?;

        Ok(())
    }

    /// Handle HTTP/2 connection
    async fn handle_http2_connection<S>(
        self: Arc<Self>,
        stream: S,
        client: ClientConnection,
    ) -> anyhow::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(stream);
        let server = Arc::clone(&self);

        let executor = ConnectionExecutor::default();
        let mut builder = http2::Builder::new(executor.clone());

        // HTTP/2 specific settings from config
        let h2_config = &self.config.http2;
        builder
            .timer(hyper_util::rt::TokioTimer::new())
            // Finds dead connections; idle ones are closed below
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20))
            .max_concurrent_streams(h2_config.max_concurrent_streams)
            .initial_stream_window_size(h2_config.initial_stream_window)
            .initial_connection_window_size(h2_config.initial_connection_window)
            .max_frame_size(h2_config.max_frame_size);

        // Serve connection
        let idle_timeout = Duration::from_secs(h2_config.idle_timeout);
        let stop = {
            let (client, shutdown) = (client.clone(), self.limits.shutdown());
            async move {
                tokio::select! {
                    _ = shutdown => {}
                    _ = client.idle(idle_timeout) => {}
                }
            }
        };
        let connection = builder.serve_connection(
            io,
            service_fn(move |req| Arc::clone(&server).serve(req, client.clone())),
        );
        let connection = WithTasks::new(connection, executor);
        drive(connection, stop, |c| Pin::new(&mut c.get_mut().connection).graceful_shutdown()).await?;

        Ok(())
    }

    async fn serve(
        self: Arc<Self>,
        request: Request<Incoming>,
        client: ClientConnection,
    ) -> Result<Response<Body>, Infallible> {
        Ok(self.handle_request(request, &client).await)
    }

    /// Handle one request of any HTTP version. Bodies are streamed.
    pub(crate) async fn handle_request<B>(
        &self,
        mut request: Request<B>,
        client: &ClientConnection,
    ) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: Into<BoxError>,
    {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        *client.last_request.lock() = Instant::now();

        let mut route = None;
        let mut response = match self.route_request(&mut request, client) {
            Ok(found) => {
                let found = route.insert(found);
                if found.minify.as_ref().is_some_and(|m| m.html) {
                    let method = request.method().clone();
                    // Only files have an ETag that is certain to change with the content.
                    let source = match &found.target {
                        Target::Files(config) => Some(config.source_id(request.uri().path())),
                        _ => None,
                    };
                    let response = self.serve_route(request, found, client).await;
                    minify_html_response(&method, response, source).await
                } else {
                    self.serve_route(request, found, client).await
                }
            }
            Err(response) => *response,
        };

        // A header rule for Alt-Svc takes precedence.
        if let Some(alt_svc) = &client.alt_svc
            && response.status() != StatusCode::SWITCHING_PROTOCOLS
            && !route.is_some_and(|r| r.response_headers.unsets(&header::ALT_SVC)) {
                response.headers_mut().entry(header::ALT_SVC).or_insert_with(|| alt_svc.clone());
            }
        response
    }

    /// Find the route of a request and check that the client may use it. Otherwise, returns
    /// the response to send.
    fn route_request<B>(
        &self,
        request: &mut Request<B>,
        client: &ClientConnection,
    ) -> Result<Arc<MatchResult>, Box<Response<Body>>> {
        let reject = |status, message: &str| Box::new(boxed(error_response(status, message)));

        // SECURITY: everything below must see the same path that is authorised.
        match normalize_uri(request.uri()) {
            Ok(uri) => *request.uri_mut() = uri,
            Err(e) => {
                debug!("Rejected path {:?}: {}", request.uri().path(), e);
                return Err(reject(StatusCode::BAD_REQUEST, &e.to_string()));
            }
        }
        let host = request_host(request.uri(), request.headers())
            .map_err(|e| reject(StatusCode::BAD_REQUEST, &e.to_string()))?;
        let path = request.uri().path();

        if let Some(acme_manager) = &self.acme_manager
            && let Some(body) = acme_manager.challenge_response(path) {
                let mut response = Response::new(full_body(body));
                let plain = HeaderValue::from_static("text/plain");
                response.headers_mut().insert(header::CONTENT_TYPE, plain);
                return Err(Box::new(response));
            }

        trace!("Request: {} {} {} from {}", request.method(), host, path, client.peer);

        let Some(route) = self.router.route(client.listener, host, path) else {
            debug!("No route for {} {}", host, path);
            return Err(reject(StatusCode::NOT_FOUND, "Not Found"));
        };

        if let Some(auth) = &route.auth {
            if !is_basic_auth_authorized(request.headers(), auth) {
                debug!("Basic auth failed for {} {}", host, path);
                return Err(Box::new(boxed(basic_auth_challenge_response(&auth.realm))));
            }
            request.headers_mut().remove(header::AUTHORIZATION);
        }
        Ok(route)
    }

    async fn serve_route<B>(
        &self,
        request: Request<B>,
        route: &MatchResult,
        client: &ClientConnection,
    ) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: Into<BoxError>,
    {
        let mut response = match &route.target {
            Target::Redirect { url, status } => boxed(redirect_response(*status, url)),
            Target::Status => boxed(status_response()),
            Target::Files(config) => match serve_static(&request, config).await {
                Ok(response) => response,
                Err(e) => return e.response(),
            },
            Target::Proxy { upstream, preserve_host } => {
                let result = self.forward(request, route, upstream.as_ref(), *preserve_host, client);
                return result.await.unwrap_or_else(|e| {
                    warn!("Request error: {}", e);
                    self.stats.errors.fetch_add(1, Ordering::Relaxed);
                    // Details stay in the log; they can name internal hosts.
                    let status = e.status_code();
                    boxed(error_response(status, status.canonical_reason().unwrap_or("Error")))
                });
            }
        };
        route.response_headers.apply_to_response(response.headers_mut());
        apply_expires(&mut response, route.expires);
        response
    }

    async fn forward<B>(
        &self,
        request: Request<B>,
        route: &MatchResult,
        upstream: Option<&Upstream>,
        preserve_host: bool,
        client: &ClientConnection,
    ) -> Result<Response<Body>, ProxyError>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: Into<BoxError>,
    {
        let proxy_route = ProxyRoute {
            upstream: upstream.ok_or_else(|| ProxyError::InvalidUpstream(route.matched_path.clone()))?,
            preserve_host,
            proxy_headers: &route.request_headers,
            response_headers: &route.response_headers,
            client_ip: client.peer.ip(),
            client_scheme: if client.transport == Transport::Plain { "http" } else { "https" },
        };

        // Only HTTP/1.1 can switch protocols.
        if client.transport != Transport::Quic && is_websocket_upgrade(&request) {
            return self.proxy_websocket(request, proxy_route, client).await;
        }

        let mut response = self.proxy.proxy(request, proxy_route).await?;
        apply_expires(&mut response, route.expires);
        Ok(response)
    }

    /// Forward a WebSocket handshake and, if it succeeds, tunnel the connection
    async fn proxy_websocket<B>(
        &self,
        mut request: Request<B>,
        route: ProxyRoute<'_>,
        client: &ClientConnection,
    ) -> Result<Response<Body>, ProxyError> {
        trace!("WebSocket upgrade from {} to {}", client.peer, route.upstream);
        let on_upgrade = hyper::upgrade::on(&mut request);
        let (parts, _) = request.into_parts();

        let (mut headers, mut upstream) = match self.proxy.proxy_websocket(parts, route).await? {
            WebSocketUpgradeResult::Upgraded { headers, upstream } => (headers, upstream),
            WebSocketUpgradeResult::Rejected(response) => {
                debug!("{} rejected WebSocket: {}", route.upstream, response.status());
                return Ok(response.map(|body| body.map_err(BoxError::from).boxed()));
            }
        };

        // Bidirectionally copy data once the client has seen the 101 response
        let name = route.upstream.to_string();
        let guard = Arc::clone(&client.guard);
        tokio::spawn(async move {
            let _guard = guard;
            match on_upgrade.await {
                Ok(upgraded) => {
                    match bidirectional_copy(TokioIo::new(upgraded), &mut *upstream).await {
                        Ok((sent, received)) => debug!(
                            "WebSocket tunnel to {} closed (sent: {}, received: {})",
                            name, sent, received
                        ),
                        Err(e) => debug!("WebSocket tunnel to {} error: {}", name, e),
                    }
                }
                Err(e) => warn!("WebSocket client upgrade failed: {}", e),
            }
        });

        headers
            .entry(header::UPGRADE)
            .or_insert(HeaderValue::from_static("websocket"));
        let mut response = Response::new(full_body(""));
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *response.headers_mut() = headers;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_stats() {
        let stats = ServerStats::default();
        assert_eq!(stats.requests.load(Ordering::Relaxed), 0);
        stats.requests.fetch_add(1, Ordering::Relaxed);
        assert_eq!(stats.requests.load(Ordering::Relaxed), 1);
    }
}
