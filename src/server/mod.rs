//! HTTP server implementation
//!
//! This module contains the main HTTP/HTTPS server that handles incoming
//! connections, routes requests, and dispatches to appropriate handlers.

pub mod static_files;

use crate::acme::AcmeManager;
use crate::config::{HeaderRules, ResolvedConfig, RouteAction};
use crate::limits::{ConnectionGuard, ConnectionLimits, accept};
use crate::minify::minify_html_response;
use crate::middleware::{
    apply_expires, apply_response_headers, basic_auth_challenge_response, default_security_headers,
    error_response, is_basic_auth_authorized, redirect_response, status_response,
};
use crate::proxy::{
    ProxyConfig, ProxyError, ProxyRoute, ReverseProxy, WebSocketUpgradeResult, bidirectional_copy,
    is_websocket_upgrade,
};
use crate::routing::{MatchResult, Router, split_host};
use crate::tls::{ALPN_H2, ALPN_HTTP11, NegotiatedProtocol, TlsManager};
use crate::{Body, BoxError, full_body};
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use static_files::{StaticFileConfig, serve_static};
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

/// What request handling needs to know about the client connection
#[derive(Clone)]
struct ClientConnection {
    /// Listener that accepted the connection
    listener: SocketAddr,
    peer: SocketAddr,
    /// Keeps the connection counted, also after it turns into a WebSocket tunnel
    guard: Arc<ConnectionGuard>,
    /// When the connection was opened or last used for a new request
    last_request: Arc<Mutex<Instant>>,
}

impl ClientConnection {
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

/// Main HTTP server
pub struct Server {
    config: Arc<ResolvedConfig>,
    raw_config: Arc<crate::config::Config>,
    router: Arc<Router>,
    proxy: Arc<ReverseProxy>,
    tls_manager: Arc<TlsManager>,
    acme_manager: Option<Arc<AcmeManager>>,
    stats: Arc<ServerStats>,
    global_headers: HeaderRules,
    /// Connection limits for DoS protection
    limits: Arc<ConnectionLimits>,
}

impl Server {
    /// Create a new server from configuration
    pub fn new(
        config: ResolvedConfig,
        raw_config: crate::config::Config,
        limits: Arc<ConnectionLimits>,
    ) -> Arc<Self> {
        let router = Arc::new(Router::new(&config.hosts));

        let proxy_config = ProxyConfig {
            io_timeout: config.proxy_timeout_io,
            max_body_size: config.limit_request_body,
        };
        let proxy = ReverseProxy::new(proxy_config);

        let tls_manager = Arc::new(TlsManager::new());
        let acme_manager = AcmeManager::from_config(&raw_config, Arc::clone(&tls_manager));

        // Merge global headers with security defaults
        let global_headers = default_security_headers().merge_with(&config.global_headers);

        Arc::new(Self {
            config: Arc::new(config),
            raw_config: Arc::new(raw_config),
            router,
            proxy,
            tls_manager,
            acme_manager,
            stats: Arc::new(ServerStats::default()),
            global_headers,
            limits,
        })
    }

    /// Get a reference to the router (for HTTP/3 server)
    pub fn router(&self) -> Arc<Router> {
        Arc::clone(&self.router)
    }

    /// Get a reference to the proxy (for HTTP/3 server)
    pub fn proxy(&self) -> Arc<ReverseProxy> {
        Arc::clone(&self.proxy)
    }

    /// Get the certificates (for HTTP/3 server)
    pub fn tls_manager(&self) -> Arc<TlsManager> {
        Arc::clone(&self.tls_manager)
    }

    /// Load the certificates of every host with ssl settings
    fn load_certificates(&self) {
        for (host_name, host) in &self.raw_config.hosts {
            let Some(ssl) = host.listen.as_ref().and_then(|l| l.ssl.as_ref()) else {
                continue;
            };
            let (hostname, _) = split_host(host_name);
            if ssl.letsencrypt.is_on() {
                debug!("Certificate for {} is managed by Let's Encrypt", hostname);
            } else if let (Some(cert), Some(key)) = (&ssl.certificate_file, &ssl.key_file) {
                if let Err(e) = self.tls_manager.load_cert(&hostname, cert, key) {
                    error!("Failed to load TLS certificate for {}: {}", hostname, e);
                }
            }
        }
    }

    /// Run the server until shutdown. Fails if any listener cannot be opened; returns at once
    /// if there are none.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        info!("Starting pyx reverse proxy");

        let mut listeners = Vec::new();
        for config in &self.config.listeners {
            let listener = TcpListener::bind(config.addr)
                .await
                .map_err(|e| anyhow::anyhow!("cannot listen on {}: {}", config.addr, e))?;
            listeners.push((listener, config));
        }

        self.load_certificates();
        let mut running = tokio::task::JoinSet::new();

        if let Some(acme_manager) = &self.acme_manager {
            acme_manager.load_cached_certificates();
        }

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

        let shutdown = self.limits.shutdown();
        tokio::pin!(shutdown);
        loop {
            let (stream, peer_addr) = tokio::select! {
                connection = accept(&listener) => connection,
                _ = &mut shutdown => return Ok(()),
            };

            let guard = match self.limits.acquire(peer_addr.ip()) {
                Ok(guard) => Arc::new(guard),
                Err(e) => {
                    warn!("Rejecting {}: {}", peer_addr, e);
                    continue;
                }
            };

            self.stats
                .active_connections
                .fetch_add(1, Ordering::Relaxed);

            let server = Arc::clone(&self);
            let tls_acceptor = tls_acceptor.clone();
            let client = ClientConnection {
                listener: addr,
                peer: peer_addr,
                guard,
                last_request: Arc::new(Mutex::new(Instant::now())),
            };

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
                    Arc::clone(&server).handle_request(req, client.clone(), false)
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
                    Arc::clone(&server).handle_request(req, client.clone(), true)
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

        let mut builder = http2::Builder::new(TokioExecutor::new());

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
            service_fn(move |req| Arc::clone(&server).handle_request(req, client.clone(), true)),
        );
        drive(connection, stop, |c| c.graceful_shutdown()).await?;

        Ok(())
    }

    /// Handle a single HTTP request (streaming)
    async fn handle_request(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        client: ClientConnection,
        is_tls: bool,
    ) -> Result<Response<Body>, Infallible> {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        *client.last_request.lock() = Instant::now();

        // SECURITY: everything below must see the same path that is authorised.
        match crate::request_path::normalize_uri(request.uri()) {
            Ok(uri) => *request.uri_mut() = uri,
            Err(e) => {
                debug!("Rejected path {:?}: {}", request.uri().path(), e);
                let resp = error_response(StatusCode::BAD_REQUEST, &e.to_string());
                return Ok(resp.map(|body| body.map_err(|e| match e {}).boxed()));
            }
        }

        // HTTP/2 uses :authority pseudo-header, HTTP/1.1 uses Host header
        let host = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(header::HOST)
                    .and_then(|h: &HeaderValue| h.to_str().ok())
            })
            .unwrap_or("");

        let path = request.uri().path();

        if let Some(acme_manager) = &self.acme_manager {
            if let Some(body) = acme_manager.challenge_response(path) {
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(full_body(body))
                    .unwrap();
                return Ok(response);
            }
        }

        trace!(
            "Request: {} {} {} from {}",
            request.method(),
            host,
            path,
            client.peer
        );

        // Route the request
        let result = match self.router.route(client.listener, host, path) {
            Some(r) => r,
            None => {
                debug!("No route for {} {}", host, path);
                let resp = error_response(StatusCode::NOT_FOUND, "Not Found");
                return Ok(resp.map(|body| body.map_err(|e| match e {}).boxed()));
            }
        };

        if let Some(auth) = &result.auth {
            if !is_basic_auth_authorized(request.headers(), auth) {
                debug!("Basic auth failed for {} {}", host, path);
                let resp = basic_auth_challenge_response(&auth.realm);
                return Ok(resp.map(|body| body.map_err(|e| match e {}).boxed()));
            }

            request.headers_mut().remove(header::AUTHORIZATION);
        }

        // Execute the action
        let client_scheme = if is_tls { "https" } else { "http" };
        let method = request.method().clone();
        let mut response = match self
            .execute_action(request, &result, &client, client_scheme)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!("Request error: {}", e);
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                // Details stay in the log; they can name internal hosts.
                let status = e.status_code();
                let resp = error_response(status, status.canonical_reason().unwrap_or("Error"));
                resp.map(|body| body.map_err(|e| match e {}).boxed())
            }
        };

        if result.minify.as_ref().map(|m| m.html).unwrap_or(false) {
            response = minify_html_response(&method, response).await;
        }

        Ok(response)
    }

    /// Execute a route action (streaming)
    async fn execute_action(
        &self,
        request: Request<Incoming>,
        route: &MatchResult,
        client: &ClientConnection,
        client_scheme: &str,
    ) -> Result<Response<Body>, ProxyError> {
        match &route.action {
            RouteAction::Redirect { url, status } => {
                // Apply header rules to redirect response
                let mut response = redirect_response(*status, url);
                let merged_headers = self.global_headers.merge_with(&route.headers);
                apply_response_headers(&mut response, &merged_headers);
                apply_expires(&mut response, route.expires);
                Ok(response.map(|body| body.map_err(|e| match e {}).boxed()))
            }

            RouteAction::Status => {
                let mut response = status_response();
                let merged_headers = self.global_headers.merge_with(&route.headers);
                apply_response_headers(&mut response, &merged_headers);
                apply_expires(&mut response, route.expires);
                Ok(response.map(|body| body.map_err(|e| match e {}).boxed()))
            }

            RouteAction::StaticFiles {
                dir,
                index,
                send_gzip,
                dirlisting,
            } => {
                let config = StaticFileConfig {
                    root: dir.clone(),
                    index: index.clone(),
                    send_gzip: *send_gzip,
                    dirlisting: *dirlisting,
                    prefix: route.matched_path.clone(),
                };

                match serve_static(&request, &config).await {
                    Ok(mut response) => {
                        let merged_headers = self.global_headers.merge_with(&route.headers);
                        apply_response_headers(&mut response, &merged_headers);
                        apply_expires(&mut response, route.expires);
                        Ok(response)
                    }
                    Err(e) => Ok(e.response()),
                }
            }

            RouteAction::Proxy {
                upstream,
                preserve_host,
            } => {
                let response_headers = self.global_headers.merge_with(&route.headers);
                let proxy_route = ProxyRoute {
                    upstream,
                    preserve_host: *preserve_host,
                    proxy_headers: &route.proxy_headers,
                    response_headers: &response_headers,
                    client_ip: client.peer.ip(),
                    client_scheme,
                };

                if is_websocket_upgrade(&request) {
                    return self.proxy_websocket(request, proxy_route, client).await;
                }

                let mut response = self.proxy.proxy(request, proxy_route).await?;
                apply_expires(&mut response, route.expires);
                Ok(response.map(|body| body.map_err(BoxError::from).boxed()))
            }
        }
    }

    /// Forward a WebSocket handshake and, if it succeeds, tunnel the connection
    async fn proxy_websocket(
        &self,
        mut request: Request<Incoming>,
        route: ProxyRoute<'_>,
        client: &ClientConnection,
    ) -> Result<Response<Body>, ProxyError> {
        trace!("WebSocket upgrade from {} to {}", client.peer, route.upstream);
        let on_upgrade = hyper::upgrade::on(&mut request);
        let (parts, _) = request.into_parts();

        let (mut headers, mut upstream) = match self.proxy.proxy_websocket(&parts, route).await? {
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
