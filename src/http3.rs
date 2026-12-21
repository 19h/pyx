//! HTTP/3 server implementation using Quinn and h3
//!
//! This module provides HTTP/3 support via QUIC transport, enabling
//! low-latency connections with built-in multiplexing and encryption.

use crate::config::{Http3Config, ResolvedConfig, RouteAction, TlsListenerConfig};
use crate::limits::ConnectionLimits;
use crate::middleware::{
    apply_expires, apply_response_headers, basic_auth_challenge_response, default_security_headers,
    is_basic_auth_authorized, redirect_response, status_response,
};
use crate::minify::minify_html_response;
use crate::proxy::{ProxyError, ProxyRoute, ReverseProxy};
use crate::routing::{MatchResult, Router, request_host};
use crate::server::static_files::{StaticFileConfig, serve_static};
use crate::tls::TlsManager;
use crate::{Body, BoxError};

use bytes::{Buf, BufMut, Bytes};
use h3::server::RequestStream;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use quinn::crypto::rustls::QuicServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tracing::{debug, info, trace, warn};

/// ALPN protocol identifier for HTTP/3
pub const ALPN_H3: &[u8] = b"h3";

/// Longest time a request may take, as for HTTP/1 and 2
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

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

/// HTTP/3 server instance
pub struct Http3Server {
    config: Arc<ResolvedConfig>,
    router: Arc<Router>,
    proxy: Arc<ReverseProxy>,
    tls_manager: Arc<TlsManager>,
    limits: Arc<ConnectionLimits>,
    stats: Arc<Http3Stats>,
    h3_config: Http3Config,
}

impl Http3Server {
    /// Create a new HTTP/3 server
    ///
    /// Certificates and connection limits are shared with the HTTP/1 and 2 server.
    pub fn new(
        config: Arc<ResolvedConfig>,
        router: Arc<Router>,
        proxy: Arc<ReverseProxy>,
        tls_manager: Arc<TlsManager>,
        limits: Arc<ConnectionLimits>,
    ) -> Self {
        let h3_config = config.http3.clone();
        Self {
            config,
            router,
            proxy,
            tls_manager,
            limits,
            stats: Arc::new(Http3Stats::default()),
            h3_config,
        }
    }

    /// Open HTTP/3 listeners for all TLS-enabled listeners (same ports as HTTPS) and serve
    /// them in the background. Fails if any of them cannot be opened.
    pub fn start(self: Arc<Self>) -> anyhow::Result<()> {
        if !self.h3_config.enabled {
            debug!("HTTP/3 is disabled, not starting QUIC listeners");
            return Ok(());
        }

        let mut endpoints = Vec::new();
        for listener in &self.config.listeners {
            if let Some(tls_config) = &listener.tls_config {
                let server_config = self.build_quic_server_config(tls_config)?;
                let endpoint =
                    quinn::Endpoint::server(server_config, listener.addr)
                        .map_err(|e| {
                            anyhow::anyhow!("cannot listen on {} (UDP): {}", listener.addr, e)
                        })?;
                info!("HTTP/3 listening on {} (UDP)", listener.addr);
                endpoints.push((listener.addr, endpoint));
            }
        }
        if endpoints.is_empty() {
            info!("No TLS listeners configured, HTTP/3 not available");
        }

        for (addr, endpoint) in endpoints {
            tokio::spawn(Arc::clone(&self).serve(addr, endpoint));
        }
        Ok(())
    }

    /// Accept connections on a QUIC endpoint
    async fn serve(self: Arc<Self>, addr: SocketAddr, endpoint: quinn::Endpoint) {
        let shutdown = self.limits.shutdown();
        tokio::pin!(shutdown);
        loop {
            let incoming = tokio::select! {
                incoming = endpoint.accept() => incoming,
                _ = &mut shutdown => {
                    endpoint.set_server_config(None);
                    return endpoint.wait_idle().await;
                }
            };
            let Some(incoming) = incoming else { return };
            let peer_addr = incoming.remote_address();
            let guard = match self.limits.acquire(peer_addr.ip()) {
                Ok(guard) => guard,
                Err(e) => {
                    warn!("Rejecting {} (UDP): {}", peer_addr, e);
                    incoming.refuse();
                    continue;
                }
            };
            let server = Arc::clone(&self);
            server.stats.handshakes_started.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let _guard = guard;
                let stats = &server.stats;
                match incoming.await {
                    Ok(connection) => {
                        stats.handshakes_completed.fetch_add(1, Ordering::Relaxed);
                        stats.active_connections.fetch_add(1, Ordering::Relaxed);
                        if let Err(e) = server.handle_connection(connection, addr, peer_addr).await {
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
        let server_crypto = self.tls_manager.build_server_config(tls_config, &[ALPN_H3])?;

        // Convert to QUIC config
        let quic_server_config = QuicServerConfig::try_from(server_crypto)
            .map_err(|e| anyhow::anyhow!("Failed to create QUIC config: {}", e))?;

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server_config));

        // Configure transport settings
        let transport_config = Arc::get_mut(&mut server_config.transport).unwrap();

        // Set max concurrent bidirectional streams
        transport_config.max_concurrent_bidi_streams(self.h3_config.max_concurrent_streams.into());

        // h3 needs unidirectional streams for control/QPACK
        transport_config.max_concurrent_uni_streams(3_u8.into());

        // Set idle timeout
        transport_config.max_idle_timeout(Some(
            Duration::from_secs(self.h3_config.idle_timeout)
                .try_into()
                .unwrap_or(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))),
        ));

        // Set receive window sizes
        transport_config.stream_receive_window(self.h3_config.stream_receive_window.into());
        transport_config.receive_window(self.h3_config.connection_receive_window.into());

        Ok(server_config)
    }

    /// Handle a single QUIC connection
    async fn handle_connection(
        &self,
        connection: quinn::Connection,
        listener: SocketAddr,
        peer_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        trace!("HTTP/3 connection from {}", peer_addr);

        // Create h3 connection using builder pattern
        // Explicitly specify Bytes as the buffer type
        let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
            h3::server::builder()
                .build(h3_quinn::Connection::new(connection))
                .await?;

        // Dropping the set cancels what is still running when the connection breaks
        let mut requests = tokio::task::JoinSet::new();
        let shutdown = self.limits.shutdown();
        tokio::pin!(shutdown);
        let mut stopping = false;

        // Accept requests
        loop {
            let accepted = tokio::select! {
                accepted = h3_conn.accept() => accepted,
                Some(_) = requests.join_next() => continue,
                _ = &mut shutdown, if !stopping => {
                    stopping = true;
                    h3_conn.shutdown(0).await?;
                    continue;
                }
                // Leaves time for the last response to arrive
                _ = tokio::time::sleep(Duration::from_secs(1)), if stopping && requests.is_empty() => {
                    return Ok(());
                }
            };
            match accepted {
                Ok(Some(resolver)) => {
                    self.stats.requests.fetch_add(1, Ordering::Relaxed);

                    // Resolve the request to get (request, stream)
                    let stats = Arc::clone(&self.stats);
                    let router = Arc::clone(&self.router);
                    let proxy = Arc::clone(&self.proxy);
                    let config = Arc::clone(&self.config);

                    requests.spawn(async move {
                        match resolver.resolve_request().await {
                            Ok((request, stream)) => {
                                let handled = handle_request(
                                    request, stream, listener, peer_addr, router, proxy, config,
                                )
                                .await;
                                if let Err(e) = handled {
                                    debug!("HTTP/3 request error: {}", e);
                                    stats.errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(e) => {
                                debug!("Failed to resolve HTTP/3 request: {}", e);
                                stats.errors.fetch_add(1, Ordering::Relaxed);
                            }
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

        while requests.join_next().await.is_some() {}
        Ok(())
    }
}

/// Handle a single HTTP/3 request
async fn handle_request<S>(
    mut request: Request<()>,
    mut stream: RequestStream<S, Bytes>,
    listener: SocketAddr,
    peer_addr: SocketAddr,
    router: Arc<Router>,
    proxy: Arc<ReverseProxy>,
    config: Arc<ResolvedConfig>,
) -> anyhow::Result<()>
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    // SECURITY: everything below must see the same path that is authorised.
    let path_and_host = crate::request_path::normalize_uri(request.uri())
        .map_err(|e| e.to_string())
        .and_then(|uri| {
            let host = request_host(&uri, request.headers()).map_err(|e| e.to_string())?;
            let host = host.to_string();
            Ok((uri, host))
        });
    let host = match path_and_host {
        Ok((uri, host)) => {
            *request.uri_mut() = uri;
            host
        }
        Err(message) => {
            let response = Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(())
                .unwrap();
            stream.send_response(response).await?;
            stream.send_data(Bytes::from(message)).await?;
            stream.finish().await?;
            return Ok(());
        }
    };

    let host = host.as_str();
    let path = request.uri().path();

    trace!(
        "HTTP/3 request: {} {} {} from {}",
        request.method(),
        host,
        path,
        peer_addr
    );

    // Route the request
    let result = match router.route(listener, host, path) {
        Some(r) => r,
        None => {
            debug!("No route for {} {}", host, path);
            let response = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            stream.send_response(response).await?;
            stream.send_data(Bytes::from("Not Found")).await?;
            stream.finish().await?;
            return Ok(());
        }
    };

    if let Some(auth) = &result.auth {
        if !is_basic_auth_authorized(request.headers(), auth) {
            debug!("HTTP/3 basic auth failed for {} {}", host, path);
            let auth_response = basic_auth_challenge_response(&auth.realm);
            let (parts, body) = auth_response.into_parts();
            let body = body.collect().await?.to_bytes();
            stream
                .send_response(Response::from_parts(parts, ()))
                .await?;
            stream.send_data(body).await?;
            stream.finish().await?;
            return Ok(());
        }

        request.headers_mut().remove(http::header::AUTHORIZATION);
    }

    // Read request body from stream (needed for proxy)
    let limit = config.limit_request_body;
    let received = tokio::time::timeout(REQUEST_TIMEOUT, read_request_body(&mut stream, limit));
    let request_body = match received.await {
        Ok(body) => match body? {
            Some(body) => body,
            None => return send_error(stream, StatusCode::PAYLOAD_TOO_LARGE).await,
        },
        Err(_) => return send_error(stream, StatusCode::REQUEST_TIMEOUT).await,
    };

    // Execute the action
    let mut response =
        match execute_action(&request, request_body, &result, &proxy, &config, peer_addr).await {
            Ok(r) => r,
            Err(e) => {
                warn!("HTTP/3 request error: {}", e);
                // Details stay in the log; they can name internal hosts.
                return send_error(stream, e.status_code()).await;
            }
        };
    if result.minify.as_ref().is_some_and(|m| m.html) {
        response = minify_html_response(request.method(), response).await;
    }

    // Send response
    let (parts, mut body) = response.into_parts();
    stream
        .send_response(Response::from_parts(parts, ()))
        .await?;

    if request.method() != http::Method::HEAD {
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(e) => {
                    // Without a reset, the client would take the partial body as complete.
                    stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                    anyhow::bail!("response body error: {}", e);
                }
            };
            match frame.into_data() {
                Ok(data) => stream.send_data(data).await?,
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        stream.send_trailers(trailers).await?;
                    }
                }
            }
        }
    }

    stream.finish().await?;

    Ok(())
}

async fn send_error<S>(mut stream: RequestStream<S, Bytes>, status: StatusCode) -> anyhow::Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let mut response = Response::new(());
    *response.status_mut() = status;
    stream.send_response(response).await?;
    let text = status.canonical_reason().unwrap_or("Error");
    stream.send_data(Bytes::from_static(text.as_bytes())).await?;
    stream.finish().await?;
    Ok(())
}

/// Read the request body from an HTTP/3 stream. Returns None if it exceeds `limit`.
async fn read_request_body<S>(
    stream: &mut RequestStream<S, Bytes>,
    limit: u64,
) -> anyhow::Result<Option<Bytes>>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let mut body = bytes::BytesMut::new();
    while let Some(data) = stream.recv_data().await? {
        if (body.len() + data.remaining()) as u64 > limit {
            return Ok(None);
        }
        body.put(data);
    }
    Ok(Some(body.freeze()))
}

/// Execute a route action
async fn execute_action(
    request: &Request<()>,
    request_body: Bytes,
    route: &MatchResult,
    proxy: &ReverseProxy,
    config: &ResolvedConfig,
    peer_addr: SocketAddr,
) -> Result<Response<Body>, ProxyError> {
    let global_headers = default_security_headers().merge_with(&config.global_headers);

    match &route.action {
        RouteAction::Redirect { url, status } => {
            let mut response = redirect_response(*status, url);
            let merged_headers = global_headers.merge_with(&route.headers);
            apply_response_headers(&mut response, &merged_headers);
            apply_expires(&mut response, route.expires);

            Ok(response.map(|body| body.map_err(|e| match e {}).boxed()))
        }

        RouteAction::Status => {
            let mut response = status_response();
            let merged_headers = global_headers.merge_with(&route.headers);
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
            let static_config = StaticFileConfig {
                root: dir.clone(),
                index: index.clone(),
                send_gzip: *send_gzip,
                dirlisting: *dirlisting,
                prefix: route.matched_path.clone(),
            };

            match serve_static(request, &static_config).await {
                Ok(mut response) => {
                    let merged_headers = global_headers.merge_with(&route.headers);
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
            let response_headers = global_headers.merge_with(&route.headers);
            let proxy_route = ProxyRoute {
                upstream,
                preserve_host: *preserve_host,
                proxy_headers: &route.proxy_headers,
                response_headers: &response_headers,
                client_ip: peer_addr.ip(),
                // HTTP/3 is always encrypted
                client_scheme: "https",
            };
            let (parts, ()) = request.clone().into_parts();
            let request = Request::from_parts(parts, Full::new(request_body));

            let mut response = proxy.proxy(request, proxy_route).await?;
            apply_expires(&mut response, route.expires);
            Ok(response.map(|body| body.map_err(BoxError::from).boxed()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HeaderRules, Http2Config, Http3Config};
    use std::collections::HashMap;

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
    // Http3Server creation tests
    // =========================================================================

    fn create_test_config() -> ResolvedConfig {
        ResolvedConfig {
            num_threads: 4,
            pid_file: None,
            hosts: HashMap::new(),
            listeners: vec![],
            global_headers: HeaderRules::default(),
            proxy_timeout_io: Duration::from_secs(30),
            limit_request_body: 10 * 1024 * 1024,
            tcp_listeners: vec![],
            http2: Http2Config::default(),
            http3: Http3Config {
                enabled: true,
                max_concurrent_streams: 256,
                idle_timeout: 30,
                stream_receive_window: 1024 * 1024,
                connection_receive_window: 2 * 1024 * 1024,
            },
            max_connections: 100,
            max_connections_per_ip: 0,
        }
    }

    #[tokio::test]
    async fn test_http3_server_creation() {
        let config = Arc::new(create_test_config());
        let router = Arc::new(Router::new(&config.hosts));
        let proxy = ReverseProxy::new(crate::proxy::ProxyConfig::default());

        let server = Http3Server::new(
            Arc::clone(&config),
            router,
            proxy,
            Arc::new(TlsManager::new()),
            Arc::default(),
        );

        assert!(server.h3_config.enabled);
        assert_eq!(server.h3_config.max_concurrent_streams, 256);
    }

    #[tokio::test]
    async fn test_http3_server_disabled() {
        let mut config = create_test_config();
        config.http3.enabled = false;
        let config = Arc::new(config);
        let router = Arc::new(Router::new(&config.hosts));
        let proxy = ReverseProxy::new(crate::proxy::ProxyConfig::default());

        let server = Http3Server::new(
            Arc::clone(&config),
            router,
            proxy,
            Arc::new(TlsManager::new()),
            Arc::default(),
        );

        assert!(!server.h3_config.enabled);
    }

    // =========================================================================
    // Route action tests (execute_action)
    // =========================================================================

    #[tokio::test]
    async fn test_execute_action_redirect() {
        let config = create_test_config();
        let proxy = ReverseProxy::new(crate::proxy::ProxyConfig::default());

        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/old-page")
            .body(())
            .unwrap();

        let route = MatchResult { minify: None,
            action: RouteAction::Redirect {
                url: "https://example.com/new-page".to_string(),
                status: 301,
            },
            headers: HeaderRules::default(),
            proxy_headers: HeaderRules::default(),
            matched_path: "/old-page".to_string(),
            auth: None,
            expires: None,
        };

        let peer_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let result =
            execute_action(&request, Bytes::new(), &route, &proxy, &config, peer_addr).await;

        assert!(result.is_ok());
        let response = result.unwrap();
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
        assert!(response.headers().get("location").is_some());
    }

    #[tokio::test]
    async fn test_execute_action_status() {
        let config = create_test_config();
        let proxy = ReverseProxy::new(crate::proxy::ProxyConfig::default());

        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/status")
            .body(())
            .unwrap();

        let route = MatchResult { minify: None,
            action: RouteAction::Status,
            headers: HeaderRules::default(),
            proxy_headers: HeaderRules::default(),
            matched_path: "/status".to_string(),
            auth: None,
            expires: None,
        };

        let peer_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let result =
            execute_action(&request, Bytes::new(), &route, &proxy, &config, peer_addr).await;

        assert!(result.is_ok());
        let response = result.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_execute_action_static_not_found() {
        let config = create_test_config();
        let proxy = ReverseProxy::new(crate::proxy::ProxyConfig::default());

        // Use temp directory which exists but has no files
        let temp_dir = std::env::temp_dir();

        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/definitely_nonexistent_file_12345.html")
            .body(())
            .unwrap();

        let route = MatchResult { minify: None,
            action: RouteAction::StaticFiles {
                dir: temp_dir,
                index: vec!["index.html".to_string()],
                send_gzip: false,
                dirlisting: false,
            },
            headers: HeaderRules::default(),
            proxy_headers: HeaderRules::default(),
            matched_path: "/".to_string(),
            auth: None,
            expires: None,
        };

        let peer_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let result =
            execute_action(&request, Bytes::new(), &route, &proxy, &config, peer_addr).await;

        assert!(result.is_ok());
        let response = result.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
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
    // Proxy integration tests
    // =========================================================================

    #[tokio::test]
    async fn test_proxy_action_with_invalid_upstream() {
        let config = create_test_config();
        let proxy = ReverseProxy::new(crate::proxy::ProxyConfig::default());

        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/api/test")
            .header("host", "example.com")
            .body(())
            .unwrap();

        // Invalid upstream URL with malformed format
        let route = MatchResult { minify: None,
            action: RouteAction::Proxy {
                upstream: "not-a-valid-url".to_string(), // Invalid URL format
                preserve_host: false,
            },
            headers: HeaderRules::default(),
            proxy_headers: HeaderRules::default(),
            matched_path: "/api".to_string(),
            auth: None,
            expires: None,
        };

        let peer_addr: SocketAddr = "192.168.1.1:12345".parse().unwrap();
        let result =
            execute_action(&request, Bytes::new(), &route, &proxy, &config, peer_addr).await;

        // Should fail due to invalid URL format
        assert!(result.is_err());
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
