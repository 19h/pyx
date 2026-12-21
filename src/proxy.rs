//! Reverse proxy implementation
//!
//! This module handles proxying requests to upstream servers with:
//! - Connection pooling
//! - Host preservation
//! - Header manipulation
//! - Timeout handling
//! - Streaming body support

use crate::config::HeaderRules;
use crate::middleware::{apply_request_headers, apply_response_headers};
use crate::request_path::{MatchKey, is_unambiguous};
use crate::{Body, BoxError, full_body};
use bytes::{Bytes, BytesMut};
use http::{header, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use rustls::{ClientConfig, RootCertStore};

/// Check if a request is a WebSocket upgrade request
pub fn is_websocket_upgrade<B>(request: &Request<B>) -> bool {
    is_websocket_headers(request.headers())
}

/// Check if headers indicate a WebSocket upgrade (for internal use)
fn is_websocket_headers(headers: &HeaderMap) -> bool {
    let has_connection_upgrade = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_lowercase().contains("upgrade"))
        .unwrap_or(false);

    let has_upgrade_websocket = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_lowercase() == "websocket")
        .unwrap_or(false);

    has_connection_upgrade && has_upgrade_websocket
}

/// Proxy configuration
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// I/O timeout
    pub io_timeout: Duration,
    /// Maximum request body size
    pub max_body_size: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            io_timeout: Duration::from_secs(30),
            max_body_size: 10 * 1024 * 1024, // 10MB - secure default
        }
    }
}

type UpstreamClient = Client<HttpsConnector<HttpConnector>, Body>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn build_client(http2: bool) -> UpstreamClient {
    let mut tcp = HttpConnector::new();
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = ClientConfig::builder_with_provider(crate::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let https = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1();
    let connector = if http2 {
        https.enable_http2().wrap_connector(tcp)
    } else {
        https.wrap_connector(tcp)
    };

    // The client only repeats a request if none of it was sent, so a POST is never doubled.
    Client::builder(TokioExecutor::new())
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(64)
        .build(connector)
}

/// Request body that records when data last moved
struct TrackedBody {
    inner: Body,
    last_activity: Arc<Mutex<Instant>>,
}

impl hyper::body::Body for TrackedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if polled.is_ready() {
            *self.last_activity.lock() = Instant::now();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// How to forward a request
#[derive(Debug, Clone, Copy)]
pub struct ProxyRoute<'a> {
    pub upstream: &'a str,
    pub preserve_host: bool,
    /// Rules for the request to the upstream
    pub proxy_headers: &'a HeaderRules,
    /// Rules for the response to the client
    pub response_headers: &'a HeaderRules,
    pub client_ip: std::net::IpAddr,
    pub client_scheme: &'a str,
}

/// Reverse proxy handler
pub struct ReverseProxy {
    /// Uses HTTP/2 where the upstream offers it
    client: UpstreamClient,
    /// For WebSocket, which needs HTTP/1.1, and for `preserve-host`: in HTTP/2 the client's
    /// host would contradict `:authority`
    http1_client: UpstreamClient,
    config: ProxyConfig,
}

impl ReverseProxy {
    /// Create a new reverse proxy
    pub fn new(config: ProxyConfig) -> Arc<Self> {
        Arc::new(Self {
            client: build_client(true),
            http1_client: build_client(false),
            config,
        })
    }

    /// Proxy a request to an upstream server. Bodies with a known length are streamed.
    pub async fn proxy<B>(
        &self,
        request: Request<B>,
        route: ProxyRoute<'_>,
    ) -> Result<Response<Incoming>, ProxyError>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: Into<BoxError>,
    {
        let (parts, body) = request.into_parts();
        let limit = self.config.max_body_size;

        // Framing guarantees that the body has the announced length. Bodies without one are
        // read first: the limit can then be checked before the upstream is involved, and
        // upstreams that need Content-Length get it.
        let body = match body.size_hint().exact() {
            Some(len) if len > limit => return Err(ProxyError::BodyTooLarge),
            Some(_) => body.map_err(Into::into).boxed(),
            None => full_body(collect_body(body, limit, self.config.io_timeout).await?),
        };

        let request = self.upstream_request(&parts, body, route, false)?;
        let client = if route.preserve_host {
            &self.http1_client
        } else {
            &self.client
        };
        let mut response = self.send(client, request).await?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Err(ProxyError::Upstream("unexpected protocol switch".to_string()));
        }

        *response.version_mut() = Version::HTTP_11;
        remove_hop_headers(response.headers_mut());
        apply_response_headers(&mut response, route.response_headers);
        Ok(response)
    }

    /// Forward a WebSocket handshake
    pub async fn proxy_websocket(
        &self,
        request: &http::request::Parts,
        route: ProxyRoute<'_>,
    ) -> Result<WebSocketUpgradeResult, ProxyError> {
        let request = self.upstream_request(request, full_body(Bytes::new()), route, true)?;
        let mut response = self.send(&self.http1_client, request).await?;

        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let mut headers = response.headers().clone();
            remove_hop_headers_for_websocket(&mut headers);
            let upgraded = hyper::upgrade::on(response)
                .await
                .map_err(|e| ProxyError::Upstream(format!("upgrade failed: {}", e)))?;
            Ok(WebSocketUpgradeResult::Upgraded {
                headers,
                upstream: Box::new(TokioIo::new(upgraded)),
            })
        } else {
            remove_hop_headers(response.headers_mut());
            apply_response_headers(&mut response, route.response_headers);
            Ok(WebSocketUpgradeResult::Rejected(response))
        }
    }

    fn upstream_request(
        &self,
        client_request: &http::request::Parts,
        body: Body,
        route: ProxyRoute<'_>,
        websocket: bool,
    ) -> Result<Request<Body>, ProxyError> {
        let uri: Uri = parse_upstream_url(route.upstream, &client_request.uri)?
            .parse()
            .map_err(|e| ProxyError::InvalidUpstream(format!("{}", e)))?;
        let headers = build_upstream_headers(
            &client_request.headers,
            &client_request.uri,
            &uri,
            route,
            websocket,
        )?;

        // The client sends only the path of the URI in the request line.
        let mut request = Request::new(body);
        *request.method_mut() = client_request.method.clone();
        *request.uri_mut() = uri;
        *request.headers_mut() = headers;
        Ok(request)
    }

    /// Send a request and wait for the response headers. Times out when the upload makes no
    /// progress, or when no response follows it, for `io_timeout`.
    async fn send(
        &self,
        client: &UpstreamClient,
        request: Request<Body>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let request = request.map(|inner| {
            BodyExt::boxed(TrackedBody {
                inner,
                last_activity: Arc::clone(&last_activity),
            })
        });

        let response = client.request(request);
        tokio::pin!(response);
        loop {
            let deadline = *last_activity.lock() + self.config.io_timeout;
            tokio::select! {
                result = &mut response => {
                    return result.map_err(|e| {
                        // {:#} includes the causes
                        ProxyError::Upstream(format!("{:#}", anyhow::Error::from(e)))
                    });
                }
                _ = tokio::time::sleep_until(deadline) => {
                    if *last_activity.lock() + self.config.io_timeout <= Instant::now() {
                        return Err(ProxyError::Timeout);
                    }
                }
            }
        }
    }
}

/// Result of a WebSocket upgrade attempt
pub enum WebSocketUpgradeResult {
    /// Upstream accepted the upgrade - contains the upgraded connection
    Upgraded {
        /// Handshake headers to pass on, such as Sec-WebSocket-Accept
        headers: HeaderMap,
        upstream: Box<dyn UpgradedConnection>,
    },
    /// Upstream rejected the upgrade - contains the response
    Rejected(Response<Incoming>),
}

/// Trait for upgraded connections that can be used for bidirectional copying
pub trait UpgradedConnection: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> UpgradedConnection for T {}

/// Bidirectionally copy data between two streams (for WebSocket tunneling)
pub async fn bidirectional_copy<C, S>(
    client: C,
    server: S,
) -> std::io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Time for the other side to finish once one side has closed
    const CLOSE_GRACE: Duration = Duration::from_secs(10);

    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut server_read, mut server_write) = tokio::io::split(server);

    let client_to_server = async {
        let copied = tokio::io::copy(&mut client_read, &mut server_write).await?;
        server_write.shutdown().await?;
        std::io::Result::Ok(copied)
    };
    let server_to_client = async {
        let copied = tokio::io::copy(&mut server_read, &mut client_write).await?;
        client_write.shutdown().await?;
        std::io::Result::Ok(copied)
    };
    tokio::pin!(client_to_server, server_to_client);

    tokio::select! {
        sent = &mut client_to_server => {
            let received = tokio::time::timeout(CLOSE_GRACE, server_to_client).await;
            Ok((sent?, received.unwrap_or(Ok(0))?))
        }
        received = &mut server_to_client => {
            let sent = tokio::time::timeout(CLOSE_GRACE, client_to_server).await;
            Ok((sent.unwrap_or(Ok(0))?, received?))
        }
    }
}

/// Parse upstream URL and combine with request path
fn parse_upstream_url(upstream: &str, request_uri: &Uri) -> Result<String, ProxyError> {
    // Parse the upstream URL
    let upstream_uri: Uri = upstream
        .parse()
        .map_err(|e| ProxyError::InvalidUpstream(format!("Invalid upstream URL: {}", e)))?;

    let scheme = upstream_uri.scheme_str().unwrap_or("http");

    // Only allow http/https schemes to prevent SSRF via file://, etc.
    if scheme != "http" && scheme != "https" {
        return Err(ProxyError::InvalidUpstream(format!("Unsupported scheme: {}", scheme)));
    }

    let authority = upstream_uri
        .authority()
        .ok_or_else(|| ProxyError::InvalidUpstream("Missing authority in upstream URL".to_string()))?;

    // Get the path from upstream URL
    let upstream_path = upstream_uri.path();

    // Get the request path
    let request_path = request_uri.path();
    if !request_path.starts_with('/') {
        // "*" would become part of the host name
        return Err(ProxyError::Request("Invalid request target".to_string()));
    }

    if !is_unambiguous(request_path) {
        return Err(ProxyError::Request("Ambiguous path".to_string()));
    }

    // Combine paths intelligently
    // If upstream ends with specific path (not just /), use that path
    // Otherwise, append the request path
    let base = upstream_path.trim_end_matches('/');
    // Compared decoded, since the same path can be spelled in several ways
    let final_path = if MatchKey::new(base).covers(&MatchKey::new(request_path)) {
        // Upstream has no path, or the request path already includes it
        request_path.to_string()
    } else {
        // Check if the upstream path should replace or be appended
        // For paths like /api -> http://api:3000, we want to preserve /api/endpoint
        format!("{}{}", base, request_path)
    };

    // Include query string
    let query = request_uri
        .query()
        .map(|q| format!("?{}", q))
        .unwrap_or_default();

    Ok(format!("{}://{}{}{}", scheme, authority, final_path, query))
}

#[cfg(fuzzing)]
pub fn fuzz_upstream(upstream: &str, target: &str, host: &str) {
    let _ = validate_host_header(host);
    let Ok(target) = target.parse::<Uri>() else { return };
    if let Ok(url) = parse_upstream_url(upstream, &target) {
        // The request must go to the configured server, whatever the client asks for.
        let configured: Uri = upstream.parse().unwrap();
        if let Ok(url) = url.parse::<Uri>() {
            assert_eq!(url.authority(), configured.authority());
        }
    }
}

/// Collect a body of unknown length, up to `max_size`
async fn collect_body<B>(mut body: B, max_size: u64, idle: Duration) -> Result<Bytes, ProxyError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    let mut buf = BytesMut::new();
    loop {
        let frame = tokio::time::timeout(idle, body.frame())
            .await
            .map_err(|_| ProxyError::ClientTimeout)?;
        let Some(frame) = frame else {
            return Ok(buf.freeze());
        };
        let frame = frame.map_err(|e| ProxyError::Body(e.into().to_string()))?;
        if let Some(data) = frame.data_ref() {
            // Check size BEFORE adding to buffer
            if (buf.len() + data.len()) as u64 > max_size {
                return Err(ProxyError::BodyTooLarge);
            }
            buf.extend_from_slice(data);
        }
    }
}

/// Validate Host header to prevent injection attacks
fn validate_host_header(host: &str) -> Result<(), ProxyError> {
    // Reject leading/trailing whitespace
    if host != host.trim() {
        return Err(ProxyError::Request("Invalid Host header: contains whitespace".to_string()));
    }

    // Check for CRLF injection
    if host.contains('\r') || host.contains('\n') {
        return Err(ProxyError::Request("Invalid Host header: contains CRLF".to_string()));
    }

    // Check for null bytes
    if host.contains('\0') {
        return Err(ProxyError::Request("Invalid Host header: contains null byte".to_string()));
    }

    // Check for excessive length (prevent DoS)
    if host.len() > 253 {
        return Err(ProxyError::Request("Invalid Host header: too long".to_string()));
    }

    // Validate IPv6 addresses in brackets
    if host.contains('[') {
        // Must be IPv6 in brackets like [::1] or [::1]:port
        if !host.starts_with('[') {
            return Err(ProxyError::Request("Invalid Host header: misplaced bracket".to_string()));
        }

        let end_bracket = host.find(']')
            .ok_or_else(|| ProxyError::Request("Invalid Host header: unclosed bracket".to_string()))?;

        let ipv6_part = &host[1..end_bracket];

        // Try to parse as IPv6
        if ipv6_part.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(ProxyError::Request("Invalid Host header: invalid IPv6".to_string()));
        }

        // After bracket, can only have :port or nothing
        if end_bracket + 1 < host.len() {
            let remainder = &host[end_bracket + 1..];
            if !remainder.starts_with(':') || !remainder[1..].chars().all(|c| c.is_ascii_digit()) {
                return Err(ProxyError::Request("Invalid Host header: invalid port after IPv6".to_string()));
            }
        }
    } else {
        // Basic format validation: should be hostname[:port]
        // Underscores are not valid in DNS host names, but are common in internal ones
        if !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':')) {
            return Err(ProxyError::Request("Invalid Host header: invalid characters".to_string()));
        }
    }

    Ok(())
}

/// Build the headers of an upstream request from those of the client.
///
/// SECURITY: everything the client controls, including the `Connection` list, is dealt
/// with before trusted headers are added, so a client cannot remove or replace them.
fn build_upstream_headers(
    client_headers: &HeaderMap,
    client_uri: &Uri,
    upstream: &Uri,
    route: ProxyRoute<'_>,
    websocket: bool,
) -> Result<HeaderMap, ProxyError> {
    let mut headers = client_headers.clone();

    // HTTP/2 and 3 carry the host in the URI, HTTP/1.1 in the Host header
    let host_header = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    if let Some(host_header) = host_header {
        validate_host_header(host_header)?;
    }
    let original_host = client_uri
        .authority()
        .map(|a| a.as_str())
        .or(host_header)
        .map(str::to_string);

    strip_forwarded_headers(&mut headers);
    if websocket {
        remove_hop_headers_for_websocket(&mut headers);
    } else {
        remove_hop_headers(&mut headers);
    }

    // pyx has already answered "Expect: 100-continue"
    headers.remove(header::EXPECT);

    let upstream_host = if route.preserve_host {
        original_host.clone()
    } else {
        let default_port = if upstream.scheme_str() == Some("https") { 443 } else { 80 };
        upstream.host().map(|host| match upstream.port_u16() {
            Some(port) if port != default_port => format!("{}:{}", host, port),
            _ => host.to_string(),
        })
    };
    if let Some(value) = upstream_host.and_then(|h| HeaderValue::from_str(&h).ok()) {
        headers.insert(header::HOST, value);
    }

    add_forwarded_headers(&mut headers, route.client_scheme, original_host.as_deref());
    if let Ok(value) = HeaderValue::from_str(&route.client_ip.to_string()) {
        headers.insert(HeaderName::from_static("x-forwarded-for"), value);
    }

    apply_request_headers(&mut headers, route.proxy_headers);

    // Message framing belongs to pyx, not to header rules.
    headers.remove(header::TRANSFER_ENCODING);
    if !websocket {
        headers.remove(header::CONNECTION);
    }

    Ok(headers)
}

/// Strip untrusted X-Forwarded-* headers from client
fn strip_forwarded_headers(headers: &mut HeaderMap) {
    headers.remove("x-forwarded-for");
    headers.remove("x-forwarded-proto");
    headers.remove("x-forwarded-host");
    headers.remove("x-forwarded-port");
    headers.remove("x-real-ip");
    headers.remove("forwarded");
}

/// Add X-Forwarded-* headers
fn add_forwarded_headers(headers: &mut HeaderMap, client_scheme: &str, original_host: Option<&str>) {
    // X-Forwarded-Proto - use the actual client scheme from the connection layer
    if let Ok(value) = HeaderValue::from_str(client_scheme) {
        headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            value,
        );
    }

    // X-Forwarded-Host from ORIGINAL client host (not the possibly-modified Host header)
    if let Some(orig_host) = original_host
        && let Ok(value) = HeaderValue::from_str(orig_host) {
            headers.insert(
                HeaderName::from_static("x-forwarded-host"),
                value,
            );
        }
}

/// Remove hop-by-hop headers
fn remove_hop_headers(headers: &mut HeaderMap) {
    remove_hop_headers_impl(headers, false);
}

/// Remove hop-by-hop headers, optionally preserving WebSocket upgrade headers
fn remove_hop_headers_for_websocket(headers: &mut HeaderMap) {
    remove_hop_headers_impl(headers, true);
}

/// Internal implementation of hop-by-hop header removal
fn remove_hop_headers_impl(headers: &mut HeaderMap, preserve_websocket: bool) {
    // Standard hop-by-hop headers to remove
    let mut hop_headers: Vec<&str> = vec![
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "transfer-encoding",
        "http2-settings",
        // Additional hop-by-hop headers
        "alt-svc",
        "age",
        "proxy-features",
        "proxy-instruction",
    ];

    // Only remove upgrade if we're not preserving WebSocket headers
    if !preserve_websocket {
        hop_headers.push("upgrade");
    }

    // Remove standard hop-by-hop headers (connection handled separately below)
    for header in &hop_headers {
        headers.remove(*header);
    }

    // Handle Connection header value - remove headers it specifies (RFC 7230)
    // Must process ALL Connection headers (not just first) and read values BEFORE removing
    let mut headers_to_remove = Vec::new();

    for conn_value in headers.get_all("connection") {
        if let Ok(conn_str) = conn_value.to_str() {
            for token in conn_str.split(',') {
                let trimmed = token.trim().to_lowercase();
                if !trimmed.is_empty() && trimmed != "connection" {
                    // Don't remove upgrade header if preserving WebSocket
                    if preserve_websocket && trimmed == "upgrade" {
                        continue;
                    }
                    headers_to_remove.push(trimmed);
                }
            }
        }
    }

    // For WebSocket, preserve Connection: Upgrade
    if preserve_websocket {
        // Replace Connection header with just "Upgrade"
        headers.remove("connection");
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
    } else {
        // Now remove the Connection header itself
        headers.remove("connection");
    }

    // Remove additional headers specified in Connection
    for header_name in headers_to_remove {
        headers.remove(&header_name);
    }
}

/// Proxy errors
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("invalid upstream URL: {0}")]
    InvalidUpstream(String),

    #[error("request error: {0}")]
    Request(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("body error: {0}")]
    Body(String),

    #[error("request body too large")]
    BodyTooLarge,

    #[error("upstream timeout")]
    Timeout,

    #[error("client stopped sending the request body")]
    ClientTimeout,
}

impl ProxyError {
    /// Status to report to the client
    pub fn status_code(&self) -> http::StatusCode {
        use http::StatusCode;
        match self {
            Self::Request(_) | Self::Body(_) => StatusCode::BAD_REQUEST,
            Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::ClientTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::InvalidUpstream(_) | Self::Upstream(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =====================================================================
    // parse_upstream_url tests
    // =====================================================================

    #[test]
    fn test_parse_upstream_url_simple() {
        let uri: Uri = "/api/endpoint?foo=bar".parse().unwrap();
        let result = parse_upstream_url("http://backend:3000", &uri).unwrap();
        assert_eq!(result, "http://backend:3000/api/endpoint?foo=bar");
    }

    #[test]
    fn test_parse_upstream_url_with_path() {
        let uri: Uri = "/foo/bar".parse().unwrap();
        let result = parse_upstream_url("http://backend:3000/base", &uri).unwrap();
        assert!(result.contains("/base"));
    }

    #[test]
    fn test_parse_upstream_url_root_path() {
        let uri: Uri = "/".parse().unwrap();
        let result = parse_upstream_url("http://backend:80", &uri).unwrap();
        assert_eq!(result, "http://backend:80/");
    }

    #[test]
    fn test_parse_upstream_url_preserves_query_string() {
        let uri: Uri = "/search?q=test&page=1".parse().unwrap();
        let result = parse_upstream_url("http://backend:3000", &uri).unwrap();
        assert_eq!(result, "http://backend:3000/search?q=test&page=1");
    }

    #[test]
    fn test_parse_upstream_url_no_query_string() {
        let uri: Uri = "/path/to/resource".parse().unwrap();
        let result = parse_upstream_url("http://backend:3000", &uri).unwrap();
        assert_eq!(result, "http://backend:3000/path/to/resource");
    }

    #[test]
    fn test_parse_upstream_url_complex_path() {
        let uri: Uri = "/w/index.php?title=Main_Page&action=render".parse().unwrap();
        let result = parse_upstream_url("http://varnish:80", &uri).unwrap();
        assert_eq!(result, "http://varnish:80/w/index.php?title=Main_Page&action=render");
    }

    #[test]
    fn test_parse_upstream_url_with_upstream_path() {
        // When upstream has a specific path like /api
        let uri: Uri = "/users/123".parse().unwrap();
        let result = parse_upstream_url("http://api-server:3000/v1", &uri).unwrap();
        assert!(result.contains("api-server:3000"));
    }

    #[test]
    fn test_parse_upstream_url_https() {
        let uri: Uri = "/secure/endpoint".parse().unwrap();
        let result = parse_upstream_url("https://secure-backend:8443", &uri).unwrap();
        assert!(result.starts_with("https://"));
        assert!(result.contains("secure-backend:8443"));
    }

    #[test]
    fn test_parse_upstream_url_default_port() {
        let uri: Uri = "/test".parse().unwrap();

        // HTTP default
        let result = parse_upstream_url("http://backend", &uri).unwrap();
        assert!(result.contains("backend"));

        // HTTPS default
        let result = parse_upstream_url("https://backend", &uri).unwrap();
        assert!(result.contains("backend"));
    }

    #[test]
    fn test_parse_upstream_url_invalid() {
        let uri: Uri = "/test".parse().unwrap();

        // URL that will fail authority extraction (path-only style is handled gracefully by Uri)
        // Let's test edge cases that actually fail
        let result = parse_upstream_url("", &uri);
        assert!(result.is_err(), "Empty URL should fail");

        // Test with garbage that fails parse
        let result = parse_upstream_url("\0\0\0", &uri);
        assert!(result.is_err(), "Null bytes should fail");
    }

    #[test]
    fn test_parse_upstream_url_special_characters() {
        let uri: Uri = "/wiki/Test%20Page".parse().unwrap();
        let result = parse_upstream_url("http://varnish:80", &uri).unwrap();
        assert_eq!(result, "http://varnish:80/wiki/Test%20Page");
    }

    #[test]
    fn test_parse_upstream_url_unicode_in_query() {
        let uri: Uri = "/search?q=%E4%B8%AD%E6%96%87".parse().unwrap();
        let result = parse_upstream_url("http://backend:3000", &uri).unwrap();
        assert!(result.contains("q=%E4%B8%AD%E6%96%87"));
    }

    // =====================================================================
    // remove_hop_headers tests
    // =====================================================================

    #[test]
    fn test_remove_hop_headers_all() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("keep-alive"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        headers.insert("proxy-authenticate", HeaderValue::from_static("Basic"));
        headers.insert("proxy-authorization", HeaderValue::from_static("Basic creds"));
        headers.insert("te", HeaderValue::from_static("trailers"));
        headers.insert("trailers", HeaderValue::from_static(""));

        // Also add a non-hop header
        headers.insert("content-type", HeaderValue::from_static("application/json"));

        remove_hop_headers(&mut headers);

        // All hop-by-hop headers should be removed
        assert!(headers.get("connection").is_none());
        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get("transfer-encoding").is_none());
        assert!(headers.get("upgrade").is_none());
        assert!(headers.get("proxy-authenticate").is_none());
        assert!(headers.get("proxy-authorization").is_none());
        assert!(headers.get("te").is_none());
        assert!(headers.get("trailers").is_none());

        // Non-hop header should remain
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
    }

    #[test]
    fn test_remove_hop_headers_partial() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("close"));
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        headers.insert("x-custom", HeaderValue::from_static("value"));

        remove_hop_headers(&mut headers);

        assert!(headers.get("connection").is_none());
        assert!(headers.get("content-type").is_some());
        assert!(headers.get("x-custom").is_some());
    }

    #[test]
    fn test_remove_hop_headers_empty() {
        let mut headers = HeaderMap::new();
        remove_hop_headers(&mut headers);
        assert!(headers.is_empty());
    }

    // =====================================================================
    // add_forwarded_headers tests
    // =====================================================================

    #[test]
    fn test_add_forwarded_headers_http() {
        let mut headers = HeaderMap::new();
        add_forwarded_headers(&mut headers, "http", Some("example.com"));

        assert_eq!(headers.get("x-forwarded-proto").unwrap(), "http");
        assert_eq!(headers.get("x-forwarded-host").unwrap(), "example.com");
    }

    #[test]
    fn test_add_forwarded_headers_https() {
        let mut headers = HeaderMap::new();
        add_forwarded_headers(&mut headers, "https", Some("secure.example.com"));

        assert_eq!(headers.get("x-forwarded-proto").unwrap(), "https");
        assert_eq!(headers.get("x-forwarded-host").unwrap(), "secure.example.com");
    }

    #[test]
    fn test_add_forwarded_headers_overrides_client_headers() {
        // For security, we strip client-provided X-Forwarded headers
        // and set our own trusted values based on the actual request
        let mut headers = HeaderMap::new();
        // Simulate client trying to fake headers (these would be stripped by strip_forwarded_headers before this call)
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert("x-forwarded-host", HeaderValue::from_static("original.example.com"));

        add_forwarded_headers(&mut headers, "http", Some("example.com"));

        // Should override with actual request values, not preserve client values
        assert_eq!(headers.get("x-forwarded-proto").unwrap(), "http");  // Actual proto
        assert_eq!(headers.get("x-forwarded-host").unwrap(), "example.com");  // Actual host
    }

    #[test]
    fn test_add_forwarded_headers_no_host() {
        let mut headers = HeaderMap::new();
        add_forwarded_headers(&mut headers, "http", None);

        assert_eq!(headers.get("x-forwarded-proto").unwrap(), "http");
        // x-forwarded-host should not be set if no original host
        assert!(headers.get("x-forwarded-host").is_none());
    }

    // =====================================================================
    // ProxyConfig tests
    // =====================================================================

    #[test]
    fn test_proxy_config_default() {
        let config = ProxyConfig::default();

        // Reduced timeouts and body size for security
        assert_eq!(config.io_timeout, Duration::from_millis(30000));
        assert_eq!(config.max_body_size, 10 * 1024 * 1024);  // 10MB
    }

    #[test]
    fn test_proxy_config_custom() {
        let config = ProxyConfig {
            io_timeout: Duration::from_secs(30),
            max_body_size: 1024 * 1024 * 100, // 100MB
        };

        assert_eq!(config.io_timeout, Duration::from_secs(30));
        assert_eq!(config.max_body_size, 104857600);
    }

    // =====================================================================
    // ProxyError tests
    // =====================================================================

    #[test]
    fn test_proxy_error_display() {
        let errors = vec![
            (ProxyError::InvalidUpstream("test".to_string()), "invalid upstream URL: test"),
            (ProxyError::Request("test".to_string()), "request error: test"),
            (ProxyError::Upstream("test".to_string()), "upstream error: test"),
            (ProxyError::Body("test".to_string()), "body error: test"),
            (ProxyError::BodyTooLarge, "request body too large"),
            (ProxyError::Timeout, "upstream timeout"),
        ];

        for (error, expected) in errors {
            assert_eq!(error.to_string(), expected);
        }
    }

    // =====================================================================
    // Integration scenarios (unit tests for combinations)
    // =====================================================================

    #[test]
    fn test_real_world_upstream_patterns() {
        // Test various real-world upstream URL patterns from h2o config

        let test_cases = vec![
            // Standard proxy to varnish
            ("http://varnish:80", "/wiki/Main_Page", "http://varnish:80/wiki/Main_Page"),
            // API endpoint
            ("http://api:3000", "/graphql", "http://api:3000/graphql"),
            // With specific path in upstream
            ("http://varnish:80/w", "/index.php", "http://varnish:80/w/index.php"),
            // Favicon
            ("http://varnish:80/favicon.ico", "/", "http://varnish:80/favicon.ico/"),
            // External service
            ("http://deb.xanmod.org:80", "/", "http://deb.xanmod.org:80/"),
        ];

        for (upstream, request_path, expected_prefix) in test_cases {
            let uri: Uri = request_path.parse().unwrap();
            let result = parse_upstream_url(upstream, &uri).unwrap();
            assert!(
                result.starts_with(expected_prefix.split('?').next().unwrap()),
                "For upstream '{}' and path '{}', expected prefix '{}' but got '{}'",
                upstream, request_path, expected_prefix, result
            );
        }
    }

    #[test]
    fn test_complex_query_strings() {
        let test_cases = vec![
            "/wiki/Special:Search?search=test&go=Go",
            "/w/index.php?title=Main&action=edit&section=1",
            "/api/v1/substances?filter[name]=dmt&include=effects,interactions",
        ];

        for path in test_cases {
            let uri: Uri = path.parse().unwrap();
            let result = parse_upstream_url("http://backend:3000", &uri).unwrap();

            // Query string should be preserved
            if let Some(query) = uri.query() {
                assert!(result.contains(query), "Query string '{}' not found in '{}'", query, result);
            }
        }
    }

    // =====================================================================
    // WebSocket upgrade detection tests
    // =====================================================================

    #[test]
    fn test_websocket_detection_valid_upgrade() {
        // Create a mock request with WebSocket headers
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));

        assert!(is_websocket_headers(&headers));
    }

    #[test]
    fn test_websocket_detection_case_insensitive() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("WebSocket"));

        assert!(is_websocket_headers(&headers));
    }

    #[test]
    fn test_websocket_detection_connection_with_multiple_values() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));

        assert!(is_websocket_headers(&headers));
    }

    #[test]
    fn test_websocket_detection_missing_upgrade_header() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        // Missing Upgrade header

        assert!(!is_websocket_headers(&headers));
    }

    #[test]
    fn test_websocket_detection_missing_connection_header() {
        let mut headers = HeaderMap::new();
        // Missing Connection header
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));

        assert!(!is_websocket_headers(&headers));
    }

    #[test]
    fn test_websocket_detection_wrong_upgrade_value() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("h2c"));  // Not WebSocket

        assert!(!is_websocket_headers(&headers));
    }

    #[test]
    fn test_websocket_detection_connection_without_upgrade() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));

        assert!(!is_websocket_headers(&headers));
    }

    // =====================================================================
    // WebSocket hop headers preservation tests
    // =====================================================================

    #[test]
    fn test_remove_hop_headers_for_websocket_preserves_upgrade() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert("sec-websocket-key", HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="));
        headers.insert("sec-websocket-version", HeaderValue::from_static("13"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("content-type", HeaderValue::from_static("text/plain"));

        remove_hop_headers_for_websocket(&mut headers);

        // Upgrade header should be preserved
        assert!(headers.get(header::UPGRADE).is_some());
        assert_eq!(headers.get(header::UPGRADE).unwrap(), "websocket");

        // Connection header should be set to "Upgrade"
        assert!(headers.get(header::CONNECTION).is_some());
        assert_eq!(headers.get(header::CONNECTION).unwrap(), "Upgrade");

        // WebSocket-specific headers should be preserved
        assert!(headers.get("sec-websocket-key").is_some());
        assert!(headers.get("sec-websocket-version").is_some());

        // Other hop-by-hop headers should be removed
        assert!(headers.get("keep-alive").is_none());

        // Regular headers should remain
        assert!(headers.get("content-type").is_some());
    }

    #[test]
    fn test_remove_hop_headers_removes_upgrade_normally() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert("content-type", HeaderValue::from_static("text/plain"));

        // Normal hop header removal (not WebSocket-aware)
        remove_hop_headers(&mut headers);

        // Upgrade header should be removed
        assert!(headers.get(header::UPGRADE).is_none());

        // Connection header should be removed
        assert!(headers.get(header::CONNECTION).is_none());

        // Regular headers should remain
        assert!(headers.get("content-type").is_some());
    }

    #[test]
    fn test_websocket_hop_headers_removes_other_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        headers.insert("te", HeaderValue::from_static("trailers"));

        remove_hop_headers_for_websocket(&mut headers);

        // Upgrade headers preserved
        assert!(headers.get(header::UPGRADE).is_some());
        assert!(headers.get(header::CONNECTION).is_some());

        // Other hop-by-hop headers removed
        assert!(headers.get("transfer-encoding").is_none());
        assert!(headers.get("proxy-connection").is_none());
        assert!(headers.get("te").is_none());
    }
}
