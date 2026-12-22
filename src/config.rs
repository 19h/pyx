//! Configuration module for pyx reverse proxy
//!
//! This module handles parsing and representing h2o-compatible configuration.

use crate::request_path::MatchKey;
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

/// Listener type (HTTP or TCP)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ListenerType {
    #[default]
    Http,
    Tcp,
}

impl<'de> Deserialize<'de> for ListenerType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.to_lowercase().as_str() {
            "http" | "https" => Ok(ListenerType::Http),
            "tcp" => Ok(ListenerType::Tcp),
            _ => Err(serde::de::Error::custom(format!(
                "invalid listener type: {} (expected 'http' or 'tcp')",
                s
            ))),
        }
    }
}

impl Serialize for ListenerType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            ListenerType::Http => serializer.serialize_str("http"),
            ListenerType::Tcp => serializer.serialize_str("tcp"),
        }
    }
}

/// How HTTP/3 connections find their sending speed
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CongestionControl {
    /// Cubic, except on links that keep losing packets regardless of the speed
    #[default]
    Adaptive,
    Cubic,
}

/// Backend server configuration for TCP proxy
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendConfig {
    /// Backend host
    pub host: String,
    /// Backend port
    pub port: u16,
    /// Weight for load balancing (higher = more traffic)
    #[serde(default = "default_backend_weight")]
    pub weight: u32,
}

fn default_backend_weight() -> u32 {
    100
}

impl BackendConfig {
    /// `host:port`, resolved each time a connection is made
    pub fn address(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// TLS configuration for TCP proxy
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct TcpTlsConfig {
    /// Path to certificate file (PEM format)
    pub certificate_file: PathBuf,

    /// Path to private key file (PEM format)
    pub key_file: PathBuf,

    /// Enable transparent TLS upgrade (auto-detect TLS vs plaintext on same port)
    /// When enabled, the proxy peeks at incoming bytes to detect TLS ClientHello
    /// and automatically upgrades the connection if detected. Default: off
    #[serde(default)]
    pub transparent_upgrade: OnOff,

    /// Timeout for TLS handshake in milliseconds
    #[serde(default = "default_tls_handshake_timeout")]
    pub handshake_timeout: u64,
}

fn default_tls_handshake_timeout() -> u64 {
    10000 // 10 seconds
}

/// Health check configuration for TCP backends
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct HealthConfig {
    /// Interval between health checks in milliseconds
    #[serde(default = "default_health_interval")]
    pub interval: u64,

    /// Timeout for health check connection in milliseconds
    #[serde(default = "default_health_timeout")]
    pub timeout: u64,

    /// Number of consecutive failures before marking backend as unhealthy
    #[serde(default = "default_health_threshold")]
    pub unhealthy_threshold: u32,

    /// Number of consecutive successes before marking backend as healthy
    #[serde(default = "default_health_threshold")]
    pub healthy_threshold: u32,

    /// Connect timeout for proxied connections in milliseconds
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: u64,

    /// I/O timeout for proxied connections in milliseconds
    #[serde(default = "default_io_timeout")]
    pub io_timeout: u64,

    /// Latency sigma threshold for redistribution (standard deviations above mean)
    /// Backends with latency > mean + (sigma * sigma_threshold) get reduced traffic
    #[serde(default = "default_sigma_threshold")]
    pub sigma_threshold: f64,

    /// Enable latency-based load balancing
    #[serde(default)]
    pub latency_aware: OnOff,
}

fn default_health_interval() -> u64 {
    5000 // 5 seconds
}

fn default_health_timeout() -> u64 {
    2000 // 2 seconds
}

fn default_health_threshold() -> u32 {
    3
}

fn default_connect_timeout() -> u64 {
    5000 // 5 seconds
}

fn default_io_timeout() -> u64 {
    30000 // 30 seconds
}

fn default_sigma_threshold() -> f64 {
    2.0 // 2 standard deviations
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            interval: default_health_interval(),
            timeout: default_health_timeout(),
            unhealthy_threshold: default_health_threshold(),
            healthy_threshold: default_health_threshold(),
            connect_timeout: default_connect_timeout(),
            io_timeout: default_io_timeout(),
            sigma_threshold: default_sigma_threshold(),
            latency_aware: OnOff::Off,
        }
    }
}

/// Root configuration structure
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    /// User to run as (informational, not enforced by pyx)
    #[serde(default)]
    pub user: Option<String>,

    /// Access log path
    #[serde(default = "default_access_log")]
    pub access_log: PathBuf,

    /// Error log path
    #[serde(default = "default_error_log")]
    pub error_log: PathBuf,

    /// PID file path
    #[serde(default)]
    pub pid_file: Option<PathBuf>,

    /// Number of worker threads
    #[serde(default = "default_num_threads")]
    pub num_threads: usize,

    /// Global file.send-gzip setting
    #[serde(default, rename = "file.send-gzip")]
    pub file_send_gzip: OnOff,

    /// Look of directory listings, unless a host or path sets its own
    #[serde(default, rename = "file.dirlisting.style")]
    pub file_dirlisting_style: Option<ListingStyleConfig>,

    /// Global compress setting
    #[serde(default)]
    pub compress: OnOff,

    /// Global minify setting
    #[serde(default)]
    pub minify: Option<MinifyConfig>,

    /// Request body size limit in bytes
    #[serde(default = "default_limit_request_body")]
    pub limit_request_body: u64,

    /// Maximum number of simultaneous client connections
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,

    /// Maximum number of simultaneous HTTP connections per client address (0 = unlimited)
    #[serde(default = "default_max_connections_per_ip")]
    pub max_connections_per_ip: u32,

    /// HTTP/2 CASPER (cache-aware server push)
    #[serde(default)]
    pub http2_casper: OnOff,

    /// HTTP/2 idle timeout in seconds
    #[serde(default = "default_http2_idle_timeout")]
    pub http2_idle_timeout: u64,

    /// Enable HTTP/2 support (default: on)
    #[serde(default = "default_http2_enabled")]
    pub http2_enabled: OnOff,

    /// HTTP/2 maximum concurrent streams per connection
    #[serde(default = "default_http2_max_concurrent_streams")]
    pub http2_max_concurrent_streams: u32,

    /// HTTP/2 initial stream window size in bytes
    #[serde(default = "default_http2_initial_stream_window")]
    pub http2_initial_stream_window: u32,

    /// HTTP/2 initial connection window size in bytes
    #[serde(default = "default_http2_initial_connection_window")]
    pub http2_initial_connection_window: u32,

    /// HTTP/2 max frame size in bytes (must be between 16KB and 16MB)
    #[serde(default = "default_http2_max_frame_size")]
    pub http2_max_frame_size: u32,

    /// Enable HTTP/3 support (default: off)
    #[serde(default)]
    pub http3_enabled: OnOff,

    /// HTTP/3 maximum concurrent bidirectional streams per connection
    #[serde(default = "default_http3_max_concurrent_streams")]
    pub http3_max_concurrent_streams: u32,

    /// HTTP/3 idle timeout in seconds
    #[serde(default = "default_http3_idle_timeout")]
    pub http3_idle_timeout: u64,

    /// HTTP/3 initial stream receive window size in bytes
    #[serde(default = "default_http3_stream_receive_window")]
    pub http3_stream_receive_window: u32,

    /// HTTP/3 initial connection receive window size in bytes
    #[serde(default = "default_http3_connection_receive_window")]
    pub http3_connection_receive_window: u32,

    /// HTTP/3 congestion control: adaptive or cubic
    #[serde(default)]
    pub http3_congestion_control: CongestionControl,

    /// Global proxy.preserve-host setting
    #[serde(default, rename = "proxy.preserve-host")]
    pub proxy_preserve_host: OnOff,

    /// Proxy I/O timeout in milliseconds
    #[serde(default = "default_proxy_timeout_io", rename = "proxy.timeout.io")]
    pub proxy_timeout_io: u64,

    /// Proxy keepalive timeout in milliseconds
    #[serde(
        default = "default_proxy_timeout_keepalive",
        rename = "proxy.timeout.keepalive"
    )]
    pub proxy_timeout_keepalive: u64,

    /// Duration stats
    #[serde(default)]
    pub duration_stats: OnOff,

    /// SSL session resumption settings
    #[serde(default)]
    pub ssl_session_resumption: Option<SslSessionResumption>,

    /// Automatic Let's Encrypt certificate provisioning settings
    #[serde(default)]
    pub letsencrypt: LetsEncryptConfig,

    /// Global HTTP Basic authentication settings
    #[serde(default, rename = "basic-auth")]
    pub basic_auth: Option<BasicAuthConfig>,

    /// Global headers to set if empty
    #[serde(default, rename = "header.setifempty")]
    pub header_setifempty: HeaderValue,

    /// Global headers to unset
    #[serde(default, rename = "header.unset")]
    pub header_unset: HeaderValue,

    /// Global headers to merge
    #[serde(default, rename = "header.merge")]
    pub header_merge: HeaderValue,

    /// Global headers to set
    #[serde(default, rename = "header.set")]
    pub header_set: HeaderValue,

    /// Listen directives (with YAML anchors support)
    #[serde(default)]
    pub listen: Option<serde_yaml::Value>,

    /// Host configurations
    #[serde(default)]
    pub hosts: IndexMap<String, HostConfig>,
}

fn default_access_log() -> PathBuf {
    PathBuf::from("/dev/null")
}

fn default_error_log() -> PathBuf {
    PathBuf::from("/dev/stderr")
}

fn default_num_threads() -> usize {
    num_cpus::get()
}

fn default_limit_request_body() -> u64 {
    10 * 1024 * 1024 // Reduced from 20GB to 10MB for security
}

fn default_max_connections() -> u32 {
    crate::limits::DEFAULT_MAX_CONNECTIONS
}

fn default_max_connections_per_ip() -> u32 {
    crate::limits::DEFAULT_MAX_CONNECTIONS_PER_IP
}

fn default_http2_idle_timeout() -> u64 {
    180
}

fn default_http2_enabled() -> OnOff {
    OnOff::On
}

fn default_http2_max_concurrent_streams() -> u32 {
    256
}

fn default_http2_initial_stream_window() -> u32 {
    1024 * 1024 // 1MB
}

fn default_http2_initial_connection_window() -> u32 {
    2 * 1024 * 1024 // 2MB
}

fn default_http2_max_frame_size() -> u32 {
    16 * 1024 // 16KB (HTTP/2 default)
}

fn default_http3_max_concurrent_streams() -> u32 {
    256
}

fn default_http3_idle_timeout() -> u64 {
    30 // 30 seconds
}

fn default_http3_stream_receive_window() -> u32 {
    1024 * 1024 // 1MB
}

fn default_http3_connection_receive_window() -> u32 {
    2 * 1024 * 1024 // 2MB
}

fn default_proxy_timeout_io() -> u64 {
    30000 // Reduced from 59s to 30s for security
}

fn default_proxy_timeout_keepalive() -> u64 {
    30000 // Reduced from 59s to 30s for security
}

/// Let's Encrypt / ACME certificate provisioning configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct LetsEncryptConfig {
    /// Enable automatic certificate provisioning and renewal
    #[serde(default)]
    pub enabled: OnOff,

    /// ACME account contact URIs, for example "mailto:admin@example.com"
    #[serde(default)]
    pub contact: Vec<String>,

    /// Directory used for ACME account credentials and issued certificates
    #[serde(default = "default_letsencrypt_cache_dir")]
    pub cache_dir: PathBuf,

    /// Use Let's Encrypt staging environment
    #[serde(default)]
    pub staging: OnOff,

    /// Override the ACME directory URL
    #[serde(default)]
    pub directory_url: Option<String>,

    /// Required consent for ACME subscriber terms
    #[serde(default)]
    pub terms_of_service_agreed: OnOff,

    /// Renew certificates this many days before expiry
    #[serde(default = "default_letsencrypt_renew_before_days")]
    pub renew_before_days: u64,

    /// Background renewal check interval in seconds
    #[serde(default = "default_letsencrypt_check_interval_seconds")]
    pub check_interval_seconds: u64,
}

impl Default for LetsEncryptConfig {
    fn default() -> Self {
        Self {
            enabled: OnOff::Off,
            contact: Vec::new(),
            cache_dir: default_letsencrypt_cache_dir(),
            staging: OnOff::Off,
            directory_url: None,
            terms_of_service_agreed: OnOff::Off,
            renew_before_days: default_letsencrypt_renew_before_days(),
            check_interval_seconds: default_letsencrypt_check_interval_seconds(),
        }
    }
}

fn default_letsencrypt_cache_dir() -> PathBuf {
    // Default of older versions
    let old = PathBuf::from("/var/lib/styx/letsencrypt");
    if old.is_dir() {
        return old;
    }
    PathBuf::from("/var/lib/pyx/letsencrypt")
}

fn default_letsencrypt_renew_before_days() -> u64 {
    30
}

fn default_letsencrypt_check_interval_seconds() -> u64 {
    12 * 60 * 60
}

/// Look of a directory listing
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ListingStyle {
    /// A list and a preview, side by side
    #[default]
    Halves,
    /// Names and details on both sides of a line
    Axis,
    /// Square cells, with thumbnails
    Lattice,
    /// Tiles that grow with the size
    Mosaic,
    /// Files by the month of their last change
    Months,
}

impl ListingStyle {
    pub const ALL: [Self; 5] = [Self::Halves, Self::Axis, Self::Lattice, Self::Mosaic, Self::Months];

    pub fn name(self) -> &'static str {
        match self {
            Self::Halves => "halves",
            Self::Axis => "axis",
            Self::Lattice => "lattice",
            Self::Mosaic => "mosaic",
            Self::Months => "months",
        }
    }
}

impl std::str::FromStr for ListingStyle {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        Self::ALL.into_iter().find(|s| s.name().eq_ignore_ascii_case(name)).ok_or_else(|| {
            let names = Self::ALL.map(Self::name).join(", ");
            format!("unknown listing style {name:?}, expected one of: {names}")
        })
    }
}

impl<'de> Deserialize<'de> for ListingStyle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

impl Serialize for ListingStyle {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// `file.dirlisting.style`: one style, or a map from URL paths to styles. A path stands for
/// that folder and everything below it, and the longest match wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ListingStyleConfig {
    All(ListingStyle),
    PerFolder(IndexMap<String, ListingStyle>),
}

impl<'de> Deserialize<'de> for ListingStyleConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StyleVisitor;

        impl<'de> serde::de::Visitor<'de> for StyleVisitor {
            type Value = ListingStyleConfig;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a listing style, or a map from paths to listing styles")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                value.parse().map(ListingStyleConfig::All).map_err(E::custom)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                IndexMap::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(ListingStyleConfig::PerFolder)
            }
        }

        deserializer.deserialize_any(StyleVisitor)
    }
}

/// The settings that apply to a path, most specific first
fn listing_styles(
    context: &str,
    route: &str,
    path: &PathConfig,
    host: &HostConfig,
    config: &Config,
) -> anyhow::Result<Vec<ListingStyleConfig>> {
    let levels = [&path.file_dirlisting_style, &host.file_dirlisting_style, &config.file_dirlisting_style];
    let levels: Vec<_> = levels.into_iter().flatten().cloned().collect();
    for level in &levels {
        let ListingStyleConfig::PerFolder(folders) = level else { continue };
        for folder in folders.keys() {
            if crate::request_path::normalize(folder).is_err() {
                anyhow::bail!("{context}: file.dirlisting.style: {folder:?} is not a path like /folder");
            }
        }
    }
    if let Some(ListingStyleConfig::PerFolder(folders)) = &path.file_dirlisting_style {
        let route = MatchKey::new(route);
        if let Some(folder) = folders.keys().find(|f| !route.covers(&MatchKey::new(f))) {
            anyhow::bail!("{context}: file.dirlisting.style: {folder:?} is not below this path");
        }
    }
    Ok(levels)
}

/// ON/OFF toggle
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnOff {
    On,
    #[default]
    Off,
}

impl<'de> Deserialize<'de> for OnOff {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OnOffVisitor;

        impl serde::de::Visitor<'_> for OnOffVisitor {
            type Value = OnOff;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("ON or OFF")
            }

            fn visit_bool<E>(self, value: bool) -> Result<OnOff, E> {
                Ok(if value { OnOff::On } else { OnOff::Off })
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<OnOff, E> {
                self.visit_str(&value.to_string())
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<OnOff, E> {
                match value.to_uppercase().as_str() {
                    "ON" | "TRUE" | "YES" | "1" => Ok(OnOff::On),
                    "OFF" | "FALSE" | "NO" | "0" => Ok(OnOff::Off),
                    _ => Err(E::custom(format!("invalid on/off value: {}", value))),
                }
            }
        }

        deserializer.deserialize_any(OnOffVisitor)
    }
}

impl Serialize for OnOff {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            OnOff::On => serializer.serialize_str("ON"),
            OnOff::Off => serializer.serialize_str("OFF"),
        }
    }
}

impl OnOff {
    pub fn is_on(&self) -> bool {
        matches!(self, OnOff::On)
    }
}

/// Header value that can be a single string or list of strings
#[derive(Debug, Clone, Default)]
pub struct HeaderValue(pub Vec<String>);

impl<'de> Deserialize<'de> for HeaderValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StringOrVec {
            String(String),
            Vec(Vec<String>),
        }

        match Option::<StringOrVec>::deserialize(deserializer)? {
            Some(StringOrVec::String(s)) => Ok(HeaderValue(vec![s])),
            Some(StringOrVec::Vec(v)) => Ok(HeaderValue(v)),
            None => Ok(HeaderValue(vec![])),
        }
    }
}

impl Serialize for HeaderValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.0.len() == 1 {
            self.0[0].serialize(serializer)
        } else {
            self.0.serialize(serializer)
        }
    }
}

/// SSL session resumption configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SslSessionResumption {
    #[serde(default = "default_ssl_mode")]
    pub mode: String,
}

fn default_ssl_mode() -> String {
    "all".to_string()
}

/// HTTP Basic authentication configuration.
///
/// The nearest configured scope wins: path overrides host, and host overrides
/// global. Use `enabled: OFF` on a narrower scope to disable inherited auth.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct BasicAuthConfig {
    /// Enable this basic-auth rule. Defaults to ON when `basic-auth` is present.
    #[serde(default = "default_basic_auth_enabled")]
    pub enabled: OnOff,

    /// Realm shown by clients in the password prompt.
    #[serde(default = "default_basic_auth_realm")]
    pub realm: String,

    /// Username to password map.
    #[serde(default)]
    pub users: IndexMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBasicAuth {
    pub realm: String,
    pub users: IndexMap<String, String>,
}

impl BasicAuthConfig {
    fn resolve(&self, context: &str) -> anyhow::Result<Option<ResolvedBasicAuth>> {
        if !self.enabled.is_on() {
            return Ok(None);
        }

        if self.users.is_empty() {
            anyhow::bail!("{context} basic-auth is enabled but has no users");
        }

        Ok(Some(ResolvedBasicAuth {
            realm: self.realm.clone(),
            users: self.users.clone(),
        }))
    }
}

fn default_basic_auth_enabled() -> OnOff {
    OnOff::On
}

fn default_basic_auth_realm() -> String {
    "pyx".to_string()
}

/// Listen configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ListenConfig {
    #[serde(default = "default_host")]
    pub host: String,
    pub port: u16,
    /// Listener type: http (default) or tcp
    #[serde(default, rename = "type")]
    pub listener_type: ListenerType,
    #[serde(default)]
    pub ssl: Option<SslConfig>,
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}

impl ListenConfig {
    pub fn socket_addr(&self) -> anyhow::Result<SocketAddr> {
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        let ip = match host {
            "localhost" => std::net::Ipv4Addr::LOCALHOST.into(),
            _ => host.parse::<std::net::IpAddr>().map_err(|_| {
                anyhow::anyhow!("listen host {:?} is not an IP address", self.host)
            })?,
        };
        Ok(SocketAddr::new(ip, self.port))
    }
}

/// SSL/TLS configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct SslConfig {
    #[serde(default = "default_min_tls_version")]
    pub minimum_version: String,

    #[serde(default = "default_cipher_preference")]
    pub cipher_preference: String,

    #[serde(default)]
    pub cipher_suite: Option<String>,

    #[serde(default)]
    pub dh_file: Option<PathBuf>,

    #[serde(default)]
    pub certificate_file: Option<PathBuf>,

    #[serde(default)]
    pub key_file: Option<PathBuf>,

    /// Obtain and renew this host's certificate automatically via Let's Encrypt
    #[serde(default)]
    pub letsencrypt: OnOff,

    #[serde(default)]
    pub ocsp_update_interval: u64,

    /// Enable default certificate fallback for non-matching SNI
    /// WARNING: Enabling this may leak which certificates are hosted on the server
    /// Default: OFF (secure)
    #[serde(default, rename = "sni-fallback")]
    pub sni_fallback: OnOff,
}

fn default_min_tls_version() -> String {
    "TLSv1.2".to_string()
}

fn default_cipher_preference() -> String {
    "server".to_string()
}

/// Host configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HostConfig {
    /// Listen configuration (can be a reference via YAML anchor)
    #[serde(default)]
    pub listen: Option<ListenConfig>,

    /// Path configurations (for HTTP mode)
    #[serde(default)]
    pub paths: IndexMap<String, PathConfig>,

    /// Backend servers (for TCP mode)
    #[serde(default)]
    pub backends: Vec<BackendConfig>,

    /// Health check configuration (for TCP mode)
    #[serde(default)]
    pub health: Option<HealthConfig>,

    /// TLS configuration for TCP proxy (for TCP mode)
    #[serde(default)]
    pub tls: Option<TcpTlsConfig>,

    /// Look of directory listings, unless a path sets its own
    #[serde(default, rename = "file.dirlisting.style")]
    pub file_dirlisting_style: Option<ListingStyleConfig>,

    /// Host-level HTTP Basic authentication settings
    #[serde(default, rename = "basic-auth")]
    pub basic_auth: Option<BasicAuthConfig>,

    /// Host-level headers
    #[serde(default, rename = "header.set")]
    pub header_set: HeaderValue,

    #[serde(default, rename = "header.setifempty")]
    pub header_setifempty: HeaderValue,

    #[serde(default, rename = "header.unset")]
    pub header_unset: HeaderValue,

    #[serde(default, rename = "header.merge")]
    pub header_merge: HeaderValue,
}

/// Minify configuration
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct MinifyConfig {
    #[serde(default)]
    pub html: bool,
}

/// Path configuration
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct PathConfig {
    /// Redirect URL
    #[serde(default)]
    pub redirect: Option<String>,

    /// Status endpoint
    #[serde(default)]
    pub status: OnOff,

    /// Expiration setting
    #[serde(default)]
    pub expires: Option<String>,

    /// Static file directory
    #[serde(default, rename = "file.dir")]
    pub file_dir: Option<PathBuf>,

    /// Index files for directory listing
    #[serde(default, rename = "file.index")]
    pub file_index: Option<Vec<String>>,

    /// Enable directory listing when no index file found
    #[serde(default, rename = "file.dirlisting")]
    pub file_dirlisting: OnOff,

    /// Look of directory listings, for all of them or per folder
    #[serde(default, rename = "file.dirlisting.style")]
    pub file_dirlisting_style: Option<ListingStyleConfig>,

    /// Reverse proxy URL
    #[serde(default, rename = "proxy.reverse.url")]
    pub proxy_reverse_url: Option<String>,

    /// Override preserve-host for this path
    #[serde(default, rename = "proxy.preserve-host")]
    pub proxy_preserve_host: Option<OnOff>,

    /// Path-level HTTP Basic authentication settings
    #[serde(default, rename = "basic-auth")]
    pub basic_auth: Option<BasicAuthConfig>,

    /// Minify configuration
    #[serde(default)]
    pub minify: Option<MinifyConfig>,

    /// Headers to set on response
    #[serde(default, rename = "header.set")]
    pub header_set: HeaderValue,

    /// Headers to set if empty
    #[serde(default, rename = "header.setifempty")]
    pub header_setifempty: HeaderValue,

    /// Headers to unset
    #[serde(default, rename = "header.unset")]
    pub header_unset: HeaderValue,

    /// Headers to merge
    #[serde(default, rename = "header.merge")]
    pub header_merge: HeaderValue,

    /// Headers to add to proxy request
    #[serde(default, rename = "proxy.header.add")]
    pub proxy_header_add: HeaderValue,

    /// Headers to set on proxy request
    #[serde(default, rename = "proxy.header.set")]
    pub proxy_header_set: HeaderValue,
}

impl PathConfig {
    fn has_action(&self) -> bool {
        self.redirect.is_some()
            || self.status.is_on()
            || self.file_dir.is_some()
            || self.proxy_reverse_url.is_some()
    }
}

/// Parsed and resolved configuration ready for use
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub num_threads: usize,
    pub pid_file: Option<PathBuf>,
    pub limit_request_body: u64,
    pub max_connections: u32,
    pub max_connections_per_ip: u32,
    pub proxy_timeout_io: Duration,
    pub global_headers: HeaderRules,
    pub listeners: Vec<ResolvedListener>,
    pub hosts: HashMap<String, Arc<ResolvedHost>>,
    /// TCP proxy listeners
    pub tcp_listeners: Vec<ResolvedTcpListener>,
    /// HTTP/2 settings
    pub http2: Http2Config,
    /// HTTP/3 settings
    pub http3: Http3Config,
}

/// HTTP/2 configuration settings
#[derive(Debug, Clone)]
pub struct Http2Config {
    /// Enable HTTP/2 support
    pub enabled: bool,
    /// Maximum concurrent streams per connection
    pub max_concurrent_streams: u32,
    /// Initial stream window size in bytes
    pub initial_stream_window: u32,
    /// Initial connection window size in bytes
    pub initial_connection_window: u32,
    /// Max frame size in bytes
    pub max_frame_size: u32,
    /// Idle timeout in seconds
    pub idle_timeout: u64,
}

impl Default for Http2Config {
    fn default() -> Self {
        Self {
            enabled: true,
            max_concurrent_streams: default_http2_max_concurrent_streams(),
            initial_stream_window: default_http2_initial_stream_window(),
            initial_connection_window: default_http2_initial_connection_window(),
            max_frame_size: default_http2_max_frame_size(),
            idle_timeout: default_http2_idle_timeout(),
        }
    }
}

/// HTTP/3 configuration settings
#[derive(Debug, Clone)]
pub struct Http3Config {
    /// Enable HTTP/3 support
    pub enabled: bool,
    /// Maximum concurrent bidirectional streams per connection
    pub max_concurrent_streams: u32,
    /// Idle timeout in seconds
    pub idle_timeout: u64,
    /// Initial stream receive window size in bytes
    pub stream_receive_window: u32,
    /// Initial connection receive window size in bytes
    pub connection_receive_window: u32,
    pub congestion_control: CongestionControl,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            max_concurrent_streams: default_http3_max_concurrent_streams(),
            idle_timeout: default_http3_idle_timeout(),
            stream_receive_window: default_http3_stream_receive_window(),
            connection_receive_window: default_http3_connection_receive_window(),
            congestion_control: CongestionControl::default(),
        }
    }
}

/// Resolved TCP listener configuration
#[derive(Debug, Clone)]
pub struct ResolvedTcpListener {
    pub addr: SocketAddr,
    pub backends: Vec<ResolvedBackend>,
    pub health: ResolvedHealthConfig,
    pub tls: Option<ResolvedTcpTlsConfig>,
}

/// Resolved TLS configuration for TCP proxy
#[derive(Debug, Clone)]
pub struct ResolvedTcpTlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// Enable transparent TLS upgrade (auto-detect TLS vs plaintext)
    pub transparent_upgrade: bool,
    pub handshake_timeout: Duration,
}

/// Resolved backend configuration
#[derive(Debug, Clone)]
pub struct ResolvedBackend {
    /// `host:port`; the host may be a DNS name
    pub addr: String,
    pub weight: u32,
}

/// Resolved health check configuration
#[derive(Debug, Clone)]
pub struct ResolvedHealthConfig {
    pub interval: Duration,
    pub timeout: Duration,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub sigma_threshold: f64,
    pub latency_aware: bool,
}

impl From<&HealthConfig> for ResolvedHealthConfig {
    fn from(config: &HealthConfig) -> Self {
        Self {
            interval: Duration::from_millis(config.interval),
            timeout: Duration::from_millis(config.timeout),
            unhealthy_threshold: config.unhealthy_threshold,
            healthy_threshold: config.healthy_threshold,
            connect_timeout: Duration::from_millis(config.connect_timeout),
            io_timeout: Duration::from_millis(config.io_timeout),
            sigma_threshold: config.sigma_threshold,
            latency_aware: config.latency_aware.is_on(),
        }
    }
}

impl Default for ResolvedHealthConfig {
    fn default() -> Self {
        Self::from(&HealthConfig::default())
    }
}

/// Resolved listener configuration
#[derive(Debug, Clone)]
pub struct ResolvedListener {
    pub addr: SocketAddr,
    pub tls_config: Option<Arc<TlsListenerConfig>>,
}

/// TLS configuration for a listener
#[derive(Debug, Clone)]
pub struct TlsListenerConfig {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub letsencrypt: bool,
    /// Refuse TLS 1.2
    pub tls13_only: bool,
    /// Host whose certificate is sent to clients that name no known host
    pub fallback_host: Option<String>,
}

/// Resolved host configuration
#[derive(Debug, Clone)]
pub struct ResolvedHost {
    /// Listener this host is bound to
    pub listen: Option<SocketAddr>,
    pub routes: Vec<ResolvedRoute>,
    pub headers: HeaderRules,
}

/// Resolved route configuration
#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    pub path: String,
    pub action: RouteAction,
    pub headers: HeaderRules,
    pub proxy_headers: HeaderRules,
    pub auth: Option<ResolvedBasicAuth>,
    /// Parsed expires value (None = not set, Some(None) = "off", Some(Some(secs)) = max-age)
    pub expires: Option<Option<u64>>,
    pub minify: Option<MinifyConfig>,
}

/// Route action
#[derive(Debug, Clone)]
pub enum RouteAction {
    Redirect {
        url: String,
        status: u16,
    },
    Status,
    StaticFiles {
        dir: PathBuf,
        index: Vec<String>,
        send_gzip: bool,
        dirlisting: bool,
        /// Most specific setting first
        listing_styles: Vec<ListingStyleConfig>,
    },
    Proxy {
        upstream: String,
        preserve_host: bool,
    },
}

/// Header manipulation rules
#[derive(Debug, Clone, Default)]
pub struct HeaderRules {
    pub set: Vec<(String, String)>,
    pub set_if_empty: Vec<(String, String)>,
    pub merge: Vec<(String, String)>,
    pub unset: Vec<String>,
}

impl HeaderRules {
    pub fn from_config(
        set: &HeaderValue,
        set_if_empty: &HeaderValue,
        merge: &HeaderValue,
        unset: &HeaderValue,
    ) -> Self {
        Self {
            set: parse_headers(&set.0),
            set_if_empty: parse_headers(&set_if_empty.0),
            merge: parse_headers(&merge.0),
            unset: unset.0.iter().map(|name| name.trim().to_string()).collect(),
        }
    }

    pub fn merge_with(&self, other: &HeaderRules) -> HeaderRules {
        let mut result = self.clone();

        // A narrower scope can remove what a wider one adds
        let removed = |name: &str| other.unset.iter().any(|u| u.trim().eq_ignore_ascii_case(name));
        result.set.retain(|(name, _)| !removed(name));
        result.set_if_empty.retain(|(name, _)| !removed(name));
        result.merge.retain(|(name, _)| !removed(name));

        // For set, set_if_empty, and unset: simple extend is fine since they override/remove
        result.set.extend(other.set.iter().cloned());
        result
            .set_if_empty
            .extend(other.set_if_empty.iter().cloned());
        result.unset.extend(other.unset.iter().cloned());

        // For merge: deduplicate by header name to prevent cumulative merging
        // If both self and other have a merge rule for the same header, combine them
        use std::collections::HashMap;
        let mut merge_map: HashMap<String, Vec<String>> = HashMap::new();

        // Collect all merge rules from self
        for (name, value) in &result.merge {
            merge_map
                .entry(name.clone())
                .or_default()
                .push(value.clone());
        }

        // Add merge rules from other
        for (name, value) in &other.merge {
            merge_map
                .entry(name.clone())
                .or_default()
                .push(value.clone());
        }

        // Flatten back to vec, combining values for same header with comma separator
        result.merge = merge_map
            .into_iter()
            .map(|(name, values)| {
                // Join multiple values with comma-space separator
                let combined_value = values.join(", ");
                (name, combined_value)
            })
            .collect();

        result
    }
}

/// Reject header rules that could never be applied. `lines` hold "Name: value", `names` only names.
fn check_headers(context: &str, lines: &[&HeaderValue], names: &HeaderValue) -> anyhow::Result<()> {
    for line in lines.iter().flat_map(|l| &l.0) {
        let valid = line.split_once(':').is_some_and(|(name, value)| {
            name.trim().parse::<http::HeaderName>().is_ok()
                && http::HeaderValue::from_str(value.trim()).is_ok()
        });
        if !valid {
            anyhow::bail!("{context}: invalid header {line:?}, expected \"Name: value\"");
        }
    }
    for name in &names.0 {
        if name.trim().parse::<http::HeaderName>().is_err() {
            anyhow::bail!("{context}: invalid header name {name:?}");
        }
    }
    Ok(())
}

fn parse_headers(headers: &[String]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|h| {
            let parts: Vec<&str> = h.splitn(2, ':').collect();
            if parts.len() == 2 {
                Some((parts[0].trim().to_string(), parts[1].trim().to_string()))
            } else {
                None
            }
        })
        .collect()
}

/// Parse h2o-style expires directive
/// Returns: None = not set, Some(None) = "off", Some(Some(secs)) = max-age in seconds
fn parse_expires(value: &Option<String>) -> Option<Option<u64>> {
    let value = value.as_ref()?;
    let value = value.trim().to_lowercase();

    if value == "off" {
        return Some(None);
    }

    // Parse duration: "N unit" where unit is seconds, minutes, hours, days, weeks, months, years
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() != 2 {
        // Try parsing as just a number (seconds)
        if let Ok(secs) = value.parse::<u64>() {
            return Some(Some(secs));
        }
        return None;
    }

    let amount: u64 = match parts[0].parse() {
        Ok(n) => n,
        Err(_) => return None,
    };

    let unit = parts[1].trim_end_matches('s'); // handle plural
    let multiplier: u64 = match unit {
        "second" => 1,
        "minute" => 60,
        "hour" => 3600,
        "day" => 86400,
        "week" => 604800,
        "month" => 2592000, // 30 days
        "year" => 31536000, // 365 days
        _ => return None,
    };

    Some(Some(amount.saturating_mul(multiplier)))
}

impl Config {
    /// Load configuration from a file
    pub fn load<P: AsRef<std::path::Path>>(path: P) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {}", path.display(), e))?;
        let (config, warnings) = Self::parse(&content)
            .map_err(|e| anyhow::anyhow!("invalid configuration in {}: {}", path.display(), e))?;
        for warning in warnings {
            warn!("{}: {}", path.display(), warning);
        }
        Ok(config)
    }

    /// Parse a configuration and list the settings in it that have no effect
    pub fn parse(content: &str) -> anyhow::Result<(Self, Vec<String>)> {
        let mut unknown = Vec::new();
        let mut on_unknown = |path: serde_ignored::Path| {
            let path = path.to_string().replace(".?", "");
            // Conventional place for YAML anchors
            if !path.starts_with("x-") {
                unknown.push(format!("unknown setting {path} is ignored"));
            }
        };
        let config: Config = if content.contains("<<") {
            // Merge keys need a separate step, which loses line numbers in errors
            let mut value: serde_yaml::Value = serde_yaml::from_str(content)?;
            value.apply_merge()?;
            serde_ignored::deserialize(value, &mut on_unknown)?
        } else {
            serde_ignored::deserialize(serde_yaml::Deserializer::from_str(content), &mut on_unknown)?
        };
        unknown.extend(config.inactive_settings());
        Ok((config, unknown))
    }

    /// Settings accepted for h2o compatibility that pyx does not implement. Default values
    /// are not reported, because the menu writes them all.
    fn inactive_settings(&self) -> Vec<String> {
        let mut found: Vec<String> = [
            ("user", self.user.is_some()),
            ("access-log", self.access_log != default_access_log()),
            ("error-log", self.error_log != default_error_log()),
            ("compress", self.compress.is_on()),
            ("http2-casper", self.http2_casper.is_on()),
            ("duration-stats", self.duration_stats.is_on()),
            (
                "proxy.timeout.keepalive",
                self.proxy_timeout_keepalive != default_proxy_timeout_keepalive(),
            ),
            ("ssl-session-resumption", self.ssl_session_resumption.is_some()),
            ("listen (outside of hosts)", self.listen.is_some()),
        ]
        .into_iter()
        .filter(|(_, used)| *used)
        .map(|(name, _)| format!("setting {name} is not supported and has no effect"))
        .collect();

        for (host_name, host) in &self.hosts {
            if let Some(ssl) = host.listen.as_ref().and_then(|l| l.ssl.as_ref()) {
                for (name, used) in [
                    ("cipher-suite", ssl.cipher_suite.is_some()),
                    ("cipher-preference", ssl.cipher_preference != default_cipher_preference()),
                    ("dh-file", ssl.dh_file.is_some()),
                    ("ocsp-update-interval", ssl.ocsp_update_interval != 0),
                ] {
                    if used {
                        found.push(format!(
                            "{host_name}: setting ssl.{name} is not supported and has no effect"
                        ));
                    }
                }
            }
            for (path, config) in &host.paths {
                if !config.has_action() {
                    found.push(format!("{host_name}{path}: path does nothing and is ignored"));
                }
            }
        }
        found
    }

    /// Reject values that the protocol libraries would panic on
    fn check_limits(&self) -> anyhow::Result<()> {
        const MAX_WINDOW: u32 = (1 << 31) - 1;
        if !(16_384..=16_777_215).contains(&self.http2_max_frame_size) {
            anyhow::bail!("http2-max-frame-size must be between 16384 and 16777215");
        }
        if self.http2_initial_stream_window > MAX_WINDOW
            || self.http2_initial_connection_window > MAX_WINDOW
        {
            anyhow::bail!("http2 initial windows must not exceed {}", MAX_WINDOW);
        }
        if self.max_connections == 0 {
            anyhow::bail!("max-connections must be at least 1");
        }
        if self.http2_idle_timeout == 0 {
            anyhow::bail!("http2-idle-timeout must be at least 1");
        }
        Ok(())
    }

    /// Resolve configuration into runtime format
    pub fn resolve(&self) -> anyhow::Result<ResolvedConfig> {
        self.check_limits()?;
        check_headers(
            "global",
            &[&self.header_set, &self.header_setifempty, &self.header_merge],
            &self.header_unset,
        )?;

        let global_headers = HeaderRules::from_config(
            &self.header_set,
            &self.header_setifempty,
            &self.header_merge,
            &self.header_unset,
        );
        let global_basic_auth = self
            .basic_auth
            .as_ref()
            .map(|auth| auth.resolve("global"))
            .transpose()?
            .flatten();

        let mut hosts = HashMap::new();
        let mut listeners = Vec::new();
        let mut tcp_listeners = Vec::new();
        let mut seen_tcp_addrs = std::collections::HashSet::new();

        for (host_name, host_config) in &self.hosts {
            // Parse host:port from name
            let (_hostname, _port) = parse_host_port(host_name)?;

            let mut listen = None;

            // Resolve listen config
            if let Some(listen_config) = &host_config.listen {
                let addr = listen_config
                    .socket_addr()
                    .map_err(|e| anyhow::anyhow!("{host_name}: {e}"))?;

                // Handle TCP listeners separately
                if listen_config.listener_type == ListenerType::Tcp {
                    if host_config.backends.is_empty() {
                        anyhow::bail!("{host_name}: TCP listener has no backends");
                    }
                    if !seen_tcp_addrs.insert(addr) {
                        anyhow::bail!("{host_name}: {addr} is already used by another TCP listener");
                    }
                    tcp_listeners.push(
                        resolve_tcp_listener(addr, host_config)
                            .map_err(|e| anyhow::anyhow!("{host_name}: {e}"))?,
                    );
                    continue; // Skip HTTP host processing for TCP listeners
                }

                // Handle HTTP listeners. Hosts can share an address, so each one is checked.
                listen = Some(addr);
                let tls_config = match &listen_config.ssl {
                    Some(ssl) => Some(Arc::new(self.resolve_tls(host_name, ssl)?)),
                    None => None,
                };
                match listeners
                    .iter_mut()
                    .find(|l: &&mut ResolvedListener| l.addr == addr)
                {
                    Some(existing) if existing.tls_config.is_some() != tls_config.is_some() => {
                        anyhow::bail!(
                            "{host_name}: {addr} is used both with and without ssl; \
                             every host on an address must agree"
                        );
                    }
                    Some(existing) => {
                        if let (Some(shared), Some(tls)) = (&mut existing.tls_config, tls_config) {
                            let shared = Arc::make_mut(shared);
                            if shared.tls13_only != tls.tls13_only {
                                // The version is agreed on before the host is known
                                warn!("{addr}: hosts differ in minimum-version, using TLSv1.3");
                                shared.tls13_only = true;
                            }
                            if shared.fallback_host.is_none() {
                                shared.fallback_host = tls.fallback_host.clone();
                            }
                        }
                    }
                    None => listeners.push(ResolvedListener { addr, tls_config }),
                }
            }

            // Skip path resolution for TCP hosts (they use backends, not paths)
            if !host_config.backends.is_empty() && host_config.paths.is_empty() {
                continue;
            }

            check_headers(
                host_name,
                &[&host_config.header_set, &host_config.header_setifempty, &host_config.header_merge],
                &host_config.header_unset,
            )?;

            // Resolve routes
            let mut routes = Vec::new();
            let host_headers = HeaderRules::from_config(
                &host_config.header_set,
                &host_config.header_setifempty,
                &host_config.header_merge,
                &host_config.header_unset,
            );
            let host_basic_auth = match &host_config.basic_auth {
                Some(auth) => auth.resolve(&format!("host {host_name}"))?,
                None => global_basic_auth.clone(),
            };

            // Sort paths by length descending for longest-prefix matching
            let mut paths: Vec<_> = host_config.paths.iter().collect();
            paths.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));

            for (path, path_config) in paths {
                let context = format!("{host_name}{path}");
                let has_dots = path.split('/').any(|s| matches!(s, "." | ".."));
                if has_dots || crate::request_path::normalize(path).is_err() {
                    anyhow::bail!("{context}: path must start with / and have no . or .. segments");
                }
                check_headers(
                    &context,
                    &[
                        &path_config.header_set,
                        &path_config.header_setifempty,
                        &path_config.header_merge,
                        &path_config.proxy_header_set,
                        &path_config.proxy_header_add,
                    ],
                    &path_config.header_unset,
                )?;
                let expires = parse_expires(&path_config.expires);
                if path_config.expires.is_some() && expires.is_none() {
                    anyhow::bail!("{context}: invalid expires {:?}", path_config.expires);
                }
                let action = if let Some(redirect) = &path_config.redirect {
                    RouteAction::Redirect {
                        url: redirect.clone(),
                        status: 301,
                    }
                } else if path_config.status.is_on() {
                    RouteAction::Status
                } else if let Some(dir) = &path_config.file_dir {
                    RouteAction::StaticFiles {
                        dir: dir.clone(),
                        index: path_config
                            .file_index
                            .clone()
                            .unwrap_or_else(|| vec!["index.html".to_string()]),
                        send_gzip: self.file_send_gzip.is_on(),
                        dirlisting: path_config.file_dirlisting.is_on(),
                        listing_styles: listing_styles(&context, path, path_config, host_config, self)?,
                    }
                } else if let Some(upstream) = &path_config.proxy_reverse_url {
                    check_upstream(upstream).map_err(|e| anyhow::anyhow!("{context}: {e}"))?;
                    let preserve_host = path_config
                        .proxy_preserve_host
                        .map(|v| v.is_on())
                        .unwrap_or(self.proxy_preserve_host.is_on());
                    RouteAction::Proxy {
                        upstream: upstream.clone(),
                        preserve_host,
                    }
                } else if path_config.basic_auth.as_ref().is_some_and(|a| a.enabled.is_on()) {
                    // Requests would fall through to a shorter path without this password
                    anyhow::bail!("{context}: basic-auth has no effect on a path that does nothing");
                } else {
                    continue;
                };

                let path_headers = HeaderRules::from_config(
                    &path_config.header_set,
                    &path_config.header_setifempty,
                    &path_config.header_merge,
                    &path_config.header_unset,
                );

                // "set" replaces what the client sent, "add" appends to it
                let proxy_headers = HeaderRules::from_config(
                    &path_config.proxy_header_set,
                    &Default::default(),
                    &path_config.proxy_header_add,
                    &Default::default(),
                );
                let route_basic_auth = match &path_config.basic_auth {
                    Some(auth) => auth.resolve(&format!("path {host_name}{path}"))?,
                    None => host_basic_auth.clone(),
                };
                routes.push(ResolvedRoute {
                    path: path.clone(),
                    action,
                    headers: path_headers,
                    proxy_headers,
                    auth: route_basic_auth,
                    expires,
                    minify: path_config.minify.clone().or_else(|| self.minify.clone()),
                });
            }

            let resolved_host = Arc::new(ResolvedHost {
                listen,
                routes,
                headers: host_headers,
            });

            hosts.insert(host_name.clone(), resolved_host);
        }

        if let Some(both) = listeners.iter().find(|l| seen_tcp_addrs.contains(&l.addr)) {
            anyhow::bail!("{} is used by both an HTTP and a TCP listener", both.addr);
        }

        // Ensure we have at least the default HTTP listener if no listeners defined
        // (but only if there are HTTP hosts or no TCP listeners)
        if listeners.is_empty() && !hosts.is_empty() {
            listeners.push(ResolvedListener {
                addr: SocketAddr::from(([0, 0, 0, 0], 80)),
                tls_config: None,
            });
        }

        Ok(ResolvedConfig {
            num_threads: match self.num_threads {
                0 => default_num_threads(),
                n => n,
            },
            pid_file: self.pid_file.clone(),
            limit_request_body: self.limit_request_body,
            max_connections: self.max_connections,
            max_connections_per_ip: self.max_connections_per_ip,
            proxy_timeout_io: Duration::from_millis(self.proxy_timeout_io),
            global_headers,
            listeners,
            hosts,
            tcp_listeners,
            http2: Http2Config {
                enabled: self.http2_enabled.is_on(),
                max_concurrent_streams: self.http2_max_concurrent_streams,
                initial_stream_window: self.http2_initial_stream_window,
                initial_connection_window: self.http2_initial_connection_window,
                max_frame_size: self.http2_max_frame_size,
                idle_timeout: self.http2_idle_timeout,
            },
            http3: Http3Config {
                enabled: self.http3_enabled.is_on(),
                max_concurrent_streams: self.http3_max_concurrent_streams,
                idle_timeout: self.http3_idle_timeout,
                stream_receive_window: self.http3_stream_receive_window,
                connection_receive_window: self.http3_connection_receive_window,
                congestion_control: self.http3_congestion_control,
            },
        })
    }

    fn resolve_tls(&self, host_name: &str, ssl: &SslConfig) -> anyhow::Result<TlsListenerConfig> {
        let letsencrypt = ssl.letsencrypt.is_on();
        if letsencrypt && !self.letsencrypt.enabled.is_on() {
            anyhow::bail!(
                "TLS listener for {} has ssl.letsencrypt ON but global letsencrypt.enabled is not ON",
                host_name
            );
        }
        if !letsencrypt && (ssl.certificate_file.is_none() || ssl.key_file.is_none()) {
            anyhow::bail!(
                "TLS listener for {} requires certificate-file and key-file unless ssl.letsencrypt is ON",
                host_name
            );
        }

        let (host, _) = crate::routing::split_host(host_name);
        if letsencrypt && host.contains('*') {
            anyhow::bail!("{host_name}: Let's Encrypt cannot issue wildcard certificates this way");
        }
        let minimum = parse_tls_version(&ssl.minimum_version)
            .map_err(|e| anyhow::anyhow!("{host_name}: {e}"))?;

        Ok(TlsListenerConfig {
            cert_path: ssl.certificate_file.clone(),
            key_path: ssl.key_file.clone(),
            letsencrypt,
            tls13_only: minimum == rustls::ProtocolVersion::TLSv1_3,
            fallback_host: ssl.sni_fallback.is_on().then_some(host),
        })
    }
}

fn resolve_tcp_listener(
    addr: SocketAddr,
    host: &HostConfig,
) -> anyhow::Result<ResolvedTcpListener> {
    for backend in &host.backends {
        let name = backend.host.trim();
        if name.is_empty() || name.contains(['/', ' ']) || backend.port == 0 {
            anyhow::bail!("invalid backend {:?} port {}", backend.host, backend.port);
        }
    }
    let total: u64 = host.backends.iter().map(|b| u64::from(b.weight)).sum();
    // Leaves room for the boost given to fast backends
    if total > u64::from(u32::MAX / 2) {
        anyhow::bail!("backend weights add up to more than {}", u32::MAX / 2);
    }

    let health = host
        .health
        .as_ref()
        .map(ResolvedHealthConfig::from)
        .unwrap_or_default();
    if health.interval.is_zero() {
        anyhow::bail!("health interval must be at least 1");
    }

    Ok(ResolvedTcpListener {
        addr,
        backends: host
            .backends
            .iter()
            .map(|b| ResolvedBackend {
                addr: b.address(),
                weight: b.weight,
            })
            .collect(),
        health,
        tls: host.tls.as_ref().map(|tls| ResolvedTcpTlsConfig {
            cert_path: tls.certificate_file.clone(),
            key_path: tls.key_file.clone(),
            transparent_upgrade: tls.transparent_upgrade.is_on(),
            handshake_timeout: Duration::from_millis(tls.handshake_timeout),
        }),
    })
}

fn check_upstream(upstream: &str) -> anyhow::Result<()> {
    let uri: http::Uri = upstream
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid upstream {upstream:?}: {e}"))?;
    if !matches!(uri.scheme_str(), None | Some("http") | Some("https")) {
        anyhow::bail!("invalid upstream {upstream:?}: only http and https are supported");
    }
    if uri.host().is_none_or(str::is_empty) {
        anyhow::bail!("invalid upstream {upstream:?}: no host");
    }
    Ok(())
}

fn parse_host_port(s: &str) -> anyhow::Result<(String, u16)> {
    if let Some(idx) = s.rfind(':') {
        let host = &s[..idx];
        let port = s[idx + 1..].parse::<u16>()?;
        Ok((host.to_string(), port))
    } else {
        Ok((s.to_string(), 80))
    }
}

fn parse_tls_version(s: &str) -> anyhow::Result<rustls::ProtocolVersion> {
    match s.to_uppercase().as_str() {
        "SSLV2" | "SSLV3" | "TLSV1" | "TLSV1.0" | "TLSV1.1" => {
            warn!("{} is insecure and not supported, using TLS 1.2 as the minimum", s);
            Ok(rustls::ProtocolVersion::TLSv1_2)
        }
        "TLSV1.2" => Ok(rustls::ProtocolVersion::TLSv1_2),
        "TLSV1.3" => Ok(rustls::ProtocolVersion::TLSv1_3),
        _ => anyhow::bail!("unknown minimum-version {:?}", s),
    }
}

// Add num_cpus helper
mod num_cpus {
    pub fn get() -> usize {
        std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =====================================================================
    // OnOff parsing tests
    // =====================================================================

    #[test]
    fn test_on_off_parsing_on_variants() {
        let test_cases = [
            "ON", "on", "On", "TRUE", "true", "True", "YES", "yes", "Yes", "1",
        ];
        for case in test_cases {
            let yaml = format!("\"{}\"", case);
            let result: OnOff = serde_yaml::from_str(&yaml).unwrap();
            assert!(result.is_on(), "Expected '{}' to parse as ON", case);
        }
    }

    #[test]
    fn test_on_off_parsing_off_variants() {
        let test_cases = [
            "OFF", "off", "Off", "FALSE", "false", "False", "NO", "no", "No", "0",
        ];
        for case in test_cases {
            let yaml = format!("\"{}\"", case);
            let result: OnOff = serde_yaml::from_str(&yaml).unwrap();
            assert!(!result.is_on(), "Expected '{}' to parse as OFF", case);
        }
    }

    #[test]
    fn test_on_off_parsing_invalid() {
        let invalid_cases = ["maybe", "enabled", "disabled", "2", "-1", ""];
        for case in invalid_cases {
            let yaml = format!("\"{}\"", case);
            let result: Result<OnOff, _> = serde_yaml::from_str(&yaml);
            assert!(result.is_err(), "Expected '{}' to fail parsing", case);
        }
    }

    #[test]
    fn test_on_off_default() {
        let default = OnOff::default();
        assert!(!default.is_on());
        assert_eq!(default, OnOff::Off);
    }

    #[test]
    fn test_on_off_serialize() {
        let on_yaml = serde_yaml::to_string(&OnOff::On).unwrap();
        assert!(on_yaml.contains("ON"));

        let off_yaml = serde_yaml::to_string(&OnOff::Off).unwrap();
        assert!(off_yaml.contains("OFF"));
    }

    // =====================================================================
    // HeaderValue parsing tests
    // =====================================================================

    #[test]
    fn test_header_value_parsing_single() {
        let single: HeaderValue = serde_yaml::from_str("\"X-Test: value\"").unwrap();
        assert_eq!(single.0.len(), 1);
        assert_eq!(single.0[0], "X-Test: value");
    }

    #[test]
    fn test_header_value_parsing_multiple() {
        let multi: HeaderValue =
            serde_yaml::from_str("[\"X-Test: value1\", \"X-Test2: value2\"]").unwrap();
        assert_eq!(multi.0.len(), 2);
        assert_eq!(multi.0[0], "X-Test: value1");
        assert_eq!(multi.0[1], "X-Test2: value2");
    }

    #[test]
    fn test_header_value_parsing_empty_list() {
        let empty: HeaderValue = serde_yaml::from_str("[]").unwrap();
        assert!(empty.0.is_empty());
    }

    #[test]
    fn test_header_value_parsing_null() {
        let null: HeaderValue = serde_yaml::from_str("~").unwrap();
        assert!(null.0.is_empty());
    }

    #[test]
    fn test_header_value_default() {
        let default = HeaderValue::default();
        assert!(default.0.is_empty());
    }

    #[test]
    fn test_header_value_serialize_single() {
        let single = HeaderValue(vec!["X-Test: value".to_string()]);
        let yaml = serde_yaml::to_string(&single).unwrap();
        // Should contain the header value
        assert!(yaml.contains("X-Test"));
        assert!(yaml.contains("value"));
    }

    #[test]
    fn test_header_value_serialize_multiple() {
        let multi = HeaderValue(vec!["X-Test: a".to_string(), "X-Other: b".to_string()]);
        let yaml = serde_yaml::to_string(&multi).unwrap();
        assert!(yaml.contains("X-Test: a"));
        assert!(yaml.contains("X-Other: b"));
    }

    // =====================================================================
    // parse_host_port tests
    // =====================================================================

    #[test]
    fn test_parse_host_port_standard() {
        let (host, port) = parse_host_port("example.com:443").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn test_parse_host_port_http() {
        let (host, port) = parse_host_port("example.com:80").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 80);
    }

    #[test]
    fn test_parse_host_port_no_port_defaults_to_80() {
        let (host, port) = parse_host_port("example.com").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 80);
    }

    #[test]
    fn test_parse_host_port_ip_address() {
        let (host, port) = parse_host_port("192.168.1.1:8080").unwrap();
        assert_eq!(host, "192.168.1.1");
        assert_eq!(port, 8080);
    }

    #[test]
    fn test_parse_host_port_ipv6() {
        // IPv6 addresses can have colons, so rfind is important
        let (host, port) = parse_host_port("[::1]:443").unwrap();
        assert_eq!(host, "[::1]");
        assert_eq!(port, 443);
    }

    #[test]
    fn test_parse_host_port_subdomain() {
        let (host, port) = parse_host_port("api.sub.example.com:3000").unwrap();
        assert_eq!(host, "api.sub.example.com");
        assert_eq!(port, 3000);
    }

    #[test]
    fn test_parse_host_port_onion() {
        let (host, port) = parse_host_port("abc123xyz.onion:80").unwrap();
        assert_eq!(host, "abc123xyz.onion");
        assert_eq!(port, 80);
    }

    #[test]
    fn test_parse_host_port_invalid_port() {
        let result = parse_host_port("example.com:notaport");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_host_port_port_too_large() {
        let result = parse_host_port("example.com:99999");
        assert!(result.is_err());
    }

    // =====================================================================
    // parse_tls_version tests
    // =====================================================================

    #[test]
    fn test_parse_tls_version_v1() {
        // TLS 1.0 is deprecated, forced upgrade to 1.2
        let version = parse_tls_version("TLSv1").unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
    }

    #[test]
    fn test_parse_tls_version_v10() {
        // TLS 1.0 is deprecated, forced upgrade to 1.2
        let version = parse_tls_version("TLSv1.0").unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
    }

    #[test]
    fn test_parse_tls_version_v11() {
        // TLS 1.1 is deprecated, forced upgrade to 1.2
        let version = parse_tls_version("TLSv1.1").unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
    }

    #[test]
    fn test_parse_tls_version_v12() {
        let version = parse_tls_version("TLSv1.2").unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
    }

    #[test]
    fn test_parse_tls_version_v13() {
        let version = parse_tls_version("TLSv1.3").unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);
    }

    #[test]
    fn test_parse_tls_version_lowercase() {
        let version = parse_tls_version("tlsv1.2").unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
    }

    #[test]
    fn test_parse_tls_version_old_and_unknown() {
        let version = parse_tls_version("SSLv3").unwrap();
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);

        assert!(parse_tls_version("invalid").is_err());
    }

    // =====================================================================
    // HeaderRules tests
    // =====================================================================

    #[test]
    fn test_header_rules_from_config() {
        let set = HeaderValue(vec!["X-Set: setval".to_string()]);
        let set_if_empty = HeaderValue(vec!["X-IfEmpty: ifemptyval".to_string()]);
        let merge = HeaderValue(vec!["Cache-Control: max-age=3600".to_string()]);
        let unset = HeaderValue(vec!["X-Powered-By".to_string()]);

        let rules = HeaderRules::from_config(&set, &set_if_empty, &merge, &unset);

        assert_eq!(rules.set.len(), 1);
        assert_eq!(rules.set[0], ("X-Set".to_string(), "setval".to_string()));

        assert_eq!(rules.set_if_empty.len(), 1);
        assert_eq!(
            rules.set_if_empty[0],
            ("X-IfEmpty".to_string(), "ifemptyval".to_string())
        );

        assert_eq!(rules.merge.len(), 1);
        assert_eq!(
            rules.merge[0],
            ("Cache-Control".to_string(), "max-age=3600".to_string())
        );

        assert_eq!(rules.unset.len(), 1);
        assert_eq!(rules.unset[0], "X-Powered-By");
    }

    #[test]
    fn test_header_rules_merge_with() {
        let rules1 = HeaderRules {
            set: vec![("X-A".to_string(), "a".to_string())],
            set_if_empty: vec![("X-B".to_string(), "b".to_string())],
            merge: vec![],
            unset: vec!["X-Remove".to_string()],
        };

        let rules2 = HeaderRules {
            set: vec![("X-C".to_string(), "c".to_string())],
            set_if_empty: vec![],
            merge: vec![("Cache-Control".to_string(), "public".to_string())],
            unset: vec!["X-Other".to_string()],
        };

        let merged = rules1.merge_with(&rules2);

        assert_eq!(merged.set.len(), 2);
        assert_eq!(merged.set_if_empty.len(), 1);
        assert_eq!(merged.merge.len(), 1);
        assert_eq!(merged.unset.len(), 2);
    }

    #[test]
    fn test_header_rules_default() {
        let rules = HeaderRules::default();
        assert!(rules.set.is_empty());
        assert!(rules.set_if_empty.is_empty());
        assert!(rules.merge.is_empty());
        assert!(rules.unset.is_empty());
    }

    // =====================================================================
    // parse_headers tests
    // =====================================================================

    #[test]
    fn test_parse_headers_basic() {
        let headers = vec!["X-Test: value".to_string()];
        let parsed = parse_headers(&headers);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0], ("X-Test".to_string(), "value".to_string()));
    }

    #[test]
    fn test_parse_headers_with_whitespace() {
        let headers = vec!["  X-Test  :   value with spaces  ".to_string()];
        let parsed = parse_headers(&headers);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0],
            ("X-Test".to_string(), "value with spaces".to_string())
        );
    }

    #[test]
    fn test_parse_headers_value_with_colons() {
        // Value can contain colons (like in URLs)
        let headers = vec!["X-URL: http://example.com:8080/path".to_string()];
        let parsed = parse_headers(&headers);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0],
            (
                "X-URL".to_string(),
                "http://example.com:8080/path".to_string()
            )
        );
    }

    #[test]
    fn test_parse_headers_invalid_format_skipped() {
        let headers = vec![
            "X-Valid: value".to_string(),
            "InvalidNoColon".to_string(),
            "X-Also-Valid: another".to_string(),
        ];
        let parsed = parse_headers(&headers);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "X-Valid");
        assert_eq!(parsed[1].0, "X-Also-Valid");
    }

    #[test]
    fn test_parse_headers_empty() {
        let headers: Vec<String> = vec![];
        let parsed = parse_headers(&headers);
        assert!(parsed.is_empty());
    }

    // =====================================================================
    // ListenConfig tests
    // =====================================================================

    #[test]
    fn test_listen_config_socket_addr() {
        let config = ListenConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            listener_type: ListenerType::Http,
            ssl: None,
        };
        let addr = config.socket_addr().unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:8080");
    }

    #[test]
    fn test_listen_config_socket_addr_all_interfaces() {
        let config = ListenConfig {
            host: "0.0.0.0".to_string(),
            port: 443,
            listener_type: ListenerType::Http,
            ssl: None,
        };
        let addr = config.socket_addr().unwrap();
        assert_eq!(addr.to_string(), "0.0.0.0:443");
    }

    #[test]
    fn test_listen_config_default_host() {
        assert_eq!(default_host(), "0.0.0.0");
    }

    // =====================================================================
    // Config loading and parsing tests
    // =====================================================================

    #[test]
    fn test_minimal_config_parse() {
        let yaml = r#"
hosts:
  "example.com:80":
    paths:
      "/":
        redirect: "https://example.com/"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.hosts.len(), 1);
        assert!(config.hosts.contains_key("example.com:80"));
    }

    #[test]
    fn test_config_defaults() {
        let yaml = r#"
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        assert_eq!(config.access_log, PathBuf::from("/dev/null"));
        assert_eq!(config.error_log, PathBuf::from("/dev/stderr"));
        // Reduced default from 20GB to 10MB for security
        assert_eq!(config.limit_request_body, 10 * 1024 * 1024);
        assert_eq!(config.http2_idle_timeout, 180);
        // Reduced proxy timeouts for security
        assert_eq!(config.proxy_timeout_io, 30000);
        assert_eq!(config.proxy_timeout_keepalive, 30000);
        assert!(!config.file_send_gzip.is_on());
        assert!(!config.compress.is_on());
    }

    #[test]
    fn test_config_with_global_headers() {
        let yaml = r#"
header.set: "X-Custom: value"
header.setifempty:
  - "X-XSS-Protection: 1"
  - "X-Frame-Options: DENY"
header.unset: "X-Powered-By"
header.merge: "Cache-Control: public"
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        assert_eq!(config.header_set.0.len(), 1);
        assert_eq!(config.header_setifempty.0.len(), 2);
        assert_eq!(config.header_unset.0.len(), 1);
        assert_eq!(config.header_merge.0.len(), 1);
    }

    #[test]
    fn test_config_with_proxy_settings() {
        let yaml = r#"
proxy.preserve-host: ON
proxy.timeout.io: 30000
proxy.timeout.keepalive: 60000
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        assert!(config.proxy_preserve_host.is_on());
        assert_eq!(config.proxy_timeout_io, 30000);
        assert_eq!(config.proxy_timeout_keepalive, 60000);
    }

    #[test]
    fn test_host_config_with_paths() {
        let yaml = r#"
hosts:
  "example.com:443":
    listen:
      host: 0.0.0.0
      port: 443
      ssl:
        certificate-file: /tls/cert.pem
        key-file: /tls/key.pem
    paths:
      "/api":
        proxy.reverse.url: "http://api:3000"
        proxy.preserve-host: ON
      "/static":
        file.dir: /var/www/static
        file.index:
          - index.html
          - index.htm
      "/health":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        let host = config.hosts.get("example.com:443").unwrap();
        assert_eq!(host.paths.len(), 3);

        let api_path = host.paths.get("/api").unwrap();
        assert_eq!(
            api_path.proxy_reverse_url,
            Some("http://api:3000".to_string())
        );
        assert!(api_path.proxy_preserve_host.unwrap().is_on());

        let static_path = host.paths.get("/static").unwrap();
        assert_eq!(static_path.file_dir, Some(PathBuf::from("/var/www/static")));
        assert_eq!(static_path.file_index.as_ref().unwrap().len(), 2);

        let health_path = host.paths.get("/health").unwrap();
        assert!(health_path.status.is_on());
    }

    #[test]
    fn test_path_config_redirect() {
        let yaml = r#"
hosts:
  "example.com:80":
    paths:
      "/":
        redirect: "https://example.com/"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let host = config.hosts.get("example.com:80").unwrap();
        let path = host.paths.get("/").unwrap();

        assert_eq!(path.redirect, Some("https://example.com/".to_string()));
    }

    #[test]
    fn test_path_config_headers() {
        let yaml = r#"
hosts:
  "example.com:443":
    paths:
      "/api":
        proxy.reverse.url: "http://api:3000"
        header.set: "X-API: true"
        header.merge: "Cache-Control: no-cache"
        proxy.header.set: "X-Forwarded-Proto: https"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let host = config.hosts.get("example.com:443").unwrap();
        let path = host.paths.get("/api").unwrap();

        assert_eq!(path.header_set.0.len(), 1);
        assert_eq!(path.header_merge.0.len(), 1);
        assert_eq!(path.proxy_header_set.0.len(), 1);
    }

    // =====================================================================
    // Config resolve tests
    // =====================================================================

    #[test]
    fn test_resolve_minimal_config() {
        let yaml = r#"
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/":
        redirect: "https://example.com/"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        assert_eq!(resolved.hosts.len(), 1);
        assert!(resolved.hosts.contains_key("example.com:80"));

        let host = resolved.hosts.get("example.com:80").unwrap();
        assert_eq!(host.routes.len(), 1);

        match &host.routes[0].action {
            RouteAction::Redirect { url, status } => {
                assert_eq!(url, "https://example.com/");
                assert_eq!(*status, 301);
            }
            _ => panic!("Expected redirect action"),
        }
    }

    #[test]
    fn test_resolve_creates_default_listener() {
        let yaml = r#"
hosts:
  "example.com:80":
    paths:
      "/":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        // Should create default listener on 0.0.0.0:80
        assert!(!resolved.listeners.is_empty());
    }

    #[test]
    fn test_resolve_proxy_route() {
        let yaml = r#"
proxy.preserve-host: ON
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/api":
        proxy.reverse.url: "http://backend:3000"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let host = resolved.hosts.get("example.com:80").unwrap();
        match &host.routes[0].action {
            RouteAction::Proxy {
                upstream,
                preserve_host,
            } => {
                assert_eq!(upstream, "http://backend:3000");
                assert!(*preserve_host);
            }
            _ => panic!("Expected proxy action"),
        }
    }

    #[test]
    fn test_resolve_static_files_route() {
        let yaml = r#"
file.send-gzip: ON
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/static":
        file.dir: /var/www
        file.index:
          - index.html
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let host = resolved.hosts.get("example.com:80").unwrap();
        match &host.routes[0].action {
            RouteAction::StaticFiles {
                dir,
                index,
                send_gzip,
                ..
            } => {
                assert_eq!(dir, &PathBuf::from("/var/www"));
                assert_eq!(index, &vec!["index.html".to_string()]);
                assert!(*send_gzip);
            }
            _ => panic!("Expected static files action"),
        }
    }

    #[test]
    fn test_resolve_status_route() {
        let yaml = r#"
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/health":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let host = resolved.hosts.get("example.com:80").unwrap();
        match &host.routes[0].action {
            RouteAction::Status => {}
            _ => panic!("Expected status action"),
        }
    }

    #[test]
    fn test_resolve_basic_auth_inheritance_and_disable() {
        let yaml = r#"
basic-auth:
  realm: global-area
  users:
    alice: secret
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    basic-auth:
      realm: host-area
      users:
        bob: hunter2
    paths:
      "/private":
        status: ON
      "/public":
        status: ON
        basic-auth:
          enabled: OFF
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();
        let host = resolved.hosts.get("example.com:80").unwrap();

        let private = host
            .routes
            .iter()
            .find(|route| route.path == "/private")
            .unwrap();
        let private_auth = private.auth.as_ref().unwrap();
        assert_eq!(private_auth.realm, "host-area");
        assert_eq!(
            private_auth.users.get("bob").map(String::as_str),
            Some("hunter2")
        );

        let public = host
            .routes
            .iter()
            .find(|route| route.path == "/public")
            .unwrap();
        assert!(public.auth.is_none());
    }

    #[test]
    fn test_resolve_basic_auth_requires_users_when_enabled() {
        let yaml = r#"
basic-auth:
  realm: empty
hosts:
  "example.com:80":
    paths:
      "/":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.resolve().is_err());
    }

    #[test]
    fn test_resolve_header_rules_inheritance() {
        let yaml = r#"
header.set: "X-Global: global"
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    header.set: "X-Host: host"
    paths:
      "/":
        status: ON
        header.set: "X-Path: path"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        // Global headers should be in global_headers
        assert_eq!(resolved.global_headers.set.len(), 1);
        assert_eq!(resolved.global_headers.set[0].0, "X-Global");

        let host = resolved.hosts.get("example.com:80").unwrap();
        // Host headers
        assert_eq!(host.headers.set.len(), 1);
        assert_eq!(host.headers.set[0].0, "X-Host");

        // Path headers
        assert_eq!(host.routes[0].headers.set.len(), 1);
        assert_eq!(host.routes[0].headers.set[0].0, "X-Path");
    }

    #[test]
    fn test_resolve_proxy_headers() {
        let yaml = r#"
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/api":
        proxy.reverse.url: "http://backend:3000"
        proxy.header.set: "X-Backend: true"
        proxy.header.add: "X-Added: value"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let host = resolved.hosts.get("example.com:80").unwrap();
        let proxy_headers = &host.routes[0].proxy_headers;

        assert_eq!(proxy_headers.set.len(), 1);
        // Appended to what the client sent
        assert_eq!(proxy_headers.merge, [("X-Added".to_string(), "value".to_string())]);
    }

    #[test]
    fn test_resolve_multiple_hosts_same_port() {
        let yaml = r#"
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/":
        redirect: "https://example.com/"
  "other.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/":
        redirect: "https://other.com/"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        assert_eq!(resolved.hosts.len(), 2);
        // Should only have one listener for port 80 (deduped)
        assert_eq!(resolved.listeners.len(), 1);
    }

    #[test]
    fn test_resolve_tls_listener() {
        let yaml = r#"
hosts:
  "example.com:443":
    listen:
      host: 0.0.0.0
      port: 443
      ssl:
        minimum-version: TLSv1.2
        certificate-file: /tls/cert.pem
        key-file: /tls/key.pem
    paths:
      "/":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let listener = &resolved.listeners[0];
        assert!(listener.tls_config.is_some());

        let tls = listener.tls_config.as_ref().unwrap();
        assert_eq!(
            tls.cert_path.as_ref().unwrap(),
            &PathBuf::from("/tls/cert.pem")
        );
        assert_eq!(
            tls.key_path.as_ref().unwrap(),
            &PathBuf::from("/tls/key.pem")
        );
        assert!(!tls.letsencrypt);
    }

    #[test]
    fn test_resolve_preserve_host_override() {
        let yaml = r#"
proxy.preserve-host: ON
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/api":
        proxy.reverse.url: "http://api:3000"
      "/external":
        proxy.reverse.url: "http://external.com:80"
        proxy.preserve-host: OFF
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let host = resolved.hosts.get("example.com:80").unwrap();

        // /api should inherit global preserve-host: ON
        // /external should override to OFF
        for route in &host.routes {
            if let RouteAction::Proxy {
                    preserve_host,
                    upstream,
                } = &route.action {
                if upstream.contains("api") {
                    assert!(*preserve_host, "api should preserve host");
                } else {
                    assert!(!*preserve_host, "external should not preserve host");
                }
            }
        }
    }

    #[test]
    fn test_resolve_durations() {
        let yaml = r#"
proxy.timeout.io: 30000
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        assert_eq!(resolved.proxy_timeout_io, Duration::from_millis(30000));
    }

    // =====================================================================
    // SslConfig tests
    // =====================================================================

    #[test]
    fn test_ssl_config_defaults() {
        let yaml = r#"
certificate-file: /tls/cert.pem
key-file: /tls/key.pem
"#;
        let ssl: SslConfig = serde_yaml::from_str(yaml).unwrap();

        assert_eq!(ssl.minimum_version, "TLSv1.2");
        assert_eq!(ssl.cipher_preference, "server");
        assert!(ssl.cipher_suite.is_none());
        assert!(ssl.dh_file.is_none());
        assert_eq!(ssl.ocsp_update_interval, 0);
        assert_eq!(
            ssl.certificate_file.as_ref().unwrap(),
            &PathBuf::from("/tls/cert.pem")
        );
        assert_eq!(
            ssl.key_file.as_ref().unwrap(),
            &PathBuf::from("/tls/key.pem")
        );
        assert!(!ssl.sni_fallback.is_on()); // Secure by default
        assert!(!ssl.letsencrypt.is_on());
    }

    #[test]
    fn test_ssl_config_full() {
        let yaml = r#"
minimum-version: TLSv1.3
cipher-preference: client
cipher-suite: "TLS_AES_256_GCM_SHA384"
dh-file: /tls/dhparams.pem
certificate-file: /tls/cert.pem
key-file: /tls/key.pem
ocsp-update-interval: 3600
"#;
        let ssl: SslConfig = serde_yaml::from_str(yaml).unwrap();

        assert_eq!(ssl.minimum_version, "TLSv1.3");
        assert_eq!(ssl.cipher_preference, "client");
        assert_eq!(ssl.cipher_suite, Some("TLS_AES_256_GCM_SHA384".to_string()));
        assert_eq!(ssl.dh_file, Some(PathBuf::from("/tls/dhparams.pem")));
        assert_eq!(ssl.ocsp_update_interval, 3600);
        assert_eq!(
            ssl.certificate_file.as_ref().unwrap(),
            &PathBuf::from("/tls/cert.pem")
        );
        assert_eq!(
            ssl.key_file.as_ref().unwrap(),
            &PathBuf::from("/tls/key.pem")
        );
    }

    #[test]
    fn test_ssl_sni_fallback_enabled() {
        let yaml = r#"
certificate-file: /tls/cert.pem
key-file: /tls/key.pem
sni-fallback: ON
"#;
        let ssl: SslConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(ssl.sni_fallback.is_on());
    }

    #[test]
    fn test_ssl_sni_fallback_disabled() {
        let yaml = r#"
certificate-file: /tls/cert.pem
key-file: /tls/key.pem
sni-fallback: OFF
"#;
        let ssl: SslConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(!ssl.sni_fallback.is_on());
    }

    #[test]
    fn test_letsencrypt_config_defaults() {
        let yaml = r#"
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        assert!(!config.letsencrypt.enabled.is_on());
        assert_eq!(
            config.letsencrypt.cache_dir,
            default_letsencrypt_cache_dir()
        );
        assert_eq!(config.letsencrypt.renew_before_days, 30);
        assert_eq!(config.letsencrypt.check_interval_seconds, 43200);
    }

    #[test]
    fn test_letsencrypt_config_parse() {
        let yaml = r#"
letsencrypt:
  enabled: ON
  contact:
    - mailto:admin@example.com
  cache-dir: /tmp/pyx-acme
  staging: ON
  terms-of-service-agreed: ON
  renew-before-days: 14
  check-interval-seconds: 3600
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        assert!(config.letsencrypt.enabled.is_on());
        assert_eq!(config.letsencrypt.contact, vec!["mailto:admin@example.com"]);
        assert_eq!(
            config.letsencrypt.cache_dir,
            PathBuf::from("/tmp/pyx-acme")
        );
        assert!(config.letsencrypt.staging.is_on());
        assert!(config.letsencrypt.terms_of_service_agreed.is_on());
        assert_eq!(config.letsencrypt.renew_before_days, 14);
        assert_eq!(config.letsencrypt.check_interval_seconds, 3600);
    }

    #[test]
    fn test_ssl_letsencrypt_without_manual_paths() {
        let yaml = r#"
letsencrypt: ON
"#;
        let ssl: SslConfig = serde_yaml::from_str(yaml).unwrap();

        assert!(ssl.letsencrypt.is_on());
        assert!(ssl.certificate_file.is_none());
        assert!(ssl.key_file.is_none());
    }

    #[test]
    fn test_resolve_letsencrypt_tls_listener_without_manual_paths() {
        let yaml = r#"
letsencrypt:
  enabled: ON
  terms-of-service-agreed: ON
hosts:
  "example.com:443":
    listen:
      host: 0.0.0.0
      port: 443
      ssl:
        letsencrypt: ON
    paths:
      "/":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let tls = resolved.listeners[0].tls_config.as_ref().unwrap();
        assert!(tls.letsencrypt);
        assert!(tls.cert_path.is_none());
        assert!(tls.key_path.is_none());
    }

    #[test]
    fn test_resolve_tls_listener_requires_paths_without_letsencrypt() {
        let yaml = r#"
hosts:
  "example.com:443":
    listen:
      host: 0.0.0.0
      port: 443
      ssl: {}
    paths:
      "/":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.resolve().is_err());
    }

    #[test]
    fn test_resolve_letsencrypt_host_requires_global_enablement() {
        let yaml = r#"
hosts:
  "example.com:443":
    listen:
      host: 0.0.0.0
      port: 443
      ssl:
        letsencrypt: ON
    paths:
      "/":
        status: ON
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.resolve().is_err());
    }

    // =====================================================================
    // SslSessionResumption tests
    // =====================================================================

    #[test]
    fn test_ssl_session_resumption_default() {
        let yaml = r#"
mode: ticket
"#;
        let resumption: SslSessionResumption = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(resumption.mode, "ticket");
    }

    #[test]
    fn test_ssl_session_resumption_all() {
        let yaml = r#"
mode: all
"#;
        let resumption: SslSessionResumption = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(resumption.mode, "all");
    }

    // =====================================================================
    // Edge cases and error handling
    // =====================================================================

    #[test]
    fn test_empty_paths_host() {
        let yaml = r#"
hosts:
  "example.com:80":
    paths: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let host = resolved.hosts.get("example.com:80").unwrap();
        assert!(host.routes.is_empty());
    }

    #[test]
    fn test_path_with_no_action_skipped() {
        let yaml = r#"
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/valid":
        status: ON
      "/invalid":
        expires: "1 day"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let host = resolved.hosts.get("example.com:80").unwrap();
        // Only /valid should be included (has status: ON)
        // /invalid has no action (just expires, which is not an action by itself)
        assert_eq!(host.routes.len(), 1);
        assert_eq!(host.routes[0].path, "/valid");
    }

    #[test]
    fn test_unicode_in_headers() {
        let yaml = r#"
header.set: "X-Custom: héllo wörld"
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.header_set.0[0], "X-Custom: héllo wörld");
    }

    #[test]
    fn test_large_limit_request_body() {
        let yaml = r#"
limit-request-body: 107374182400
hosts: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.limit_request_body, 107374182400); // 100GB
    }

    // =====================================================================
    // TCP Proxy Configuration tests
    // =====================================================================

    #[test]
    fn test_listener_type_parsing() {
        // Test HTTP type
        let yaml = "\"http\"";
        let listener_type: ListenerType = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener_type, ListenerType::Http);

        // Test TCP type
        let yaml = "\"tcp\"";
        let listener_type: ListenerType = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener_type, ListenerType::Tcp);

        // Test case insensitivity
        let yaml = "\"TCP\"";
        let listener_type: ListenerType = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener_type, ListenerType::Tcp);
    }

    #[test]
    fn test_listener_type_default() {
        assert_eq!(ListenerType::default(), ListenerType::Http);
    }

    #[test]
    fn test_listener_type_invalid() {
        let yaml = "\"udp\"";
        let result: Result<ListenerType, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn test_backend_config_parsing() {
        let yaml = r#"
host: 127.0.0.1
port: 8080
weight: 200
"#;
        let backend: BackendConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(backend.host, "127.0.0.1");
        assert_eq!(backend.port, 8080);
        assert_eq!(backend.weight, 200);
    }

    #[test]
    fn test_backend_config_default_weight() {
        let yaml = r#"
host: 127.0.0.1
port: 8080
"#;
        let backend: BackendConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(backend.weight, 100); // Default weight
    }

    #[test]
    fn test_backend_config_socket_addr() {
        let yaml = r#"
host: 192.168.1.100
port: 3306
"#;
        let backend: BackendConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(backend.address(), "192.168.1.100:3306");
    }

    #[test]
    fn test_health_config_parsing() {
        let yaml = r#"
interval: 10000
timeout: 5000
unhealthy-threshold: 5
healthy-threshold: 2
connect-timeout: 3000
io-timeout: 60000
sigma-threshold: 3.0
latency-aware: ON
"#;
        let health: HealthConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(health.interval, 10000);
        assert_eq!(health.timeout, 5000);
        assert_eq!(health.unhealthy_threshold, 5);
        assert_eq!(health.healthy_threshold, 2);
        assert_eq!(health.connect_timeout, 3000);
        assert_eq!(health.io_timeout, 60000);
        assert_eq!(health.sigma_threshold, 3.0);
        assert!(health.latency_aware.is_on());
    }

    #[test]
    fn test_health_config_defaults() {
        let health = HealthConfig::default();
        assert_eq!(health.interval, 5000);
        assert_eq!(health.timeout, 2000);
        assert_eq!(health.unhealthy_threshold, 3);
        assert_eq!(health.healthy_threshold, 3);
        assert_eq!(health.connect_timeout, 5000);
        assert_eq!(health.io_timeout, 30000);
        assert_eq!(health.sigma_threshold, 2.0);
        assert!(!health.latency_aware.is_on());
    }

    #[test]
    fn test_resolved_health_config_from() {
        let health = HealthConfig {
            interval: 10000,
            timeout: 5000,
            unhealthy_threshold: 5,
            healthy_threshold: 2,
            connect_timeout: 3000,
            io_timeout: 60000,
            sigma_threshold: 3.0,
            latency_aware: OnOff::On,
        };
        let resolved = ResolvedHealthConfig::from(&health);
        assert_eq!(resolved.interval, Duration::from_millis(10000));
        assert_eq!(resolved.timeout, Duration::from_millis(5000));
        assert_eq!(resolved.unhealthy_threshold, 5);
        assert_eq!(resolved.healthy_threshold, 2);
        assert_eq!(resolved.connect_timeout, Duration::from_millis(3000));
        assert_eq!(resolved.io_timeout, Duration::from_millis(60000));
        assert_eq!(resolved.sigma_threshold, 3.0);
        assert!(resolved.latency_aware);
    }

    #[test]
    fn test_tcp_proxy_config_parsing() {
        let yaml = r#"
hosts:
  "127.0.0.1:4480":
    listen:
      host: 127.0.0.1
      port: 4480
      type: tcp
    health:
      interval: 10000
      timeout: 3000
      latency-aware: ON
    backends:
      - host: 127.0.0.1
        port: 1234
        weight: 200
      - host: 127.0.0.1
        port: 1235
        weight: 100
      - host: 127.0.0.1
        port: 1237
        weight: 50
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let host = config.hosts.get("127.0.0.1:4480").unwrap();

        assert_eq!(host.backends.len(), 3);
        assert_eq!(host.backends[0].port, 1234);
        assert_eq!(host.backends[0].weight, 200);
        assert_eq!(host.backends[1].port, 1235);
        assert_eq!(host.backends[1].weight, 100);
        assert_eq!(host.backends[2].port, 1237);
        assert_eq!(host.backends[2].weight, 50);

        let health = host.health.as_ref().unwrap();
        assert_eq!(health.interval, 10000);
        assert_eq!(health.timeout, 3000);
        assert!(health.latency_aware.is_on());
    }

    #[test]
    fn test_tcp_proxy_config_resolve() {
        let yaml = r#"
hosts:
  "127.0.0.1:4480":
    listen:
      host: 127.0.0.1
      port: 4480
      type: tcp
    backends:
      - host: 127.0.0.1
        port: 1234
        weight: 200
      - host: 127.0.0.1
        port: 1235
        weight: 100
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        // Should have one TCP listener
        assert_eq!(resolved.tcp_listeners.len(), 1);

        let tcp_listener = &resolved.tcp_listeners[0];
        assert_eq!(tcp_listener.addr.to_string(), "127.0.0.1:4480");
        assert_eq!(tcp_listener.backends.len(), 2);
        assert_eq!(tcp_listener.backends[0].weight, 200);
        assert_eq!(tcp_listener.backends[1].weight, 100);

        // Should not have HTTP hosts for TCP listeners
        assert!(resolved.hosts.is_empty() || !resolved.hosts.contains_key("127.0.0.1:4480"));
    }

    #[test]
    fn test_mixed_http_tcp_config() {
        let yaml = r#"
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/":
        status: ON
  "127.0.0.1:4480":
    listen:
      host: 127.0.0.1
      port: 4480
      type: tcp
    backends:
      - host: 127.0.0.1
        port: 1234
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        // Should have one HTTP listener and one TCP listener
        assert_eq!(resolved.listeners.len(), 1);
        assert_eq!(resolved.tcp_listeners.len(), 1);

        // HTTP host should be present
        assert!(resolved.hosts.contains_key("example.com:80"));

        // TCP listener should be configured
        assert_eq!(resolved.tcp_listeners[0].addr.to_string(), "127.0.0.1:4480");
    }

    #[test]
    fn test_tcp_config_no_backends_is_an_error() {
        let yaml = r#"
hosts:
  "127.0.0.1:4480":
    listen:
      host: 127.0.0.1
      port: 4480
      type: tcp
    backends: []
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let error = config.resolve().unwrap_err().to_string();
        assert!(error.contains("no backends"), "{error}");
    }

    // =====================================================================
    // TCP TLS Configuration tests
    // =====================================================================

    #[test]
    fn test_tcp_tls_config_parsing() {
        let yaml = r#"
certificate-file: /etc/ssl/certs/server.crt
key-file: /etc/ssl/private/server.key
transparent-upgrade: ON
handshake-timeout: 15000
"#;
        let tls: TcpTlsConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            tls.certificate_file.to_str().unwrap(),
            "/etc/ssl/certs/server.crt"
        );
        assert_eq!(
            tls.key_file.to_str().unwrap(),
            "/etc/ssl/private/server.key"
        );
        assert!(tls.transparent_upgrade.is_on());
        assert_eq!(tls.handshake_timeout, 15000);
    }

    #[test]
    fn test_tcp_tls_config_defaults() {
        let yaml = r#"
certificate-file: /etc/ssl/certs/server.crt
key-file: /etc/ssl/private/server.key
"#;
        let tls: TcpTlsConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(!tls.transparent_upgrade.is_on()); // Default off
        assert_eq!(tls.handshake_timeout, 10000); // Default 10 seconds
    }

    #[test]
    fn test_tcp_proxy_with_tls_config() {
        let yaml = r#"
hosts:
  "127.0.0.1:4443":
    listen:
      host: 127.0.0.1
      port: 4443
      type: tcp
    tls:
      certificate-file: /etc/ssl/certs/server.crt
      key-file: /etc/ssl/private/server.key
      transparent-upgrade: ON
      handshake-timeout: 5000
    backends:
      - host: 127.0.0.1
        port: 8080
        weight: 100
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let host = config.hosts.get("127.0.0.1:4443").unwrap();

        assert!(host.tls.is_some());
        let tls = host.tls.as_ref().unwrap();
        assert_eq!(
            tls.certificate_file.to_str().unwrap(),
            "/etc/ssl/certs/server.crt"
        );
        assert_eq!(
            tls.key_file.to_str().unwrap(),
            "/etc/ssl/private/server.key"
        );
        assert!(tls.transparent_upgrade.is_on());
        assert_eq!(tls.handshake_timeout, 5000);
    }

    #[test]
    fn test_tcp_proxy_tls_config_resolve() {
        let yaml = r#"
hosts:
  "127.0.0.1:4443":
    listen:
      host: 127.0.0.1
      port: 4443
      type: tcp
    tls:
      certificate-file: /etc/ssl/certs/server.crt
      key-file: /etc/ssl/private/server.key
      transparent-upgrade: ON
      handshake-timeout: 5000
    backends:
      - host: 127.0.0.1
        port: 8080
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        assert_eq!(resolved.tcp_listeners.len(), 1);
        let tcp_listener = &resolved.tcp_listeners[0];

        assert!(tcp_listener.tls.is_some());
        let tls = tcp_listener.tls.as_ref().unwrap();
        assert_eq!(tls.cert_path.to_str().unwrap(), "/etc/ssl/certs/server.crt");
        assert_eq!(
            tls.key_path.to_str().unwrap(),
            "/etc/ssl/private/server.key"
        );
        assert!(tls.transparent_upgrade);
        assert_eq!(tls.handshake_timeout, Duration::from_millis(5000));
    }

    #[test]
    fn test_tcp_proxy_without_tls() {
        let yaml = r#"
hosts:
  "127.0.0.1:4480":
    listen:
      host: 127.0.0.1
      port: 4480
      type: tcp
    backends:
      - host: 127.0.0.1
        port: 8080
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        assert_eq!(resolved.tcp_listeners.len(), 1);
        let tcp_listener = &resolved.tcp_listeners[0];

        // No TLS config
        assert!(tcp_listener.tls.is_none());
    }

    #[test]
    fn test_tcp_proxy_tls_only_mode() {
        let yaml = r#"
hosts:
  "127.0.0.1:4443":
    listen:
      host: 127.0.0.1
      port: 4443
      type: tcp
    tls:
      certificate-file: /etc/ssl/certs/server.crt
      key-file: /etc/ssl/private/server.key
      # transparent-upgrade not set, defaults to OFF
    backends:
      - host: 127.0.0.1
        port: 8080
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve().unwrap();

        let tls = resolved.tcp_listeners[0].tls.as_ref().unwrap();
        assert!(!tls.transparent_upgrade); // Default is OFF (TLS only mode)
    }
}
