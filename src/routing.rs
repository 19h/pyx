//! Path-based routing with longest-prefix matching
//!
//! This module provides efficient routing based on the request path,
//! supporting exact matches, prefix matches, and the h2o-style
//! longest-prefix-wins matching behavior.

use http::HeaderMap;
use crate::config::{
    HeaderRules, MinifyConfig, ResolvedBasicAuth, ResolvedHost, ResolvedRoute, RouteAction,
};
use crate::middleware::CompiledHeaders;
use crate::proxy::Upstream;
use crate::server::listing::ListingStyles;
use crate::server::static_files::StaticFileConfig;
use crate::request_path::MatchKey;
use ahash::AHashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::trace;

/// Route matcher for a single host
pub struct RouteMatcher {
    /// Routes sorted by specificity (longest first)
    routes: Vec<RouteEntry>,
}

/// A single route entry
struct RouteEntry {
    /// Decoded form of the path pattern
    key: MatchKey<'static>,
    result: Arc<MatchResult>,
}

impl RouteMatcher {
    /// Create a new route matcher from a resolved host
    pub fn new(host: &ResolvedHost) -> Self {
        Self::with_global_headers(host, &HeaderRules::default())
    }

    fn with_global_headers(host: &ResolvedHost, global: &HeaderRules) -> Self {
        let mut routes: Vec<RouteEntry> = host
            .routes
            .iter()
            .map(|r| {
                let headers = host.headers.merge_with(&r.headers);
                let key = MatchKey::new(&r.path).into_owned();
                let mut target = Target::new(r);
                if let Target::Files(config) = &mut target {
                    let others = host.routes.iter().map(|other| MatchKey::new(&other.path).into_owned());
                    config.nested = others
                        .filter(|other| key.covers(other) && other.specificity() > key.specificity())
                        .collect();
                }
                RouteEntry {
                    key,
                    result: Arc::new(MatchResult {
                        target,
                        response_headers: CompiledHeaders::from(&global.merge_with(&headers)),
                        request_headers: CompiledHeaders::from(&r.proxy_headers),
                        action: r.action.clone(),
                        headers,
                        proxy_headers: r.proxy_headers.clone(),
                        matched_path: r.path.clone(),
                        auth: r.auth.clone(),
                        expires: r.expires,
                        minify: r.minify.clone(),
                    }),
                }
            })
            .collect();

        // Most specific first, for longest-prefix matching
        routes.sort_by_key(|r| std::cmp::Reverse(r.key.specificity()));

        Self { routes }
    }

    /// Match a normalised request path to a route.
    ///
    /// SECURITY: if decoding `%2F` would select a different route, the upstream might
    /// see a path other than the one authorised here, so nothing matches.
    pub fn match_path(&self, path: &str) -> Option<Arc<MatchResult>> {
        let key = MatchKey::new(path);
        let index = self.find(&key)?;
        if key.has_encoded_slash() && self.find(&key.with_slashes_decoded()) != Some(index) {
            return None;
        }
        Some(Arc::clone(&self.routes[index].result))
    }

    fn find(&self, path: &MatchKey<'_>) -> Option<usize> {
        self.routes.iter().position(|r| r.key.covers(path))
    }
}

/// What a route does, prepared for serving requests
#[derive(Debug)]
pub enum Target {
    Redirect { url: String, status: u16 },
    Status,
    Files(StaticFileConfig),
    Proxy {
        /// None if the URL is invalid, which the configuration check rules out
        upstream: Option<Upstream>,
        preserve_host: bool,
    },
}

impl Target {
    fn new(route: &ResolvedRoute) -> Self {
        match &route.action {
            RouteAction::Redirect { url, status } => {
                Self::Redirect { url: url.clone(), status: *status }
            }
            RouteAction::Status => Self::Status,
            RouteAction::StaticFiles { dir, index, send_gzip, dirlisting, listing_styles } => {
                Self::Files(StaticFileConfig {
                    root: dir.clone(),
                    index: index.clone(),
                    send_gzip: *send_gzip,
                    dirlisting: *dirlisting,
                    styles: ListingStyles::new(listing_styles),
                    nested: Vec::new(),
                    prefix: route.path.clone(),
                })
            }
            RouteAction::Proxy { upstream, preserve_host } => Self::Proxy {
                upstream: Upstream::parse(upstream).ok(),
                preserve_host: *preserve_host,
            },
        }
    }
}

/// Result of a route match
#[derive(Debug)]
pub struct MatchResult {
    /// Action to take
    pub action: RouteAction,
    /// The same, prepared for serving
    pub target: Target,
    /// Headers to apply to response, without global rules
    pub headers: HeaderRules,
    /// All rules for the response
    pub response_headers: CompiledHeaders,
    /// Headers to apply to proxy request
    pub proxy_headers: HeaderRules,
    /// The same, prepared for use
    pub request_headers: CompiledHeaders,
    /// The path pattern that matched
    pub matched_path: String,
    /// Basic auth required by this matched route
    pub auth: Option<ResolvedBasicAuth>,
    /// Expires setting (None = not set, Some(None) = off, Some(Some(secs)) = max-age)
    pub expires: Option<Option<u64>>,
    /// Minify configuration
    pub minify: Option<MinifyConfig>,
}

/// Split an optional port off a host name. Names compare in lower case, without a final dot.
pub(crate) fn split_host(host: &str) -> (String, Option<u16>) {
    let (name, port) = match host.rsplit_once(':') {
        // A colon inside brackets belongs to an IPv6 address.
        Some((name, port)) if !port.contains(']') => (name, port.parse().ok()),
        _ => (host, None),
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    (name.to_ascii_lowercase(), port)
}

/// The request names its host in a way that pyx and an upstream could read differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Bad Request")]
pub struct InvalidHost;

/// The host a request is for: from the URI (HTTP/2 and 3, absolute targets), else from the
/// Host header. Empty if there is none.
pub fn request_host<'a>(uri: &'a http::Uri, headers: &'a HeaderMap) -> Result<&'a str, InvalidHost> {
    let mut lines = headers.get_all(http::header::HOST).iter();
    let line = lines.next();
    if lines.next().is_some() {
        return Err(InvalidHost);
    }
    let host = match (uri.authority(), line) {
        (Some(authority), _) => authority.as_str(),
        (None, Some(line)) => line.to_str().map_err(|_| InvalidHost)?,
        (None, None) => "",
    };
    let port = match host.rsplit_once(':') {
        Some((_, port)) if !port.contains(']') => port,
        _ => "",
    };
    let valid_port = port.bytes().all(|b| b.is_ascii_digit())
        && (port.is_empty() || port.parse::<u16>().is_ok());
    if host.contains('@') || !valid_port {
        return Err(InvalidHost);
    }
    Ok(host)
}

struct HostEntry {
    /// Port in the configured name
    port: Option<u16>,
    /// Address the host is bound to
    listen: Option<SocketAddr>,
    matcher: RouteMatcher,
}

impl HostEntry {
    /// Hosts without a usable `listen` are served on the port in their name,
    /// or everywhere if they have neither.
    fn is_bound_to(&self, listener: SocketAddr) -> bool {
        match (self.listen, self.port) {
            (Some(addr), _) => addr == listener,
            (None, Some(port)) => port == listener.port(),
            (None, None) => true,
        }
    }
}

/// Global router managing all hosts
pub struct Router {
    /// Hosts indexed by name without port
    hosts: AHashMap<String, Vec<HostEntry>>,
}

impl Router {
    /// Create a new router from resolved hosts
    pub fn new(hosts: &std::collections::HashMap<String, Arc<ResolvedHost>>) -> Self {
        Self::with_global_headers(hosts, &HeaderRules::default())
    }

    /// Create a router whose results include header rules that apply to all hosts
    pub fn with_global_headers(
        hosts: &std::collections::HashMap<String, Arc<ResolvedHost>>,
        global: &HeaderRules,
    ) -> Self {
        let mut by_name: AHashMap<String, Vec<HostEntry>> = AHashMap::new();

        // Sort keys for deterministic order
        let mut sorted: Vec<_> = hosts.iter().collect();
        sorted.sort_by_key(|(name, _)| name.as_str());

        for (name, host) in sorted {
            let (hostname, port) = split_host(name);
            by_name.entry(hostname).or_default().push(HostEntry {
                port,
                listen: host.listen,
                matcher: RouteMatcher::with_global_headers(host, global),
            });
        }

        Self { hosts: by_name }
    }

    fn entry(&self, listener: SocketAddr, host: &str) -> Option<&HostEntry> {
        let (hostname, port) = split_host(host);
        let bound = || {
            self.hosts
                .get(&hostname)
                .into_iter()
                .flatten()
                .filter(|h| h.is_bound_to(listener))
        };
        bound()
            .find(|h| port.is_some() && h.port == port)
            .or_else(|| bound().find(|h| h.port == Some(listener.port())))
            .or_else(|| bound().next())
    }

    /// Route a request that arrived on `listener`.
    ///
    /// SECURITY: `host` is chosen by the client, so only hosts bound to the listener that
    /// accepted the connection are considered. The port in `host` only breaks ties.
    pub fn route(&self, listener: SocketAddr, host: &str, path: &str) -> Option<Arc<MatchResult>> {
        let entry = self.entry(listener, host)?;
        let result = entry.matcher.match_path(path);
        match &result {
            Some(r) => trace!("Matched {} {} -> {:?}", host, path, r.matched_path),
            None => trace!("Host {} matched but no route for path {}", host, path),
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Route on the listener whose port is in `host` (443 if absent).
    fn route(router: &Router, host: &str, path: &str) -> Option<Arc<MatchResult>> {
        let port = split_host(host).1.unwrap_or(443);
        router.route(SocketAddr::from(([0, 0, 0, 0], port)), host, path)
    }

    #[test]
    fn port_chooses_between_entries_of_one_name() {
        let listener: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let hosts = ["a.test", "a.test:443", "a.test:8443"].map(|name| {
            let mut host = make_test_host();
            host.listen = Some(listener);
            (name.to_string(), Arc::new(host))
        });
        let router = Router::new(&hosts.into_iter().collect());
        let chosen = |host: &str| router.entry(listener, host).map(|e| e.port);
        assert_eq!(chosen("a.test:8443"), Some(Some(8443)));
        assert_eq!(chosen("a.test:443"), Some(Some(443)));
        // No port, or one that is not configured: the listener's
        assert_eq!(chosen("a.test"), Some(Some(443)));
        assert_eq!(chosen("a.test:1"), Some(Some(443)));
        assert_eq!(chosen("b.test:443"), None);
    }

    #[test]
    fn hosts_are_only_served_on_their_listener() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let host = |listen: &str| {
            let mut host = make_test_host();
            host.listen = Some(addr(listen));
            Arc::new(host)
        };
        let hosts = std::collections::HashMap::from([
            ("Site.test:80".to_string(), host("0.0.0.0:80")),
            ("admin.test".to_string(), host("127.0.0.1:9000")),
            ("[::1]:80".to_string(), host("0.0.0.0:80")),
        ]);
        let router = Router::new(&hosts);
        let ok = |l: &str, h: &str| router.route(addr(l), h, "/").is_some();
        for name in [
            "site.test",
            "SITE.test:80",
            "site.test.",
            "site.test:8080",
            "[::1]",
            "[::1]:80",
        ] {
            assert!(ok("0.0.0.0:80", name), "{name}");
            assert!(!ok("127.0.0.1:9000", name), "{name}");
        }
        for name in [
            "admin.test",
            "admin.test:9000",
            "admin.test:80",
            "ADMIN.test.",
        ] {
            assert!(ok("127.0.0.1:9000", name), "{name}");
            assert!(!ok("0.0.0.0:80", name), "{name}");
        }
        assert!(!ok("0.0.0.0:80", ""));
    }

    #[test]
    fn encoded_slash_cannot_hide_a_more_specific_route() {
        let mut host = make_test_host();
        host.routes.retain(|r| r.path == "/" || r.path == "/api");
        assert_eq!(host.routes.len(), 2);
        let matcher = RouteMatcher::new(&host);
        assert!(matcher.match_path("/api%2Fusers").is_none());
        assert_eq!(
            matcher.match_path("/group%2Fproject").unwrap().matched_path,
            "/"
        );
        assert_eq!(
            matcher.match_path("//%61pi/x").unwrap().matched_path,
            "/api"
        );
    }

    fn make_test_host() -> ResolvedHost {
        ResolvedHost {
            listen: None,
            routes: vec![
                ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Proxy {
                        upstream: "http://backend:80".to_string(),
                        preserve_host: true,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/api".to_string(),
                    action: RouteAction::Proxy {
                        upstream: "http://api:3000".to_string(),
                        preserve_host: true,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/static".to_string(),
                    action: RouteAction::StaticFiles {
                        dir: "/var/www".into(),
                        index: vec!["index.html".to_string()],
                        send_gzip: true,
                        dirlisting: false,
                        listing_styles: Vec::new(),
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
            ],
            headers: HeaderRules::default(),
        }
    }

    // =====================================================================
    // RouteMatcher basic tests
    // =====================================================================

    #[test]
    fn test_exact_match() {
        let host = make_test_host();
        let matcher = RouteMatcher::new(&host);

        let result = matcher.match_path("/api").unwrap();
        assert_eq!(result.matched_path, "/api");
    }

    #[test]
    fn test_prefix_match() {
        let host = make_test_host();
        let matcher = RouteMatcher::new(&host);

        let result = matcher.match_path("/api/v1/users").unwrap();
        assert_eq!(result.matched_path, "/api");
    }

    #[test]
    fn test_root_fallback() {
        let host = make_test_host();
        let matcher = RouteMatcher::new(&host);

        let result = matcher.match_path("/unknown/path").unwrap();
        assert_eq!(result.matched_path, "/");
    }

    #[test]
    fn test_longest_prefix_wins() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![
                ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Redirect {
                        url: "http://root".to_string(),
                        status: 301,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/w".to_string(),
                    action: RouteAction::Redirect {
                        url: "http://w".to_string(),
                        status: 301,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/w/index.php".to_string(),
                    action: RouteAction::Redirect {
                        url: "http://windex".to_string(),
                        status: 301,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
            ],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        // Should match longest prefix
        let result = matcher.match_path("/w/index.php").unwrap();
        assert_eq!(result.matched_path, "/w/index.php");

        let result = matcher.match_path("/w/other").unwrap();
        assert_eq!(result.matched_path, "/w");

        let result = matcher.match_path("/other").unwrap();
        assert_eq!(result.matched_path, "/");
    }

    // =====================================================================
    // Path matching edge cases
    // =====================================================================

    #[test]
    fn test_path_match_with_trailing_slash() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/api".to_string(),
                action: RouteAction::Status,
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        // /api should match /api/
        let result = matcher.match_path("/api/");
        assert!(result.is_some());
        assert_eq!(result.unwrap().matched_path, "/api");
    }

    #[test]
    fn test_trailing_slash_pattern_matches_subpaths() {
        // Pattern WITH trailing slash should match all subpaths
        let host = ResolvedHost {
            listen: None,
            routes: vec![
                ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Redirect {
                        url: "https://redirect.com/".to_string(),
                        status: 301,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/yolo/".to_string(),
                    action: RouteAction::StaticFiles {
                        dir: "/home/test".into(),
                        index: vec![],
                        send_gzip: false,
                        dirlisting: true,
                        listing_styles: Vec::new(),
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
            ],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        // /yolo/ pattern should match /yolo/Downloads/
        let result = matcher.match_path("/yolo/Downloads/");
        assert!(result.is_some());
        assert_eq!(result.unwrap().matched_path, "/yolo/");

        // /yolo/ pattern should match /yolo/Downloads/subdir/file.txt
        let result = matcher.match_path("/yolo/Downloads/subdir/file.txt");
        assert!(result.is_some());
        assert_eq!(result.unwrap().matched_path, "/yolo/");

        // /yolo/ pattern should match /yolo (without trailing slash)
        let result = matcher.match_path("/yolo");
        assert!(result.is_some());
        assert_eq!(result.unwrap().matched_path, "/yolo/");

        // Unmatched paths should fall back to /
        let result = matcher.match_path("/other");
        assert!(result.is_some());
        assert_eq!(result.unwrap().matched_path, "/");
    }

    #[test]
    fn test_path_no_false_prefix_match() {
        // /api should NOT match /apikey
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/api".to_string(),
                action: RouteAction::Status,
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        // /apikey should NOT match /api (prefix doesn't end at boundary)
        let result = matcher.match_path("/apikey");
        assert!(result.is_none());
    }

    #[test]
    fn test_root_path_matches_everything() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/".to_string(),
                action: RouteAction::Status,
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        assert!(matcher.match_path("/").is_some());
        assert!(matcher.match_path("/anything").is_some());
        assert!(matcher.match_path("/deep/nested/path").is_some());
    }

    #[test]
    fn test_empty_host_no_routes() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        assert!(matcher.match_path("/").is_none());
        assert!(matcher.match_path("/anything").is_none());
    }

    #[test]
    fn test_deep_nested_routes() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![
                ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/a".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/a/b".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/a/b/c".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/a/b/c/d".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
            ],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        assert_eq!(
            matcher.match_path("/a/b/c/d").unwrap().matched_path,
            "/a/b/c/d"
        );
        assert_eq!(
            matcher.match_path("/a/b/c/d/e").unwrap().matched_path,
            "/a/b/c/d"
        );
        assert_eq!(matcher.match_path("/a/b/c").unwrap().matched_path, "/a/b/c");
        assert_eq!(matcher.match_path("/a/b").unwrap().matched_path, "/a/b");
        assert_eq!(matcher.match_path("/a").unwrap().matched_path, "/a");
        assert_eq!(matcher.match_path("/").unwrap().matched_path, "/");
    }

    #[test]
    fn test_similar_prefixes() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![
                ResolvedRoute {
                    path: "/app".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/application".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/apps".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
            ],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        assert_eq!(
            matcher.match_path("/application").unwrap().matched_path,
            "/application"
        );
        assert_eq!(
            matcher
                .match_path("/application/test")
                .unwrap()
                .matched_path,
            "/application"
        );
        assert_eq!(matcher.match_path("/apps").unwrap().matched_path, "/apps");
        assert_eq!(
            matcher.match_path("/apps/list").unwrap().matched_path,
            "/apps"
        );
        assert_eq!(matcher.match_path("/app").unwrap().matched_path, "/app");
        assert_eq!(
            matcher.match_path("/app/settings").unwrap().matched_path,
            "/app"
        );

        // These should NOT match any of the above
        assert!(matcher.match_path("/apple").is_none());
        assert!(matcher.match_path("/applet").is_none());
    }

    #[test]
    fn test_query_string_not_part_of_path() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/api".to_string(),
                action: RouteAction::Status,
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        // Note: In actual use, query strings are stripped before matching
        // This tests that the path without query matches correctly
        assert_eq!(matcher.match_path("/api").unwrap().matched_path, "/api");
    }

    #[test]
    fn test_special_characters_in_path() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/wiki".to_string(),
                action: RouteAction::Status,
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        // Should match paths with URL-encoded characters
        assert_eq!(
            matcher
                .match_path("/wiki/Special:Search")
                .unwrap()
                .matched_path,
            "/wiki"
        );
        assert_eq!(
            matcher
                .match_path("/wiki/Test%20Page")
                .unwrap()
                .matched_path,
            "/wiki"
        );
    }

    // =====================================================================
    // Header merging tests
    // =====================================================================

    #[test]
    fn test_header_rules_merged_in_match_result() {
        let host_headers = HeaderRules {
            set: vec![("X-Host".to_string(), "value".to_string())],
            set_if_empty: vec![],
            merge: vec![],
            unset: vec![],
        };

        let route_headers = HeaderRules {
            set: vec![("X-Route".to_string(), "value".to_string())],
            set_if_empty: vec![],
            merge: vec![],
            unset: vec![],
        };

        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/".to_string(),
                action: RouteAction::Status,
                headers: route_headers,
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: host_headers,
        };

        let matcher = RouteMatcher::new(&host);
        let result = matcher.match_path("/").unwrap();

        // Headers should contain both host and route headers merged
        assert_eq!(result.headers.set.len(), 2);
    }

    #[test]
    fn test_proxy_headers_preserved() {
        let proxy_headers = HeaderRules {
            set: vec![("X-Forwarded-Proto".to_string(), "https".to_string())],
            set_if_empty: vec![],
            merge: vec![],
            unset: vec![],
        };

        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/".to_string(),
                action: RouteAction::Proxy {
                    upstream: "http://backend:80".to_string(),
                    preserve_host: true,
                },
                headers: HeaderRules::default(),
                proxy_headers: proxy_headers.clone(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);
        let result = matcher.match_path("/").unwrap();

        assert_eq!(result.proxy_headers.set.len(), 1);
        assert_eq!(result.proxy_headers.set[0].0, "X-Forwarded-Proto");
    }

    // =====================================================================
    // Route action tests
    // =====================================================================

    #[test]
    fn test_redirect_action() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/old".to_string(),
                action: RouteAction::Redirect {
                    url: "https://example.com/new".to_string(),
                    status: 301,
                },
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);
        let result = matcher.match_path("/old").unwrap();

        match result.action.clone() {
            RouteAction::Redirect { url, status } => {
                assert_eq!(url, "https://example.com/new");
                assert_eq!(status, 301);
            }
            _ => panic!("Expected redirect action"),
        }
    }

    #[test]
    fn test_status_action() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/health".to_string(),
                action: RouteAction::Status,
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);
        let result = matcher.match_path("/health").unwrap();

        assert!(matches!(result.action, RouteAction::Status));
    }

    #[test]
    fn test_static_files_action() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/static".to_string(),
                action: RouteAction::StaticFiles {
                    dir: "/var/www/static".into(),
                    index: vec!["index.html".to_string(), "index.htm".to_string()],
                    send_gzip: true,
                    dirlisting: false,
                    listing_styles: Vec::new(),
                },
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);
        let result = matcher.match_path("/static/file.js").unwrap();

        match result.action.clone() {
            RouteAction::StaticFiles {
                dir,
                index,
                send_gzip,
                ..
            } => {
                assert_eq!(dir.to_str().unwrap(), "/var/www/static");
                assert_eq!(index.len(), 2);
                assert!(send_gzip);
            }
            _ => panic!("Expected static files action"),
        }
    }

    #[test]
    fn test_proxy_action() {
        let host = ResolvedHost {
            listen: None,
            routes: vec![ResolvedRoute {
                path: "/api".to_string(),
                action: RouteAction::Proxy {
                    upstream: "http://api-server:3000".to_string(),
                    preserve_host: false,
                },
                headers: HeaderRules::default(),
                proxy_headers: HeaderRules::default(),
                auth: None,
                expires: None,
                minify: None,
            }],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);
        let result = matcher.match_path("/api/v1/users").unwrap();

        match result.action.clone() {
            RouteAction::Proxy {
                upstream,
                preserve_host,
            } => {
                assert_eq!(upstream, "http://api-server:3000");
                assert!(!preserve_host);
            }
            _ => panic!("Expected proxy action"),
        }
    }

    // =====================================================================
    // Router tests
    // =====================================================================

    #[test]
    fn test_router_exact_host_match() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "example.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);
        let result = route(&router, "example.com:80", "/");

        assert!(result.is_some());
    }

    #[test]
    fn test_router_hostname_only_match() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "example.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);

        // Should match when port is stripped from request host
        let result = router.route(
            SocketAddr::from(([0, 0, 0, 0], 80)),
            "example.com:8080",
            "/",
        );
        assert!(result.is_some());
    }

    #[test]
    fn test_router_no_host_match() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "example.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);
        let result = route(&router, "unknown.com:80", "/");

        assert!(result.is_none());
    }

    #[test]
    fn test_router_multiple_hosts() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "example.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Redirect {
                        url: "https://example.com/".to_string(),
                        status: 301,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );
        hosts.insert(
            "other.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Redirect {
                        url: "https://other.com/".to_string(),
                        status: 301,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);

        let result1 = route(&router, "example.com:80", "/").unwrap();
        match &result1.action {
            RouteAction::Redirect { url, .. } => assert!(url.contains("example.com")),
            _ => panic!("Expected redirect"),
        }

        let result2 = route(&router, "other.com:80", "/").unwrap();
        match &result2.action {
            RouteAction::Redirect { url, .. } => assert!(url.contains("other.com")),
            _ => panic!("Expected redirect"),
        }
    }

    #[test]
    fn test_router_subdomain_routing() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "api.example.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Proxy {
                        upstream: "http://api:3000".to_string(),
                        preserve_host: true,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );
        hosts.insert(
            "www.example.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Proxy {
                        upstream: "http://web:8080".to_string(),
                        preserve_host: true,
                    },
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);

        let api_result = route(&router, "api.example.com:80", "/v1/users").unwrap();
        match &api_result.action {
            RouteAction::Proxy { upstream, .. } => assert!(upstream.contains("api:3000")),
            _ => panic!("Expected proxy"),
        }

        let www_result = route(&router, "www.example.com:80", "/index.html").unwrap();
        match &www_result.action {
            RouteAction::Proxy { upstream, .. } => assert!(upstream.contains("web:8080")),
            _ => panic!("Expected proxy"),
        }
    }

    // =====================================================================
    // Edge cases
    // =====================================================================

    #[test]
    fn test_route_priority_order_preserved() {
        // Routes should be sorted by length, so longer paths match first
        let host = ResolvedHost {
            listen: None,
            routes: vec![
                // Insert in wrong order - shorter first
                ResolvedRoute {
                    path: "/a".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/a/b/c".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
                ResolvedRoute {
                    path: "/a/b".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                },
            ],
            headers: HeaderRules::default(),
        };

        let matcher = RouteMatcher::new(&host);

        // Despite insertion order, longest should match
        assert_eq!(
            matcher.match_path("/a/b/c/d").unwrap().matched_path,
            "/a/b/c"
        );
    }

    #[test]
    fn test_onion_and_i2p_hosts() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "abc123.onion:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );
        hosts.insert(
            "site.i2p:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);

        assert!(route(&router, "abc123.onion:80", "/").is_some());
        assert!(route(&router, "site.i2p:80", "/").is_some());
    }

    #[test]
    fn test_ipv4_host() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "192.168.1.1:8080".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);
        assert!(route(&router, "192.168.1.1:8080", "/").is_some());
    }

    // =====================================================================
    // Security tests
    // =====================================================================

    #[test]
    fn test_security_http_does_not_leak_to_https_paths() {
        // This test ensures that paths configured only on HTTPS (port 443)
        // are NOT accessible via HTTP (port 80).
        //
        // Scenario:
        // - example.com:80 has only specific paths (no catch-all "/")
        // - example.com:443 has "/" and "/secret-admin"
        //
        // A request to example.com:80 for "/secret-admin" should return None,
        // NOT fallback to the :443 config.
        //
        // Note: If HTTP host has "/" route, it catches all paths (intended behavior).
        // This test covers the case where HTTP host has LIMITED paths only.

        let mut hosts = std::collections::HashMap::new();

        // HTTP host with LIMITED paths (no catch-all "/")
        // This is the vulnerable scenario - only specific paths exposed on HTTP
        hosts.insert(
            "example.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![
                    ResolvedRoute {
                        path: "/.well-known".to_string(),
                        action: RouteAction::StaticFiles {
                            dir: "/acme".into(),
                            index: vec![],
                            send_gzip: false,
                            dirlisting: false,
                            listing_styles: Vec::new(),
                        },
                        headers: HeaderRules::default(),
                        proxy_headers: HeaderRules::default(),
                        auth: None,
                        expires: None,
                        minify: None,
                    },
                    ResolvedRoute {
                        path: "/public".to_string(),
                        action: RouteAction::Proxy {
                            upstream: "http://public:80".to_string(),
                            preserve_host: true,
                        },
                        headers: HeaderRules::default(),
                        proxy_headers: HeaderRules::default(),
                        auth: None,
                        expires: None,
                        minify: None,
                    },
                ],
                headers: HeaderRules::default(),
            }),
        );

        // HTTPS host with more paths (including sensitive ones)
        hosts.insert(
            "example.com:443".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![
                    ResolvedRoute {
                        path: "/".to_string(),
                        action: RouteAction::Proxy {
                            upstream: "http://backend:80".to_string(),
                            preserve_host: true,
                        },
                        headers: HeaderRules::default(),
                        proxy_headers: HeaderRules::default(),
                        auth: None,
                        expires: None,
                        minify: None,
                    },
                    ResolvedRoute {
                        path: "/secret-admin".to_string(),
                        action: RouteAction::Proxy {
                            upstream: "http://admin-backend:80".to_string(),
                            preserve_host: true,
                        },
                        headers: HeaderRules::default(),
                        proxy_headers: HeaderRules::default(),
                        auth: None,
                        expires: None,
                        minify: None,
                    },
                    ResolvedRoute {
                        path: "/log-ingest".to_string(),
                        action: RouteAction::Proxy {
                            upstream: "http://elasticsearch:9200".to_string(),
                            preserve_host: true,
                        },
                        headers: HeaderRules::default(),
                        proxy_headers: HeaderRules::default(),
                        auth: None,
                        expires: None,
                        minify: None,
                    },
                ],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);

        // HTTP requests to :80 should only see paths defined on :80
        assert!(route(&router, "example.com:80", "/.well-known/acme").is_some());
        assert!(route(&router, "example.com:80", "/public").is_some());
        assert!(route(&router, "example.com:80", "/public/page").is_some());

        // CRITICAL: These paths exist ONLY on :443 and should NOT be accessible via :80
        // Before fix: These would fallback to :443 config and expose sensitive endpoints
        assert!(
            route(&router, "example.com:80", "/secret-admin").is_none(),
            "SECURITY: /secret-admin should NOT be accessible via HTTP port 80"
        );
        assert!(
            route(&router, "example.com:80", "/log-ingest").is_none(),
            "SECURITY: /log-ingest should NOT be accessible via HTTP port 80"
        );
        assert!(
            route(&router, "example.com:80", "/").is_none(),
            "SECURITY: / from :443 should NOT be accessible via HTTP port 80"
        );

        // HTTPS requests to :443 should see all paths
        assert!(route(&router, "example.com:443", "/").is_some());
        assert!(route(&router, "example.com:443", "/secret-admin").is_some());
        assert!(route(&router, "example.com:443", "/log-ingest").is_some());

        // HTTP/2 over TLS may omit the port - hostname-only should work for :443
        // when there's no :443 entry but there is a hostname entry
        assert!(route(&router, "example.com", "/").is_some());
        assert!(route(&router, "example.com", "/secret-admin").is_some());
    }

    #[test]
    fn test_security_no_fallback_when_exact_host_exists() {
        // Test that having an exact host:port match prevents fallback to
        // hostname-only, even if the path doesn't match.

        let mut hosts = std::collections::HashMap::new();

        // Only :80 host defined, but with limited routes
        hosts.insert(
            "limited.com:80".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![ResolvedRoute {
                    path: "/public".to_string(),
                    action: RouteAction::Status,
                    headers: HeaderRules::default(),
                    proxy_headers: HeaderRules::default(),
                    auth: None,
                    expires: None,
                    minify: None,
                }],
                headers: HeaderRules::default(),
            }),
        );

        // :443 host with more routes
        hosts.insert(
            "limited.com:443".to_string(),
            Arc::new(ResolvedHost {
                listen: None,
                routes: vec![
                    ResolvedRoute {
                        path: "/".to_string(),
                        action: RouteAction::Status,
                        headers: HeaderRules::default(),
                        proxy_headers: HeaderRules::default(),
                        auth: None,
                        expires: None,
                        minify: None,
                    },
                    ResolvedRoute {
                        path: "/private".to_string(),
                        action: RouteAction::Status,
                        headers: HeaderRules::default(),
                        proxy_headers: HeaderRules::default(),
                        auth: None,
                        expires: None,
                        minify: None,
                    },
                ],
                headers: HeaderRules::default(),
            }),
        );

        let router = Router::new(&hosts);

        // :80 only has /public - request for /private should return None
        assert!(route(&router, "limited.com:80", "/public").is_some());
        assert!(
            route(&router, "limited.com:80", "/private").is_none(),
            "Should NOT fallback to :443 config when :80 exists"
        );
        assert!(
            route(&router, "limited.com:80", "/").is_none(),
            "Should NOT fallback to :443 config's / route"
        );

        // :443 has both
        assert!(route(&router, "limited.com:443", "/").is_some());
        assert!(route(&router, "limited.com:443", "/private").is_some());
    }
}
