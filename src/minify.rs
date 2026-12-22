//! HTML minification of responses.

use crate::{Body, BoxError, full_body};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body_util::{BodyExt, BodyStream, StreamBody};
use hyper::body::Frame;
use minify_html::{Cfg, minify};
use lru::LruCache;
use parking_lot::Mutex;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{debug, warn};

/// Larger pages are passed through
const MAX_SIZE: usize = 5 * 1024 * 1024;

/// Whether the body is a complete, plain HTML document that may be changed
fn can_minify(method: &Method, status: StatusCode, headers: &HeaderMap) -> bool {
    let value = |name| {
        headers
            .get(name)
            .and_then(|v: &HeaderValue| v.to_str().ok())
            .unwrap_or("")
    };
    let content_type = value(header::CONTENT_TYPE).as_bytes();
    let is_html = content_type
        .get(..9)
        .is_some_and(|t| t.eq_ignore_ascii_case(b"text/html"));
    let has_body = !matches!(
        status,
        StatusCode::PARTIAL_CONTENT | StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
    );

    is_html
        && has_body
        && method != Method::HEAD
        && matches!(value(header::CONTENT_ENCODING), "" | "identity")
        && !headers.contains_key(header::CONTENT_RANGE)
        && !value(header::CACHE_CONTROL).contains("no-transform")
        && value(header::CONTENT_LENGTH)
            .parse()
            .map_or(true, |len: usize| len <= MAX_SIZE)
}

/// Minified versions of static pages, least recently used first out
struct Cache {
    pages: LruCache<String, Bytes>,
    size: usize,
}

impl Cache {
    const MAX_SIZE: usize = 64 * 1024 * 1024;

    fn insert(&mut self, key: String, page: Bytes) {
        self.size += key.len() + page.len();
        if let Some((old_key, old)) = self.pages.push(key, page) {
            self.size -= old_key.len() + old.len();
        }
        while self.size > Self::MAX_SIZE
            && let Some((key, page)) = self.pages.pop_lru() {
                self.size -= key.len() + page.len();
            }
    }
}

static CACHE: LazyLock<Mutex<Cache>> =
    LazyLock::new(|| Mutex::new(Cache { pages: LruCache::unbounded(), size: 0 }));

/// Minifying uses a whole core, so more at a time would only slow down everything else.
static WORKERS: LazyLock<Semaphore> = LazyLock::new(|| {
    Semaphore::new(std::thread::available_parallelism().map_or(4, |n| n.get()))
});

/// Cache key for a version of a file. None if the file is so new that another change could
/// still get the same ETag.
fn cache_key(source: String, headers: &HeaderMap) -> Option<String> {
    let etag = headers.get(header::ETAG)?.to_str().ok()?;
    let modified = headers.get(header::LAST_MODIFIED)?.to_str().ok()?;
    let age = httpdate::parse_http_date(modified).ok()?.elapsed().ok()?;
    (age >= Duration::from_secs(3)).then(|| format!("{source}\0{etag}"))
}

/// Minify HTML pages; every other response is returned unchanged. With the `source` of a
/// static file, the result is kept until the file changes.
pub async fn minify_html_response(
    method: &Method,
    response: Response<Body>,
    source: Option<String>,
) -> Response<Body> {
    if !can_minify(method, response.status(), response.headers()) {
        return response;
    }

    let (parts, mut body) = response.into_parts();
    let key = source.and_then(|source| cache_key(source, &parts.headers));
    if let Some(key) = &key
        && let Some(page) = CACHE.lock().pages.get(key).cloned() {
            return minified_response(parts, page);
        }
    let mut page = BytesMut::new();
    while let Some(frame) = body.frame().await {
        match frame.map(Frame::into_data) {
            Ok(Ok(data)) if page.len() + data.len() <= MAX_SIZE => page.extend_from_slice(&data),
            // Too large, or followed by trailers: send what was read, then the rest.
            Ok(other) => {
                debug!("HTML response not suitable for minification");
                let next = other.map_or_else(|frame| frame, Frame::data);
                let read: [Result<_, BoxError>; 2] = [Ok(Frame::data(page.freeze())), Ok(next)];
                let all = futures_util::stream::iter(read).chain(BodyStream::new(body));
                return Response::from_parts(parts, BodyExt::boxed(StreamBody::new(all)));
            }
            Err(e) => {
                warn!("Failed to read body for minification: {}", e);
                let mut response = Response::new(full_body("Bad Gateway"));
                *response.status_mut() = StatusCode::BAD_GATEWAY;
                return response;
            }
        }
    }

    let page = page.freeze();
    // The minifier panics on other encodings.
    if std::str::from_utf8(&page).is_err() {
        return Response::from_parts(parts, full_body(page));
    }
    let source = page.clone();
    let _worker = WORKERS.acquire().await;
    // CPU-bound, so keep it off the async threads. A panic comes back as an error.
    let minified = tokio::task::spawn_blocking(move || {
        let mut config = Cfg::new();
        config.minify_css = true;
        config.minify_js = true;
        minify(&source, &config)
    })
    .await;
    let output = match minified {
        Ok(minified) => {
            let minified = Bytes::from(minified);
            if let Some(key) = key {
                CACHE.lock().insert(key, minified.clone());
            }
            minified
        }
        Err(e) => {
            warn!("HTML minification failed, sending the original: {}", e);
            page
        }
    };

    minified_response(parts, output)
}

fn minified_response(mut parts: http::response::Parts, output: Bytes) -> Response<Body> {
    let headers = &mut parts.headers;
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(output.len()));
    // The bytes differ from the original, so its ranges and strong tag do not apply.
    headers.remove(header::ACCEPT_RANGES);
    if let Some(etag) = headers.get(header::ETAG).filter(|e| !e.as_bytes().starts_with(b"W/")) {
        let weak = [b"W/", etag.as_bytes()].concat();
        match HeaderValue::from_bytes(&weak) {
            Ok(weak) => headers.insert(header::ETAG, weak),
            Err(_) => headers.remove(header::ETAG),
        };
    }
    Response::from_parts(parts, full_body(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "<html>  <body>\n    <p>  Hello   World  </p>\n  </body>  </html>";

    async fn run(method: Method, headers: &[(&str, &str)], body: Body) -> (HeaderMap, Bytes) {
        let mut response = Response::builder().header("content-type", "text/html; charset=utf-8");
        for (name, value) in headers {
            response = response.header(*name, *value);
        }
        let response = minify_html_response(&method, response.body(body).unwrap(), None).await;
        let (parts, body) = response.into_parts();
        (parts.headers, body.collect().await.unwrap().to_bytes())
    }

    #[tokio::test]
    async fn minifies_and_fixes_headers() {
        let len = PAGE.len().to_string();
        let headers = [("content-length", len.as_str()), ("etag", "\"v1\""), ("accept-ranges", "bytes")];
        let (headers, body) = run(Method::GET, &headers, full_body(PAGE)).await;
        assert!(body.len() < PAGE.len());
        assert!(String::from_utf8_lossy(&body).contains("Hello World"));
        assert_eq!(headers["content-length"], body.len().to_string());
        assert_eq!(headers["etag"], "W/\"v1\"");
        assert!(!headers.contains_key("accept-ranges"));
    }

    #[tokio::test]
    async fn cached_pages_follow_the_file() {
        let old = httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000));
        let new = httpdate::fmt_http_date(std::time::SystemTime::now());
        let get = async |page: &str, etag: &str, modified: &str, source: &str| {
            let response = Response::builder()
                .header("content-type", "text/html")
                .header("etag", etag)
                .header("last-modified", modified)
                .body(full_body(page.to_string()))
                .unwrap();
            let response = minify_html_response(&Method::GET, response, Some(source.into())).await;
            assert!(response.headers()["etag"].as_bytes().starts_with(b"W/"));
            let length = response.headers()["content-length"].to_str().unwrap().to_string();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(length, body.len().to_string());
            String::from_utf8(body.to_vec()).unwrap()
        };
        assert_eq!(get("<p>  one", "\"1\"", &old, "a").await, "<p>one");
        // The same version of the same file is not minified again.
        assert_eq!(get("<p>  two", "\"1\"", &old, "a").await, "<p>one");
        assert_eq!(get("<p>  two", "\"2\"", &old, "a").await, "<p>two");
        assert_eq!(get("<p>  two", "\"1\"", &old, "b").await, "<p>two");
        // A file changed just now can change again without a new ETag.
        assert_eq!(get("<p>  one", "\"3\"", &new, "a").await, "<p>one");
        assert_eq!(get("<p>  two", "\"3\"", &new, "a").await, "<p>two");
    }

    #[test]
    fn the_cache_has_a_size_limit() {
        let mut cache = Cache { pages: LruCache::unbounded(), size: 0 };
        for i in 0..100 {
            cache.insert(format!("{i}"), Bytes::from(vec![0; 1024 * 1024]));
            cache.insert(format!("{i}"), Bytes::from(vec![0; 1024 * 1024]));
        }
        assert!(cache.size <= Cache::MAX_SIZE);
        assert_eq!(cache.pages.len(), 63);
        assert!(cache.pages.contains("99") && !cache.pages.contains("0"));
    }

    #[tokio::test]
    async fn leaves_other_responses_alone() {
        for header in [
            ("content-encoding", "gzip"),
            ("content-range", "bytes 0-1/2"),
            ("cache-control", "private, no-transform"),
            ("content-length", "99999999"),
        ] {
            assert_eq!(run(Method::GET, &[header], full_body(PAGE)).await.1, PAGE, "{header:?}");
        }
        assert_eq!(run(Method::HEAD, &[], full_body(PAGE)).await.1, PAGE);
    }

    #[tokio::test]
    async fn large_streamed_pages_pass_through_whole() {
        let chunk = Bytes::from("<p>  x  </p>".repeat(100_000));
        let chunks = std::iter::repeat_n(chunk.clone(), 8).map(|c| Ok::<_, BoxError>(Frame::data(c)));
        let body = BodyExt::boxed(StreamBody::new(futures_util::stream::iter(chunks)));
        let (_, out) = run(Method::GET, &[], body).await;
        assert!(out == chunk.repeat(8), "got {} bytes", out.len());
    }
}
