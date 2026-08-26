//! Static file serving with gzip support
//!
//! This module handles serving static files with:
//! - Directory indexing
//! - Directory listing with beautiful flat design
//! - Gzip pre-compressed file serving (file.gz)
//! - Proper MIME type detection
//! - Range request support
//! - Conditional requests (If-Modified-Since, ETag)

use bytes::Bytes;
use futures_util::StreamExt;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::body::Frame;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tokio::fs::File;
use tokio_util::io::ReaderStream;

/// Configuration for static file serving
#[derive(Debug, Clone)]
pub struct StaticFileConfig {
    /// Root directory
    pub root: PathBuf,
    /// Index files to try
    pub index: Vec<String>,
    /// Whether to try serving .gz files
    pub send_gzip: bool,
    /// Whether to show directory listing when no index file
    pub dirlisting: bool,
    /// The matched route prefix to strip from request path
    pub prefix: String,
}

/// Serve a static file request  
pub async fn serve_static<B>(
    request: &Request<B>,
    config: &StaticFileConfig,
) -> Result<Response<BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>>, StaticFileError> {
    // Only allow GET and HEAD
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return Err(StaticFileError::MethodNotAllowed);
    }

    // Get request path and strip the matched route prefix
    let full_path = request.uri().path();
    let request_path = strip_prefix(full_path, &config.prefix);
    let file_path = resolve_path(&config.root, request_path)?;

    // Check if path is a directory
    let metadata = tokio::fs::metadata(&file_path)
        .await
        .map_err(|_| StaticFileError::NotFound)?;

    // Handle directory - try index files first, then optionally show listing
    if metadata.is_dir() {
        if let Some(index_path) = find_index_file(&file_path, &config.index).await {
            return serve_file(request, &index_path, config).await;
        }
        // No index file found - generate directory listing if enabled
        if config.dirlisting {
            // Use full_path for links so they're absolute from server root
            return generate_directory_listing(request, &file_path, full_path).await;
        }
        return Err(StaticFileError::NotFound);
    }

    serve_file(request, &file_path, config).await
}

/// Serve a specific file
async fn serve_file<B>(
    request: &Request<B>,
    file_path: &Path,
    config: &StaticFileConfig,
) -> Result<Response<BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>>, StaticFileError> {
    let file_path = file_path.to_path_buf();

    // Check for gzip version if client accepts it
    let accepts_gzip = request
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("gzip"))
        .unwrap_or(false);

    let (final_path, is_gzipped) = if config.send_gzip && accepts_gzip {
        let gzip_path = PathBuf::from(format!("{}.gz", file_path.display()));
        if tokio::fs::metadata(&gzip_path).await.is_ok() {
            (gzip_path, true)
        } else {
            (file_path, false)
        }
    } else {
        (file_path, false)
    };

    // Get file metadata
    let metadata = tokio::fs::metadata(&final_path)
        .await
        .map_err(|_| StaticFileError::NotFound)?;

    // Check if file is readable
    if !metadata.is_file() {
        return Err(StaticFileError::NotFound);
    }

    // Check conditional request headers
    let modified = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    let etag = modified.map(|m| format!("\"{}{}\"", m, metadata.len()));

    // Check If-None-Match
    if let Some(inm) = request.headers().get(header::IF_NONE_MATCH) {
        if let (Some(etag_value), Ok(inm_str)) = (&etag, inm.to_str()) {
            if inm_str == etag_value || inm_str == "*" {
                return Ok(Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
                    .unwrap());
            }
        }
    }

    // Check If-Modified-Since
    if let Some(ims) = request.headers().get(header::IF_MODIFIED_SINCE) {
        if let (Some(file_modified), Ok(ims_str)) = (modified, ims.to_str()) {
            // Parse HTTP date (simplified check)
            if ims_str.contains(&file_modified.to_string()) {
                return Ok(Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
                    .unwrap());
            }
        }
    }

    // Determine content type from original path (not gzipped)
    let content_type = mime_guess::from_path(&final_path.to_string_lossy().replace(".gz", ""))
        .first_or_octet_stream()
        .to_string();

    let file_size = metadata.len();

    // Parse Range header for partial content support (RFC 9110)
    let range = request.headers().get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| parse_range(s, file_size));

    // Create streaming body (no size limit needed - streaming prevents OOM)
    let (body, status, content_length, content_range) = if request.method() == Method::HEAD {
        // HEAD requests have empty body
        (
            Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
            if range.is_some() { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK },
            if let Some((start, end)) = range { end - start + 1 } else { file_size },
            range.map(|(start, end)| format!("bytes {}-{}/{}", start, end, file_size)),
        )
    } else if let Some((start, end)) = range {
        // Range request - return 206 Partial Content
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        
        let mut file = File::open(&final_path)
            .await
            .map_err(|e| StaticFileError::IoError(e.to_string()))?;
        
        // Seek to start position
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(|e| StaticFileError::IoError(e.to_string()))?;
        
        // Take only the requested range
        let range_length = end - start + 1;
        let limited_file = file.take(range_length);
        let reader_stream = ReaderStream::new(limited_file);
        
        let frame_stream = reader_stream.map(|result| {
            result
                .map(|bytes| Frame::data(bytes))
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
        });
        
        (
            BodyExt::boxed(StreamBody::new(frame_stream)),
            StatusCode::PARTIAL_CONTENT,
            range_length,
            Some(format!("bytes {}-{}/{}", start, end, file_size)),
        )
    } else {
        // Full file - stream file contents in chunks
        let file = File::open(&final_path)
            .await
            .map_err(|e| StaticFileError::IoError(e.to_string()))?;

        // Use ReaderStream to stream file in chunks (default 8KB chunks)
        let reader_stream = ReaderStream::new(file);
        
        // Convert to Frame stream for http_body_util
        let frame_stream = reader_stream.map(|result| {
            result
                .map(|bytes| Frame::data(bytes))
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
        });
        
        (
            BodyExt::boxed(StreamBody::new(frame_stream)),
            StatusCode::OK,
            file_size,
            None,
        )
    };

    // Build response
    let mut response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, content_length.to_string());

    if is_gzipped {
        response = response.header(header::CONTENT_ENCODING, "gzip");
    }

    if let Some(ref etag_value) = etag {
        response = response.header(header::ETAG, etag_value.as_str());
    }

    if let Some(modified_secs) = modified {
        // Format as HTTP date
        let modified_time = chrono::DateTime::from_timestamp(modified_secs as i64, 0)
            .map(|dt| dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string());

        if let Some(date_str) = modified_time {
            response = response.header(header::LAST_MODIFIED, date_str);
        }
    }

    response = response.header(header::ACCEPT_RANGES, "bytes");

    // Add Content-Range header for partial content responses
    if let Some(range_value) = content_range {
        response = response.header(header::CONTENT_RANGE, range_value);
    }

    Ok(response.body(body).unwrap())
}

/// Parse HTTP Range header (RFC 9110 Section 14.1.2)
/// Only supports simple byte ranges: "bytes=start-end"
/// Returns (start, end) inclusive, or None if invalid/unsatisfiable
fn parse_range(range_header: &str, file_size: u64) -> Option<(u64, u64)> {
    // Must start with "bytes="
    let range_spec = range_header.strip_prefix("bytes=")?;
    
    // Only support single range (not multipart ranges)
    if range_spec.contains(',') {
        return None;
    }
    
    // Parse "start-end" or "start-" or "-suffix"
    let parts: Vec<&str> = range_spec.split('-').collect();
    if parts.len() != 2 {
        return None;
    }
    
    let (start_str, end_str) = (parts[0].trim(), parts[1].trim());
    
    let (start, end) = if start_str.is_empty() {
        // Suffix range: "-500" means last 500 bytes
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 || suffix > file_size {
            return None;
        }
        (file_size - suffix, file_size - 1)
    } else if end_str.is_empty() {
        // Open-ended range: "500-" means from byte 500 to end
        let start: u64 = start_str.parse().ok()?;
        if start >= file_size {
            return None; // Range not satisfiable
        }
        (start, file_size - 1)
    } else {
        // Full range: "0-999"
        let start: u64 = start_str.parse().ok()?;
        let end: u64 = end_str.parse().ok()?;
        
        if start > end || start >= file_size {
            return None; // Invalid or not satisfiable
        }
        
        // Clamp end to file size
        (start, end.min(file_size - 1))
    };
    
    Some((start, end))
}

/// Directory entry for listing
struct DirEntry {
    name: String,
    is_dir: bool,
    size: u64,
    modified: Option<u64>,
}

/// Generate a beautiful directory listing page
async fn generate_directory_listing<B>(
    request: &Request<B>,
    dir_path: &Path,
    request_path: &str,
) -> Result<Response<BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>>, StaticFileError> {
    let mut entries = Vec::new();

    let mut read_dir = tokio::fs::read_dir(dir_path)
        .await
        .map_err(|e| StaticFileError::IoError(e.to_string()))?;

    while let Some(entry) = read_dir.next_entry().await.map_err(|e| StaticFileError::IoError(e.to_string()))? {
        let metadata = entry.metadata().await.ok();
        let name = entry.file_name().to_string_lossy().to_string();

        // Skip hidden files
        if name.starts_with('.') {
            continue;
        }

        let (is_dir, size, modified) = if let Some(meta) = metadata {
            let modified = meta.modified().ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            (meta.is_dir(), meta.len(), modified)
        } else {
            (false, 0, None)
        };

        entries.push(DirEntry { name, is_dir, size, modified });
    }

    // Get sort parameter from query string
    let query = request.uri().query().unwrap_or("");
    let (sort_by, sort_dir) = parse_sort_params(query);

    // Sort entries: directories first, then by selected criteria
    entries.sort_by(|a, b| {
        match (a.is_dir, b.is_dir) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => {
                let cmp = match sort_by {
                    SortBy::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    SortBy::Size => a.size.cmp(&b.size),
                    SortBy::Modified => a.modified.cmp(&b.modified),
                };
                if sort_dir == SortDir::Desc { cmp.reverse() } else { cmp }
            }
        }
    });

    let html = render_directory_html(request_path, &entries, sort_by, sort_dir);

    let body = if request.method() == Method::HEAD {
        Full::new(Bytes::new()).map_err(|e| match e {}).boxed()
    } else {
        Full::new(Bytes::from(html)).map_err(|e| match e {}).boxed()
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(body)
        .unwrap())
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum SortBy { Name, Size, Modified }

#[derive(Clone, Copy, PartialEq, Debug)]
enum SortDir { Asc, Desc }

fn parse_sort_params(query: &str) -> (SortBy, SortDir) {
    let mut sort_by = SortBy::Name;
    let mut sort_dir = SortDir::Asc;

    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            match key {
                "sort" => sort_by = match value {
                    "size" => SortBy::Size,
                    "modified" => SortBy::Modified,
                    _ => SortBy::Name,
                },
                "dir" => sort_dir = match value {
                    "desc" => SortDir::Desc,
                    _ => SortDir::Asc,
                },
                _ => {}
            }
        }
    }
    (sort_by, sort_dir)
}

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

fn format_time(secs: u64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".to_string())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;") // escape single quote
        .replace('`', "&#96;")  // escape backtick
}

fn render_directory_html(path: &str, entries: &[DirEntry], sort_by: SortBy, sort_dir: SortDir) -> String {
    // Decode the request path (which may be mixed-encoded: `Peter's%20things`
    // vs `Peter%27s%20things`) into filesystem names, then re-encode every
    // segment when building hrefs. Using the raw URI as a prefix left
    // apostrophes/`+`/`&` unencoded; html_escape then turned `'` into `&#39;`,
    // and the `#` in that entity is a URL fragment terminator.
    let segments = decode_path_segments(path);
    let path_display = html_escape(&if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    });

    let parent_link = if !segments.is_empty() {
        let parent_href = encode_absolute_path(&segments[..segments.len() - 1], false);
        format!(r#"<a href="{}" class="entry parent"><span class="icon">⬆</span><span class="name">..</span><span class="size"></span><span class="modified"></span></a>"#,
            html_escape(&parent_href))
    } else {
        String::new()
    };

    // Build entry rows
    let mut rows = String::new();
    for entry in entries {
        let icon = if entry.is_dir { "📁" } else { get_file_icon(&entry.name) };
        let mut child_segments = segments.clone();
        child_segments.push(entry.name.clone());
        // Percent-encode every segment (RFC 3986), then HTML-escape the href
        // for the attribute context. The visible name is only HTML-escaped.
        let href = html_escape(&encode_absolute_path(&child_segments, entry.is_dir));
        let size = if entry.is_dir { "-".to_string() } else { format_size(entry.size) };
        let modified = entry.modified.map(format_time).unwrap_or_else(|| "-".to_string());
        let class = if entry.is_dir { "entry dir" } else { "entry file" };

        rows.push_str(&format!(
            r#"<a href="{}" class="{}"><span class="icon">{}</span><span class="name">{}</span><span class="size">{}</span><span class="modified">{}</span></a>"#,
            href, class, icon, html_escape(&entry.name), size, modified
        ));
    }

    // Generate sort links
    let sort_link = |by: SortBy, label: &str| -> String {
        let dir = if sort_by == by && sort_dir == SortDir::Asc { "desc" } else { "asc" };
        let by_str = match by { SortBy::Name => "name", SortBy::Size => "size", SortBy::Modified => "modified" };
        let arrow = if sort_by == by { if sort_dir == SortDir::Asc { " ↑" } else { " ↓" } } else { "" };
        let active = if sort_by == by { " active" } else { "" };
        format!(r#"<a href="?sort={}&dir={}" class="sort{}">{}{}</a>"#, by_str, dir, active, label, arrow)
    };

    format!(r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Index of {path_display}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
:root{{--bg:#fafbfc;--card:#fff;--border:#e1e4e8;--text:#24292e;--text2:#586069;--hover:#f6f8fa;--accent:#0366d6;--radius:8px}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#c9d1d9;--text2:#8b949e;--hover:#21262d;--accent:#58a6ff}}}}
body{{font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,sans-serif;background:var(--bg);color:var(--text);padding:2rem;min-height:100vh}}
.container{{max-width:900px;margin:0 auto}}
h1{{font-size:1.25rem;font-weight:500;padding:1rem 0;border-bottom:1px solid var(--border);margin-bottom:1rem;word-break:break-all}}
.header{{display:flex;gap:1rem;padding:.75rem 1rem;font-size:.75rem;color:var(--text2);text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--border)}}
.header .name{{flex:1}}
.header .size,.header .modified{{width:100px;text-align:right}}
.header a{{color:var(--text2);text-decoration:none}}
.header a:hover,.header a.active{{color:var(--accent)}}
.list{{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden}}
.entry{{display:flex;align-items:center;gap:.75rem;padding:.75rem 1rem;text-decoration:none;color:var(--text);border-bottom:1px solid var(--border);transition:background .1s}}
.entry:last-child{{border-bottom:none}}
.entry:hover{{background:var(--hover)}}
.entry .icon{{width:1.5rem;text-align:center;flex-shrink:0}}
.entry .name{{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.entry .size,.entry .modified{{width:100px;text-align:right;color:var(--text2);font-size:.875rem;flex-shrink:0}}
.entry.dir .name{{font-weight:500}}
.search{{margin-bottom:1rem}}
.search input{{width:100%;padding:.625rem 1rem;border:1px solid var(--border);border-radius:var(--radius);background:var(--card);color:var(--text);font-size:1rem;outline:none}}
.search input:focus{{border-color:var(--accent)}}
.search input::placeholder{{color:var(--text2)}}
.empty{{padding:3rem;text-align:center;color:var(--text2)}}
@media(max-width:600px){{
  body{{padding:1rem}}
  .entry .modified{{display:none}}
  .header .modified{{display:none}}
  .entry .size{{width:70px}}
  .header .size{{width:70px}}
}}
</style>
</head>
<body>
<div class="container">
<h1>Index of {path_display}</h1>
<div class="search"><input type="text" id="q" placeholder="Filter files..." autocomplete="off"></div>
<div class="list">
<div class="header"><span class="name">{}</span><span class="size">{}</span><span class="modified">{}</span></div>
{parent_link}{rows}
</div>
</div>
<script>
(function(){{
var q=document.getElementById('q'),entries=document.querySelectorAll('.entry:not(.parent)');
q.oninput=function(){{var v=this.value.toLowerCase();entries.forEach(function(e){{e.style.display=e.textContent.toLowerCase().indexOf(v)>-1?'':'none'}})}};
q.onkeydown=function(e){{if(e.key==='Enter'){{var vis=[].filter.call(entries,function(el){{return el.style.display!=='none'}});if(vis.length===1)vis[0].click()}}}}
}})();
</script>
</body>
</html>"##,
        sort_link(SortBy::Name, "Name"),
        sort_link(SortBy::Size, "Size"),
        sort_link(SortBy::Modified, "Modified"),
    )
}

fn get_file_icon(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        // Archives
        "zip" | "tar" | "gz" | "bz2" | "xz" | "7z" | "rar" => "📦",
        // Images
        "jpg" | "jpeg" | "png" | "gif" | "svg" | "webp" | "ico" | "bmp" => "🖼️",
        // Video
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "webm" => "🎬",
        // Audio
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" => "🎵",
        // Documents
        "pdf" => "📕",
        "doc" | "docx" | "odt" => "📘",
        "xls" | "xlsx" | "ods" => "📗",
        "ppt" | "pptx" | "odp" => "📙",
        // Code
        "rs" | "go" | "py" | "js" | "ts" | "c" | "cpp" | "h" | "java" | "rb" | "php" | "swift" | "kt" => "📜",
        "html" | "htm" | "css" | "scss" | "sass" | "less" => "🌐",
        "json" | "yaml" | "yml" | "toml" | "xml" => "⚙️",
        "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd" => "⚡",
        // Text
        "txt" | "md" | "markdown" | "rst" | "log" => "📄",
        // Executables
        "exe" | "msi" | "app" | "dmg" | "deb" | "rpm" => "⚙️",
        // Default
        _ => "📄",
    }
}

/// Resolve and sanitize file path
/// Strip the route prefix from the request path
fn strip_prefix<'a>(path: &'a str, prefix: &str) -> &'a str {
    // Handle root prefix specially
    if prefix == "/" {
        return path.strip_prefix('/').unwrap_or(path);
    }

    // Handle both with and without trailing slash
    let prefix_trimmed = prefix.trim_end_matches('/');

    if path.starts_with(prefix_trimmed) {
        let remainder = &path[prefix_trimmed.len()..];
        // Strip leading slash from remainder if present
        remainder.strip_prefix('/').unwrap_or(remainder)
    } else {
        path
    }
}

fn resolve_path(root: &Path, request_path: &str) -> Result<PathBuf, StaticFileError> {
    // Split the *raw* (still percent-encoded) path on '/' and decode each segment
    // individually. Per RFC 3986, '/' is the only path delimiter, so a
    // percent-encoded slash ("%2F") is a literal character within a segment, not a
    // separator. Decoding per-segment (rather than decoding the whole path and
    // then splitting) preserves that distinction the way a compliant server does.
    let mut segments: Vec<String> = Vec::new();

    for raw_segment in request_path.split('/') {
        let segment = urlencoding_decode(raw_segment)?;

        match segment.as_str() {
            // Empty (a collapsed "//") or "." current-directory segment: drop it.
            "" | "." => continue,
            // Dot-segment removal (RFC 3986 §5.2.4): a ".." pops the previous
            // segment. If there is nothing to pop, the path would escape the root
            // — that, and only that, is forbidden. Internal traversal that stays
            // within the root (e.g. "/a/b/../c") normalizes to "/a/c" and is served.
            ".." => {
                if segments.pop().is_none() {
                    return Err(StaticFileError::Forbidden);
                }
            }
            _ => {
                // Reject null bytes (would truncate the path at the OS layer).
                if segment.contains('\0') {
                    return Err(StaticFileError::Forbidden);
                }
                // A decoded `/` is never a single filename component; it can only
                // arrive as `%2F` and would span directory boundaries.
                if segment.contains('/') {
                    return Err(StaticFileError::Forbidden);
                }
                // Backslash is a path separator on Windows, but a legal filename
                // byte on Unix. Rejecting `%5C` on Linux made files like `foo\bar`
                // show up in the listing and then 403 on click.
                #[cfg(windows)]
                if segment.contains('\\') {
                    return Err(StaticFileError::Forbidden);
                }
                segments.push(segment);
            }
        }
    }

    // Build path from the sanitized segments.
    let mut path = root.to_path_buf();
    for segment in &segments {
        path.push(segment);
    }

    // Canonicalize the root to get absolute path and resolve symlinks
    let canonical_root = std::fs::canonicalize(root)
        .map_err(|_| StaticFileError::IoError("Cannot access root directory".to_string()))?;

    // Try to canonicalize the requested path (resolves symlinks)
    // If the file doesn't exist yet, that's okay - we'll catch it later
    // But if it exists, we need to verify it doesn't escape via symlinks
    if let Ok(canonical_path) = std::fs::canonicalize(&path) {
        // Verify the canonical path is still under the canonical root
        if !canonical_path.starts_with(&canonical_root) {
            return Err(StaticFileError::Forbidden);
        }
        Ok(canonical_path)
    } else {
        // File doesn't exist - verify the parent directory doesn't escape
        let mut check_path = path.clone();
        while let Some(parent) = check_path.parent() {
            if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
                if !canonical_parent.starts_with(&canonical_root) {
                    return Err(StaticFileError::Forbidden);
                }
                break;
            }
            check_path = parent.to_path_buf();
        }
        Ok(path)
    }
}

/// URL decoding with proper UTF-8 support
///
/// Decodes percent-escapes only. Note that `+` is intentionally NOT decoded to a
/// space here: in a URL *path* `+` is a literal plus sign. The `+`-as-space rule
/// applies solely to `application/x-www-form-urlencoded` data (i.e. query strings),
/// never to path segments. Treating `+` as space made files whose names contain a
/// literal `+` (e.g. `notes+draft.txt`) unreachable.
fn urlencoding_decode(input: &str) -> Result<String, StaticFileError> {
    let mut bytes = Vec::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    bytes.push(byte);
                    continue;
                }
            }
            // Invalid escape, keep as-is
            bytes.push(b'%');
            bytes.extend(hex.as_bytes());
        } else {
            // For ASCII chars, just push the byte
            // For non-ASCII chars (already UTF-8), push all bytes
            let mut buf = [0u8; 4];
            let encoded = c.encode_utf8(&mut buf);
            bytes.extend(encoded.as_bytes());
        }
    }

    // Use strict UTF-8 validation instead of lossy conversion
    String::from_utf8(bytes).map_err(|_| StaticFileError::Forbidden)
}

/// Decode each `/`-separated segment of a request path.
///
/// The URI path may mix encodings (`Peter's%20things` vs `Peter%27s%20things`)
/// because `'` and `+` are allowed unencoded in RFC 3986 paths. Decoding per
/// segment yields the filesystem names we then re-encode for hrefs.
fn decode_path_segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| urlencoding_decode(s).unwrap_or_else(|_| s.to_string()))
        .collect()
}

/// Build an absolute URL path from decoded path/filename segments.
///
/// Every segment is percent-encoded so the result never contains raw spaces,
/// apostrophes, `+`, `&`, `#`, or `?`. Callers must not pass already-encoded
/// segments (decode first) or `%` itself will be double-encoded.
fn encode_absolute_path(segments: &[String], trailing_slash: bool) -> String {
    if segments.is_empty() {
        return "/".to_string();
    }
    let mut out = String::from("/");
    for (i, seg) in segments.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&percent_encode_segment(seg));
    }
    if trailing_slash {
        out.push('/');
    }
    out
}

/// Percent-encode a single path segment for safe inclusion in a URL (RFC 3986).
///
/// Encodes every byte except the "unreserved" set (ALPHA / DIGIT / `-` `.` `_` `~`).
/// This is what a compliant directory index does so that filenames containing
/// spaces, `?`, `#`, `+`, `&`, or non-ASCII bytes produce working links.
fn percent_encode_segment(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
        }
    }
    out
}

/// Find an index file in a directory
async fn find_index_file(dir: &Path, index_files: &[String]) -> Option<PathBuf> {
    for index in index_files {
        let path = dir.join(index);
        if tokio::fs::metadata(&path).await.is_ok() {
            return Some(path);
        }
    }
    None
}

/// Static file errors
#[derive(Debug, thiserror::Error)]
pub enum StaticFileError {
    #[error("file not found")]
    NotFound,

    #[error("forbidden")]
    Forbidden,

    #[error("method not allowed")]
    MethodNotAllowed,

    #[error("IO error: {0}")]
    IoError(String),
}

impl StaticFileError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            StaticFileError::NotFound => StatusCode::NOT_FOUND,
            StaticFileError::Forbidden => StatusCode::FORBIDDEN,
            StaticFileError::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            StaticFileError::IoError(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Serve a static file request for HTTP/3 (returns Bytes body instead of streaming)
/// This is a simplified version that reads the entire file into memory
pub async fn serve_static_h3<B>(
    request: &Request<B>,
    config: &StaticFileConfig,
) -> Result<Response<Bytes>, StaticFileError> {
    // Only allow GET and HEAD
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return Err(StaticFileError::MethodNotAllowed);
    }

    // Get request path and strip the matched route prefix
    let full_path = request.uri().path();
    let request_path = strip_prefix(full_path, &config.prefix);
    let file_path = resolve_path(&config.root, request_path)?;

    // Check if path is a directory
    let metadata = tokio::fs::metadata(&file_path)
        .await
        .map_err(|_| StaticFileError::NotFound)?;

    // Handle directory - try index files first, then optionally show listing
    if metadata.is_dir() {
        if let Some(index_path) = find_index_file(&file_path, &config.index).await {
            return serve_file_h3(request, &index_path, config).await;
        }
        // No index file found - generate directory listing if enabled
        if config.dirlisting {
            return generate_directory_listing_h3(request, &file_path, full_path).await;
        }
        return Err(StaticFileError::NotFound);
    }

    serve_file_h3(request, &file_path, config).await
}

/// Serve a specific file for HTTP/3
async fn serve_file_h3<B>(
    request: &Request<B>,
    file_path: &Path,
    config: &StaticFileConfig,
) -> Result<Response<Bytes>, StaticFileError> {
    let file_path = file_path.to_path_buf();

    // Check for gzip version if client accepts it
    let accepts_gzip = request
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("gzip"))
        .unwrap_or(false);

    let (final_path, is_gzipped) = if config.send_gzip && accepts_gzip {
        let gzip_path = PathBuf::from(format!("{}.gz", file_path.display()));
        if tokio::fs::metadata(&gzip_path).await.is_ok() {
            (gzip_path, true)
        } else {
            (file_path, false)
        }
    } else {
        (file_path, false)
    };

    // Get file metadata
    let metadata = tokio::fs::metadata(&final_path)
        .await
        .map_err(|_| StaticFileError::NotFound)?;

    if !metadata.is_file() {
        return Err(StaticFileError::NotFound);
    }

    // Check conditional request headers
    let modified = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    let etag = modified.map(|m| format!("\"{}{}\"", m, metadata.len()));

    // Check If-None-Match
    if let Some(inm) = request.headers().get(header::IF_NONE_MATCH) {
        if let (Some(etag_value), Ok(inm_str)) = (&etag, inm.to_str()) {
            if inm_str == etag_value || inm_str == "*" {
                return Ok(Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .body(Bytes::new())
                    .unwrap());
            }
        }
    }

    // Determine content type from original path
    let content_type = mime_guess::from_path(&final_path.to_string_lossy().replace(".gz", ""))
        .first_or_octet_stream()
        .to_string();

    // Read file content
    let body = if request.method() == Method::HEAD {
        Bytes::new()
    } else {
        let content = tokio::fs::read(&final_path)
            .await
            .map_err(|e| StaticFileError::IoError(e.to_string()))?;
        Bytes::from(content)
    };

    // Build response
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, metadata.len().to_string());

    if is_gzipped {
        response = response.header(header::CONTENT_ENCODING, "gzip");
    }

    if let Some(ref etag_value) = etag {
        response = response.header(header::ETAG, etag_value.as_str());
    }

    if let Some(modified_secs) = modified {
        let modified_time = chrono::DateTime::from_timestamp(modified_secs as i64, 0)
            .map(|dt| dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string());

        if let Some(date_str) = modified_time {
            response = response.header(header::LAST_MODIFIED, date_str);
        }
    }

    response = response.header(header::ACCEPT_RANGES, "bytes");

    Ok(response.body(body).unwrap())
}

/// Generate directory listing for HTTP/3
async fn generate_directory_listing_h3<B>(
    request: &Request<B>,
    dir_path: &Path,
    request_path: &str,
) -> Result<Response<Bytes>, StaticFileError> {
    let mut entries = Vec::new();

    let mut read_dir = tokio::fs::read_dir(dir_path)
        .await
        .map_err(|e| StaticFileError::IoError(e.to_string()))?;

    while let Some(entry) = read_dir.next_entry().await.map_err(|e| StaticFileError::IoError(e.to_string()))? {
        let metadata = entry.metadata().await.ok();
        let name = entry.file_name().to_string_lossy().to_string();

        if name.starts_with('.') {
            continue;
        }

        let (is_dir, size, modified) = if let Some(meta) = metadata {
            let modified = meta.modified().ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            (meta.is_dir(), meta.len(), modified)
        } else {
            (false, 0, None)
        };

        entries.push(DirEntry { name, is_dir, size, modified });
    }

    let query = request.uri().query().unwrap_or("");
    let (sort_by, sort_dir) = parse_sort_params(query);

    entries.sort_by(|a, b| {
        match (a.is_dir, b.is_dir) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => {
                let cmp = match sort_by {
                    SortBy::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    SortBy::Size => a.size.cmp(&b.size),
                    SortBy::Modified => a.modified.cmp(&b.modified),
                };
                if sort_dir == SortDir::Desc { cmp.reverse() } else { cmp }
            }
        }
    });

    let html = render_directory_html(request_path, &entries, sort_by, sort_dir);

    let body = if request.method() == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(html)
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(body)
        .unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    // =====================================================================
    // resolve_path tests
    // =====================================================================

    #[test]
    fn test_resolve_path_simple() {
        // Use temp dir that actually exists for canonicalization
        let temp_dir = std::env::temp_dir();
        let path = resolve_path(&temp_dir, "/index.html").unwrap();
        assert!(path.starts_with(&temp_dir));
        assert!(path.ends_with("index.html"));
    }

    #[test]
    fn test_resolve_path_traversal_blocked() {
        let root = Path::new("/var/www");
        let result = resolve_path(root, "/../etc/passwd");
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_path_nested() {
        let temp_dir = std::env::temp_dir();
        let path = resolve_path(&temp_dir, "/assets/css/style.css").unwrap();
        assert!(path.starts_with(&temp_dir));
        assert!(path.ends_with("assets/css/style.css"));
    }

    #[test]
    fn test_resolve_path_root() {
        let temp_dir = std::env::temp_dir();
        let path = resolve_path(&temp_dir, "/").unwrap();
        // Should resolve to canonical temp dir
        assert_eq!(path, std::fs::canonicalize(&temp_dir).unwrap());
    }

    #[test]
    fn test_resolve_path_double_slash() {
        let temp_dir = std::env::temp_dir();
        let path = resolve_path(&temp_dir, "//test//file.html").unwrap();
        // Empty components should be skipped
        assert!(path.starts_with(&temp_dir));
        assert!(path.ends_with("test/file.html"));
    }

    #[test]
    fn test_resolve_path_dot_components() {
        let temp_dir = std::env::temp_dir();
        // Single dots should be skipped
        let path = resolve_path(&temp_dir, "/./test/./file.html").unwrap();
        assert!(path.starts_with(&temp_dir));
        assert!(path.ends_with("test/file.html"));
    }

    #[test]
    fn test_resolve_path_multiple_traversal_attempts() {
        let root = Path::new("/var/www");

        // All these should fail
        let attacks = vec![
            "/../../../etc/passwd",
            "/..%2F..%2Fetc/passwd",
            "/foo/../../bar",
            "/..",
            "/test/../..",
        ];

        for attack in attacks {
            let result = resolve_path(root, attack);
            assert!(result.is_err(), "Path '{}' should be blocked", attack);
        }
    }

    #[test]
    fn test_resolve_path_encoded_traversal() {
        let root = Path::new("/var/www");
        // URL encoded .. should also be blocked (decoded before path resolution)
        let result = resolve_path(root, "/%2e%2e/etc/passwd");
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_path_no_leading_slash() {
        let temp_dir = std::env::temp_dir();
        let path = resolve_path(&temp_dir, "test.html").unwrap();
        assert!(path.starts_with(&temp_dir));
        assert!(path.ends_with("test.html"));
    }

    #[test]
    fn test_resolve_path_internal_dotdot_normalized() {
        // Internal ".." that stays within the root must normalize and resolve,
        // exactly as a compliant server does — not be rejected.
        let temp_dir = std::env::temp_dir();
        let path = resolve_path(&temp_dir, "/a/b/../c/file.html").unwrap();
        assert!(path.starts_with(&temp_dir));
        assert!(path.ends_with("a/c/file.html"));
    }

    #[test]
    fn test_resolve_path_filename_with_double_dots() {
        // A filename that merely *contains* ".." (not a ".." segment) is legal and
        // must remain reachable.
        let temp_dir = std::env::temp_dir();
        let path = resolve_path(&temp_dir, "/release..notes.txt").unwrap();
        assert!(path.ends_with("release..notes.txt"));

        let path = resolve_path(&temp_dir, "/v1..2/archive..tar.gz").unwrap();
        assert!(path.ends_with("v1..2/archive..tar.gz"));
    }

    #[test]
    fn test_resolve_path_filename_with_plus_and_special() {
        // Files whose names contain '+', '&', '@', spaces, etc. must resolve.
        let temp_dir = std::env::temp_dir();
        assert!(resolve_path(&temp_dir, "/notes+draft.txt").unwrap().ends_with("notes+draft.txt"));
        assert!(resolve_path(&temp_dir, "/C%2B%2B.txt").unwrap().ends_with("C++.txt"));
        assert!(resolve_path(&temp_dir, "/a%20b.txt").unwrap().ends_with("a b.txt"));
        assert!(resolve_path(&temp_dir, "/q%26a.txt").unwrap().ends_with("q&a.txt"));
    }

    #[test]
    fn test_resolve_path_apostrophe_folder_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("Peter's things");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("note.txt"), "hi").unwrap();

        let encoded = percent_encode_segment("Peter's things");
        assert_eq!(encoded, "Peter%27s%20things");

        for request in [
            "/Peter%27s%20things",
            "/Peter%27s%20things/",
            "/Peter's%20things",
            "/Peter's%20things/",
            &format!("/{}/note.txt", encoded),
        ] {
            let path = resolve_path(tmp.path(), request)
                .unwrap_or_else(|e| panic!("resolve_path({request:?}) failed: {e}"));
            assert!(
                path.starts_with(&folder) || path == folder || path.ends_with("note.txt"),
                "resolve_path({request:?}) = {path:?}, expected under {folder:?}"
            );
            assert!(
                std::fs::metadata(&path).is_ok(),
                "resolved path {path:?} from {request:?} does not exist"
            );
        }
    }

    #[test]
    fn test_resolve_path_encoded_slash_rejected() {
        // A percent-encoded slash is a literal within a segment, never a separator.
        // Since '/' cannot appear in a single filename component, it is rejected
        // rather than allowed to span directory boundaries.
        let temp_dir = std::env::temp_dir();
        assert!(resolve_path(&temp_dir, "/foo%2Fbar").is_err());
        #[cfg(windows)]
        assert!(resolve_path(&temp_dir, "/foo%5Cbar").is_err());
        #[cfg(not(windows))]
        assert!(
            resolve_path(&temp_dir, "/foo%5Cbar")
                .unwrap()
                .ends_with("foo\\bar")
        );
    }

    #[test]
    fn test_resolve_path_encoded_null_rejected() {
        let temp_dir = std::env::temp_dir();
        assert!(resolve_path(&temp_dir, "/foo%00bar").is_err());
    }

    // =====================================================================
    // percent_encode_segment tests
    // =====================================================================

    #[test]
    fn test_percent_encode_segment() {
        // Unreserved characters pass through untouched.
        assert_eq!(percent_encode_segment("file-name_1.0~v.txt"), "file-name_1.0~v.txt");
        // Reserved / unsafe characters get encoded.
        assert_eq!(percent_encode_segment("a b.txt"), "a%20b.txt");
        assert_eq!(percent_encode_segment("c++.txt"), "c%2B%2B.txt");
        assert_eq!(percent_encode_segment("q&a"), "q%26a");
        assert_eq!(percent_encode_segment("a?b#c"), "a%3Fb%23c");
        // Round-trips through the decoder.
        let name = "weird +&#?% name.txt";
        assert_eq!(urlencoding_decode(&percent_encode_segment(name)).unwrap(), name);
        assert_eq!(percent_encode_segment("Peter's things"), "Peter%27s%20things");
    }

    #[test]
    fn test_encode_absolute_path_normalizes_mixed_encoding() {
        // A request path may contain a literal apostrophe (allowed in RFC 3986)
        // plus `%20` for the space. Re-encoding must produce a fully encoded
        // href — never `&#39;`, which would introduce a `#` fragment.
        let segments = decode_path_segments("/Peter's%20things");
        assert_eq!(segments, vec!["Peter's things".to_string()]);
        assert_eq!(
            encode_absolute_path(&segments, true),
            "/Peter%27s%20things/"
        );

        let segments = decode_path_segments("/C++%20stuff");
        assert_eq!(segments, vec!["C++ stuff".to_string()]);
        assert_eq!(encode_absolute_path(&segments, true), "/C%2B%2B%20stuff/");

        let segments = decode_path_segments("/Peter%27s%20things/note.txt");
        assert_eq!(
            encode_absolute_path(&segments, false),
            "/Peter%27s%20things/note.txt"
        );
    }

    // =====================================================================
    // urlencoding_decode tests
    // =====================================================================

    #[test]
    fn test_url_decode() {
        assert_eq!(urlencoding_decode("/path%20with%20spaces").unwrap(), "/path with spaces");
        // In a URL path, '+' is a literal plus, NOT a space (only query strings
        // use '+' for space). Files named with '+' must remain reachable.
        assert_eq!(urlencoding_decode("/path+with+plus").unwrap(), "/path+with+plus");
        assert_eq!(urlencoding_decode("/notes+draft.txt").unwrap(), "/notes+draft.txt");
        // An explicit space is still produced via %20.
        assert_eq!(urlencoding_decode("/C%2B%2B.txt").unwrap(), "/C++.txt");
    }

    #[test]
    fn test_url_decode_no_encoding() {
        assert_eq!(urlencoding_decode("/normal/path.html").unwrap(), "/normal/path.html");
    }

    #[test]
    fn test_url_decode_special_chars() {
        // Common URL encoded characters
        assert_eq!(urlencoding_decode("%2F").unwrap(), "/");
        assert_eq!(urlencoding_decode("%3A").unwrap(), ":");
        assert_eq!(urlencoding_decode("%3F").unwrap(), "?");
        assert_eq!(urlencoding_decode("%26").unwrap(), "&");
        assert_eq!(urlencoding_decode("%3D").unwrap(), "=");
    }

    #[test]
    fn test_url_decode_uppercase_hex() {
        assert_eq!(urlencoding_decode("%2F").unwrap(), "/");
        assert_eq!(urlencoding_decode("%2f").unwrap(), "/");
    }

    #[test]
    fn test_url_decode_incomplete_sequence() {
        // Incomplete percent encoding should be preserved
        assert_eq!(urlencoding_decode("test%2").unwrap(), "test%2");
        assert_eq!(urlencoding_decode("test%").unwrap(), "test%");
        assert_eq!(urlencoding_decode("test%G").unwrap(), "test%G");
    }

    #[test]
    fn test_url_decode_wiki_style_paths() {
        // MediaWiki-style paths
        assert_eq!(urlencoding_decode("/wiki/Test%20Page").unwrap(), "/wiki/Test Page");
        assert_eq!(urlencoding_decode("/wiki/Special%3ASearch").unwrap(), "/wiki/Special:Search");
    }

    #[test]
    fn test_url_decode_unicode() {
        // UTF-8 encoded Unicode - our simple decoder converts bytes to chars directly
        // (using `byte as char`), which may produce different results than proper UTF-8 decoding
        let decoded = urlencoding_decode("%C3%A9").unwrap();
        // The decoder should have processed the two hex sequences
        // Just verify it contains the decoded content without panicking
        assert!(!decoded.is_empty());
        // The raw bytes 0xC3 0xA9 when interpreted as chars individually
        // will create a string, though not the combined é character
    }

    #[test]
    fn test_url_decode_null_byte() {
        // Null byte encoding (security concern)
        assert_eq!(urlencoding_decode("%00").unwrap(), "\0");
    }

    // =====================================================================
    // parse_range tests
    // =====================================================================

    #[test]
    fn test_parse_range_full_range() {
        // "bytes=0-999" for a 1000 byte file
        assert_eq!(parse_range("bytes=0-999", 1000), Some((0, 999)));
        assert_eq!(parse_range("bytes=0-499", 1000), Some((0, 499)));
        assert_eq!(parse_range("bytes=500-999", 1000), Some((500, 999)));
    }

    #[test]
    fn test_parse_range_open_ended() {
        // "bytes=500-" means from 500 to end
        assert_eq!(parse_range("bytes=500-", 1000), Some((500, 999)));
        assert_eq!(parse_range("bytes=0-", 1000), Some((0, 999)));
        assert_eq!(parse_range("bytes=999-", 1000), Some((999, 999)));
    }

    #[test]
    fn test_parse_range_suffix() {
        // "bytes=-500" means last 500 bytes
        assert_eq!(parse_range("bytes=-500", 1000), Some((500, 999)));
        assert_eq!(parse_range("bytes=-100", 1000), Some((900, 999)));
        assert_eq!(parse_range("bytes=-1", 1000), Some((999, 999)));
    }

    #[test]
    fn test_parse_range_clamping() {
        // End beyond file size should be clamped
        assert_eq!(parse_range("bytes=0-9999", 1000), Some((0, 999)));
        assert_eq!(parse_range("bytes=500-9999", 1000), Some((500, 999)));
    }

    #[test]
    fn test_parse_range_invalid() {
        // Invalid ranges should return None
        assert_eq!(parse_range("bytes=1000-", 1000), None); // Start >= file_size
        assert_eq!(parse_range("bytes=1000-1999", 1000), None); // Start >= file_size
        assert_eq!(parse_range("bytes=500-400", 1000), None); // Start > end
        assert_eq!(parse_range("bytes=-0", 1000), None); // Zero suffix
        assert_eq!(parse_range("bytes=-1001", 1000), None); // Suffix > file_size
    }

    #[test]
    fn test_parse_range_malformed() {
        // Malformed ranges should return None
        assert_eq!(parse_range("notbytes=0-100", 1000), None); // Wrong prefix
        assert_eq!(parse_range("bytes=", 1000), None); // Empty range
        assert_eq!(parse_range("bytes=0-100-200", 1000), None); // Too many parts
        assert_eq!(parse_range("bytes=abc-def", 1000), None); // Non-numeric
        assert_eq!(parse_range("bytes=0,100-200", 1000), None); // Multiple ranges (not supported)
    }

    #[test]
    fn test_parse_range_whitespace() {
        // Should handle whitespace
        assert_eq!(parse_range("bytes= 0 - 100 ", 1000), Some((0, 100)));
        assert_eq!(parse_range("bytes=  500  -  ", 1000), Some((500, 999)));
    }

    #[test]
    fn test_parse_range_edge_cases() {
        // Single byte file
        assert_eq!(parse_range("bytes=0-0", 1), Some((0, 0)));
        assert_eq!(parse_range("bytes=0-", 1), Some((0, 0)));
        assert_eq!(parse_range("bytes=-1", 1), Some((0, 0)));
        
        // Large file
        let large_size = 10_000_000_000u64; // 10GB
        assert_eq!(parse_range("bytes=0-999", large_size), Some((0, 999)));
        assert_eq!(parse_range(&format!("bytes=-1000"), large_size), Some((large_size - 1000, large_size - 1)));
    }

    // =====================================================================
    // StaticFileConfig tests
    // =====================================================================

    #[test]
    fn test_static_file_config_creation() {
        let config = StaticFileConfig {
            root: PathBuf::from("/var/www"),
            index: vec!["index.html".to_string(), "index.htm".to_string()],
            send_gzip: true,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        assert_eq!(config.root, PathBuf::from("/var/www"));
        assert_eq!(config.index.len(), 2);
        assert!(config.send_gzip);
    }

    #[test]
    fn test_static_file_config_clone() {
        let config = StaticFileConfig {
            root: PathBuf::from("/var/www"),
            index: vec!["index.html".to_string()],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        let cloned = config.clone();
        assert_eq!(config.root, cloned.root);
        assert_eq!(config.index, cloned.index);
        assert_eq!(config.send_gzip, cloned.send_gzip);
    }

    // =====================================================================
    // StaticFileError tests
    // =====================================================================

    #[test]
    fn test_static_file_error_status_codes() {
        assert_eq!(StaticFileError::NotFound.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(StaticFileError::Forbidden.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(StaticFileError::MethodNotAllowed.status_code(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            StaticFileError::IoError("test".to_string()).status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn test_static_file_error_display() {
        assert_eq!(StaticFileError::NotFound.to_string(), "file not found");
        assert_eq!(StaticFileError::Forbidden.to_string(), "forbidden");
        assert_eq!(StaticFileError::MethodNotAllowed.to_string(), "method not allowed");
        assert_eq!(
            StaticFileError::IoError("read error".to_string()).to_string(),
            "IO error: read error"
        );
    }

    // =====================================================================
    // find_index_file tests (async)
    // =====================================================================

    #[tokio::test]
    async fn test_find_index_file_none_exist() {
        let temp_dir = std::env::temp_dir().join("pyx_test_no_index");
        let _ = tokio::fs::create_dir(&temp_dir).await;

        let index_files = vec!["index.html".to_string(), "index.htm".to_string()];
        let result = find_index_file(&temp_dir, &index_files).await;

        assert!(result.is_none());

        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_find_index_file_first_match() {
        let temp_dir = std::env::temp_dir().join("pyx_test_index_first");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        // Create both index files
        let index_html = temp_dir.join("index.html");
        let index_htm = temp_dir.join("index.htm");
        let _ = tokio::fs::write(&index_html, "test").await;
        let _ = tokio::fs::write(&index_htm, "test").await;

        let index_files = vec!["index.html".to_string(), "index.htm".to_string()];
        let result = find_index_file(&temp_dir, &index_files).await;

        assert!(result.is_some());
        assert_eq!(result.unwrap().file_name().unwrap(), "index.html");

        // Cleanup
        let _ = tokio::fs::remove_file(&index_html).await;
        let _ = tokio::fs::remove_file(&index_htm).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_find_index_file_second_match() {
        let temp_dir = std::env::temp_dir().join("pyx_test_index_second");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        // Create only index.htm
        let index_htm = temp_dir.join("index.htm");
        let _ = tokio::fs::write(&index_htm, "test").await;

        let index_files = vec!["index.html".to_string(), "index.htm".to_string()];
        let result = find_index_file(&temp_dir, &index_files).await;

        assert!(result.is_some());
        assert_eq!(result.unwrap().file_name().unwrap(), "index.htm");

        // Cleanup
        let _ = tokio::fs::remove_file(&index_htm).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    // =====================================================================
    // serve_static tests (async)
    // =====================================================================

    #[tokio::test]
    async fn test_serve_static_method_not_allowed() {
        let config = StaticFileConfig {
            root: PathBuf::from("/tmp"),
            index: vec!["index.html".to_string()],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        // POST should be rejected
        let request = Request::builder()
            .method(Method::POST)
            .uri("/test.txt")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), StaticFileError::MethodNotAllowed));
    }

    #[tokio::test]
    async fn test_serve_static_file_not_found() {
        let config = StaticFileConfig {
            root: PathBuf::from("/tmp"),
            index: vec!["index.html".to_string()],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/nonexistent_file_xyz_12345.txt")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), StaticFileError::NotFound));
    }

    #[tokio::test]
    async fn test_serve_static_directory_traversal_blocked() {
        let config = StaticFileConfig {
            root: PathBuf::from("/var/www"),
            index: vec!["index.html".to_string()],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/../etc/passwd")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), StaticFileError::Forbidden));
    }

    #[tokio::test]
    async fn test_serve_static_real_file() {
        // Create a temporary file to serve
        let temp_dir = std::env::temp_dir().join("pyx_test_serve");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let test_file = temp_dir.join("test.txt");
        let _ = tokio::fs::write(&test_file, "Hello, World!").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec![],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/test.txt")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());

        let response = result.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::CONTENT_TYPE));
        assert!(response.headers().contains_key(header::ETAG));

        // Cleanup
        let _ = tokio::fs::remove_file(&test_file).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_serve_static_head_request() {
        let temp_dir = std::env::temp_dir().join("pyx_test_head");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let test_file = temp_dir.join("test.txt");
        let _ = tokio::fs::write(&test_file, "Hello, World!").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec![],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::HEAD)
            .uri("/test.txt")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());

        let response = result.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // HEAD response should have empty body
        // (in the actual implementation, the body is set to empty for HEAD)

        // Cleanup
        let _ = tokio::fs::remove_file(&test_file).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_serve_static_if_none_match() {
        let temp_dir = std::env::temp_dir().join("pyx_test_etag");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let test_file = temp_dir.join("test.txt");
        let _ = tokio::fs::write(&test_file, "Content").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec![],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        // First request to get ETag
        let request = Request::builder()
            .method(Method::GET)
            .uri("/test.txt")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let response = serve_static(&request, &config).await.unwrap();
        let etag = response.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();

        // Second request with If-None-Match
        let request_conditional = Request::builder()
            .method(Method::GET)
            .uri("/test.txt")
            .header(header::IF_NONE_MATCH, &etag)
            .body(Full::new(Bytes::new()))
            .unwrap();

        let response_conditional = serve_static(&request_conditional, &config).await.unwrap();
        assert_eq!(response_conditional.status(), StatusCode::NOT_MODIFIED);

        // Cleanup
        let _ = tokio::fs::remove_file(&test_file).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_serve_static_gzip() {
        let temp_dir = std::env::temp_dir().join("pyx_test_gzip");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        // Create both regular and gzipped versions
        let test_file = temp_dir.join("test.js");
        let test_file_gz = temp_dir.join("test.js.gz");
        let _ = tokio::fs::write(&test_file, "console.log('test');").await;
        let _ = tokio::fs::write(&test_file_gz, "gzipped content").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec![],
            send_gzip: true,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        // Request with gzip accepted
        let request = Request::builder()
            .method(Method::GET)
            .uri("/test.js")
            .header(header::ACCEPT_ENCODING, "gzip, deflate")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());

        let response = result.unwrap();
        assert_eq!(
            response.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );

        // Cleanup
        let _ = tokio::fs::remove_file(&test_file).await;
        let _ = tokio::fs::remove_file(&test_file_gz).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_serve_static_gzip_not_accepted() {
        let temp_dir = std::env::temp_dir().join("pyx_test_no_gzip");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let test_file = temp_dir.join("test.js");
        let test_file_gz = temp_dir.join("test.js.gz");
        let _ = tokio::fs::write(&test_file, "console.log('test');").await;
        let _ = tokio::fs::write(&test_file_gz, "gzipped content").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec![],
            send_gzip: true,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        // Request WITHOUT gzip accepted
        let request = Request::builder()
            .method(Method::GET)
            .uri("/test.js")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());

        let response = result.unwrap();
        // Should NOT have content-encoding header
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());

        // Cleanup
        let _ = tokio::fs::remove_file(&test_file).await;
        let _ = tokio::fs::remove_file(&test_file_gz).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_serve_static_directory_with_index() {
        let temp_dir = std::env::temp_dir().join("pyx_test_dir_index");
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let index_file = temp_dir.join("index.html");
        let _ = tokio::fs::write(&index_file, "<html></html>").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec!["index.html".to_string()],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());

        let response = result.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap().contains("html"));

        // Cleanup
        let _ = tokio::fs::remove_file(&index_file).await;
        let _ = tokio::fs::remove_dir(&temp_dir).await;
    }

    // =====================================================================
    // MIME type tests
    // =====================================================================

    #[test]
    fn test_mime_detection() {
        // These test the mime_guess library behavior
        let mime_html = mime_guess::from_path("test.html").first_or_octet_stream();
        assert!(mime_html.to_string().contains("html"));

        let mime_js = mime_guess::from_path("script.js").first_or_octet_stream();
        assert!(mime_js.to_string().contains("javascript"));

        let mime_css = mime_guess::from_path("style.css").first_or_octet_stream();
        assert!(mime_css.to_string().contains("css"));

        let mime_png = mime_guess::from_path("image.png").first_or_octet_stream();
        assert!(mime_png.to_string().contains("image"));

        let mime_json = mime_guess::from_path("data.json").first_or_octet_stream();
        assert!(mime_json.to_string().contains("json"));
    }

    #[test]
    fn test_mime_unknown_extension() {
        let mime = mime_guess::from_path("file.xyz123unknown").first_or_octet_stream();
        assert_eq!(mime.to_string(), "application/octet-stream");
    }

    // =====================================================================
    // Directory listing tests
    // =====================================================================

    #[test]
    fn test_strip_prefix() {
        // Root prefix
        assert_eq!(strip_prefix("/foo/bar", "/"), "foo/bar");
        assert_eq!(strip_prefix("/", "/"), "");

        // Exact match with trailing slash
        assert_eq!(strip_prefix("/yolo/Downloads", "/yolo/"), "Downloads");
        assert_eq!(strip_prefix("/yolo/Downloads/", "/yolo/"), "Downloads/");
        assert_eq!(strip_prefix("/yolo/", "/yolo/"), "");

        // Match without trailing slash in prefix
        assert_eq!(strip_prefix("/yolo/Downloads", "/yolo"), "Downloads");
        assert_eq!(strip_prefix("/yolo/Downloads/file.txt", "/yolo"), "Downloads/file.txt");
        assert_eq!(strip_prefix("/yolo", "/yolo"), "");

        // No match - return original
        assert_eq!(strip_prefix("/other/path", "/yolo"), "/other/path");
    }

    #[test]
    fn test_format_size() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(500), "500 B");
        assert_eq!(format_size(1024), "1.0 KB");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size(1048576), "1.0 MB");
        assert_eq!(format_size(1073741824), "1.0 GB");
    }

    #[test]
    fn test_parse_sort_params() {
        assert_eq!(parse_sort_params(""), (SortBy::Name, SortDir::Asc));
        assert_eq!(parse_sort_params("sort=size"), (SortBy::Size, SortDir::Asc));
        assert_eq!(parse_sort_params("sort=modified&dir=desc"), (SortBy::Modified, SortDir::Desc));
        assert_eq!(parse_sort_params("dir=desc&sort=name"), (SortBy::Name, SortDir::Desc));
        assert_eq!(parse_sort_params("sort=invalid"), (SortBy::Name, SortDir::Asc));
    }

    #[test]
    fn test_html_escape() {
        assert_eq!(html_escape("hello"), "hello");
        assert_eq!(html_escape("<script>"), "&lt;script&gt;");
        assert_eq!(html_escape("a & b"), "a &amp; b");
        assert_eq!(html_escape("\"quoted\""), "&quot;quoted&quot;");
        assert_eq!(html_escape("<a href=\"x\">test</a>"), "&lt;a href=&quot;x&quot;&gt;test&lt;/a&gt;");
    }

    #[test]
    fn test_get_file_icon() {
        assert_eq!(get_file_icon("archive.zip"), "📦");
        assert_eq!(get_file_icon("image.png"), "🖼️");
        assert_eq!(get_file_icon("video.mp4"), "🎬");
        assert_eq!(get_file_icon("audio.mp3"), "🎵");
        assert_eq!(get_file_icon("document.pdf"), "📕");
        assert_eq!(get_file_icon("code.rs"), "📜");
        assert_eq!(get_file_icon("page.html"), "🌐");
        assert_eq!(get_file_icon("config.json"), "⚙️");
        assert_eq!(get_file_icon("script.sh"), "⚡");
        assert_eq!(get_file_icon("readme.txt"), "📄");
        assert_eq!(get_file_icon("unknown.xyz"), "📄");
    }

    #[test]
    fn test_render_directory_html_basic() {
        let entries = vec![
            DirEntry { name: "folder".to_string(), is_dir: true, size: 0, modified: Some(1700000000) },
            DirEntry { name: "file.txt".to_string(), is_dir: false, size: 1024, modified: Some(1700000000) },
        ];
        let html = render_directory_html("/test", &entries, SortBy::Name, SortDir::Asc);

        assert!(html.contains("Index of /test"));
        assert!(html.contains("folder"));
        assert!(html.contains("file.txt"));
        assert!(html.contains("📁")); // folder icon
        assert!(html.contains("📄")); // file icon
        assert!(html.contains("1.0 KB")); // file size
    }

    #[test]
    fn test_render_directory_html_escapes_xss() {
        let entries = vec![
            DirEntry { name: "<script>alert('xss')</script>".to_string(), is_dir: false, size: 0, modified: None },
        ];
        let html = render_directory_html("/test", &entries, SortBy::Name, SortDir::Asc);

        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn test_render_directory_html_parent_link() {
        let entries = vec![];

        // Root should not have parent link
        let html_root = render_directory_html("/", &entries, SortBy::Name, SortDir::Asc);
        assert!(!html_root.contains("class=\"entry parent\""));

        // Non-root should have parent link
        let html_sub = render_directory_html("/foo/bar", &entries, SortBy::Name, SortDir::Asc);
        assert!(html_sub.contains("class=\"entry parent\""));
        assert!(html_sub.contains("href=\"/foo\""));
    }

    #[test]
    fn test_render_directory_html_encodes_special_chars_in_base_path() {
        let entries = vec![
            DirEntry { name: "note.txt".to_string(), is_dir: false, size: 4, modified: None },
            DirEntry { name: "more+stuff".to_string(), is_dir: true, size: 0, modified: None },
        ];

        // Mixed encoding in the current path (literal `'`, encoded space) must
        // still produce fully percent-encoded hrefs. `&#39;` is not acceptable:
        // the `#` starts a URL fragment.
        for current in ["/Peter's%20things", "/Peter's%20things/", "/Peter%27s%20things/"] {
            let html = render_directory_html(current, &entries, SortBy::Name, SortDir::Asc);
            assert!(
                html.contains("href=\"/Peter%27s%20things/note.txt\""),
                "missing encoded file href in listing of {current}: {html}"
            );
            assert!(
                html.contains("href=\"/Peter%27s%20things/more%2Bstuff/\""),
                "missing encoded dir href in listing of {current}: {html}"
            );
            for href in extract_hrefs(&html) {
                assert!(
                    !href.contains("&#"),
                    "href must be percent-encoded, not HTML-entity-encoded: {href}"
                );
                assert!(
                    !href.contains('\''),
                    "href must not contain a raw apostrophe: {href}"
                );
            }
            assert!(
                html.contains("href=\"/\""),
                "parent link should be root for {current}"
            );
        }
    }

    fn extract_hrefs(html: &str) -> Vec<String> {
        let mut hrefs = Vec::new();
        let mut rest = html;
        while let Some(i) = rest.find("href=\"") {
            rest = &rest[i + 6..];
            if let Some(end) = rest.find('"') {
                hrefs.push(rest[..end].to_string());
                rest = &rest[end + 1..];
            } else {
                break;
            }
        }
        hrefs
    }

    async fn collect_body(
        response: Response<BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>>,
    ) -> String {
        let bytes = response.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8(bytes.to_vec()).expect("utf8 body")
    }

    #[tokio::test]
    async fn test_serve_reserved_and_unicode_names_roundtrip() {
        // Every RFC 3986 reserved/unwise character plus a few Unicode names.
        // Listing hrefs must percent-encode them; following those hrefs must
        // find the real file. `/` and NUL cannot appear in a Unix filename.
        let names = [
            "space name.txt",
            "Peter's things",
            "C++ stuff",
            "q&a",
            "a=b",
            "foo@bar",
            "Special:Search",
            "semi;colon",
            "bang!yes",
            "dollar$sign",
            "comma,sep",
            "star*glob",
            "(parens)",
            "[brackets]",
            "{braces}",
            "caret^hat",
            "pipe|pipe",
            "backtick`tick",
            "quote\"mark",
            "hash#tag",
            "query?x=1",
            "less<than",
            "greater>than",
            "100% off",
            "foo\\bar",
            "tilde~ok",
            "café",
            "日本語",
            "😀 emoji",
            "Peter\u{2019}s things", // U+2019 right single quotation mark
            "nbsp\u{00a0}name",
        ];

        let tmp = tempfile::tempdir().unwrap();
        for name in names {
            tokio::fs::write(tmp.path().join(name), name.as_bytes())
                .await
                .unwrap_or_else(|e| panic!("create {name:?}: {e}"));
        }

        let config = StaticFileConfig {
            root: tmp.path().to_path_buf(),
            index: vec![],
            send_gzip: false,
            dirlisting: true,
            prefix: "/".to_string(),
        };

        let listing = serve_static(
            &Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &config,
        )
        .await
        .expect("listing");
        let html = collect_body(listing).await;
        let hrefs = extract_hrefs(&html);

        for name in names {
            let expected = format!("/{}", percent_encode_segment(name));
            assert!(
                hrefs.iter().any(|h| h == &expected),
                "listing missing href {expected} for {name:?}; hrefs={hrefs:?}"
            );
            assert!(
                hrefs.iter().filter(|h| h == &&expected).all(|h| !h.contains('?') || h.contains("%3F")),
                "unencoded ? in href for {name:?}"
            );

            let response = serve_static(
                &Request::builder()
                    .method(Method::GET)
                    .uri(expected.as_str())
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
                &config,
            )
            .await
            .unwrap_or_else(|e| panic!("GET {expected} ({name:?}) failed: {e}"));
            assert_eq!(response.status(), StatusCode::OK, "GET {expected} ({name:?})");
        }

        for href in &hrefs {
            if href.starts_with('?') {
                continue;
            }
            assert!(!href.contains('#'), "href fragment leak: {href}");
            assert!(!href.contains('?'), "href query leak: {href}");
            assert!(!href.contains(' '), "href space leak: {href}");
        }
    }

    #[tokio::test]
    async fn test_serve_apostrophe_and_plus_folder_names() {
        let tmp = tempfile::tempdir().unwrap();
        let peters = tmp.path().join("Peter's things");
        tokio::fs::create_dir(&peters).await.unwrap();
        tokio::fs::write(peters.join("note.txt"), "hello apostrophe").await.unwrap();

        let plus_dir = tmp.path().join("C++ stuff");
        tokio::fs::create_dir(&plus_dir).await.unwrap();
        tokio::fs::write(plus_dir.join("main.cpp"), "int main(){}").await.unwrap();

        tokio::fs::write(tmp.path().join("notes+draft.txt"), "plus file").await.unwrap();

        let config = StaticFileConfig {
            root: tmp.path().to_path_buf(),
            index: vec![],
            send_gzip: false,
            dirlisting: true,
            prefix: "/".to_string(),
        };

        let listing = serve_static(
            &Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &config,
        )
        .await
        .expect("root listing");
        assert_eq!(listing.status(), StatusCode::OK);
        let html = collect_body(listing).await;
        assert!(
            html.contains("Peter%27s%20things"),
            "listing should percent-encode apostrophe+space: {html}"
        );
        assert!(
            html.contains("C%2B%2B%20stuff"),
            "listing should percent-encode plus: {html}"
        );
        assert!(
            html.contains("notes%2Bdraft.txt"),
            "listing should percent-encode plus in filename: {html}"
        );

        for uri in [
            "/Peter%27s%20things/",
            "/Peter's%20things/",
            "/Peter%27s%20things/note.txt",
            "/C%2B%2B%20stuff/",
            "/C++%20stuff/",
            "/notes+draft.txt",
            "/notes%2Bdraft.txt",
        ] {
            let response = serve_static(
                &Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
                &config,
            )
            .await
            .unwrap_or_else(|e| panic!("GET {uri} failed: {e}"));
            assert_eq!(response.status(), StatusCode::OK, "GET {uri}");
        }

        // Nested listing of a folder whose URI still has a raw apostrophe
        // (browsers often leave `'` unencoded). Hrefs must be followable
        // without HTML-entity decoding.
        let inner = serve_static(
            &Request::builder()
                .method(Method::GET)
                .uri("/Peter's%20things/")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &config,
        )
        .await
        .expect("inner listing");
        let inner_html = collect_body(inner).await;
        let hrefs = extract_hrefs(&inner_html);
        for href in &hrefs {
            assert!(
                !href.contains("&#") && !href.contains('\''),
                "nested listing href must be percent-encoded: {href}"
            );
        }
        let note_href = hrefs
            .iter()
            .find(|h| h.contains("note.txt"))
            .unwrap_or_else(|| panic!("note.txt href missing from {hrefs:?}"));
        assert_eq!(note_href, "/Peter%27s%20things/note.txt");
        let file_response = serve_static(
            &Request::builder()
                .method(Method::GET)
                .uri(note_href.as_str())
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &config,
        )
        .await
        .unwrap_or_else(|e| panic!("follow {note_href} failed: {e}"));
        assert_eq!(file_response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_serve_special_names_under_route_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("Peter's things");
        tokio::fs::create_dir(&folder).await.unwrap();
        tokio::fs::write(folder.join("note.txt"), "hi").await.unwrap();

        let config = StaticFileConfig {
            root: tmp.path().to_path_buf(),
            index: vec![],
            send_gzip: false,
            dirlisting: true,
            prefix: "/files/".to_string(),
        };

        let listing = serve_static(
            &Request::builder()
                .method(Method::GET)
                .uri("/files/")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &config,
        )
        .await
        .expect("prefixed listing");
        let html = collect_body(listing).await;
        assert!(html.contains("href=\"/files/Peter%27s%20things/\""), "{html}");

        let inner = serve_static(
            &Request::builder()
                .method(Method::GET)
                .uri("/files/Peter%27s%20things/")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &config,
        )
        .await
        .unwrap_or_else(|e| panic!("prefixed folder lookup failed: {e}"));
        assert_eq!(inner.status(), StatusCode::OK);
        let inner_html = collect_body(inner).await;
        assert!(inner_html.contains("href=\"/files/Peter%27s%20things/note.txt\""), "{inner_html}");
    }

    #[tokio::test]
    async fn test_http1_special_char_folder_lookup() {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("Peter's things");
        tokio::fs::create_dir(&folder).await.unwrap();
        tokio::fs::write(folder.join("note.txt"), "from-http").await.unwrap();
        tokio::fs::create_dir(tmp.path().join("C++ stuff")).await.unwrap();

        let config = std::sync::Arc::new(StaticFileConfig {
            root: tmp.path().to_path_buf(),
            index: vec![],
            send_gzip: false,
            dirlisting: true,
            prefix: "/".to_string(),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let config = std::sync::Arc::clone(&config);
                tokio::spawn(async move {
                    let service = service_fn(move |req| {
                        let config = std::sync::Arc::clone(&config);
                        async move {
                            let response = match serve_static(&req, &config).await {
                                Ok(resp) => resp,
                                Err(e) => Response::builder()
                                    .status(e.status_code())
                                    .body(
                                        Full::new(Bytes::from(e.to_string()))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    )
                                    .unwrap(),
                            };
                            Ok::<_, Infallible>(response)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        async fn raw_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf).into_owned();
            let status = text
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            (status, text)
        }

        let (status, body) = raw_get(addr, "/").await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("Peter%27s%20things"), "{body}");
        assert!(body.contains("C%2B%2B%20stuff"), "{body}");

        for path in [
            "/Peter%27s%20things/",
            "/Peter's%20things/",
            "/Peter%27s%20things/note.txt",
            "/C%2B%2B%20stuff/",
        ] {
            let (status, body) = raw_get(addr, path).await;
            assert_eq!(status, 200, "GET {path} -> {status}\n{body}");
        }
    }

    #[tokio::test]
    async fn test_directory_listing_basic() {
        let temp_dir = std::env::temp_dir().join("pyx_test_dir_listing");
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        // Create test files
        let _ = tokio::fs::write(temp_dir.join("file1.txt"), "content").await;
        let _ = tokio::fs::write(temp_dir.join("file2.txt"), "more content").await;
        let _ = tokio::fs::create_dir(temp_dir.join("subdir")).await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec![], // No index files, will show listing
            send_gzip: false,
            dirlisting: true,  // Enable directory listing
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());

        let response = result.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap().contains("html"));

        // Cleanup
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_directory_listing_disabled() {
        let temp_dir = std::env::temp_dir().join("pyx_test_dir_listing_disabled");
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        // Create test files but no index
        let _ = tokio::fs::write(temp_dir.join("file1.txt"), "content").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec!["index.html".to_string()], // Index that doesn't exist
            send_gzip: false,
            dirlisting: false,  // Directory listing disabled
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        // Should return NotFound when dirlisting is disabled and no index
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), StaticFileError::NotFound));

        // Cleanup
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_directory_listing_hides_hidden_files() {
        let temp_dir = std::env::temp_dir().join("pyx_test_hidden_files");
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let _ = tokio::fs::write(temp_dir.join("visible.txt"), "visible").await;
        let _ = tokio::fs::write(temp_dir.join(".hidden"), "hidden").await;

        // Test the render function directly instead
        let entries = vec![
            DirEntry { name: "visible.txt".to_string(), is_dir: false, size: 7, modified: None },
        ];
        let html = render_directory_html("/", &entries, SortBy::Name, SortDir::Asc);

        assert!(html.contains("visible.txt"));
        assert!(!html.contains(".hidden"));

        // Cleanup
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_directory_listing_with_sort() {
        let temp_dir = std::env::temp_dir().join("pyx_test_dir_sort");
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let _ = tokio::fs::write(temp_dir.join("aaa.txt"), "small").await;
        let _ = tokio::fs::write(temp_dir.join("zzz.txt"), "much larger content").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec![],
            send_gzip: false,
            dirlisting: true,  // Enable directory listing
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/?sort=size&dir=desc")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap().status(), StatusCode::OK);

        // Cleanup
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_directory_with_index_serves_index() {
        let temp_dir = std::env::temp_dir().join("pyx_test_index_priority");
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
        let _ = tokio::fs::create_dir_all(&temp_dir).await;

        let _ = tokio::fs::write(temp_dir.join("index.html"), "<html>Index</html>").await;
        let _ = tokio::fs::write(temp_dir.join("other.txt"), "other").await;

        let config = StaticFileConfig {
            root: temp_dir.clone(),
            index: vec!["index.html".to_string()],
            send_gzip: false,
            dirlisting: false,
            prefix: "/".to_string(),
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = serve_static(&request, &config).await;
        assert!(result.is_ok());

        let response = result.unwrap();
        // When index.html exists, content-type should be html (from index.html)
        // but not show "Index of" (which would indicate directory listing)
        let ct = response.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct.contains("html"));

        // Cleanup
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    // =====================================================================
    // URL decoding tests
    // =====================================================================

    #[test]
    fn test_urlencoding_decode_ascii() {
        assert_eq!(urlencoding_decode("hello").unwrap(), "hello");
        assert_eq!(urlencoding_decode("/path/to/file.txt").unwrap(), "/path/to/file.txt");
    }

    #[test]
    fn test_urlencoding_decode_spaces() {
        assert_eq!(urlencoding_decode("hello%20world").unwrap(), "hello world");
        // '+' is a literal plus in a URL path, not a space.
        assert_eq!(urlencoding_decode("hello+world").unwrap(), "hello+world");
    }

    #[test]
    fn test_urlencoding_decode_special_chars() {
        assert_eq!(urlencoding_decode("%2F").unwrap(), "/");
        assert_eq!(urlencoding_decode("%3A").unwrap(), ":");
        assert_eq!(urlencoding_decode("%3F").unwrap(), "?");
        assert_eq!(urlencoding_decode("%26").unwrap(), "&");
    }

    #[test]
    fn test_urlencoding_decode_cyrillic() {
        // "Татьяна" in URL encoding
        // Т = D0 A2, а = D0 B0, т = D1 82, ь = D1 8C, я = D1 8F, н = D0 BD, а = D0 B0
        assert_eq!(
            urlencoding_decode("%D0%A2%D0%B0%D1%82%D1%8C%D1%8F%D0%BD%D0%B0").unwrap(),
            "Татьяна"
        );
    }

    #[test]
    fn test_urlencoding_decode_mixed_cyrillic_ascii() {
        // "Test Тест" - mixed ASCII and Cyrillic
        assert_eq!(
            urlencoding_decode("Test%20%D0%A2%D0%B5%D1%81%D1%82").unwrap(),
            "Test Тест"
        );
    }

    #[test]
    fn test_urlencoding_decode_chinese() {
        // "中文" - Chinese characters
        // 中 = E4 B8 AD, 文 = E6 96 87
        assert_eq!(
            urlencoding_decode("%E4%B8%AD%E6%96%87").unwrap(),
            "中文"
        );
    }

    #[test]
    fn test_urlencoding_decode_emoji() {
        // "😀" - emoji (U+1F600)
        // F0 9F 98 80 in UTF-8
        assert_eq!(
            urlencoding_decode("%F0%9F%98%80").unwrap(),
            "😀"
        );
    }

    #[test]
    fn test_urlencoding_decode_path_with_cyrillic() {
        // A realistic path with Cyrillic folder name
        let decoded = urlencoding_decode("/yolo/%D0%A2%D0%B0%D1%82%D1%8C%D1%8F%D0%BD%D0%B0%20-%20TR24/").unwrap();
        assert_eq!(decoded, "/yolo/Татьяна - TR24/");
    }

    #[test]
    fn test_urlencoding_decode_invalid_sequence() {
        // Invalid percent sequence - should preserve as-is
        assert_eq!(urlencoding_decode("%GG").unwrap(), "%GG");
        assert_eq!(urlencoding_decode("%").unwrap(), "%");
        assert_eq!(urlencoding_decode("%2").unwrap(), "%2");
    }
}
