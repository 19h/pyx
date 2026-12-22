//! Canonical request paths.
//!
//! Routing, authorisation, the file server and upstreams must all agree on what a path
//! means. Every request path goes through [`normalize`] once, before anything reads it.

use std::borrow::Cow;

/// The path could be read differently by different components, or leaves the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Bad Request")]
pub struct InvalidPath;

fn hex(byte: Option<&u8>) -> Option<u8> {
    byte.and_then(|b| (*b as char).to_digit(16))
        .map(|d| d as u8)
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Percent-decode a segment. Malformed escapes are literal text.
pub(crate) fn decode(segment: &str) -> Cow<'_, [u8]> {
    let bytes = segment.as_bytes();
    if !bytes.contains(&b'%') {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let (b'%', Some(h), Some(l)) = (bytes[i], hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Cow::Owned(out)
}

/// Decode escapes that never needed encoding, and encode stray `%` signs, so that a later
/// decoder cannot see an escape that was not visible here.
fn canonical_segment(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i]);
            i += 1;
        } else if let (Some(h), Some(l)) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
            let byte = h << 4 | l;
            if is_unreserved(byte) {
                out.push(byte);
            } else {
                out.extend_from_slice(&bytes[i..i + 3]);
            }
            i += 3;
        } else {
            out.extend_from_slice(b"%25");
            i += 1;
        }
    }
    // Only ASCII was added or removed, so this cannot be lossy.
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether another reader would take part of this segment for `.` or `..`, after splitting
/// at `separators` or dropping `;parameters`.
fn hides_dot_segment(decoded: &[u8], separators: &[u8]) -> bool {
    decoded.split(|b| separators.contains(b)).any(|part| {
        let name = part.split(|b| *b == b';').next().unwrap_or_default();
        matches!(name, b"." | b"..")
    })
}

/// Whether [`normalize`] certainly leaves this path unchanged. Most paths are like this.
pub fn is_normal(path: &str) -> bool {
    path.starts_with('/')
        && !path.bytes().any(|b| matches!(b, b'%' | 0))
        && !path.contains("/.")
}

/// Resolve dot segments and unify escapes. Repeated slashes are kept, since some
/// applications use them, but routing ignores them.
pub fn normalize(path: &str) -> Result<String, InvalidPath> {
    let rest = path.strip_prefix('/').ok_or(InvalidPath)?;
    let mut out: Vec<String> = Vec::new();
    let mut ends_in_dots = false;
    for raw in rest.split('/') {
        let segment = canonical_segment(raw);
        ends_in_dots = matches!(segment.as_str(), "." | "..");
        match segment.as_str() {
            "." => {}
            ".." => {
                while out.last().is_some_and(|s| s.is_empty()) {
                    out.pop();
                }
                out.pop().ok_or(InvalidPath)?;
            }
            _ => {
                let decoded = decode(&segment);
                if decoded.contains(&0) || hides_dot_segment(&decoded, b"/") {
                    return Err(InvalidPath);
                }
                out.push(segment);
            }
        }
    }
    if ends_in_dots {
        out.push(String::new());
    }
    Ok(format!("/{}", out.join("/")))
}

/// Whether every upstream resolves a normalised path to the same resource. Some treat `\`
/// as `/`, which can hide a `..` segment. On Unix, a backslash is part of a file name.
pub fn is_unambiguous(path: &str) -> bool {
    !path.split('/').any(|s| hides_dot_segment(&decode(s), b"/\\"))
}

/// Replace the path of `uri` with its normalised form.
pub fn normalize_uri(uri: &http::Uri) -> Result<http::Uri, InvalidPath> {
    if is_normal(uri.path()) {
        return Ok(uri.clone());
    }
    let path = normalize(uri.path())?;
    if path == uri.path() {
        return Ok(uri.clone());
    }
    let target = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(target.parse().map_err(|_| InvalidPath)?);
    http::Uri::from_parts(parts).map_err(|_| InvalidPath)
}

/// Decoded form of a normalised path, for comparing with route patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchKey<'a> {
    /// An encoded slash is part of its segment.
    segments: Vec<Cow<'a, [u8]>>,
    trailing_slash: bool,
}

impl<'a> MatchKey<'a> {
    pub fn new(path: &'a str) -> Self {
        Self {
            segments: path
                .split('/')
                .filter(|s| !s.is_empty())
                .map(decode)
                .collect(),
            trailing_slash: path.ends_with('/'),
        }
    }

    pub fn into_owned(self) -> MatchKey<'static> {
        MatchKey {
            segments: self.segments.into_iter().map(|s| Cow::Owned(s.into_owned())).collect(),
            trailing_slash: self.trailing_slash,
        }
    }

    pub fn has_encoded_slash(&self) -> bool {
        self.segments.iter().any(|s| s.contains(&b'/'))
    }

    /// The same path as seen by a backend that decodes `%2F` before splitting.
    pub fn with_slashes_decoded(&self) -> Self {
        let split = |s: &Cow<'a, [u8]>| -> Vec<Cow<'a, [u8]>> {
            s.split(|b| *b == b'/')
                .filter(|p| !p.is_empty())
                .map(|p| Cow::Owned(p.to_vec()))
                .collect()
        };
        Self {
            segments: self.segments.iter().flat_map(split).collect(),
            trailing_slash: self.trailing_slash,
        }
    }

    /// Whether this route pattern covers `path`, at a segment boundary.
    pub fn covers(&self, path: &MatchKey<'_>) -> bool {
        path.segments.starts_with(&self.segments)
    }

    /// Sort key: more specific patterns are larger.
    pub fn specificity(&self) -> (usize, bool) {
        (self.segments.len(), self.trailing_slash)
    }
}

/// Remove the segments of a route pattern from the front of a path.
/// Returns the path unchanged if it is not under the pattern.
pub fn strip_route<'a>(path: &'a str, pattern: &str) -> &'a str {
    let mut rest = path;
    for want in pattern.split('/').filter(|s| !s.is_empty()) {
        let trimmed = rest.trim_start_matches('/');
        let end = trimmed.find('/').unwrap_or(trimmed.len());
        if decode(&trimmed[..end]) != decode(want) {
            return path;
        }
        rest = &trimmed[end..];
    }
    rest.strip_prefix('/').unwrap_or(rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn normalizes() {
        for (input, want) in [
            ("/", "/"),
            ("/a/b", "/a/b"),
            ("/%70rivate/x", "/private/x"),
            ("/a/../b", "/b"),
            ("/a/%2e%2E/b", "/b"),
            ("/a//../b", "/b"),
            ("/a/./b", "/a/b"),
            ("/a/.", "/a/"),
            ("/a/..", "/"),
            ("/a//b/", "/a//b/"),
            ("/a%20b%2Fc%c3%a9", "/a%20b%2Fc%c3%a9"),
            ("/100%", "/100%25"),
            ("/n%+fx", "/n%25+fx"),
            // Decoding once must not create a new escape.
            ("/%%370rivate", "/%2570rivate"),
            ("/%2570rivate", "/%2570rivate"),
            ("/..name/name../...", "/..name/name../..."),
        ] {
            assert_eq!(normalize(input).as_deref(), Ok(want), "{input}");
        }
    }

    #[test]
    fn rejects() {
        for input in [
            "",
            "*",
            "a",
            "/..",
            "/a/../..",
            "//..",
            "/%2e%2e/x",
            "/a/..%2fx",
            "/a%2f..%2fx",
            "/a/..;/x",
            "/a/..;p=1/x",
            "/a/.;/x",
            "/a%00b",
            "/..%00/x",
        ] {
            assert_eq!(normalize(input), Err(InvalidPath), "{input}");
        }
    }

    #[test]
    fn backslashes_are_only_ambiguous_for_upstreams() {
        for path in ["/a/..%5cx", "/a/..\\x", "/a%5c..", "/a%5C.", "/a%5c..;p/x"] {
            assert!(normalize(path).is_ok(), "{path}");
            assert!(!is_unambiguous(path), "{path}");
        }
        for path in ["/", "/a%5cb", "/a%5c..b", "/a;..", "/..a", "/a%20b/c+d"] {
            assert!(is_unambiguous(path), "{path}");
        }
    }

    #[test]
    fn strips_routes_by_segment() {
        for (path, pattern, want) in [
            ("//files//a/b", "/files", "/a/b"),
            ("/my%20dir/x", "/my dir/", "x"),
            ("/filesystem/x", "/files", "/filesystem/x"),
            ("/files", "/files/", ""),
        ] {
            assert_eq!(strip_route(path, pattern), want, "{path} under {pattern}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn output_is_stable_and_has_no_dot_segments(
            path in proptest::collection::vec(
                prop_oneof![
                    Just("/".to_string()), Just("..".to_string()), Just(".".to_string()),
                    Just("%2e".to_string()), Just("%2f".to_string()), Just("%5C".to_string()),
                    Just("%".to_string()), Just("%25".to_string()), Just(";".to_string()),
                    "[a-z0-9é%]{1,3}",
                ], 0..14)
        ) {
            let path = format!("/{}", path.concat());
            prop_assert!(!is_normal(&path) || normalize(&path).is_ok(), "{}", path);
            if let Ok(once) = normalize(&path) {
                prop_assert_eq!(normalize(&once), Ok(once.clone()));
                prop_assert!(!is_normal(&path) || once == path, "{}", path);
                for segment in MatchKey::new(&once).with_slashes_decoded().segments {
                    prop_assert!(*segment != *b".." && *segment != *b".", "{} -> {}", path, once);
                }
            }
        }

        #[test]
        fn never_panics(path in any::<String>()) {
            let _ = normalize(&path);
            let _ = strip_route(&path, "/a");
        }
    }
}
