//! Directory listings in several styles.
//!
//! The pages contain no scripts. Sorting, filtering and previews are links and forms, so all
//! of their state is in the query string:
//! - `sort` (`name`, `size`, `modified`) and `dir` (`asc`, `desc`)
//! - `q`: only names that contain this text
//! - `view`: the file to preview
//! - `month` (`2026-11`, `earlier`): the selection in the months style
//! - `style`: another style than the configured one

use crate::config::{ListingStyle, ListingStyleConfig};
use crate::request_path::{MatchKey, decode};
use crate::server::static_files::{
    StaticFileConfig, StaticFileError, decode_path_segments, encode_absolute_path, is_hidden,
    percent_encode_segment, regular_file_in,
};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::ffi::OsString;
use std::fmt::Write;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Previews of text files end here
const TEXT_LIMIT: u64 = 128 * 1024;
/// Larger images are not used as thumbnails, since the browser loads the whole file
const THUMBNAIL_LIMIT: u64 = 8 * 1024 * 1024;
/// Longest time spent on looking into subfolders for one page
const SCAN_TIME: Duration = Duration::from_millis(100);
const MAX_COUNT: u64 = 1000;
const MAX_SCAN: usize = 20_000;

/// The configured styles of a route, most specific setting first
#[derive(Debug, Clone, Default)]
pub struct ListingStyles(Vec<Vec<(MatchKey<'static>, ListingStyle)>>);

impl ListingStyles {
    pub fn new(levels: &[ListingStyleConfig]) -> Self {
        let compile = |level: &ListingStyleConfig| match level {
            ListingStyleConfig::All(style) => vec![(MatchKey::new("/").into_owned(), *style)],
            ListingStyleConfig::PerFolder(folders) => {
                let mut rules: Vec<_> = folders
                    .iter()
                    .map(|(path, style)| (MatchKey::new(path).into_owned(), *style))
                    .collect();
                rules.sort_by_key(|(key, _)| std::cmp::Reverse(key.specificity()));
                rules
            }
        };
        Self(levels.iter().map(compile).collect())
    }

    fn get(&self, path: &str) -> ListingStyle {
        let path = MatchKey::new(path);
        let mut rules = self.0.iter().flatten();
        rules.find(|(key, _)| key.covers(&path)).map_or_else(Default::default, |(_, s)| *s)
    }
}

/// Directory entry for listing
#[derive(Debug, Clone)]
pub struct DirEntry {
    name: OsString,
    is_dir: bool,
    size: u64,
    modified: Option<u64>,
    /// Entries in a folder, if known. At [`MAX_COUNT`], there can be more.
    count: Option<u64>,
    /// Bytes in a folder and everything below it
    total: Option<Total>,
}

#[derive(Debug, Clone, Copy)]
struct Total {
    bytes: u64,
    /// Not everything was counted
    partial: bool,
}

/// A directory to list, read from disk
pub struct Directory {
    root: PathBuf,
    path: PathBuf,
    entries: Vec<DirEntry>,
}

impl Directory {
    /// Read the entries that can be opened through this server. Blocking.
    pub fn read(root: PathBuf, path: PathBuf) -> Result<Self, StaticFileError> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let path = entry.path();
            let is_link = entry.file_type().is_ok_and(|t| t.is_symlink());
            if is_link && !fs::canonicalize(&path).is_ok_and(|p| p.starts_with(&root)) {
                continue; // Broken, or leaves the root
            }
            // Follows links; fails if the entry has just been deleted
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            if !metadata.is_dir() && !metadata.is_file() {
                continue;
            }
            entries.push(DirEntry {
                name,
                is_dir: metadata.is_dir(),
                size: metadata.len(),
                modified: metadata
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
                count: None,
                total: None,
            });
        }
        Ok(Self { root, path, entries })
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum SortBy { Name, Size, Modified }

#[derive(Clone, Copy, PartialEq, Debug)]
enum SortDir { Asc, Desc }

/// The state of a page, from its query string
#[derive(Debug, Clone, PartialEq)]
struct Query {
    sort: SortBy,
    dir: SortDir,
    filter: String,
    view: Option<Vec<u8>>,
    month: Option<String>,
    style: Option<ListingStyle>,
}

impl Query {
    fn parse(query: &str) -> Self {
        let mut parsed = Self {
            sort: SortBy::Name,
            dir: SortDir::Asc,
            filter: String::new(),
            view: None,
            month: None,
            style: None,
        };
        for (key, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
            // Forms send spaces as +
            let value = value.replace('+', " ");
            let value = decode(&value);
            match key {
                "sort" => parsed.sort = match &*value {
                    b"size" => SortBy::Size,
                    b"modified" => SortBy::Modified,
                    _ => SortBy::Name,
                },
                "dir" => parsed.dir = if &*value == b"desc" { SortDir::Desc } else { SortDir::Asc },
                "q" => parsed.filter = String::from_utf8_lossy(&value).trim().to_string(),
                "view" if !value.is_empty() => parsed.view = Some(value.into_owned()),
                "month" => {
                    let valid = &*value == b"earlier"
                        || value.len() == 7 && value.iter().all(|b| b.is_ascii_digit() || *b == b'-');
                    parsed.month = valid.then(|| String::from_utf8_lossy(&value).into_owned());
                }
                "style" => parsed.style = String::from_utf8_lossy(&value).parse().ok(),
                _ => {}
            }
        }
        parsed
    }

    /// Parameters that differ from the defaults
    fn parameters(&self) -> Vec<(&'static str, Cow<'_, [u8]>)> {
        let mut out: Vec<(&'static str, Cow<'_, [u8]>)> = Vec::new();
        if let Some(style) = self.style {
            out.push(("style", style.name().as_bytes().into()));
        }
        if self.sort != SortBy::Name || self.dir != SortDir::Asc {
            let sort = match self.sort {
                SortBy::Name => "name",
                SortBy::Size => "size",
                SortBy::Modified => "modified",
            };
            out.push(("sort", sort.as_bytes().into()));
            out.push(("dir", if self.dir == SortDir::Asc { "asc" } else { "desc" }.as_bytes().into()));
        }
        if !self.filter.is_empty() {
            out.push(("q", self.filter.as_bytes().into()));
        }
        if let Some(month) = &self.month {
            out.push(("month", month.as_bytes().into()));
        }
        if let Some(view) = &self.view {
            out.push(("view", view.as_slice().into()));
        }
        out
    }

    /// Link to this page with some changes, ready for an attribute
    fn link(&self, change: impl FnOnce(&mut Self)) -> String {
        let mut query = self.clone();
        change(&mut query);
        let parameters: Vec<_> = query
            .parameters()
            .into_iter()
            .map(|(key, value)| format!("{key}={}", percent_encode_segment(value)))
            .collect();
        if parameters.is_empty() { "./".into() } else { format!("?{}", parameters.join("&amp;")) }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind { Folder, Image, Video, Audio, Text, Code, Data, Archive, Disk, Page, Other }

impl Kind {
    fn of(entry: &DirEntry) -> Self {
        if entry.is_dir {
            return Self::Folder;
        }
        let name = entry.name.to_string_lossy();
        let Some((_, extension)) = name.rsplit_once('.') else {
            // README, LICENSE, SHA256SUMS
            let is_text = name.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'))
                && name.bytes().any(|b| b.is_ascii_uppercase());
            return if is_text || name == "Makefile" || name == "Dockerfile" { Self::Text } else { Self::Other };
        };
        match extension.to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" | "png" | "gif" | "svg" | "webp" | "avif" | "ico" | "bmp" => Self::Image,
            "mp4" | "m4v" | "webm" | "mov" | "mkv" | "ogv" => Self::Video,
            "mp3" | "wav" | "flac" | "ogg" | "opus" | "m4a" | "aac" => Self::Audio,
            "txt" | "md" | "markdown" | "rst" | "log" | "nfo" | "asc" | "diff" | "patch" => Self::Text,
            "rs" | "go" | "py" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "c" | "cc" | "cpp" | "h" | "hpp"
            | "java" | "rb" | "php" | "swift" | "kt" | "cs" | "lua" | "pl" | "sql" | "asm" | "s" | "css"
            | "scss" | "less" | "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd" | "cmake" => Self::Code,
            "json" | "jsonl" | "yaml" | "yml" | "toml" | "xml" | "csv" | "tsv" | "ini" | "conf" | "cfg"
            | "lock" => Self::Data,
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "deb" | "rpm" | "apk"
            | "jar" | "whl" | "crate" => Self::Archive,
            "iso" | "img" | "dmg" | "qcow2" | "vmdk" | "vdi" | "exe" | "msi" | "bin" | "elf" | "so" | "dll" => Self::Disk,
            // Browsers show these themselves
            "html" | "htm" | "pdf" => Self::Page,
            _ => Self::Other,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Folder => "Folder",
            Self::Image => "Image",
            Self::Video => "Video",
            Self::Audio => "Audio",
            Self::Text => "Text",
            Self::Code => "Code",
            Self::Data => "Data",
            Self::Archive => "Archive",
            Self::Disk => "Binary",
            Self::Page => "Document",
            Self::Other => "File",
        }
    }

    fn glyph(self) -> &'static str {
        match self {
            Self::Folder => "g dir",
            Self::Image => "g im",
            Self::Video | Self::Audio | Self::Disk => "g me",
            Self::Code => "g co",
            Self::Data => "g da",
            Self::Archive => "g ar",
            Self::Text | Self::Page | Self::Other => "g",
        }
    }

    fn is_text(self) -> bool {
        matches!(self, Self::Text | Self::Code | Self::Data)
    }

    fn has_preview(self) -> bool {
        self.is_text() || matches!(self, Self::Image | Self::Video | Self::Audio)
    }
}

/// An entry with everything that the page says about it
struct Item<'a> {
    entry: &'a DirEntry,
    kind: Kind,
    /// Escaped, with the filter text marked
    name: String,
    /// Escaped
    title: String,
    /// Direct link
    href: String,
    /// What a click opens: the preview if there is one
    open: String,
    size: String,
    index: usize,
}

struct Page<'a> {
    query: &'a Query,
    /// Decoded names of the folders down to this one
    segments: Vec<Cow<'a, [u8]>>,
    site: String,
    items: Vec<Item<'a>>,
    summary: String,
    total: String,
    /// Index into `items`
    viewed: Option<usize>,
    /// The viewed file, or a README that nobody asked for
    preview: Option<(Item<'a>, Preview)>,
    now: u64,
}

enum Preview {
    Image,
    Video,
    Audio,
    Text { text: String, cut: bool },
    None,
}

/// What to list, and for whom
pub struct Request<'a> {
    pub uri: &'a http::Uri,
    /// Name of the site, for the first folder of the path
    pub site: &'a str,
}

/// Generate a directory listing page. Blocking.
pub fn render(request: &Request<'_>, config: &StaticFileConfig, directory: Directory) -> String {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    render_at(request, config, directory, now)
}

fn render_at(request: &Request<'_>, config: &StaticFileConfig, directory: Directory, now: u64) -> String {
    let path = request.uri.path();
    let query = Query::parse(request.uri.query().unwrap_or(""));
    let style = query.style.unwrap_or_else(|| config.styles.get(path));
    let Directory { root, path: disk_path, mut entries } = directory;
    let segments = decode_path_segments(path);
    // SECURITY: another route can protect a part of this folder. Only the content of files
    // and folders that this route serves may appear here.
    let owned = |entry: &DirEntry| config.serves(&child_path(&segments, entry));

    let file_count = entries.iter().filter(|e| !e.is_dir).count();
    let folder_count = entries.len() - file_count;
    let summary = [(folder_count, "folder"), (file_count, "file")]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}{}", if *n == 1 { "" } else { "s" }))
        .collect::<Vec<_>>()
        .join(", ");
    let summary = if summary.is_empty() { "Empty".to_string() } else { summary };
    let all = entries.len();
    let total = format_size(entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum());

    let needle = query.filter.to_lowercase();
    let readme = (style == ListingStyle::Halves && query.view.is_none())
        .then(|| entries.iter().find(|e| is_readme(e) && owned(e)).cloned())
        .flatten();
    entries.retain(|e| needle.is_empty() || e.name.to_string_lossy().to_lowercase().contains(&needle));

    let summary = if needle.is_empty() { summary } else { format!("{} of {all}", entries.len()) };

    let deadline = Instant::now() + SCAN_TIME;
    let mut scanned = 0;
    for entry in entries.iter_mut().filter(|e| e.is_dir) {
        if !owned(entry) {
            continue;
        }
        let path = disk_path.join(&entry.name);
        if style == ListingStyle::Mosaic {
            let below = child_path(&segments, entry);
            entry.total = Some(scan(&path, &below, config, deadline, &mut scanned));
        } else if Instant::now() < deadline {
            entry.count = count_entries(&path, &config.index);
        }
    }

    match style {
        ListingStyle::Mosaic => entries.sort_by(|a, b| weight(b).cmp(&weight(a)).then_with(|| by_name(a, b))),
        ListingStyle::Months => entries.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| by_name(a, b))),
        _ => entries.sort_by_cached_key(lower),
    }
    if !matches!(style, ListingStyle::Mosaic | ListingStyle::Months) {
        sort(&mut entries, query.sort, query.dir);
    }

    let item = |(index, entry)| Item::new(entry, index, &segments, &query, &needle);
    let items: Vec<Item<'_>> = entries.iter().enumerate().map(item).collect();
    let viewed = query.view.as_ref().and_then(|name| {
        items.iter().position(|i| i.entry.name.as_encoded_bytes() == name && i.kind.has_preview())
    });
    let shown = viewed.map(|i| (i, items[i].entry)).or(readme.as_ref().map(|e| (0, e)));
    let preview = shown.map(|found| {
        let item = item(found);
        let preview = match item.kind {
            Kind::Image => Preview::Image,
            Kind::Video => Preview::Video,
            Kind::Audio => Preview::Audio,
            _ if owned(item.entry) => read_text(&root, &disk_path.join(&item.entry.name)),
            _ => Preview::None,
        };
        (item, preview)
    });

    let site = html_escape(if request.site.is_empty() { "Index" } else { request.site });
    let page = Page { query: &query, segments: segments.clone(), site, items, summary, total, viewed, preview, now };
    let mut body = String::with_capacity(4096 + page.items.len() * 400);
    // Writing to a string cannot fail
    let (css, _) = match style {
        ListingStyle::Halves => ([include_str!("listing/halves.css"), ""], page.halves(&mut body)),
        ListingStyle::Axis => ([include_str!("listing/axis.css"), ""], page.axis(&mut body)),
        ListingStyle::Lattice => (overlay(include_str!("listing/lattice.css")), page.lattice(&mut body)),
        ListingStyle::Mosaic => (overlay(include_str!("listing/mosaic.css")), page.mosaic(&mut body)),
        ListingStyle::Months => (overlay(include_str!("listing/months.css")), page.months(&mut body)),
    };
    let title = html_escape(&format!("/{}", String::from_utf8_lossy(&page.segments.join(&b'/'))));
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"dark\">\n<title>Index of {title}</title>\n\
         <style>\n{}{}{}</style>\n</head>\n<body>\n{body}</body>\n</html>\n",
        include_str!("listing/base.css"), css[0], css[1],
    )
}

fn overlay(css: &'static str) -> [&'static str; 2] {
    [include_str!("listing/overlay.css"), css]
}

/// Request path of an entry
fn child_path(segments: &[Cow<'_, [u8]>], entry: &DirEntry) -> String {
    let mut child = segments.to_vec();
    child.push(Cow::Borrowed(entry.name.as_encoded_bytes()));
    encode_absolute_path(&child, entry.is_dir)
}

fn lower(entry: &DirEntry) -> String {
    entry.name.to_string_lossy().to_lowercase()
}

fn by_name(a: &DirEntry, b: &DirEntry) -> Ordering {
    lower(a).cmp(&lower(b))
}

/// Bytes that stand for an entry in the mosaic
fn weight(entry: &DirEntry) -> u64 {
    if entry.is_dir { entry.total.map_or(0, |t| t.bytes) } else { entry.size }
}

/// Folders first, then by the selected criteria. `entries` are sorted by name.
fn sort(entries: &mut [DirEntry], by: SortBy, dir: SortDir) {
    if by == SortBy::Name && dir == SortDir::Desc {
        entries.reverse();
    }
    entries.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let order = match by {
                SortBy::Name => Ordering::Equal,
                SortBy::Size if a.is_dir => a.count.cmp(&b.count),
                SortBy::Size => a.size.cmp(&b.size),
                SortBy::Modified => a.modified.cmp(&b.modified),
            };
            if dir == SortDir::Desc { order.reverse() } else { order }
        })
    });
}

fn is_readme(entry: &DirEntry) -> bool {
    let name = entry.name.to_string_lossy().to_ascii_lowercase();
    !entry.is_dir && matches!(name.as_str(), "readme" | "readme.md" | "readme.txt" | "readme.markdown")
}

/// Visible entries of a folder. None if it cannot be read, or if it shows an index file
/// instead of a listing.
fn count_entries(path: &Path, index: &[String]) -> Option<u64> {
    let mut count = 0;
    for entry in fs::read_dir(path).ok()?.flatten() {
        let name = entry.file_name();
        if index.iter().any(|i| name == i.as_str()) {
            return None;
        }
        count += u64::from(!is_hidden(name.as_encoded_bytes()));
        if count == MAX_COUNT {
            break;
        }
    }
    Some(count)
}

/// Add up the files below a folder, without following links
fn scan(path: &Path, request_path: &str, config: &StaticFileConfig, deadline: Instant, scanned: &mut usize) -> Total {
    let mut total = Total { bytes: 0, partial: false };
    let mut folders = vec![(path.to_path_buf(), request_path.to_string())];
    while let Some((folder, request_path)) = folders.pop() {
        let Ok(entries) = fs::read_dir(folder) else { continue };
        for entry in entries.flatten() {
            *scanned += 1;
            if *scanned > MAX_SCAN || Instant::now() > deadline {
                total.partial = true;
                return total;
            }
            let name = entry.file_name();
            let Ok(kind) = entry.file_type() else { continue };
            if is_hidden(name.as_encoded_bytes()) || kind.is_symlink() {
                continue;
            }
            let child = format!("{request_path}{}", percent_encode_segment(name.as_encoded_bytes()));
            if !config.serves(&child) {
                continue;
            }
            if kind.is_dir() {
                folders.push((entry.path(), child + "/"));
            } else if kind.is_file() {
                total.bytes += entry.metadata().map_or(0, |m| m.len());
            }
        }
    }
    total
}

fn read_text(root: &Path, path: &Path) -> Preview {
    let read = || -> Option<(Vec<u8>, bool)> {
        let file = fs::File::open(regular_file_in(root, path)?).ok()?;
        let mut bytes = Vec::new();
        file.take(TEXT_LIMIT + 1).read_to_end(&mut bytes).ok()?;
        let cut = bytes.len() as u64 > TEXT_LIMIT;
        bytes.truncate(TEXT_LIMIT as usize);
        Some((bytes, cut))
    };
    match read() {
        Some((bytes, cut)) if !bytes.contains(&0) => {
            Preview::Text { text: String::from_utf8_lossy(&bytes).into_owned(), cut }
        }
        _ => Preview::None,
    }
}

impl<'a> Item<'a> {
    fn new(entry: &'a DirEntry, index: usize, segments: &[Cow<'_, [u8]>], query: &Query, needle: &str) -> Self {
        let kind = Kind::of(entry);
        let name = entry.name.to_string_lossy();
        // Percent-encoded, so nothing in it needs escaping in an attribute
        let href = child_path(segments, entry);
        let open = match (kind, query.style) {
            (Kind::Folder, Some(style)) => format!("{href}?style={}", style.name()),
            _ if kind.has_preview() => {
                query.link(|q| q.view = Some(entry.name.as_encoded_bytes().to_vec()))
            }
            _ => href.clone(),
        };
        Self {
            entry,
            kind,
            title: html_escape(&name),
            name: mark(&name, needle),
            href,
            open,
            size: match (entry.is_dir, entry.count, entry.total) {
                (false, ..) => format_size(entry.size),
                (_, Some(1), _) => "1 item".to_string(),
                (_, Some(MAX_COUNT), _) => format!("{MAX_COUNT}+ items"),
                (_, Some(n), _) => format!("{n} items"),
                (.., Some(t)) if t.bytes > 0 || !t.partial => format!("{}{}", format_size(t.bytes), if t.partial { "+" } else { "" }),
                _ => "-".to_string(),
            },
            index,
        }
    }

    fn time(&self) -> String {
        self.entry.modified.map_or_else(|| "-".to_string(), format_time)
    }

    fn glyph(&self) -> String {
        format!("<i class=\"{}\"></i>", self.kind.glyph())
    }

    /// The opening tag of the main link
    fn anchor(&self, class: &str) -> String {
        let kind = if self.entry.is_dir { "dir" } else { "file" };
        // Crawlers get the file itself from the other link
        let rel = if self.open.starts_with('?') { " rel=\"nofollow\"" } else { "" };
        format!("<a href=\"{}\" class=\"entry {kind}{class}\" title=\"{}\"{rel}>", self.open, self.title)
    }

    /// The size. If the main link opens a preview, this one goes to the file itself.
    fn size_link(&self, class: &str) -> String {
        if self.kind.has_preview() {
            format!(
                "<a href=\"{}\" class=\"raw{class}\" title=\"Download\" download>{}</a>",
                self.href, self.size
            )
        } else {
            format!("<span class=\"size{class}\">{}</span>", self.size)
        }
    }

    /// Details that replace the bar at the bottom while the pointer is on the entry
    fn details(&self) -> String {
        format!(
            "<span class=\"inf\"><span class=\"w\">{}</span><span>{}</span><span>{}</span><span class=\"o\">{}</span></span>",
            self.title, self.kind.label(), self.size, self.time()
        )
    }

    fn thumbnail(&self) -> String {
        if self.kind == Kind::Image && self.entry.size <= THUMBNAIL_LIMIT {
            format!("<img class=\"ph\" src=\"{}\" alt=\"\" loading=\"lazy\" decoding=\"async\">", self.href)
        } else {
            String::new()
        }
    }

    fn cell_class(&self, class: &str) -> String {
        let picture = if self.kind == Kind::Image && self.entry.size <= THUMBNAIL_LIMIT { " pic" } else { "" };
        format!("row {class}{picture}")
    }
}

impl Page<'_> {
    fn here(&self) -> String {
        self.segments.last().map_or_else(|| self.site.clone(), |s| html_escape(&String::from_utf8_lossy(s)))
    }

    /// `?style=` stays while browsing
    fn folder_link(&self, depth: usize) -> String {
        let style = self.query.style.map(|s| format!("?style={}", s.name())).unwrap_or_default();
        encode_absolute_path(&self.segments[..depth], true) + &style
    }

    fn crumbs(&self, out: &mut String, with_current: bool) -> std::fmt::Result {
        write!(out, "<nav class=\"cr\" aria-label=\"Folder path\">")?;
        let depth = self.segments.len();
        for i in 0..depth {
            let name = match i {
                0 => self.site.clone(),
                _ => html_escape(&String::from_utf8_lossy(&self.segments[i - 1])),
            };
            let up = if i + 1 == depth { " rel=\"up\"" } else { "" };
            write!(out, "<a href=\"{}\"{up}>{name}</a><span class=\"d\" aria-hidden=\"true\">/</span>", self.folder_link(i))?;
        }
        if with_current {
            write!(out, "<span class=\"e\" aria-current=\"page\">{}</span>", self.here())?;
        }
        writeln!(out, "</nav>")
    }

    fn filter(&self, out: &mut String) -> std::fmt::Result {
        write!(
            out,
            "<form class=\"fi\" role=\"search\"><input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Filter\" \
             aria-label=\"Filter this folder\" autocomplete=\"off\" spellcheck=\"false\">",
            html_escape(&self.query.filter)
        )?;
        let kept = Query { filter: String::new(), view: None, ..self.query.clone() };
        for (key, value) in kept.parameters() {
            let value = html_escape(&String::from_utf8_lossy(&value));
            write!(out, "<input type=\"hidden\" name=\"{key}\" value=\"{value}\">")?;
        }
        if !self.query.filter.is_empty() {
            write!(out, "<a href=\"{}\">Clear</a>", self.query.link(|q| q.filter.clear()))?;
        }
        writeln!(out, "</form>")
    }

    fn sort_link(&self, by: SortBy, label: &str) -> String {
        let current = self.query.sort == by;
        let dir = match (current, self.query.dir) {
            (true, SortDir::Asc) => SortDir::Desc,
            (true, SortDir::Desc) => SortDir::Asc,
            // Largest and newest first
            (false, _) => if by == SortBy::Name { SortDir::Asc } else { SortDir::Desc },
        };
        let link = self.query.link(|q| (q.sort, q.dir) = (by, dir));
        let current = if current { " aria-current=\"true\"" } else { "" };
        format!("<a href=\"{link}\"{current} rel=\"nofollow\">{label}</a>")
    }

    fn nothing(&self, out: &mut String) -> std::fmt::Result {
        if self.items.is_empty() {
            let text = if self.query.filter.is_empty() && self.query.month.is_none() { "Empty folder" } else { "No match" };
            writeln!(out, "<p class=\"none\">{text}</p>")?;
        }
        Ok(())
    }

    /// The content of the previewed file
    fn content(&self, out: &mut String, item: &Item<'_>, preview: &Preview) -> std::fmt::Result {
        let (href, title) = (&item.href, &item.title);
        match preview {
            Preview::Image => write!(out, "<img class=\"ph\" src=\"{href}\" alt=\"{title}\">"),
            Preview::Video => write!(out, "<video src=\"{href}\" controls preload=\"metadata\" aria-label=\"{title}\"></video>"),
            Preview::Audio => write!(out, "<audio src=\"{href}\" controls preload=\"metadata\" aria-label=\"{title}\"></audio>"),
            // A line break directly after the tag is ignored
            Preview::Text { text, cut } => write!(
                out, "<pre class=\"pre\" tabindex=\"0\">\n{}{}</pre>",
                html_escape(text), if *cut { "\n\n[Only the beginning is shown]" } else { "" }
            ),
            Preview::None => write!(out, "<p class=\"none\">No preview</p>"),
        }
    }

    fn halves(&self, out: &mut String) -> std::fmt::Result {
        writeln!(out, "<div class=\"r{}\">", if self.viewed.is_some() { " open" } else { "" })?;
        self.crumbs(out, true)?;
        self.filter(out)?;
        writeln!(
            out, "<main class=\"ls\"><div class=\"c th\">{}{}{}</div>",
            self.sort_link(SortBy::Name, "Name"), self.sort_link(SortBy::Size, "Size"), self.sort_link(SortBy::Modified, "Modified")
        )?;
        for item in &self.items {
            let i = item.index;
            let current = if self.viewed == Some(i) { " cur" } else { "" };
            let anchor = item.anchor("").replacen("\" class", &fragment(item, "\" class"), 1);
            writeln!(
                out, "<div class=\"row c{current}\" id=\"n{i}\">{anchor}{}<span class=\"name\">{}</span></a>{}<time>{}</time></div>",
                item.glyph(), item.name, item.size_link(""), item.time()
            )?;
        }
        self.nothing(out)?;
        writeln!(out, "</main>\n<aside class=\"pv\" aria-label=\"Preview\"><div class=\"st\">")?;
        let (name, facts) = match &self.preview {
            Some((item, preview)) => {
                self.content(out, item, preview)?;
                (item.title.clone(), [item.kind.label().to_string(), item.size.clone(), item.time()])
            }
            None => {
                let newest = self.items.iter().filter_map(|i| i.entry.modified).max();
                write!(out, "<div class=\"bx\"></div>")?;
                (self.here(), ["Folder".into(), self.summary.clone(), newest.map_or_else(|| "-".into(), format_time)])
            }
        };
        writeln!(
            out, "</div>\n<div class=\"fx\"><h2 class=\"e\">{name}</h2><span class=\"d\">Type</span><span class=\"d\">Size</span>\
             <span class=\"d\">Modified</span><span>{}</span><span>{}</span><span>{}</span></div></aside>",
            facts[0], facts[1], facts[2]
        )?;
        writeln!(out, "<footer class=\"ft\"><span>{}</span><span>{}</span></footer>\n<div class=\"ft act\">", self.summary, self.total)?;
        match &self.preview {
            Some((item, _)) => write!(
                out, "<a href=\"{0}\" download>Download</a><a href=\"{0}\">Open</a><a class=\"x\" href=\"{1}{2}\">Close</a>",
                item.href, self.query.link(|q| q.view = None), format_args!("#n{}", item.index)
            )?,
            None if !self.segments.is_empty() => {
                write!(out, "<a href=\"{}\">Up one level</a><span></span>", self.folder_link(self.segments.len() - 1))?;
            }
            None => write!(out, "<span></span><span></span>")?,
        }
        writeln!(out, "</div>\n</div>")
    }

    fn axis(&self, out: &mut String) -> std::fmt::Result {
        writeln!(out, "<div class=\"r\">\n<header class=\"top\">")?;
        self.crumbs(out, false)?;
        writeln!(out, "<h1>{}</h1>", self.here())?;
        self.filter(out)?;
        writeln!(
            out, "</header>\n<div class=\"ax th\"><span class=\"lf\">{}</span><i class=\"g\"></i><span class=\"rt\">{}{}</span></div>\n<main>",
            self.sort_link(SortBy::Name, "Name"), self.sort_link(SortBy::Size, "Size"), self.sort_link(SortBy::Modified, "Modified")
        )?;
        for item in &self.items {
            let i = item.index;
            let current = self.viewed == Some(i);
            let anchor = if current {
                // A second click closes the preview
                let close = format!("{}#n{i}", self.query.link(|q| q.view = None));
                format!("<a href=\"{close}\" class=\"entry file lf\" title=\"{}\">", item.title)
            } else {
                item.anchor(" lf").replacen("\" class", &fragment(item, "\" class"), 1)
            };
            writeln!(
                out, "<div class=\"row ax{}\" id=\"n{i}\">{anchor}<span class=\"name\">{}</span></a>{}<span class=\"rt\">{}<time>{}</time></span></div>",
                if current { " cur" } else { "" }, item.name, item.glyph(), item.size_link(""), item.time()
            )?;
            if let (true, Some((item, preview))) = (current, &self.preview) {
                write!(out, "<div class=\"bx\">")?;
                self.content(out, item, preview)?;
                writeln!(out, "<div class=\"ab\"><a href=\"{0}\" download>Download</a><a href=\"{0}\">Open</a></div></div>", item.href)?;
            }
        }
        writeln!(out, "</main>")?;
        self.nothing(out)?;
        writeln!(out, "</div>")
    }

    fn lattice(&self, out: &mut String) -> std::fmt::Result {
        writeln!(out, "<div class=\"r\">\n<header class=\"top six\">")?;
        self.crumbs(out, true)?;
        self.filter(out)?;
        let (label, next, dir) = match self.query.sort {
            SortBy::Name => ("By name", SortBy::Modified, SortDir::Desc),
            SortBy::Modified => ("By date", SortBy::Size, SortDir::Desc),
            SortBy::Size => ("By size", SortBy::Name, SortDir::Asc),
        };
        writeln!(
            out, "<a class=\"so\" href=\"{}\" title=\"Change the order\">{label}</a></header>\n<main class=\"la six\">",
            self.query.link(|q| (q.sort, q.dir) = (next, dir))
        )?;
        for item in &self.items {
            writeln!(
                out, "<div class=\"{}\" id=\"n{}\">{}{}{}<span class=\"name\">{}</span>{}</a>{}</div>",
                item.cell_class("ce"), item.index, item.anchor(""), item.thumbnail(), item.glyph(), item.name,
                item.details(), item.size_link(" sz")
            )?;
        }
        // Complete rows with 2, 3 or 6 columns
        let missing = if self.items.is_empty() { 0 } else { (6 - self.items.len() % 6) % 6 };
        writeln!(out, "{}</main>", "<div class=\"ce\"></div>".repeat(missing))?;
        self.nothing(out)?;
        self.view_and_bar(out, |_| true)?;
        writeln!(out, "</div>")
    }

    fn head(&self, out: &mut String) -> std::fmt::Result {
        writeln!(out, "<div class=\"r\">\n<header class=\"hd\">")?;
        self.crumbs(out, true)?;
        self.filter(out)?;
        writeln!(out, "</header>")
    }

    fn mosaic(&self, out: &mut String) -> std::fmt::Result {
        self.head(out)?;
        // Compressed, so that small files stay readable next to large ones
        let areas: Vec<f64> = self.items.iter().map(|i| (weight(i.entry).max(512) as f64).powf(0.15)).collect();
        // The page grows with the folder. Tiles are placed in percent, for windows of any size.
        let n = areas.len() as f64;
        let wide = (1280.0, (n * 16_000.0 / 1280.0).max(731.0));
        let narrow = (390.0, (n * 9_000.0 / 390.0).max(607.0));
        writeln!(out, "<main class=\"mo\" style=\"--h:{:.0}px;--H:{:.0}px\">", if n > 58.0 { wide.1 } else { 431.0 }, narrow.1)?;
        let tiles = squarify(&areas, wide).into_iter().zip(squarify(&areas, narrow));
        for (item, (a, b)) in self.items.iter().zip(tiles) {
            let days = self.now.saturating_sub(item.entry.modified.unwrap_or(0)) / 86_400;
            let age = match days { 0..7 => " new", 7..60 => " mid", _ => "" };
            let p = |value: f64, of: f64| format!("{:.3}%", value / of * 100.0);
            write!(
                out, "<div class=\"{}{age}\" id=\"n{}\" style=\"--x:{};--y:{};--w:{};--l:{};--X:{};--Y:{};--W:{};--L:{}\">",
                item.cell_class("ti"), item.index,
                p(a[0], wide.0), p(a[1], wide.1), p(a[2], wide.0), p(a[3], wide.1),
                p(b[0], narrow.0), p(b[1], narrow.1), p(b[2], narrow.0), p(b[3], narrow.1),
            )?;
            // No room for it in a narrow tile
            let size = item.size_link(match a[2] {
                ..130.0 => " sz small",
                ..200.0 => " sz medium",
                _ => " sz",
            });
            writeln!(
                out, "{}{}{}<span class=\"name\">{}</span>{}</a>{size}</div>",
                item.anchor(""), item.thumbnail(), item.glyph(), item.name, item.details()
            )?;
        }
        self.nothing(out)?;
        writeln!(out, "</main>")?;
        self.view_and_bar(out, |_| true)?;
        writeln!(out, "</div>")
    }

    fn months(&self, out: &mut String) -> std::fmt::Result {
        self.head(out)?;
        let month_of = |secs: u64| {
            let time = i64::try_from(secs).ok().and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok());
            time.map_or(0, |t| t.year() * 12 + i32::from(u8::from(t.month())) - 1)
        };
        // Column 11 is the current month, 0 is everything before column 1
        let current = month_of(self.now);
        let column = |item: &Item<'_>| (11 - (current - month_of(item.entry.modified.unwrap_or(0)))).clamp(0, 11);
        let key = |column: i32| {
            let month = current - 11 + column;
            if column == 0 { "earlier".to_string() } else { format!("{}-{:02}", month / 12, month % 12 + 1) }
        };
        let selected = (0..12).find(|c| self.query.month.as_ref() == Some(&key(*c)));
        const NAMES: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        writeln!(out, "<nav class=\"mt\" aria-label=\"Month of the last change\">")?;
        for c in 0..12 {
            let changed: Vec<_> = self.items.iter().filter(|i| column(i) == c).collect();
            let name = if c == 0 { "Earlier" } else { NAMES[((current - 11 + c) % 12) as usize] };
            // Oldest at the bottom; what does not fit into the column is left out
            let glyphs: String = changed.iter().rev().take(44).map(|i| i.glyph()).collect();
            let inner = format!("<span class=\"sk\">{glyphs}</span><span>{name}</span>");
            if changed.is_empty() {
                writeln!(out, "<span>{inner}</span>")?;
            } else {
                let is_selected = selected == Some(c);
                let link = self.query.link(|q| {
                    q.month = (!is_selected).then(|| key(c));
                    q.view = None;
                });
                let current = if is_selected { " aria-current=\"true\"" } else { "" };
                writeln!(out, "<a href=\"{link}\"{current} title=\"{}\">{inner}</a>", changed.len())?;
            }
        }
        writeln!(out, "</nav>\n<main>")?;
        let is_listed = |i: &Item<'_>| selected.is_none_or(|c| column(i) == c);
        for item in self.items.iter().filter(|i| is_listed(i)) {
            let time = item.time();
            writeln!(
                out, "<div class=\"row it\" id=\"n{}\">{}{}<span class=\"name\">{}</span>{}</a><time>{}</time><span>{}</span>{}</div>",
                item.index, item.anchor(""), item.glyph(), item.name, item.details(),
                time.split(' ').next().unwrap_or_default(), item.kind.label(), item.size_link("")
            )?;
        }
        self.nothing(out)?;
        writeln!(out, "</main>")?;
        self.view_and_bar(out, is_listed)?;
        writeln!(out, "</div>")
    }

    /// The previewed file on top of the page, and the bar at the bottom
    fn view_and_bar(&self, out: &mut String, is_listed: impl Fn(&Item<'_>) -> bool) -> std::fmt::Result {
        let (Some(index), Some((item, preview))) = (self.viewed, &self.preview) else {
            return writeln!(
                out, "<footer class=\"bar\"><span class=\"w\">{}</span><span>{}</span><span class=\"o\"></span><span></span></footer>",
                self.summary, self.total
            );
        };
        write!(
            out, "<section class=\"vw\"><div class=\"vt\"><h1 class=\"e\">{}</h1><a class=\"cl\" href=\"{}#n{index}\">Close</a></div><div class=\"vb\">",
            item.title, self.query.link(|q| q.view = None)
        )?;
        self.content(out, item, preview)?;
        writeln!(out, "</div></section>")?;
        let step = |found: Option<&Item<'_>>, label: &str| match found {
            Some(item) => format!("<a href=\"{}\">{label}</a>", item.open),
            None => format!("<span class=\"d\">{label}</span>"),
        };
        let can_view = |i: &&Item<'_>| i.kind.has_preview() && is_listed(i);
        writeln!(
            out, "<footer class=\"bar\"><span class=\"o\">{}</span><span class=\"o\">{}</span><span class=\"o\">{}</span>{}{}<a href=\"{}\" download>Download</a></footer>",
            item.kind.label(), item.size, item.time(),
            step(self.items[..index].iter().rfind(can_view), "Previous"),
            step(self.items[index + 1..].iter().find(can_view), "Next"),
            item.href
        )
    }
}

/// Add the anchor of the row to a link that stays on this page, to keep the position
fn fragment(item: &Item<'_>, rest: &str) -> String {
    if item.open.starts_with('?') { format!("#n{}{rest}", item.index) } else { rest.to_string() }
}

/// Divide a rectangle into tiles with these relative areas, in order, that are as square as
/// possible (Bruls, Huizing and van Wijk). Returns left, top, width and height.
fn squarify(areas: &[f64], (width, height): (f64, f64)) -> Vec<[f64; 4]> {
    let scale = width * height / areas.iter().sum::<f64>();
    let areas: Vec<f64> = areas.iter().map(|a| a * scale).collect();
    let mut tiles = Vec::with_capacity(areas.len());
    let (mut x, mut y, mut w, mut h) = (0.0, 0.0, width, height);
    let mut start = 0;
    while start < areas.len() {
        let side = f64::min(w, h);
        // The areas decrease, so the first and the last one are the extremes.
        let worst = |sum: f64, last: f64| {
            let depth = sum / side;
            f64::max(areas[start] / (depth * depth), depth * depth / last)
        };
        let mut sum = areas[start];
        let mut end = start + 1;
        while end < areas.len() && worst(sum + areas[end], areas[end]) <= worst(sum, areas[end - 1]) {
            sum += areas[end];
            end += 1;
        }
        let upright = w >= h;
        let depth = match end == areas.len() {
            true => f64::max(w, h), // No gap from rounding
            false => sum / side,
        };
        let mut offset = 0.0;
        for area in &areas[start..end] {
            let length = area / sum * side;
            tiles.push(if upright { [x, y + offset, depth, length] } else { [x + offset, y, length, depth] });
            offset += length;
        }
        if upright {
            (x, w) = (x + depth, w - depth);
        } else {
            (y, h) = (y + depth, h - depth);
        }
        start = end;
    }
    tiles
}

fn format_size(bytes: u64) -> String {
    const UNITS: [(u64, &str); 4] = [(1 << 40, "TB"), (1 << 30, "GB"), (1 << 20, "MB"), (1 << 10, "KB")];
    match UNITS.iter().find(|(unit, _)| bytes >= *unit) {
        Some((unit, name)) => format!("{:.1} {name}", bytes as f64 / *unit as f64),
        None => format!("{bytes} B"),
    }
}

fn format_time(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|secs| time::OffsetDateTime::from_unix_timestamp(secs).ok())
        .map(|t| {
            format!(
                "{}-{:02}-{:02} {:02}:{:02}",
                t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute()
            )
        })
        .unwrap_or_else(|| "-".to_string())
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '`' => out.push_str("&#96;"),
            c => out.push(c),
        }
    }
    out
}

/// Escape a name and mark the first place that contains `needle` (in lower case)
fn mark(name: &str, needle: &str) -> String {
    let found = (!needle.is_empty()).then(|| {
        // Lower case can have another length, so compare from every character on.
        name.char_indices().map(|(i, _)| i).find_map(|start| {
            let mut wanted = needle.chars().peekable();
            for (offset, c) in name[start..].char_indices() {
                if wanted.peek().is_none() {
                    return Some((start, start + offset));
                }
                if !c.to_lowercase().all(|c| wanted.next() == Some(c)) {
                    return None;
                }
            }
            wanted.peek().is_none().then_some((start, name.len()))
        })
    });
    match found.flatten() {
        Some((start, end)) => format!(
            "{}<mark>{}</mark>{}",
            html_escape(&name[..start]), html_escape(&name[start..end]), html_escape(&name[end..])
        ),
        None => html_escape(name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn sizes_and_times() {
        for (bytes, want) in [(0, "0 B"), (1023, "1023 B"), (1536, "1.5 KB"), (1 << 20, "1.0 MB"), (1 << 30, "1.0 GB")] {
            assert_eq!(format_size(bytes), want);
        }
        assert_eq!(format_time(1_700_000_000), "2023-11-14 22:13");
        assert_eq!(format_time(u64::MAX), "-");
    }

    #[test]
    fn kinds() {
        let kind = |name: &str| {
            Kind::of(&DirEntry { name: name.into(), is_dir: false, size: 0, modified: None, count: None, total: None })
        };
        for (name, want) in [
            ("a.PNG", Kind::Image), ("README", Kind::Text), ("x.tar.gz", Kind::Archive), ("a.rs", Kind::Code),
            ("page.html", Kind::Page), ("noext", Kind::Other), ("...", Kind::Other), ("a.json", Kind::Data),
        ] {
            assert_eq!(kind(name), want, "{name}");
        }
    }

    #[test]
    fn marks_names() {
        assert_eq!(mark("a<B>c", "<b"), "a<mark>&lt;B</mark>&gt;c");
        assert_eq!(mark("abc", "c"), "ab<mark>c</mark>");
        assert_eq!(mark("abc", "x"), "abc");
        // The dotted capital I becomes two characters in lower case
        assert_eq!(mark("\u{130}x", "x"), "\u{130}<mark>x</mark>");
    }

    proptest! {
        #[test]
        fn links_keep_their_state(filter in "\\PC{0,12}", view in proptest::collection::vec(any::<u8>(), 1..12), size in any::<bool>()) {
            let query = Query {
                sort: if size { SortBy::Size } else { SortBy::Name },
                dir: SortDir::Desc,
                filter: filter.trim().to_string(),
                view: Some(view),
                month: Some("2026-11".into()),
                style: Some(ListingStyle::Axis),
            };
            let link = query.link(|_| ()).replace("&amp;", "&");
            prop_assert_eq!(Query::parse(link.strip_prefix('?').unwrap()), query);
        }

        #[test]
        fn marking_only_adds_tags(name in "\\PC{0,12}", needle in "\\PC{0,3}") {
            let marked = mark(&name, &needle.to_lowercase());
            prop_assert_eq!(marked.replace("<mark>", "").replace("</mark>", ""), html_escape(&name));
        }

        #[test]
        fn tiles_fill_the_rectangle(mut weights in proptest::collection::vec(1.0f64..100.0, 1..200)) {
            weights.sort_by(|a, b| b.total_cmp(a));
            let tiles = squarify(&weights, (1000.0, 600.0));
            prop_assert_eq!(tiles.len(), weights.len());
            let sum: f64 = weights.iter().sum();
            for (t, w) in tiles.iter().zip(&weights) {
                prop_assert!(t[0] > -0.01 && t[1] > -0.01 && t[0] + t[2] < 1000.01 && t[1] + t[3] < 600.01, "{:?}", t);
                prop_assert!((t[2] * t[3] - w / sum * 600_000.0).abs() < 0.1, "{:?}", t);
            }
        }
    }
}
