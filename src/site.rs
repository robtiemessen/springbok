//! The document root, indexed once into an immutable URL -> response map.
//!
//! Requests are only ever looked up in this map and never turned into a
//! filesystem path, so path traversal is impossible by construction.

use std::{
    borrow::Cow,
    collections::HashMap,
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::SystemTime,
};

use aws_lc_rs::digest;
use bytes::Bytes;
use hyper::{HeaderMap, header, header::HeaderValue};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use crate::{
    config::{Encoding, SiteOptions},
    deny::Deny,
    live::{Live, LiveFile},
};

const PATH_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'/').remove(b'-').remove(b'_').remove(b'.').remove(b'~');

pub struct Site {
    entries: HashMap<Box<str>, Entry>,
    /// If set, `entries` is empty.
    pub live: Option<Live>,
    pub deny: Deny,
    /// Security headers for responses that aren't files.
    pub base_headers: HeaderMap,
    pub spa: bool,
}

#[derive(Clone)]
pub enum Entry {
    Asset(Arc<Asset>),
    /// Needs Live::asset to become one.
    Live(Arc<LiveFile>),
    /// A directory requested without its trailing slash.
    Redirect(HeaderValue),
    /// Run by an upstream; its source is never read. `extension` is an index
    /// into SiteOptions::scripts, `url` the script's own address.
    Script {
        extension: usize,
        url: Arc<str>,
    },
}

pub struct Asset {
    pub modified: SystemTime,
    pub content: Content,
}

// Nearly everything is Memory, so boxing it would only add a pointer chase.
#[allow(clippy::large_enum_variant)]
pub enum Content {
    /// `encoded` holds compressed copies, most preferred first.
    Memory { identity: Variant, encoded: Vec<(Encoding, Variant)> },
    /// Too big to keep in memory; streamed from disk.
    Disk { path: PathBuf, headers: HeaderMap },
}

/// One encoding of a file, with its complete response headers prebuilt.
pub struct Variant {
    pub body: Bytes,
    pub etag: HeaderValue,
    pub headers: HeaderMap,
}

#[derive(Clone, PartialEq)]
pub struct Found {
    pub url: String,
    pub path: PathBuf,
    pub len: u64,
    pub modified: SystemTime,
    pub in_memory: bool,
}

impl Site {
    pub fn load(root: &Path, opts: &SiteOptions) -> io::Result<Site> {
        let root = root.canonicalize()?;
        let base_headers = base_headers(opts);
        let (spa, deny) = (opts.spa, opts.deny.clone());
        if opts.live {
            std::fs::read_dir(&root)?;
            let live = Some(Live::new(root, opts.clone(), base_headers.clone()));
            return Ok(Site { entries: HashMap::new(), live, deny, base_headers, spa });
        }
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        walk(&root, &root, "/", &mut vec![root.clone()], &mut files, &mut dirs)?;

        let mut scripts = HashMap::new();
        files.retain(|f| {
            let ext = extension(&f.url);
            let Some(n) = opts.scripts.iter().position(|s| *s == ext) else { return true };
            let script = Entry::Script { extension: n, url: f.url.as_str().into() };
            let (dir, name) = f.url.split_at(f.url.rfind('/').map_or(0, |i| i + 1));
            if name == format!("index.{ext}") {
                scripts.insert(dir.into(), script.clone());
            }
            scripts.insert(f.url.as_str().into(), script);
            false
        });

        // Small files benefit most from memory, so they get the budget first.
        files.sort_by_key(|f| f.len);
        let mut budget = opts.max_total;
        for f in &mut files {
            if f.len <= opts.max_file && f.len <= budget {
                budget -= f.len;
                f.in_memory = true;
            }
        }

        let assets = build_all(&files, &base_headers, opts)?;

        let mut entries = HashMap::with_capacity(files.len() + dirs.len());
        for (file, asset) in files.into_iter().zip(assets) {
            if let Some(dir) = file.url.strip_suffix("index.html").filter(|d| d.ends_with('/')) {
                entries.insert(dir.into(), Entry::Asset(asset.clone()));
            }
            entries.insert(file.url.into_boxed_str(), Entry::Asset(asset));
        }
        for (url, script) in scripts {
            // An index.html goes before an index.php.
            entries.entry(url).or_insert(script);
        }
        for dir in dirs {
            let with_slash = format!("{dir}/");
            if entries.contains_key(with_slash.as_str()) {
                entries.insert(dir.into_boxed_str(), Entry::Redirect(redirect(&with_slash)));
            }
        }

        Ok(Site { entries, live: None, deny, base_headers, spa })
    }

    pub fn get(&self, path: &str) -> Option<Cow<'_, Entry>> {
        match &self.live {
            None => self.entries.get(path).map(Cow::Borrowed),
            Some(live) => live.get(path).map(Cow::Owned),
        }
    }

    pub fn has_scripts(&self) -> bool {
        self.entries.values().any(|e| matches!(e, Entry::Script { .. }))
    }

    /// (files in memory, files streamed from disk, bytes in memory)
    pub fn stats(&self) -> (usize, usize, usize) {
        let (mut memory, mut disk, mut bytes) = (0, 0, 0);
        for (url, entry) in &self.entries {
            if url.ends_with('/') {
                continue; // alias of index.html
            }
            if let Entry::Asset(asset) = entry {
                match &asset.content {
                    Content::Disk { .. } => disk += 1,
                    Content::Memory { .. } => memory += 1,
                }
                bytes += asset.memory();
            }
        }
        (memory, disk, bytes)
    }
}

impl Asset {
    /// Bytes held in memory.
    pub fn memory(&self) -> usize {
        match &self.content {
            Content::Disk { .. } => 0,
            Content::Memory { identity, encoded } => {
                identity.body.len() + encoded.iter().map(|(_, v)| v.body.len()).sum::<usize>()
            }
        }
    }
}

/// The Location for a path.
pub fn redirect(to: &str) -> HeaderValue {
    HeaderValue::from_str(&utf8_percent_encode(to, PATH_ESCAPE).to_string()).expect("percent-encoded")
}

fn walk(
    root: &Path,
    dir: &Path,
    url: &str,
    ancestors: &mut Vec<PathBuf>,
    files: &mut Vec<Found>,
    dirs: &mut Vec<String>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            eprintln!("skipping {:?}: name is not UTF-8", entry.path());
            continue;
        };
        // Never publish .git, .env and friends.
        if name.starts_with('.') && name != ".well-known" {
            continue;
        }
        // Symlinks are fine as long as they stay inside the root.
        let (path, meta) = match entry.path().canonicalize().and_then(|p| Ok((p.clone(), fs::metadata(p)?))) {
            Ok(found) => found,
            Err(e) => {
                eprintln!("skipping {:?}: {e}", entry.path());
                continue;
            }
        };
        if !path.starts_with(root) {
            eprintln!("skipping {:?}: symlink leaves the document root", entry.path());
            continue;
        }
        let url = format!("{url}{name}");
        if meta.is_dir() {
            if ancestors.contains(&path) {
                eprintln!("skipping {:?}: symlink loop", entry.path());
                continue;
            }
            ancestors.push(path.clone());
            walk(root, &path, &format!("{url}/"), ancestors, files, dirs)?;
            ancestors.pop();
            dirs.push(url);
        } else if meta.is_file() {
            files.push(Found {
                url,
                path,
                len: meta.len(),
                modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                in_memory: false,
            });
        }
    }
    Ok(())
}

/// Reads and compresses files on all cores, returning assets in input order.
fn build_all(files: &[Found], base: &HeaderMap, opts: &SiteOptions) -> io::Result<Vec<Arc<Asset>>> {
    let next = AtomicUsize::new(1);
    let results = Mutex::new(Vec::with_capacity(files.len()));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads.min(files.len()) {
            scope.spawn(|| {
                // Largest first, so one big file doesn't finish alone at the end.
                while let Some(n) = files.len().checked_sub(next.fetch_add(1, Ordering::Relaxed)) {
                    let built = build(&files[n], base, opts);
                    results.lock().unwrap().push((n, built));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|(n, _)| *n);
    results.into_iter().map(|(_, r)| r.map(Arc::new)).collect()
}

pub fn build(file: &Found, base: &HeaderMap, opts: &SiteOptions) -> io::Result<Asset> {
    let context = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", file.path.display()));
    let ext = extension(&file.url);
    let (mime, _) = mime(&ext);

    let mut headers = base.clone();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::LAST_MODIFIED, http_date(file.modified));
    // Pages are revalidated every time (a cheap 304) so deploys show up at once.
    let cache_control =
        if mime.starts_with("text/html") { HeaderValue::from_static("no-cache") } else { opts.cache_control.clone() };
    headers.insert(header::CACHE_CONTROL, cache_control);

    let content = if file.in_memory {
        let body = fs::read(&file.path).map_err(context)?;
        let mut encoded = Vec::new();
        if compressible(&ext, opts) {
            headers.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
            if body.len() >= opts.compress.min_size {
                for &encoding in &opts.compress.encodings {
                    let packed = compress(&body, encoding)?;
                    // Not worth making the client decompress for under 10%.
                    if packed.len() < body.len() / 10 * 9 {
                        encoded.push((encoding, variant(packed, Some(encoding.name()), &headers)));
                    }
                }
            }
        }
        Content::Memory { identity: variant(body, None, &headers), encoded }
    } else {
        // Surface permission problems at startup rather than per request.
        fs::File::open(&file.path).map_err(context)?;
        Content::Disk { path: file.path.clone(), headers }
    };
    Ok(Asset { modified: file.modified, content })
}

fn variant(body: Vec<u8>, encoding: Option<&'static str>, headers: &HeaderMap) -> Variant {
    let hash = digest::digest(&digest::SHA256, &body);
    let hex: String = hash.as_ref()[..12].iter().map(|b| format!("{b:02x}")).collect();
    let etag = HeaderValue::from_str(&format!("\"{hex}\"")).expect("hex is a valid header");

    let mut headers = headers.clone();
    headers.insert(header::ETAG, etag.clone());
    headers.insert(header::CONTENT_LENGTH, body.len().into());
    if let Some(encoding) = encoding {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
    }
    Variant { body: body.into(), etag, headers }
}

fn base_headers(opts: &SiteOptions) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("strict-origin-when-cross-origin"));
    if let Some(v) = &opts.hsts {
        h.insert(header::STRICT_TRANSPORT_SECURITY, v.clone());
    }
    if let Some(v) = &opts.csp {
        h.insert(header::CONTENT_SECURITY_POLICY, v.clone());
    }
    h
}

pub fn http_date(t: SystemTime) -> HeaderValue {
    // fmt_http_date panics outside 1970..9999, which a strange mtime can hit.
    let max = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(253_402_300_799);
    let t = t.clamp(SystemTime::UNIX_EPOCH, max);
    HeaderValue::from_str(&httpdate::fmt_http_date(t)).expect("dates are ASCII")
}

fn compress(data: &[u8], encoding: Encoding) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    match encoding {
        Encoding::Brotli { level } => {
            let params =
                brotli::enc::BrotliEncoderParams { quality: level as i32, size_hint: data.len(), ..Default::default() };
            brotli::BrotliCompress(&mut &data[..], &mut out, &params)?;
        }
        Encoding::Gzip { level } => {
            let mut encoder = flate2::write::GzEncoder::new(&mut out, flate2::Compression::new(level));
            encoder.write_all(data)?;
            encoder.finish()?;
        }
    }
    Ok(out)
}

/// Lowercase, without the dot; empty if there is none.
pub fn extension(url: &str) -> String {
    let name = url.rsplit('/').next().unwrap_or(url);
    name.rsplit_once('.').map_or("", |(_, e)| e).to_ascii_lowercase()
}

pub fn compressible(ext: &str, opts: &SiteOptions) -> bool {
    !opts.compress.encodings.is_empty() && (mime(ext).1 || opts.compress.extensions.iter().any(|e| e == ext))
}

/// (content type, worth compressing)
fn mime(ext: &str) -> (&'static str, bool) {
    match ext {
        "html" | "htm" => ("text/html; charset=utf-8", true),
        "css" => ("text/css; charset=utf-8", true),
        "js" | "mjs" => ("text/javascript; charset=utf-8", true),
        "json" | "map" => ("application/json", true),
        "webmanifest" => ("application/manifest+json", true),
        "txt" | "log" => ("text/plain; charset=utf-8", true),
        "md" => ("text/markdown; charset=utf-8", true),
        "csv" => ("text/csv; charset=utf-8", true),
        "xml" => ("application/xml", true),
        "rss" => ("application/rss+xml", true),
        "atom" => ("application/atom+xml", true),
        "svg" => ("image/svg+xml", true),
        "wasm" => ("application/wasm", true),
        "ico" => ("image/x-icon", true),
        "ttf" => ("font/ttf", true),
        "otf" => ("font/otf", true),
        "woff" => ("font/woff", false),
        "woff2" => ("font/woff2", false),
        "png" => ("image/png", false),
        "jpg" | "jpeg" => ("image/jpeg", false),
        "gif" => ("image/gif", false),
        "webp" => ("image/webp", false),
        "avif" => ("image/avif", false),
        "mp4" | "m4v" => ("video/mp4", false),
        "webm" => ("video/webm", false),
        "mov" => ("video/quicktime", false),
        "mp3" => ("audio/mpeg", false),
        "m4a" => ("audio/mp4", false),
        "ogg" => ("audio/ogg", false),
        "wav" => ("audio/wav", false),
        "flac" => ("audio/flac", false),
        "pdf" => ("application/pdf", false),
        "zip" => ("application/zip", false),
        "gz" => ("application/gzip", false),
        _ => ("application/octet-stream", false),
    }
}
