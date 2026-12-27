//! Turns a request into a response, following RFC 9110.

use std::{
    borrow::Cow,
    convert::Infallible,
    fs::File,
    io,
    os::unix::fs::FileExt,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::{Duration, SystemTime},
};

use bytes::{Bytes, BytesMut};
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, header, header::HeaderValue};
use percent_encoding::percent_decode_str;
use tokio::task::{JoinHandle, spawn_blocking};

use crate::config::Encoding;
use crate::proxy::{Compressed, ResponseBody};
use crate::site::{Asset, Content, Entry, Site};

const FILE_CHUNK: usize = 128 * 1024;

pub enum Body {
    Empty,
    Memory(Bytes),
    File(FileStream),
    Proxied(Box<ResponseBody>),
    Compressed(Box<Compressed>),
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        match this {
            Body::Empty => Poll::Ready(None),
            Body::Memory(bytes) => {
                let bytes = std::mem::take(bytes);
                *this = Body::Empty;
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Body::File(stream) => stream.poll_chunk(cx),
            Body::Proxied(body) => body.poll_chunk(cx),
            Body::Compressed(body) => body.poll_chunk(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Body::Proxied(body) => body.is_end_stream(),
            _ => self.size_hint().exact() == Some(0),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Body::Empty => SizeHint::with_exact(0),
            Body::Memory(b) => SizeHint::with_exact(b.len() as u64),
            Body::File(stream) => SizeHint::with_exact(stream.remaining),
            Body::Proxied(body) => body.size_hint(),
            Body::Compressed(_) => SizeHint::default(),
        }
    }
}

/// Streams part of a file, straight from the kernel's page cache if possible.
pub struct FileStream {
    file: Arc<File>,
    offset: u64,
    remaining: u64,
    /// A read that had to wait for the disk, on the blocking thread pool.
    pending: Option<JoinHandle<io::Result<BytesMut>>>,
}

impl FileStream {
    fn new(file: File, range: std::ops::Range<u64>) -> Self {
        // Doubles the kernel's readahead window.
        #[cfg(target_os = "linux")]
        let _ = rustix::fs::fadvise(&file, range.start, None, rustix::fs::Advice::Sequential);
        FileStream { file: Arc::new(file), offset: range.start, remaining: range.end - range.start, pending: None }
    }

    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let mut chunk = match &mut self.pending {
            Some(read) => {
                let done = ready!(Pin::new(read).poll(cx));
                self.pending = None;
                done??
            }
            None => {
                let size = self.remaining.min(FILE_CHUNK as u64) as usize;
                let mut buf = BytesMut::zeroed(size);
                match read_cached(&self.file, &mut buf, self.offset) {
                    Some(n) => {
                        buf.truncate(n);
                        buf
                    }
                    None => {
                        let (file, offset) = (self.file.clone(), self.offset);
                        self.pending = Some(spawn_blocking(move || {
                            let n = file.read_at(&mut buf, offset)?;
                            buf.truncate(n);
                            Ok(buf)
                        }));
                        return self.poll_chunk(cx);
                    }
                }
            }
        };
        if chunk.is_empty() {
            // Truncated underneath us: abort rather than send a short body.
            return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
        }
        self.offset += chunk.len() as u64;
        self.remaining -= chunk.len() as u64;
        Poll::Ready(Some(Ok(Frame::data(chunk.split().freeze()))))
    }
}

/// Reads only what is already in the page cache, so it never blocks. `None`
/// means the data must come from disk (or the filesystem can't tell).
#[cfg(target_os = "linux")]
fn read_cached(file: &File, buf: &mut [u8], offset: u64) -> Option<usize> {
    use rustix::io::{ReadWriteFlags, preadv2};
    preadv2(file, &mut [io::IoSliceMut::new(buf)], offset, ReadWriteFlags::NOWAIT).ok()
}

#[cfg(not(target_os = "linux"))]
fn read_cached(_: &File, _: &mut [u8], _: u64) -> Option<usize> {
    None
}

pub async fn respond<B>(site: &Site, req: &Request<B>) -> Result<Response<Body>, Infallible> {
    let head = req.method() == Method::HEAD;
    if !head && req.method() != Method::GET {
        let mut res = status(site, StatusCode::METHOD_NOT_ALLOWED);
        res.headers_mut().insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return Ok(res);
    }
    let path = req.uri().path();
    let path = if path.contains('%') {
        match percent_decode_str(path).decode_utf8() {
            Ok(p) => p,
            Err(_) => return Ok(status(site, StatusCode::BAD_REQUEST)),
        }
    } else {
        Cow::Borrowed(path)
    };

    let (entry, code) = match site.get(&path) {
        Some(entry) => (Some(entry), StatusCode::OK),
        None => match site.get("/index.html").filter(|_| site.spa) {
            Some(index) => (Some(index), StatusCode::OK),
            None => (site.get("/404.html"), StatusCode::NOT_FOUND),
        },
    };
    let asset = match entry.as_deref() {
        Some(Entry::Asset(asset)) => Ok(Cow::Borrowed(asset)),
        Some(Entry::Live(file)) => match &site.live {
            Some(live) => live.asset(file).await.map(Cow::Owned),
            None => Err(io::ErrorKind::NotFound.into()),
        },
        Some(Entry::Redirect(location)) => {
            let location = match req.uri().query() {
                None => location.clone(),
                Some(q) => match HeaderValue::from_str(&format!("{}?{q}", location.to_str().unwrap_or("/"))) {
                    Ok(v) => v,
                    Err(_) => return Ok(status(site, StatusCode::BAD_REQUEST)),
                },
            };
            let mut res = status(site, StatusCode::PERMANENT_REDIRECT);
            res.headers_mut().insert(header::LOCATION, location);
            return Ok(res);
        }
        // Scripts only get here if the proxy isn't set up to run them.
        Some(Entry::Script { .. }) | None => return Ok(status(site, StatusCode::NOT_FOUND)),
    };

    let result = match asset {
        Ok(asset) => serve(&asset, code, req.headers()).await,
        Err(e) => Err(e),
    };
    let mut res = match result {
        Ok(res) => res,
        // Deleted a moment ago.
        Err(e) if e.kind() == io::ErrorKind::NotFound => status(site, StatusCode::NOT_FOUND),
        Err(e) => {
            eprintln!("{path:?}: {e}");
            status(site, StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    if head {
        *res.body_mut() = Body::Empty;
    }
    Ok(res)
}

/// A bodyless response for anything that isn't a file.
pub fn status(site: &Site, code: StatusCode) -> Response<Body> {
    let mut res = Response::new(Body::Empty);
    *res.status_mut() = code;
    *res.headers_mut() = site.base_headers.clone();
    res.headers_mut().insert(header::CONTENT_LENGTH, 0.into());
    res
}

enum Source<'a> {
    Memory(&'a Bytes),
    File(File),
}

async fn serve(asset: &Asset, code: StatusCode, req: &HeaderMap) -> io::Result<Response<Body>> {
    let wants_range = code == StatusCode::OK && req.contains_key(header::RANGE);

    let (source, len, etag, modified, mut headers) = match &asset.content {
        Content::Memory { identity, encoded } => {
            // Ranges always address the uncompressed file.
            let variant = if wants_range || encoded.is_empty() {
                identity
            } else {
                let accepts = Accepts::parse(req);
                encoded.iter().find(|(e, _)| accepts.allows(*e)).map_or(identity, |(_, v)| v)
            };
            let len = variant.body.len() as u64;
            (Source::Memory(&variant.body), len, variant.etag.clone(), asset.modified, variant.headers.clone())
        }
        Content::Disk { path, headers } => {
            let path = path.clone();
            let (file, meta) = spawn_blocking(move || {
                let file = File::open(path)?;
                let meta = file.metadata()?;
                Ok::<_, io::Error>((file, meta))
            })
            .await??;
            let modified = meta.modified()?;
            let nanos = modified.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
            let etag = HeaderValue::from_str(&format!("\"{:x}-{nanos:x}\"", meta.len())).expect("hex");
            let mut headers = headers.clone();
            headers.insert(header::ETAG, etag.clone());
            headers.insert(header::LAST_MODIFIED, crate::site::http_date(modified));
            headers.insert(header::CONTENT_LENGTH, meta.len().into());
            (Source::File(file), meta.len(), etag, modified, headers)
        }
    };

    let mut code = code;
    let mut range = 0..len;
    if code == StatusCode::OK {
        if not_modified(req, &etag, modified) {
            headers.remove(header::CONTENT_LENGTH);
            headers.remove(header::CONTENT_ENCODING);
            headers.remove(header::CONTENT_TYPE);
            return Ok(build(StatusCode::NOT_MODIFIED, headers, Body::Empty));
        }
        if wants_range && if_range(req, &etag, modified) {
            match parse_range(req.get(header::RANGE), len) {
                Range::Ignore => {}
                Range::Unsatisfiable => {
                    headers.insert(header::CONTENT_RANGE, ascii(format!("bytes */{len}")));
                    headers.insert(header::CONTENT_LENGTH, 0.into());
                    return Ok(build(StatusCode::RANGE_NOT_SATISFIABLE, headers, Body::Empty));
                }
                Range::Bytes(start, end) => {
                    code = StatusCode::PARTIAL_CONTENT;
                    range = start..end;
                    headers.insert(header::CONTENT_RANGE, ascii(format!("bytes {start}-{}/{len}", end - 1)));
                    headers.insert(header::CONTENT_LENGTH, (end - start).into());
                }
            }
        }
    }

    let body = match source {
        // Both bounds are within body.len(), so they fit in usize.
        Source::Memory(body) => Body::Memory(body.slice(range.start as usize..range.end as usize)),
        Source::File(file) => Body::File(FileStream::new(file, range)),
    };
    Ok(build(code, headers, body))
}

fn build(code: StatusCode, headers: HeaderMap, body: Body) -> Response<Body> {
    let mut res = Response::new(body);
    *res.status_mut() = code;
    *res.headers_mut() = headers;
    res
}

fn ascii(s: String) -> HeaderValue {
    HeaderValue::from_str(&s).expect("digits and punctuation")
}

pub struct Accepts {
    br: bool,
    gzip: bool,
}

impl Accepts {
    pub fn parse(req: &HeaderMap) -> Self {
        let (mut br, mut gzip, mut any) = (None, None, false);
        for value in req.get_all(header::ACCEPT_ENCODING) {
            for item in value.to_str().unwrap_or("").split(',') {
                let (name, params) = item.split_once(';').unwrap_or((item, ""));
                let q = params.trim().strip_prefix("q=").or(params.trim().strip_prefix("Q="));
                let ok = q.is_none_or(|q| q.trim().parse::<f32>().is_ok_and(|q| q > 0.0));
                match name.trim() {
                    n if n.eq_ignore_ascii_case("br") => br = Some(ok),
                    n if n.eq_ignore_ascii_case("gzip") => gzip = Some(ok),
                    "*" => any = ok,
                    _ => {}
                }
            }
        }
        Accepts { br: br.unwrap_or(any), gzip: gzip.unwrap_or(any) }
    }

    pub fn allows(&self, encoding: Encoding) -> bool {
        match encoding {
            Encoding::Brotli { .. } => self.br,
            Encoding::Gzip { .. } => self.gzip,
        }
    }
}

fn not_modified(req: &HeaderMap, etag: &HeaderValue, modified: SystemTime) -> bool {
    if req.contains_key(header::IF_NONE_MATCH) {
        // If-None-Match wins over If-Modified-Since, and compares weakly.
        return req.get_all(header::IF_NONE_MATCH).iter().any(|value| {
            value.as_bytes().split(|&b| b == b',').any(|tag| {
                let tag = tag.trim_ascii();
                tag == b"*" || tag.strip_prefix(b"W/").unwrap_or(tag) == etag.as_bytes()
            })
        });
    }
    date(req.get(header::IF_MODIFIED_SINCE)).is_some_and(|since| secs(modified) <= secs(since))
}

fn if_range(req: &HeaderMap, etag: &HeaderValue, modified: SystemTime) -> bool {
    match req.get(header::IF_RANGE) {
        None => true,
        Some(v) if v.as_bytes().starts_with(b"\"") => v == etag,
        v => date(v).is_some_and(|d| secs(d) == secs(modified)),
    }
}

fn date(v: Option<&HeaderValue>) -> Option<SystemTime> {
    httpdate::parse_http_date(v?.to_str().ok()?).ok()
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs()
}

#[derive(Debug, PartialEq)]
enum Range {
    /// Malformed or multi-part: allowed to answer with the whole file, which
    /// also shuts out the many-overlapping-ranges amplification attack.
    Ignore,
    Unsatisfiable,
    /// Half-open.
    Bytes(u64, u64),
}

fn parse_range(value: Option<&HeaderValue>, len: u64) -> Range {
    let number = |s: &str| if s.bytes().all(|b| b.is_ascii_digit()) { s.parse::<u64>().ok() } else { None };
    let parsed = value
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("bytes="))
        .and_then(|v| v.trim().split_once('-'));
    match parsed {
        Some(("", suffix)) => match number(suffix) {
            None => Range::Ignore,
            Some(n) if n == 0 || len == 0 => Range::Unsatisfiable,
            Some(n) => Range::Bytes(len.saturating_sub(n), len),
        },
        Some((start, end)) => {
            let last = if end.is_empty() { Some(u64::MAX) } else { number(end) };
            match (number(start), last) {
                (Some(start), Some(last)) if start <= last => {
                    if start >= len {
                        Range::Unsatisfiable
                    } else {
                        Range::Bytes(start, last.saturating_add(1).min(len))
                    }
                }
                _ => Range::Ignore,
            }
        }
        None => Range::Ignore,
    }
}

/// Plain HTTP's only job once TLS is on: send people to HTTPS.
pub struct HttpsRedirect {
    pub domains: Vec<String>,
    pub port: u16,
}

impl HttpsRedirect {
    pub fn respond<B>(&self, req: &Request<B>) -> Response<Body> {
        let mut res = Response::new(Body::Empty);
        res.headers_mut().insert(header::CONTENT_LENGTH, 0.into());
        match self.location(req) {
            Some(location) => {
                *res.status_mut() = StatusCode::PERMANENT_REDIRECT;
                res.headers_mut().insert(header::LOCATION, location);
            }
            None => *res.status_mut() = StatusCode::BAD_REQUEST,
        }
        res
    }

    fn location<B>(&self, req: &Request<B>) -> Option<HeaderValue> {
        let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
        let host = match host.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => host,
        };
        let host = match self.domains.first() {
            // Known names only, so a forged Host can't redirect elsewhere.
            Some(first) => self.domains.iter().find(|d| d.eq_ignore_ascii_case(host)).unwrap_or(first),
            None => {
                let safe = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':');
                if host.is_empty() || !host.bytes().all(safe) {
                    return None;
                }
                host
            }
        };
        let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
        let path = if path.starts_with('/') { path } else { "/" };
        let location = match self.port {
            443 => format!("https://{host}{path}"),
            port => format!("https://{host}:{port}{path}"),
        };
        HeaderValue::from_str(&location).ok()
    }
}

#[cfg(test)]
mod tests;
