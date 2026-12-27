//! Upstreams that speak FastCGI, such as PHP-FPM.
//! https://fastcgi-archives.github.io/FastCGI_Specification.html

use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    io,
    net::IpAddr,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http_body::{Body as HttpBody, Frame};
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::Incoming,
    header::{self, HeaderName, HeaderValue},
    http::request::Parts,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, ReadHalf},
    task::AbortHandle,
};
use tokio_util::io::poll_read_buf;

use super::{
    Client, Failure, RequestBody, ResponseBody, Script, Settings, Source, Target,
    connect::{Connector, Stream},
    patiently, prepare_headers, strip_hop_by_hop,
};
use crate::respond::Body;

const BEGIN_REQUEST: u8 = 1;
const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;

const HEADER_LEN: usize = 8;
/// The most a record can hold, rounded down to a multiple of 8.
const MAX_RECORD: usize = 65_528;
const MAX_HEAD: usize = 64 * 1024;
/// FastCGI needs the length up front, so chunked uploads are held in memory.
const MAX_UNSIZED_BODY: usize = 1024 * 1024;
const READ_BUFFER: usize = 32 * 1024;
const MAX_IDLE: Duration = Duration::from_secs(4);

pub struct Pool {
    connector: Connector,
    idle: RefCell<Vec<(Instant, Stream)>>,
    keep: usize,
}

impl Pool {
    pub fn new(connector: Connector, keep: usize) -> Rc<Self> {
        Rc::new(Pool { connector, idle: RefCell::default(), keep })
    }

    fn take(&self) -> Option<Stream> {
        let (since, stream) = self.idle.borrow_mut().pop()?;
        if since.elapsed() < MAX_IDLE {
            return Some(stream);
        }
        self.idle.borrow_mut().clear();
        None
    }

    fn put(&self, stream: Stream) {
        let mut idle = self.idle.borrow_mut();
        idle.retain(|(since, _)| since.elapsed() < MAX_IDLE);
        if idle.len() < self.keep {
            idle.push((Instant::now(), stream));
        }
    }
}

pub async fn send(
    pool: &Rc<Pool>,
    target: &Target,
    settings: &Settings,
    client: &Rc<Client>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Failure> {
    let (mut parts, body) = req.into_parts();
    let version = parts.version;
    prepare_headers(&mut parts.headers, &parts.uri, client, settings);
    let progress = Rc::new(Cell::new(0));
    let body = RequestBody::new(body, progress.clone());
    let head_only = parts.method == Method::HEAD;

    let work = async {
        let (length, upload) = match (body.is_empty(), body.size_hint().exact()) {
            (true, _) => (0, None),
            (false, Some(length)) => (length, Some(Upload::Stream(body))),
            (false, None) => {
                let bytes = collect(body).await?;
                (bytes.len() as u64, Some(Upload::Memory(bytes)))
            }
        };
        let mut head = BytesMut::with_capacity(2048);
        let keep = pool.keep > 0 && upload.is_none();
        record(&mut head, BEGIN_REQUEST, &[0, 1, keep as u8, 0, 0, 0, 0, 0]);
        let params = params(&parts, version, length, target, settings, client);
        for chunk in params.chunks(MAX_RECORD) {
            record(&mut head, PARAMS, chunk);
        }
        record(&mut head, PARAMS, &[]);

        let Some(upload) = upload else {
            // One write for the whole request.
            record(&mut head, STDIN, &[]);
            let safe = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
            while let Some(stream) = pool.take() {
                match exchange(stream, &head, keep.then_some(pool)).await {
                    // Closed while idle. Repeating is only safe without side effects.
                    Err(Failure::Unreachable(_)) if safe => continue,
                    result => return result,
                }
            }
            return exchange(pool.connector.connect().await?, &head, keep.then_some(pool)).await;
        };

        // The application may answer while the upload is still going on.
        let (read, mut write) = tokio::io::split(pool.connector.connect().await?);
        write.write_all(&head).await?;
        let progress = progress.clone();
        let upload = tokio::task::spawn_local(async move {
            // On failure the connection just ends, so that the application never
            // mistakes half an upload for a complete one.
            let _ = upload.send(&mut write, &progress).await;
            std::future::pending::<()>().await;
        });
        let conn = Conn::Uploading(read, AbortOnDrop(upload.abort_handle()));
        read_head(Reader::new(conn, None)).await
    };
    let (mut res, first, mut reader) = patiently(work, settings.timeout, client, &progress).await?;
    strip_hop_by_hop(res.headers_mut());

    // Most responses are already complete by now, and a known length spares the
    // client chunked encoding.
    let next = poll_fn(|cx| Poll::Ready(reader.poll_event(cx))).await;
    let body = match next {
        _ if head_only => Body::Empty,
        Poll::Ready(Ok(Event::End)) => Body::Memory(first),
        Poll::Ready(Ok(Event::Data(second))) => stream([Some(first), Some(second)], reader, client, settings),
        Poll::Ready(Err(e)) => return Err(e.into()),
        Poll::Pending => stream([Some(first), None], reader, client, settings),
    };
    Ok(res.map(|()| body))
}

fn stream(ready: [Option<Bytes>; 2], reader: Reader, client: &Rc<Client>, settings: &Settings) -> Body {
    let ready = ready.map(|b| b.filter(|b| !b.is_empty()));
    ResponseBody::streaming(Source::FastCgi(Reply { ready, reader }), client, settings.timeout)
}

type Head = (Response<()>, Bytes, Reader);

async fn exchange(mut stream: Stream, request: &[u8], pool: Option<&Rc<Pool>>) -> Result<Head, Failure> {
    stream.write_all(request).await?;
    read_head(Reader::new(Conn::Whole(stream), pool.cloned())).await
}

/// Reads up to the end of the CGI headers. Returns what follows them too.
async fn read_head(mut reader: Reader) -> Result<Head, Failure> {
    let mut seen = Bytes::new();
    loop {
        match poll_fn(|cx| reader.poll_event(cx)).await? {
            Event::Data(data) if seen.is_empty() => seen = data,
            Event::Data(data) => seen = [seen, data].concat().into(),
            Event::End => return Err("response ended before its headers did".into()),
        }
        if let Some((res, length)) = parse_head(&seen)? {
            return Ok((res, seen.slice(length..), reader));
        }
        if seen.len() > MAX_HEAD {
            return Err("response headers are too large".into());
        }
    }
}

fn parse_head(data: &[u8]) -> Result<Option<(Response<()>, usize)>, Failure> {
    let mut parsed = [httparse::EMPTY_HEADER; 128];
    let (length, parsed) = match httparse::parse_headers(data, &mut parsed) {
        Ok(httparse::Status::Complete(done)) => done,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(e) => return Err(format!("invalid response headers: {e}").into()),
    };
    let mut res = Response::new(());
    let mut status = None;
    for h in parsed {
        if h.name.eq_ignore_ascii_case("status") {
            status = h.value.get(..3).and_then(|code| StatusCode::from_bytes(code).ok());
            // 1xx would leave the client waiting for the real response.
            if status.is_none_or(|s| s.is_informational()) {
                return Err("invalid Status header".into());
            }
        } else if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(h.name.as_bytes()), HeaderValue::from_bytes(h.value))
        {
            res.headers_mut().append(name, value);
        }
    }
    let redirect = res.headers().contains_key(header::LOCATION);
    *res.status_mut() = status.unwrap_or(if redirect { StatusCode::FOUND } else { StatusCode::OK });
    Ok(Some((res, length)))
}

/// A response body still coming in.
pub struct Reply {
    ready: [Option<Bytes>; 2],
    reader: Reader,
}

impl Reply {
    pub fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if let Some(data) = self.ready.iter_mut().find_map(Option::take) {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(match ready!(self.reader.poll_event(cx)) {
            Ok(Event::Data(data)) => Some(Ok(Frame::data(data))),
            Ok(Event::End) => None,
            Err(e) => Some(Err(e)),
        })
    }
}

enum Conn {
    Whole(Stream),
    Uploading(ReadHalf<Stream>, #[allow(dead_code)] AbortOnDrop),
    /// Finished, and handed back or closed.
    Done,
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum Event {
    Data(Bytes),
    End,
}

/// Unpacks the records an application sends.
struct Reader {
    conn: Conn,
    /// Where to leave the connection afterwards, if it is to be kept.
    pool: Option<Rc<Pool>>,
    buf: BytesMut,
    kind: u8,
    content: usize,
    padding: usize,
}

impl Reader {
    fn new(conn: Conn, pool: Option<Rc<Pool>>) -> Self {
        Reader { conn, pool, buf: BytesMut::new(), kind: 0, content: 0, padding: 0 }
    }

    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Event>> {
        loop {
            if matches!(self.conn, Conn::Done) {
                return Poll::Ready(Ok(Event::End));
            }
            if self.content > 0 {
                // Data is passed on as it comes; the rest waits to be complete.
                let whole = self.kind != STDOUT;
                if !self.buf.is_empty() && (!whole || self.buf.len() >= self.content) {
                    let data = self.buf.split_to(self.content.min(self.buf.len()));
                    self.content -= data.len();
                    match self.kind {
                        STDOUT => return Poll::Ready(Ok(Event::Data(data.freeze()))),
                        STDERR => log(&data),
                        END_REQUEST => return Poll::Ready(self.finish(&data)),
                        _ => {}
                    }
                    continue;
                }
            } else if self.padding > 0 && !self.buf.is_empty() {
                let skip = self.padding.min(self.buf.len());
                self.buf.advance(skip);
                self.padding -= skip;
                continue;
            } else if self.padding == 0 && self.buf.len() >= HEADER_LEN {
                let h = self.buf.split_to(HEADER_LEN);
                if h[0] != 1 {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "not a FastCGI response")));
                }
                self.kind = h[1];
                self.content = u16::from_be_bytes([h[4], h[5]]) as usize;
                self.padding = h[6] as usize;
                continue;
            }

            self.buf.reserve(READ_BUFFER);
            let n = match &mut self.conn {
                Conn::Whole(stream) => ready!(poll_read_buf(Pin::new(stream), cx, &mut self.buf))?,
                Conn::Uploading(stream, _) => ready!(poll_read_buf(Pin::new(stream), cx, &mut self.buf))?,
                Conn::Done => 0,
            };
            if n == 0 {
                let e =
                    io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed before the response was complete");
                return Poll::Ready(Err(e));
            }
        }
    }

    fn finish(&mut self, end: &[u8]) -> io::Result<Event> {
        let conn = std::mem::replace(&mut self.conn, Conn::Done);
        if let (Conn::Whole(stream), Some(pool)) = (conn, self.pool.take())
            && self.buf.len() == self.padding
        {
            pool.put(stream);
        }
        match end.get(4) {
            Some(0) => Ok(Event::End),
            _ => Err(io::Error::other("application refused the request (overloaded?)")),
        }
    }
}

/// Error output, one line each and without control characters.
fn log(data: &[u8]) {
    for line in String::from_utf8_lossy(data).lines().filter(|l| !l.trim().is_empty()) {
        eprintln!("fastcgi: {}", line.trim_end().replace(char::is_control, " "));
    }
}

fn record_header(kind: u8, length: usize) -> [u8; HEADER_LEN] {
    let [hi, lo] = (length as u16).to_be_bytes();
    [1, kind, 0, 1, hi, lo, 0, 0]
}

fn record(out: &mut BytesMut, kind: u8, content: &[u8]) {
    debug_assert!(content.len() <= MAX_RECORD);
    out.put_slice(&record_header(kind, content.len()));
    out.put_slice(content);
}

enum Upload {
    Memory(Bytes),
    Stream(RequestBody),
}

impl Upload {
    async fn send(self, to: &mut (impl AsyncWrite + Unpin), progress: &Cell<u64>) -> Result<(), Failure> {
        match self {
            Upload::Memory(bytes) => send_stdin(to, bytes, progress).await?,
            Upload::Stream(mut body) => {
                while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                    if let Ok(data) = frame?.into_data() {
                        send_stdin(to, data, progress).await?;
                    }
                }
            }
        }
        to.write_all(&record_header(STDIN, 0)).await?;
        Ok(to.flush().await?)
    }
}

async fn send_stdin(to: &mut (impl AsyncWrite + Unpin), mut data: Bytes, progress: &Cell<u64>) -> io::Result<()> {
    while !data.is_empty() {
        let chunk = data.split_to(data.len().min(MAX_RECORD));
        let header = record_header(STDIN, chunk.len());
        // Header and data go out in one vectored write, without copying.
        to.write_all_buf(&mut header.as_slice().chain(chunk)).await?;
        progress.set(progress.get() + 1);
    }
    Ok(())
}

async fn collect(mut body: RequestBody) -> Result<Bytes, Failure> {
    let mut all = BytesMut::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(data) = frame?.into_data() {
            if all.len() + data.len() > MAX_UNSIZED_BODY {
                return Err(Failure::Status(StatusCode::PAYLOAD_TOO_LARGE));
            }
            all.extend_from_slice(&data);
        }
    }
    Ok(all.freeze())
}

fn param(out: &mut BytesMut, name: &[u8], value: &[u8]) {
    for length in [name.len(), value.len()] {
        match u8::try_from(length) {
            Ok(short) if short < 128 => out.put_u8(short),
            _ => out.put_u32(length as u32 | 1 << 31),
        }
    }
    out.put_slice(name);
    out.put_slice(value);
}

fn params(
    parts: &Parts,
    version: Version,
    length: u64,
    target: &Target,
    settings: &Settings,
    client: &Client,
) -> BytesMut {
    let mut out = BytesMut::with_capacity(1536);
    let uri = target.path_and_query(&parts.uri);
    let (path, query) = uri.split_once('?').unwrap_or((&uri, ""));

    // The script itself, else the front controller, else (for applications that
    // aren't made of scripts) nothing but a path.
    let decoded;
    let (script, path_info) = match (&target.script, &settings.fastcgi_index) {
        (Some(Script { name, path_info }), _) => (name.as_str(), path_info.as_str()),
        (None, Some(index)) => (index.as_str(), ""),
        (None, None) => {
            decoded = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
            ("", &*decoded)
        }
    };
    let host = parts.headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let peer: IpAddr = client.peer.ip().to_canonical();
    let mut p = |name: &str, value: &str| param(&mut out, name.as_bytes(), value.as_bytes());
    p("GATEWAY_INTERFACE", "CGI/1.1");
    p("SERVER_SOFTWARE", "springbok");
    p("SERVER_PROTOCOL", if version == Version::HTTP_2 { "HTTP/2.0" } else { "HTTP/1.1" });
    p("SERVER_NAME", name);
    p("SERVER_PORT", &client.local_port.to_string());
    p("REMOTE_ADDR", &peer.to_string());
    p("REMOTE_PORT", &client.peer.port().to_string());
    p("REQUEST_METHOD", parts.method.as_str());
    p("REQUEST_SCHEME", if client.secure { "https" } else { "http" });
    if client.secure {
        p("HTTPS", "on");
    }
    p("REQUEST_URI", &uri);
    p("QUERY_STRING", query);
    p("DOCUMENT_ROOT", &settings.fastcgi_root);
    p("SCRIPT_NAME", script);
    p("SCRIPT_FILENAME", &format!("{}{script}", settings.fastcgi_root));
    p("PATH_INFO", path_info);
    // php-cgi refuses to run without this.
    p("REDIRECT_STATUS", "200");
    if length > 0 || parts.headers.contains_key(header::CONTENT_LENGTH) {
        p("CONTENT_LENGTH", &length.to_string());
    }
    if let Some(value) = parts.headers.get(header::CONTENT_TYPE) {
        param(&mut out, b"CONTENT_TYPE", value.as_bytes());
    }

    let mut upper = Vec::with_capacity(64);
    for name in parts.headers.keys() {
        // "Proxy" would become HTTP_PROXY, which many programs obey (httpoxy).
        // "X_Real_Ip" would pass for our own X-Real-IP.
        if name == header::CONTENT_LENGTH || name == header::CONTENT_TYPE || name == "proxy" {
            continue;
        }
        if name.as_str().contains('_') {
            continue;
        }
        upper.clear();
        upper.extend_from_slice(b"HTTP_");
        upper.extend(name.as_str().bytes().map(|b| if b == b'-' { b'_' } else { b.to_ascii_uppercase() }));
        let mut values = parts.headers.get_all(name).iter();
        let first = values.next().expect("a key has a value");
        match values.next() {
            None => param(&mut out, &upper, first.as_bytes()),
            Some(_) => {
                let all: Vec<&[u8]> = parts.headers.get_all(name).iter().map(|v| v.as_bytes()).collect();
                param(&mut out, &upper, &all.join(&b", "[..]));
            }
        }
    }
    out
}
