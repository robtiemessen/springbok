//! Compresses what an app sends, unless it did so itself.

use std::{
    io::{self, Write},
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use hyper::{
    HeaderMap, Response, StatusCode,
    header::{self, HeaderValue},
};

use crate::{
    config::Encoding,
    respond::{Accepts, Body},
};

/// Compressed data is passed on in pieces of at least this size, or as soon as
/// the app pauses.
const CHUNK: usize = 16 * 1024;
/// 512 KB: plenty for a page, and far less memory than Brotli's default.
const BROTLI_WINDOW: u32 = 19;

#[derive(Clone)]
pub struct ProxyCompression {
    /// In order of preference.
    pub encodings: Vec<Encoding>,
    pub min_size: usize,
}

impl ProxyCompression {
    pub fn apply(&self, mut res: Response<Body>, accepts: &Accepts) -> Response<Body> {
        if !self.suitable(&res) {
            return res;
        }
        let headers = res.headers_mut();
        if !lists(headers, header::VARY, &["accept-encoding", "*"]) {
            headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
        }
        let Some(&encoding) = self.encodings.iter().find(|e| accepts.allows(**e)) else { return res };
        // Also covers HEAD, which has no body.
        if res.body().size_hint().exact().is_some_and(|n| n == 0 || n < self.min_size as u64) {
            return res;
        }
        let headers = res.headers_mut();
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding.name()));
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::ACCEPT_RANGES);
        // A strong ETag promises the same bytes, which these no longer are.
        if let Some(etag) = headers.get(header::ETAG).filter(|e| !e.as_bytes().starts_with(b"W/"))
            && let Ok(weak) = HeaderValue::from_bytes(&[b"W/", etag.as_bytes()].concat())
        {
            headers.insert(header::ETAG, weak);
        }
        res.map(|body| Body::Compressed(Box::new(Compressed { body, encoder: Some(encoding.into()), unsent: false })))
    }

    fn suitable(&self, res: &Response<Body>) -> bool {
        let headers = res.headers();
        let whole = !matches!(res.status(), StatusCode::PARTIAL_CONTENT | StatusCode::SWITCHING_PROTOCOLS);
        let length = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        whole
            && !headers.contains_key(header::CONTENT_ENCODING)
            && length.is_none_or(|n| n >= self.min_size as u64)
            && !lists(headers, header::CACHE_CONTROL, &["no-transform"])
            && headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(is_text)
    }
}

/// Does a comma-separated header contain one of these?
fn lists(headers: &HeaderMap, name: header::HeaderName, any: &[&str]) -> bool {
    let values = headers.get_all(name);
    let mut items = values.iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(','));
    items.any(|item| any.iter().any(|a| item.trim().eq_ignore_ascii_case(a)))
}

fn is_text(content_type: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match mime.as_str() {
        // Events have to arrive one by one, and are tiny.
        "text/event-stream" => false,
        "application/json"
        | "application/javascript"
        | "application/x-javascript"
        | "application/xml"
        | "application/wasm"
        | "application/x-ndjson" => true,
        m => m.starts_with("text/") || m.ends_with("+json") || m.ends_with("+xml"),
    }
}

enum Encoder {
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
}

impl From<Encoding> for Encoder {
    fn from(encoding: Encoding) -> Self {
        match encoding {
            Encoding::Brotli { level } => {
                Encoder::Brotli(Box::new(brotli::CompressorWriter::new(Vec::new(), 4096, level, BROTLI_WINDOW)))
            }
            Encoding::Gzip { level } => {
                Encoder::Gzip(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(level)))
            }
        }
    }
}

impl Encoder {
    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Encoder::Brotli(e) => e,
            Encoder::Gzip(e) => e,
        }
    }

    fn output(&mut self) -> &mut Vec<u8> {
        match self {
            Encoder::Brotli(e) => e.get_mut(),
            Encoder::Gzip(e) => e.get_mut(),
        }
    }

    fn finish(self) -> io::Result<Vec<u8>> {
        match self {
            Encoder::Brotli(e) => Ok(e.into_inner()),
            Encoder::Gzip(e) => e.finish(),
        }
    }
}

pub struct Compressed {
    body: Body,
    /// Gone once everything is sent.
    encoder: Option<Encoder>,
    /// Whether the encoder may be holding on to data.
    unsent: bool,
}

impl Compressed {
    pub fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        loop {
            let Some(encoder) = &mut self.encoder else { return Poll::Ready(None) };
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        encoder.writer().write_all(&data)?;
                        self.unsent = true;
                    }
                    if encoder.output().len() < CHUNK {
                        continue;
                    }
                }
                // Not finished, so that the client notices that part is missing.
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => {
                    let rest = self.encoder.take().expect("checked above").finish()?;
                    return Poll::Ready(Some(Ok(Frame::data(rest.into()))));
                }
                Poll::Pending => {
                    if !self.unsent {
                        return Poll::Pending;
                    }
                    encoder.writer().flush()?;
                    self.unsent = false;
                    if encoder.output().is_empty() {
                        return Poll::Pending;
                    }
                }
            }
            return Poll::Ready(Some(Ok(Frame::data(std::mem::take(encoder.output()).into()))));
        }
    }
}
