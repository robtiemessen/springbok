//! Hands requests Springbok can't answer itself to other web services.
//!
//! Everything here is local to one worker thread, connection pools included,
//! so proxied requests take no locks and never cross cores.

mod compress;
mod connect;
mod fastcgi;
mod http;
#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    cell::Cell,
    future::Future,
    io,
    net::SocketAddr,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri,
    body::Incoming,
    header::{self, HeaderName, HeaderValue},
};
use percent_encoding::percent_decode_str;
use tokio::{
    sync::watch,
    time::{Instant, Sleep, sleep},
};

use crate::{
    config::{Error, Protocol, ProxyOptions, RoutePattern, UpstreamUrl},
    respond::{Accepts, Body, status},
    server::Slot,
    site::{Entry, Site, extension},
};

pub use compress::{Compressed, ProxyCompression};

/// One worker's view of the configured routes, with its own connections.
pub struct Proxy {
    /// Longest prefix first.
    prefixes: Vec<(String, Rc<Upstream>)>,
    /// These two go together, in the order that Entry::Script numbers them.
    scripts: Vec<Rc<Upstream>>,
    extensions: Vec<String>,
    fallback: Option<Rc<Upstream>>,
    settings: Rc<Settings>,
}

struct Settings {
    timeout: Duration,
    trust_forwarded: bool,
    preserve_host: bool,
    fastcgi_root: String,
    fastcgi_index: Option<String>,
    hsts: Option<HeaderValue>,
    compress: ProxyCompression,
}

struct Upstream {
    name: String,
    /// Replaces the matched prefix, if the configured URL has a path.
    path: Option<String>,
    backend: Backend,
}

enum Backend {
    Http(Rc<http::Pool>),
    FastCgi(Rc<fastcgi::Pool>),
}

/// What the proxy needs to know about the client's connection.
pub struct Client {
    pub peer: SocketAddr,
    pub local_port: u16,
    pub secure: bool,
    pub activity: Arc<Activity>,
    pub idle_timeout: Duration,
    pub stop: watch::Receiver<bool>,
    /// Keeps an upgraded connection counted against MAX_CONNECTIONS.
    pub _slot: Slot,
}

/// Lets the idle check tell a stuck client from a slow upstream.
#[derive(Default)]
pub struct Activity {
    moved: AtomicU64,
    waiting: AtomicUsize,
}

impl Activity {
    pub fn progress(&self) {
        self.moved.fetch_add(1, Ordering::Relaxed);
    }

    pub fn moved(&self) -> u64 {
        self.moved.load(Ordering::Relaxed)
    }

    /// Waiting for an upstream, which has its own timeout.
    pub fn is_waiting(&self) -> bool {
        self.waiting.load(Ordering::Relaxed) > 0
    }

    fn wait(self: &Arc<Self>) -> Waiting {
        self.waiting.fetch_add(1, Ordering::Relaxed);
        Waiting(self.clone())
    }
}

struct Waiting(Arc<Activity>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

pub enum Route {
    /// Springbok answers this itself.
    Static,
    /// Not safe to pass on.
    Reject,
    To(Target),
}

pub struct Target {
    upstream: Rc<Upstream>,
    /// Length of the prefix to replace by the upstream's own path.
    replace: usize,
    script: Option<Script>,
}

/// A script that exists in ROOT, with the rest of the path after it.
#[derive(Debug, PartialEq)]
struct Script {
    name: String,
    path_info: String,
}

enum Failure {
    Unreachable(Error),
    Timeout,
    Status(StatusCode),
}

macro_rules! unreachable_from {
    ($($error:ty),*) => {$(
        impl From<$error> for Failure {
            fn from(e: $error) -> Self {
                Failure::Unreachable(e.into())
            }
        }
    )*};
}
unreachable_from!(io::Error, hyper::Error, String, &str);

impl Upstream {
    fn new(name: String, url: &UpstreamUrl, opts: &ProxyOptions) -> Self {
        let connector = connect::Connector::new(url.address.clone(), url.tls.clone());
        let backend = match url.protocol {
            Protocol::Http => Backend::Http(http::Pool::new(connector, opts.keepalive, url.host_header())),
            Protocol::FastCgi => Backend::FastCgi(fastcgi::Pool::new(connector, opts.fastcgi_keepalive)),
        };
        Upstream { name, path: url.path.clone(), backend }
    }
}

impl Proxy {
    pub fn new(opts: &ProxyOptions, hsts: Option<HeaderValue>) -> Self {
        let mut proxy = Proxy {
            prefixes: vec![],
            scripts: vec![],
            extensions: opts.extensions(),
            fallback: None,
            settings: Rc::new(Settings {
                timeout: opts.timeout,
                trust_forwarded: opts.trust_forwarded,
                preserve_host: opts.preserve_host,
                fastcgi_root: opts.fastcgi_root.clone(),
                fastcgi_index: opts.fastcgi_index.clone(),
                hsts,
                compress: opts.compress.clone(),
            }),
        };
        // Routes to the same place share its connections.
        let mut upstreams: Vec<Rc<Upstream>> = vec![];
        for route in &opts.routes {
            let name = route.upstream.to_string();
            let known = upstreams.iter().find(|u| u.name == name).cloned();
            let upstream = known.unwrap_or_else(|| Rc::new(Upstream::new(name, &route.upstream, opts)));
            upstreams.push(upstream.clone());
            match &route.pattern {
                RoutePattern::Prefix(prefix) => proxy.prefixes.push((prefix.clone(), upstream)),
                // Same order as ProxyOptions::extensions, which numbers Entry::Script.
                RoutePattern::Extension(_) => proxy.scripts.push(upstream),
                RoutePattern::Fallback => proxy.fallback = Some(upstream),
            }
        }
        proxy.prefixes.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
        proxy
    }

    pub fn route(&self, site: &Site, method: &Method, uri: &Uri) -> Route {
        let raw = uri.path();
        if !raw.starts_with('/') {
            return Route::Static;
        }
        let Ok(path) = percent_decode_str(raw).decode_utf8() else { return Route::Reject };
        let to = |upstream: &Rc<Upstream>, replace, script| {
            // An upstream may resolve "/api/../admin" and so leave the prefix.
            if path.contains('\0') || path.split(['/', '\\']).any(|s| s == "." || s == "..") {
                return Route::Reject;
            }
            Route::To(Target { upstream: upstream.clone(), replace, script })
        };

        for (prefix, upstream) in &self.prefixes {
            if let Some(rest) = raw.strip_prefix(prefix.as_str())
                && (rest.is_empty() || rest.starts_with('/'))
            {
                return to(upstream, prefix.len(), None);
            }
        }
        if let Some((extension, script)) = self.script(site, &path) {
            return to(&self.scripts[extension], 0, Some(script));
        }
        let readable = method == Method::GET || method == Method::HEAD;
        if readable && site.get(&path).is_some() {
            return Route::Static;
        }
        match &self.fallback {
            Some(upstream) => to(upstream, 0, None),
            None => Route::Static,
        }
    }

    /// Only scripts that were found in ROOT ever run. Otherwise a path like
    /// "/uploads/photo.jpg/x.php" could make PHP execute an uploaded file.
    fn script(&self, site: &Site, path: &str) -> Option<(usize, Script)> {
        if self.scripts.is_empty() {
            return None;
        }
        if let Some(Entry::Script { extension, url }) = site.get(path).as_deref() {
            return Some((*extension, Script { name: url.to_string(), path_info: String::new() }));
        }
        let parts = path.match_indices('/').skip(1).map(|(i, _)| path.split_at(i));
        // Looking up a file may cost a disk access, so skip what can't be a script.
        parts.filter(|(name, _)| self.extensions.contains(&extension(name))).find_map(|(name, rest)| {
            match site.get(name).as_deref() {
                Some(Entry::Script { extension, url }) if **url == *name => {
                    Some((*extension, Script { name: url.to_string(), path_info: rest.to_owned() }))
                }
                _ => None,
            }
        })
    }

    pub async fn forward(
        &self,
        target: Target,
        client: &Rc<Client>,
        req: Request<Incoming>,
        site: &Site,
    ) -> Response<Body> {
        let compress = &self.settings.compress;
        let accepts = (!compress.encodings.is_empty()).then(|| Accepts::parse(req.headers()));
        let result = match &target.upstream.backend {
            Backend::Http(pool) => http::send(pool, &target, &self.settings, client, req).await,
            Backend::FastCgi(pool) => fastcgi::send(pool, &target, &self.settings, client, req).await,
        };
        match result {
            Ok(mut res) => {
                if client.secure
                    && let Some(hsts) = &self.settings.hsts
                {
                    res.headers_mut().entry(header::STRICT_TRANSPORT_SECURITY).or_insert_with(|| hsts.clone());
                }
                match accepts {
                    Some(accepts) => compress.apply(res, &accepts),
                    None => res,
                }
            }
            Err(failure) => {
                let (code, reason) = match failure {
                    Failure::Status(code) => (code, None),
                    Failure::Timeout => (StatusCode::GATEWAY_TIMEOUT, Some("timed out".into())),
                    Failure::Unreachable(e) => (StatusCode::BAD_GATEWAY, Some(describe(&*e))),
                };
                if let Some(reason) = reason {
                    eprintln!("proxy: {}: {reason}", target.upstream.name);
                }
                status(site, code)
            }
        }
    }
}

/// An error with its causes; hyper hides the useful part in there.
fn describe(e: &(dyn std::error::Error + 'static)) -> String {
    let mut text = e.to_string();
    let mut cause = e.source();
    while let Some(e) = cause {
        text.push_str(&format!(": {e}"));
        cause = e.source();
    }
    text
}

/// Waits for an upstream. Gives up after `timeout` without progress, so a long
/// upload is fine for as long as it keeps moving.
async fn patiently<T>(
    work: impl Future<Output = Result<T, Failure>>,
    timeout: Duration,
    client: &Client,
    progress: &Cell<u64>,
) -> Result<T, Failure> {
    let _waiting = client.activity.wait();
    let mut work = pin!(work);
    let mut timer = pin!(sleep(timeout));
    let mut seen = progress.get();
    loop {
        tokio::select! {
            biased;
            result = &mut work => return result,
            _ = &mut timer => {
                if progress.get() == seen {
                    return Err(Failure::Timeout);
                }
                seen = progress.get();
                timer.as_mut().reset(Instant::now() + timeout);
            }
        }
    }
}

/// A request body on its way to an upstream.
struct RequestBody {
    body: Option<Incoming>,
    progress: Rc<Cell<u64>>,
}

impl RequestBody {
    fn new(body: Incoming, progress: Rc<Cell<u64>>) -> Self {
        RequestBody { body: Some(body).filter(|b| !b.is_end_stream()), progress }
    }

    fn is_empty(&self) -> bool {
        self.body.is_none()
    }
}

impl HttpBody for RequestBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<hyper::Result<Frame<Bytes>>>> {
        let Some(body) = &mut self.body else { return Poll::Ready(None) };
        let poll = Pin::new(body).poll_frame(cx);
        if poll.is_ready() {
            self.progress.set(self.progress.get() + 1);
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(|b| b.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        self.body.as_ref().map_or(SizeHint::with_exact(0), |b| b.size_hint())
    }
}

/// A response body streaming in from an upstream.
pub struct ResponseBody {
    source: Source,
    client: Rc<Client>,
    timeout: Duration,
    timer: Option<Pin<Box<Sleep>>>,
    waiting: Option<Waiting>,
}

enum Source {
    Http(http::Reply),
    FastCgi(fastcgi::Reply),
}

impl ResponseBody {
    fn streaming(source: Source, client: &Rc<Client>, timeout: Duration) -> Body {
        Body::Proxied(Box::new(ResponseBody { source, client: client.clone(), timeout, timer: None, waiting: None }))
    }

    pub fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let poll = match &mut self.source {
            Source::Http(reply) => reply.poll_frame(cx),
            Source::FastCgi(reply) => reply.poll_frame(cx),
        };
        if poll.is_ready() {
            self.waiting = None;
            return poll;
        }
        let first = self.waiting.is_none();
        if first {
            self.waiting = Some(self.client.activity.wait());
        }
        let deadline = Instant::now() + self.timeout;
        let timer = match &mut self.timer {
            Some(timer) => {
                if first {
                    timer.as_mut().reset(deadline);
                }
                timer
            }
            None => self.timer.insert(Box::pin(tokio::time::sleep_until(deadline))),
        };
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Some(Err(io::ErrorKind::TimedOut.into()))),
            Poll::Pending => Poll::Pending,
        }
    }

    pub fn is_end_stream(&self) -> bool {
        match &self.source {
            Source::Http(reply) => reply.is_end_stream(),
            Source::FastCgi(_) => false,
        }
    }

    pub fn size_hint(&self) -> SizeHint {
        match &self.source {
            Source::Http(reply) => reply.size_hint(),
            Source::FastCgi(_) => SizeHint::default(),
        }
    }
}

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// Removes headers that describe one connection rather than the message.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    // Must come before adding our own headers: a client could otherwise name
    // X-Forwarded-For here and have it removed.
    if let Some(named) = headers.remove(header::CONNECTION) {
        for name in named.to_str().unwrap_or("").split(',').map(str::trim) {
            if !name.eq_ignore_ascii_case("keep-alive") && !name.eq_ignore_ascii_case("close") {
                headers.remove(name);
            }
        }
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
    headers.remove(header::TE);
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::UPGRADE);
}

/// Puts the request's headers in the form an upstream expects.
fn prepare_headers(headers: &mut HeaderMap, uri: &Uri, client: &Client, settings: &Settings) {
    let host = match uri.authority() {
        // HTTP/2, which has no Host header.
        Some(authority) => HeaderValue::from_str(authority.as_str()).ok(),
        None => headers.get(header::HOST).cloned(),
    };
    strip_hop_by_hop(headers);
    headers.remove(header::EXPECT);

    // HTTP/2 may split cookies over several headers, HTTP/1 may not.
    if headers.get_all(header::COOKIE).iter().nth(1).is_some() {
        let parts: Vec<&[u8]> = headers.get_all(header::COOKIE).iter().map(|v| v.as_bytes()).collect();
        if let Ok(joined) = HeaderValue::from_bytes(&parts.join(&b"; "[..])) {
            headers.insert(header::COOKIE, joined);
        }
    }

    let ip = client.peer.ip().to_canonical().to_string();
    if !settings.trust_forwarded {
        for name in [X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, X_REAL_IP, header::FORWARDED] {
            headers.remove(name);
        }
    }
    let chain = match headers.get(X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(before) => Cow::Owned(format!("{before}, {ip}")),
        None => Cow::Borrowed(ip.as_str()),
    };
    if let Ok(chain) = HeaderValue::from_str(&chain) {
        headers.insert(X_FORWARDED_FOR, chain);
    }
    if let Ok(ip) = HeaderValue::from_str(&ip) {
        headers.entry(X_REAL_IP).or_insert(ip);
    }
    let proto = HeaderValue::from_static(if client.secure { "https" } else { "http" });
    headers.entry(X_FORWARDED_PROTO).or_insert(proto);
    if let Some(host) = host {
        headers.entry(X_FORWARDED_HOST).or_insert_with(|| host.clone());
        headers.insert(header::HOST, host);
    }
}

impl Target {
    /// The path and query to request, with the prefix replaced if so configured.
    fn path_and_query<'a>(&self, uri: &'a Uri) -> Cow<'a, str> {
        let original = uri.path_and_query().map_or("/", |p| p.as_str());
        match &self.upstream.path {
            None => Cow::Borrowed(original),
            Some(path) => {
                let rest = &original[self.replace..];
                match (path.ends_with('/'), rest.strip_prefix('/')) {
                    (true, Some(rest)) => Cow::Owned(format!("{path}{rest}")),
                    _ => Cow::Owned(format!("{path}{rest}")),
                }
            }
        }
    }
}
