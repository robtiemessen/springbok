//! Upstreams that speak HTTP/1.1, including WebSockets.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::Incoming,
    client::conn::http1::{self, SendRequest},
    header::{self, HeaderValue},
    upgrade::OnUpgrade,
};
use hyper_util::rt::TokioIo;
use tokio::{
    io::copy_bidirectional_with_sizes,
    time::{interval_at, timeout},
};

use super::{
    Client, Failure, RequestBody, ResponseBody, Settings, Source, Target, connect::Connector, patiently,
    prepare_headers, strip_hop_by_hop,
};
use crate::respond::Body;

/// Just under the 5 seconds after which Node.js, for one, hangs up.
const MAX_IDLE: Duration = Duration::from_secs(4);
const TUNNEL_BUFFER: usize = 16 * 1024;

pub struct Pool {
    connector: Connector,
    /// Oldest first.
    idle: RefCell<VecDeque<(Instant, SendRequest<RequestBody>)>>,
    keep: usize,
    host: Option<HeaderValue>,
}

impl Pool {
    pub fn new(connector: Connector, keep: usize, host: Option<HeaderValue>) -> Rc<Self> {
        Rc::new(Pool { connector, idle: RefCell::default(), keep, host })
    }

    fn take(&self) -> Option<SendRequest<RequestBody>> {
        let (since, sender) = self.idle.borrow_mut().pop_back()?;
        if since.elapsed() < MAX_IDLE {
            return Some(sender);
        }
        // This was the freshest one, so the others are stale too.
        self.idle.borrow_mut().clear();
        None
    }

    fn put(&self, sender: SendRequest<RequestBody>) {
        if self.keep == 0 || sender.is_closed() {
            return;
        }
        let mut idle = self.idle.borrow_mut();
        while idle.len() >= self.keep || idle.front().is_some_and(|(since, _)| since.elapsed() >= MAX_IDLE) {
            idle.pop_front();
        }
        idle.push_back((Instant::now(), sender));
    }

    async fn open(&self) -> Result<SendRequest<RequestBody>, Failure> {
        let stream = self.connector.connect().await?;
        let (sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
        // Errors also reach whoever is waiting for the response.
        tokio::task::spawn_local(conn.with_upgrades());
        Ok(sender)
    }

    async fn request(
        &self,
        mut req: Request<RequestBody>,
    ) -> Result<(Response<Incoming>, SendRequest<RequestBody>), Failure> {
        while let Some(mut sender) = self.take() {
            if sender.ready().await.is_err() {
                continue;
            }
            // The upstream may hang up just as we reuse a connection. Repeating
            // the request is only safe if it can't have had any effect.
            let safe = req.body().is_empty() && matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
            let spare = safe.then(|| duplicate(&req));
            match sender.try_send_request(req).await {
                Ok(res) => return Ok((res, sender)),
                Err(mut e) => match e.take_message().or(spare) {
                    Some(unsent) => req = unsent,
                    None => return Err(e.into_error().into()),
                },
            }
        }
        let mut sender = self.open().await?;
        let res = sender.send_request(req).await?;
        Ok((res, sender))
    }
}

fn duplicate(req: &Request<RequestBody>) -> Request<RequestBody> {
    let mut copy = Request::new(RequestBody { body: None, progress: req.body().progress.clone() });
    *copy.method_mut() = req.method().clone();
    *copy.uri_mut() = req.uri().clone();
    *copy.headers_mut() = req.headers().clone();
    copy
}

pub async fn send(
    pool: &Rc<Pool>,
    target: &Target,
    settings: &Settings,
    client: &Rc<Client>,
    mut req: Request<Incoming>,
) -> Result<Response<Body>, Failure> {
    let upgrade = wanted_upgrade(&req).map(|protocol| (protocol, hyper::upgrade::on(&mut req)));
    let (mut parts, body) = req.into_parts();
    prepare_headers(&mut parts.headers, &parts.uri, client, settings);
    if let Some(host) = pool.host.as_ref().filter(|_| !settings.preserve_host) {
        parts.headers.insert(header::HOST, host.clone());
    }
    if let Some((protocol, _)) = &upgrade {
        parts.headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        parts.headers.insert(header::UPGRADE, protocol.clone());
    }
    let progress = Rc::new(Cell::new(0));
    let mut out = Request::new(RequestBody::new(body, progress.clone()));
    *out.uri_mut() =
        target.path_and_query(&parts.uri).parse::<Uri>().map_err(|_| Failure::Status(StatusCode::BAD_REQUEST))?;
    *out.method_mut() = parts.method;
    *out.headers_mut() = parts.headers;

    let (mut res, sender) = patiently(pool.request(out), settings.timeout, client, &progress).await?;

    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some((_, downstream)) = upgrade else { return Err("unexpected 101 response".into()) };
        let upstream = hyper::upgrade::on(&mut res);
        tokio::task::spawn_local(tunnel(downstream, upstream, client.clone()));
        return Ok(res.map(|_| Body::Empty));
    }
    strip_hop_by_hop(res.headers_mut());
    *res.version_mut() = Version::HTTP_11;
    Ok(res.map(|body| {
        let reply = Reply { body, done: false, lease: Some((sender, pool.clone())) };
        ResponseBody::streaming(Source::Http(reply), client, settings.timeout)
    }))
}

fn wanted_upgrade(req: &Request<Incoming>) -> Option<HeaderValue> {
    let named = req.headers().get(header::CONNECTION)?.to_str().ok()?;
    let asked = named.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    let protocol = req.headers().get(header::UPGRADE)?;
    // "h2c" would tunnel past every rule here.
    let http = protocol.as_bytes().get(..2).is_some_and(|p| p.eq_ignore_ascii_case(b"h2"));
    (asked && !http && req.version() == Version::HTTP_11).then(|| protocol.clone())
}

/// Connects both ends of a WebSocket until one closes, or neither says
/// anything for as long as an idle connection may live.
async fn tunnel(downstream: OnUpgrade, upstream: OnUpgrade, client: Rc<Client>) {
    let both = async { tokio::try_join!(downstream, upstream) };
    let Ok(Ok((downstream, upstream))) = timeout(Duration::from_secs(10), both).await else { return };
    let (mut downstream, mut upstream) = (TokioIo::new(downstream), TokioIo::new(upstream));
    let copy = copy_bidirectional_with_sizes(&mut downstream, &mut upstream, TUNNEL_BUFFER, TUNNEL_BUFFER);
    let idle = async {
        let mut tick = interval_at(tokio::time::Instant::now() + client.idle_timeout, client.idle_timeout);
        let mut seen = client.activity.moved();
        loop {
            tick.tick().await;
            if client.activity.moved() == seen {
                return;
            }
            seen = client.activity.moved();
        }
    };
    let mut stop = client.stop.clone();
    tokio::select! {
        _ = copy => {}
        _ = idle => {}
        _ = stop.wait_for(|s| *s) => {}
    }
}

/// A response body, and the connection to hand back once it is complete.
pub struct Reply {
    body: Incoming,
    done: bool,
    lease: Option<(SendRequest<RequestBody>, Rc<Pool>)>,
}

impl Reply {
    pub fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let poll = Pin::new(&mut self.body).poll_frame(cx);
        self.done |= matches!(poll, Poll::Ready(None));
        poll.map(|frame| frame.map(|f| f.map_err(io::Error::other)))
    }

    pub fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    pub fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        // Anything less than a complete body would garble the next response, so
        // then the connection is closed instead.
        if (self.done || self.body.is_end_stream())
            && let Some((sender, pool)) = self.lease.take()
        {
            pool.put(sender);
        }
    }
}
