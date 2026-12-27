//! Listeners and connection handling.
//!
//! One single-threaded runtime per core, each with its own SO_REUSEPORT
//! listener: the kernel spreads connections and no work crosses cores.

use std::{
    cell::Cell,
    convert::Infallible,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener as StdListener},
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use arc_swap::ArcSwap;
use hyper::{
    Request,
    body::Incoming,
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::LazyConfigAcceptor;

use crate::{
    respond::{HttpsRedirect, respond},
    site::Site,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HEADER_BYTES: usize = 32 * 1024;

pub struct Shared {
    pub site: ArcSwap<Site>,
    pub tls: Option<Tls>,
    pub redirect: Option<HttpsRedirect>,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    pub connections: AtomicUsize,
}

pub struct Tls {
    pub server: ArcSwap<ServerConfig>,
    pub challenge: Option<Arc<ServerConfig>>,
}

#[derive(Default)]
pub struct Listeners {
    pub http: Option<StdListener>,
    pub https: Option<StdListener>,
}

/// Opens one listener per worker thread.
pub fn bind(addr: SocketAddr, count: usize) -> io::Result<Vec<StdListener>> {
    let first = match listen(addr) {
        // Hosts without IPv6: fall back from [::] to 0.0.0.0.
        Err(_) if addr.is_ipv6() && addr.ip().is_unspecified() => listen((Ipv4Addr::UNSPECIFIED, addr.port()).into()),
        other => other,
    }
    .map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {addr}: {e}")))?;
    let actual = first.local_addr()?;
    let mut all = vec![first];
    for _ in 1..count {
        // Only Linux balances SO_REUSEPORT sockets; elsewhere share one queue.
        let next = if cfg!(target_os = "linux") { listen(actual)? } else { all[0].try_clone()? };
        all.push(next);
    }
    Ok(all)
}

fn listen(addr: SocketAddr) -> io::Result<StdListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    Ok(socket.into())
}

/// Runs one worker until shutdown, then lets open connections finish.
pub fn run_worker(listeners: Listeners, shared: Arc<Shared>, stop: watch::Receiver<bool>) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let tasks = tokio::task::LocalSet::new();
    tasks.block_on(&runtime, async {
        let http = accept_loop(listeners.http, false, &shared, &stop);
        let https = accept_loop(listeners.https, true, &shared, &stop);
        tokio::join!(http, https);
        let drained = async {
            while shared.connections.load(Ordering::Relaxed) > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let _ = timeout(DRAIN_TIMEOUT, drained).await;
    });
    runtime.shutdown_background();
    Ok(())
}

async fn accept_loop(listener: Option<StdListener>, tls: bool, shared: &Arc<Shared>, stop: &watch::Receiver<bool>) {
    let Some(listener) = listener else { return };
    let listener = TcpListener::from_std(listener).expect("listener is non-blocking");
    let mut stopping = stop.clone();
    loop {
        let accepted = tokio::select! {
            _ = stopping.wait_for(|s| *s) => return,
            accepted = listener.accept() => accepted,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(e) => {
                // Out of file descriptors, most likely: don't spin.
                if !matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset) {
                    eprintln!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                continue;
            }
        };
        let Some(slot) = Slot::take(shared) else { continue };
        let _ = stream.set_nodelay(true);
        let (shared, stop) = (shared.clone(), stop.clone());
        tokio::task::spawn_local(async move {
            let _slot = slot;
            // Errors here are clients going away or speaking garbage.
            let _ = if tls { serve_tls(stream, shared, stop).await } else { serve_plain(stream, shared, stop).await };
        });
    }
}

/// Counts a connection against MAX_CONNECTIONS until dropped.
struct Slot(Arc<Shared>);

impl Slot {
    fn take(shared: &Arc<Shared>) -> Option<Slot> {
        let slot = Slot(shared.clone());
        (shared.connections.fetch_add(1, Ordering::Relaxed) < shared.max_connections).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn serve_plain(stream: TcpStream, shared: Arc<Shared>, stop: watch::Receiver<bool>) -> io::Result<()> {
    let (stream, activity) = Tracked::new(stream);
    serve_http1(stream, activity, false, shared, stop).await;
    Ok(())
}

async fn serve_tls(stream: TcpStream, shared: Arc<Shared>, stop: watch::Receiver<bool>) -> io::Result<()> {
    let tls = shared.tls.as_ref().expect("TLS listener without TLS config");
    let (stream, activity) = Tracked::new(stream);
    let handshake = async {
        let hello = LazyConfigAcceptor::new(Default::default(), stream).await?;
        if let Some(challenge) = &tls.challenge
            && rustls_acme::is_tls_alpn_challenge(&hello.client_hello())
        {
            hello.into_stream(challenge.clone()).await?.shutdown().await?;
            return Ok(None);
        }
        hello.into_stream(tls.server.load_full()).await.map(Some)
    };
    let Some(stream) = timeout(HANDSHAKE_TIMEOUT, handshake).await?? else { return Ok(()) };

    if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
        serve_http2(stream, activity, shared, stop).await;
    } else {
        serve_http1(stream, activity, true, shared, stop).await;
    }
    Ok(())
}

async fn serve_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    activity: Rc<Cell<u64>>,
    secure: bool,
    shared: Arc<Shared>,
    stop: watch::Receiver<bool>,
) {
    let service = service_fn(|req: Request<Incoming>| {
        let shared = &shared;
        async move {
            match &shared.redirect {
                Some(redirect) if !secure => Ok::<_, Infallible>(redirect.respond(&req)),
                _ => respond(&shared.site.load(), &req).await,
            }
        }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEADER_BYTES)
        .pipeline_flush(true)
        .serve_connection(TokioIo::new(stream), service);
    supervise(conn, activity, shared.idle_timeout, stop, |c| c.graceful_shutdown()).await;
}

async fn serve_http2<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    activity: Rc<Cell<u64>>,
    shared: Arc<Shared>,
    stop: watch::Receiver<bool>,
) {
    let idle_timeout = shared.idle_timeout;
    let service = service_fn(move |req: Request<Incoming>| {
        let shared = shared.clone();
        async move { respond(&shared.site.load(), &req).await }
    });
    let conn = http2::Builder::new(LocalExec)
        .timer(TokioTimer::new())
        .max_concurrent_streams(128)
        .max_header_list_size(MAX_HEADER_BYTES as u32)
        .serve_connection(TokioIo::new(stream), service);
    supervise(conn, activity, idle_timeout, stop, |c| c.graceful_shutdown()).await;
}

/// Drives a connection, dropping it once a whole idle period passes with no
/// bytes moving. This also covers clients that request but never read.
async fn supervise<C: Future>(
    conn: C,
    activity: Rc<Cell<u64>>,
    idle_timeout: Duration,
    mut stop: watch::Receiver<bool>,
    graceful: impl Fn(Pin<&mut C>),
) {
    let mut conn = pin!(conn);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + idle_timeout, idle_timeout);
    let mut seen = activity.get();
    let mut stopping = false;
    loop {
        tokio::select! {
            biased;
            _ = &mut conn => return,
            _ = tick.tick() => {
                if activity.get() == seen {
                    return;
                }
                seen = activity.get();
            }
            _ = stop.wait_for(|s| *s), if !stopping => {
                stopping = true;
                graceful(conn.as_mut());
            }
        }
    }
}

#[derive(Clone)]
struct LocalExec;

impl<F: Future + 'static> hyper::rt::Executor<F> for LocalExec {
    fn execute(&self, fut: F) {
        tokio::task::spawn_local(async move {
            fut.await;
        });
    }
}

/// A TCP stream that counts reads and writes that made progress.
struct Tracked {
    stream: TcpStream,
    activity: Rc<Cell<u64>>,
}

impl Tracked {
    fn new(stream: TcpStream) -> (Self, Rc<Cell<u64>>) {
        let activity = Rc::new(Cell::new(0));
        (Tracked { stream, activity: activity.clone() }, activity)
    }

    fn progress<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if matches!(poll, Poll::Ready(Ok(_))) {
            self.activity.set(self.activity.get().wrapping_add(1));
        }
        poll
    }
}

impl AsyncRead for Tracked {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.progress(poll)
    }
}

impl AsyncWrite for Tracked {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.progress(poll)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.progress(poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
