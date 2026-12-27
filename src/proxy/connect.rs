//! Opening connections to upstreams.

use std::{
    cell::{Cell, RefCell},
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::config::Address;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Short, because containers get a new address when they are replaced.
const DNS_TTL: Duration = Duration::from_secs(5);

pub trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}
pub type Stream = Box<dyn Socket>;

pub struct Connector {
    address: Address,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    resolved: RefCell<Option<(Instant, Vec<SocketAddr>)>>,
    next: Cell<usize>,
}

impl Connector {
    pub fn new(address: Address, tls: Option<(TlsConnector, ServerName<'static>)>) -> Self {
        Connector { address, tls, resolved: RefCell::new(None), next: Cell::new(0) }
    }

    pub async fn connect(&self) -> io::Result<Stream> {
        timeout(CONNECT_TIMEOUT, self.open())
            .await
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "connecting timed out")))
    }

    async fn open(&self) -> io::Result<Stream> {
        match &self.address {
            Address::Unix(path) => Ok(Box::new(UnixStream::connect(path).await?)),
            Address::Tcp(host, port) => {
                let stream = self.open_tcp(host, *port).await?;
                stream.set_nodelay(true)?;
                match &self.tls {
                    None => Ok(Box::new(stream)),
                    Some((tls, name)) => Ok(Box::new(tls.connect(name.clone(), stream).await?)),
                }
            }
        }
    }

    async fn open_tcp(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let cached =
            self.resolved.borrow().as_ref().filter(|(at, _)| at.elapsed() < DNS_TTL).map(|(_, addrs)| addrs.clone());
        if let Some(addrs) = cached
            && let Ok(stream) = self.try_each(&addrs).await
        {
            return Ok(stream);
        }
        let addrs: Vec<SocketAddr> = lookup_host((host, port)).await?.collect();
        let stream = self.try_each(&addrs).await?;
        *self.resolved.borrow_mut() = Some((Instant::now(), addrs));
        Ok(stream)
    }

    /// Starts at a different address each time, to spread load over replicas.
    async fn try_each(&self, addrs: &[SocketAddr]) -> io::Result<TcpStream> {
        let start = self.next.replace(self.next.get().wrapping_add(1));
        let mut last = io::Error::new(io::ErrorKind::NotFound, "host has no address");
        for i in 0..addrs.len() {
            match TcpStream::connect(addrs[start.wrapping_add(i) % addrs.len()]).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}
