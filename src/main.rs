mod config;
mod deny;
mod live;
mod proxy;
mod respond;
mod server;
mod site;
mod tls;

use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    process::ExitCode,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

use arc_swap::ArcSwap;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

use config::{Config, Error, RoutePattern, TlsMode};
use respond::HttpsRedirect;
use server::{Listeners, Shared, Tls};
use site::Site;

// musl's allocator is slow under threads.
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        None => run(),
        Some("healthcheck") => healthcheck(),
        Some(arg) => Err(format!("unknown argument {arg:?}; configuration is by environment variable").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn load_site(config: &Config) -> Result<Site, Error> {
    let started = std::time::Instant::now();
    let site = Site::load(&config.root, &config.site).map_err(|e| format!("ROOT {}: {e}", config.root.display()))?;
    if let Some(live) = &site.live {
        println!("serving {}, looking files up as they are requested", live.root().display());
        return Ok(site);
    }
    let (memory, disk, bytes) = site.stats();
    println!(
        "loaded {}: {memory} files in memory ({:.1} MiB with compressed copies), {disk} streamed from disk, in {:.0?}",
        config.root.display(),
        bytes as f64 / (1 << 20) as f64,
        started.elapsed()
    );
    if memory + disk == 0 {
        eprintln!("warning: {} has no files to serve", config.root.display());
    }
    Ok(site)
}

fn run() -> Result<(), Error> {
    let mut config = Config::from_env()?;
    let site = load_site(&config)?;
    if let Some(proxy) = &config.proxy {
        for route in &proxy.routes {
            let what = match &route.pattern {
                RoutePattern::Prefix(prefix) => format!("{prefix}/"),
                RoutePattern::Extension(ext) => format!(".{ext} files"),
                RoutePattern::Fallback => "anything that isn't a file".to_owned(),
            };
            println!("proxy: {what} -> {}", route.upstream);
        }
        if !config.site.scripts.is_empty() && site.live.is_none() && !site.has_scripts() {
            eprintln!(
                "warning: {} has no scripts to run; the application's files must be there too",
                config.root.display()
            );
        }
    }

    let mut acme_state = None;
    let (tls, domains) = match &config.tls {
        TlsMode::Off => (None, vec![]),
        TlsMode::Files { cert, key } => {
            let server = tls::from_files(cert, key, config.tls13_only)?;
            (Some(Tls { server: ArcSwap::new(server), challenge: None }), vec![])
        }
        TlsMode::Acme(opts) => {
            let acme = tls::acme(opts, config.tls13_only)?;
            acme_state = Some(acme.state);
            println!("acme: managing certificates for {}", opts.domains.join(", "));
            (Some(Tls { server: ArcSwap::new(acme.server), challenge: Some(acme.challenge) }), opts.domains.clone())
        }
    };

    let mut listeners: Vec<Listeners> = (0..config.threads).map(|_| Listeners::default()).collect();
    if let Some(addr) = config.http_addr {
        for (slot, l) in listeners.iter_mut().zip(server::bind(addr, config.threads)?) {
            slot.http = Some(l);
        }
        println!("http on {addr}{}", if tls.is_some() && config.https_redirect { " (redirects to https)" } else { "" });
    }
    if tls.is_some() {
        for (slot, l) in listeners.iter_mut().zip(server::bind(config.https_addr, config.threads)?) {
            slot.https = Some(l);
        }
        println!("https on {}", config.https_addr);
    } else {
        eprintln!("warning: serving plain HTTP; set DOMAIN, or TLS_CERT and TLS_KEY, for HTTPS");
    }

    let shared = Arc::new(Shared {
        site: ArcSwap::from_pointee(site),
        redirect: (tls.is_some() && config.https_redirect)
            .then_some(HttpsRedirect { domains, port: config.https_public_port }),
        tls,
        proxy: config.proxy.take(),
        hsts: config.site.hsts.clone(),
        idle_timeout: config.idle_timeout,
        max_connections: config.max_connections,
        connections: AtomicUsize::new(0),
    });

    let (stop, stopping) = watch::channel(false);
    let mut workers = Vec::new();
    for (i, listeners) in listeners.into_iter().enumerate() {
        let (shared, stopping) = (shared.clone(), stopping.clone());
        workers.push(
            std::thread::Builder::new()
                .name(format!("worker-{i}"))
                .spawn(move || server::run_worker(listeners, shared, stopping))?,
        );
    }

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        let mut hup = signal(SignalKind::hangup())?;
        if let Some(state) = acme_state {
            tokio::spawn(tls::run_acme(state));
        }
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = int.recv() => break,
                _ = hup.recv() => reload(&config, &shared),
            }
        }
        Ok::<_, Error>(())
    })?;

    println!("shutting down");
    stop.send_replace(true);
    for worker in workers {
        worker.join().map_err(|_| "worker panicked")??;
    }
    Ok(())
}

/// SIGHUP: pick up new content and certificate files without dropping anyone.
/// On any error the running version stays live.
fn reload(config: &Config, shared: &Shared) {
    match load_site(config) {
        Ok(site) => shared.site.store(Arc::new(site)),
        Err(e) => eprintln!("reload failed, keeping current content: {e}"),
    }
    if let (TlsMode::Files { cert, key }, Some(tls)) = (&config.tls, &shared.tls) {
        match tls::from_files(cert, key, config.tls13_only) {
            Ok(server) => tls.server.store(server),
            Err(e) => eprintln!("reload failed, keeping current certificate: {e}"),
        }
    }
}

/// `springbok healthcheck`: does the server answer HTTP at all? "*" isn't a path,
/// so this never reaches an upstream.
fn healthcheck() -> Result<(), Error> {
    const TIMEOUT: Duration = Duration::from_secs(2);
    let config = Config::from_env()?;
    let (addr, http) = match config.http_addr {
        Some(addr) => (addr, true),
        None => (config.https_addr, false),
    };
    let ip = if addr.ip().is_unspecified() { Ipv4Addr::LOCALHOST.into() } else { addr.ip() };
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, addr.port()), TIMEOUT)?;
    if http {
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.write_all(b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut reply = [0; 9];
        stream.read_exact(&mut reply)?;
        if &reply != b"HTTP/1.1 " {
            return Err("unexpected reply".into());
        }
    }
    Ok(())
}
