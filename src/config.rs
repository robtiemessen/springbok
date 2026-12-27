//! All configuration comes from environment variables.

use std::{
    env, fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use hyper::header::HeaderValue;
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::{deny::Deny, proxy::ProxyCompression};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub struct Config {
    pub root: PathBuf,
    pub http_addr: Option<SocketAddr>,
    pub https_addr: SocketAddr,
    pub https_public_port: u16,
    pub https_redirect: bool,
    pub tls: TlsMode,
    pub tls13_only: bool,
    pub threads: usize,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub site: SiteOptions,
    pub proxy: Option<ProxyOptions>,
}

#[derive(Clone)]
pub struct SiteOptions {
    pub spa: bool,
    /// Look files up per request instead of once at startup.
    pub live: bool,
    pub deny: Deny,
    pub compress: Compression,
    pub max_file: u64,
    pub max_total: u64,
    pub cache_control: HeaderValue,
    pub hsts: Option<HeaderValue>,
    pub csp: Option<HeaderValue>,
    /// Extensions of files to run rather than serve.
    pub scripts: Vec<String>,
}

#[derive(Clone)]
pub struct Compression {
    /// In order of preference; empty means off.
    pub encodings: Vec<Encoding>,
    pub min_size: usize,
    /// File extensions to compress besides the built-in text formats.
    pub extensions: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Encoding {
    Brotli { level: u32 },
    Gzip { level: u32 },
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Brotli { .. } => "br",
            Encoding::Gzip { .. } => "gzip",
        }
    }
}

impl Compression {
    fn from_env() -> Result<Self, Error> {
        let level = |name: &str, max: u32| match parse(name, 9)? {
            level if level <= max => Ok(level),
            level => Err(Error::from(format!("{name}: {level} is not between 0 and {max}"))),
        };
        let brotli = Encoding::Brotli { level: level("BROTLI_LEVEL", 11)? };
        let gzip = Encoding::Gzip { level: level("GZIP_LEVEL", 9)? };
        let extensions = var("COMPRESS_EXTENSIONS").unwrap_or_default();
        Ok(Compression {
            encodings: parse_encodings(&var("COMPRESS").unwrap_or_default(), brotli, gzip)?,
            min_size: parse("COMPRESS_MIN_SIZE", 512)?,
            extensions: extensions
                .split(',')
                .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect(),
        })
    }

    /// The same encodings at a level that is fast enough to use per request.
    fn on_the_fly(&self) -> Vec<Encoding> {
        let fast = |encoding: &Encoding| match *encoding {
            Encoding::Brotli { level } => Encoding::Brotli { level: level.min(4) },
            Encoding::Gzip { level } => Encoding::Gzip { level: level.min(5) },
        };
        self.encodings.iter().map(fast).collect()
    }
}

fn parse_encodings(value: &str, brotli: Encoding, gzip: Encoding) -> Result<Vec<Encoding>, Error> {
    match value.to_ascii_lowercase().as_str() {
        "" | "1" | "true" | "yes" | "on" => return Ok(vec![brotli, gzip]),
        "0" | "false" | "no" | "off" => return Ok(vec![]),
        _ => {}
    }
    let mut encodings = Vec::new();
    for name in value.split(',').map(|n| n.trim().to_ascii_lowercase()) {
        let encoding = match name.as_str() {
            "br" | "brotli" => brotli,
            "gzip" | "gz" => gzip,
            _ => return Err(format!("COMPRESS: expected br, gzip, true or false, got {name:?}").into()),
        };
        if !encodings.contains(&encoding) {
            encodings.push(encoding);
        }
    }
    Ok(encodings)
}

pub struct ProxyOptions {
    pub routes: Vec<ProxyRoute>,
    pub timeout: Duration,
    pub keepalive: usize,
    pub trust_forwarded: bool,
    pub preserve_host: bool,
    pub fastcgi_keepalive: usize,
    pub fastcgi_root: String,
    /// The front controller, starting with a slash.
    pub fastcgi_index: Option<String>,
    /// Empty means that responses pass unchanged.
    pub compress: ProxyCompression,
}

pub struct ProxyRoute {
    pub pattern: RoutePattern,
    pub upstream: UpstreamUrl,
}

#[derive(Debug, PartialEq)]
pub enum RoutePattern {
    /// Without a trailing slash, so everything is "".
    Prefix(String),
    Extension(String),
    /// Whatever isn't a file in ROOT.
    Fallback,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Protocol {
    Http,
    FastCgi,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Address {
    Tcp(String, u16),
    Unix(PathBuf),
}

#[derive(Clone)]
pub struct UpstreamUrl {
    pub protocol: Protocol,
    pub address: Address,
    pub path: Option<String>,
    pub tls: Option<(TlsConnector, ServerName<'static>)>,
}

impl fmt::Display for UpstreamUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match (self.protocol, &self.tls) {
            (Protocol::FastCgi, _) => "fastcgi",
            (Protocol::Http, None) => "http",
            (Protocol::Http, Some(_)) => "https",
        };
        match &self.address {
            Address::Unix(path) => write!(f, "{scheme}://unix:{}", path.display()),
            Address::Tcp(host, port) if host.contains(':') => write!(f, "{scheme}://[{host}]:{port}"),
            Address::Tcp(host, port) => write!(f, "{scheme}://{host}:{port}"),
        }?;
        f.write_str(self.path.as_deref().unwrap_or(""))
    }
}

impl UpstreamUrl {
    fn parse(url: &str, tls: &impl Fn() -> Result<TlsConnector, Error>) -> Result<Self, Error> {
        let invalid = |why: &str| Error::from(format!("PROXY: {url:?}: {why}"));
        let (scheme, rest) =
            url.split_once("://").ok_or_else(|| invalid("expected http://, https:// or fastcgi://"))?;
        let (protocol, default_port) = match scheme {
            "http" => (Protocol::Http, Some(80)),
            "https" => (Protocol::Http, Some(443)),
            "fastcgi" => (Protocol::FastCgi, None),
            _ => return Err(invalid("expected http://, https:// or fastcgi://")),
        };
        if let Some(path) = rest.strip_prefix("unix:") {
            if !path.starts_with('/') || scheme == "https" {
                return Err(invalid("expected http://unix:/path or fastcgi://unix:/path"));
            }
            return Ok(UpstreamUrl { protocol, address: Address::Unix(path.into()), path: None, tls: None });
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], Some(rest[i..].to_owned())),
            None => (rest, None),
        };
        if path.as_ref().is_some_and(|p| p.contains(['?', '#']) || !p.is_ascii()) {
            return Err(invalid("the path can't have a query and must be plain ASCII"));
        }
        if path.is_some() && protocol == Protocol::FastCgi {
            return Err(invalid("fastcgi:// takes no path"));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => {
                (host, Some(port.parse::<u16>().map_err(|_| invalid("invalid port"))?))
            }
            _ => (authority, None),
        };
        let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        if host.is_empty() || host.contains(['@', '[', ']', ' ']) {
            return Err(invalid("invalid host"));
        }
        let port = port.or(default_port).ok_or_else(|| invalid("missing port"))?;
        let tls = match scheme {
            "https" => {
                let name = ServerName::try_from(host.to_owned()).map_err(|_| invalid("invalid host"))?;
                Some((tls()?, name))
            }
            _ => None,
        };
        Ok(UpstreamUrl { protocol, address: Address::Tcp(host.to_owned(), port), path, tls })
    }

    /// The Host this upstream goes by itself.
    pub fn host_header(&self) -> Option<HeaderValue> {
        let Address::Tcp(host, port) = &self.address else { return None };
        let host = if host.contains(':') { format!("[{host}]") } else { host.clone() };
        let default = if self.tls.is_some() { 443 } else { 80 };
        let host = if *port == default { host } else { format!("{host}:{port}") };
        HeaderValue::from_str(&host).ok()
    }
}

impl ProxyOptions {
    fn from_env(root: &str, compress: &Compression) -> Result<Option<Self>, Error> {
        let Some(list) = var("PROXY").filter(|v| !is_off(v)) else { return Ok(None) };
        let ca = var("PROXY_CA_FILE").map(PathBuf::from);
        let tls = || Ok(TlsConnector::from(Arc::new(crate::tls::client_config(ca.as_deref())?)));
        let path = |name: &str, default: &str| -> Result<String, Error> {
            let path = var(name).unwrap_or_else(|| default.to_owned());
            if path.starts_with('/') { Ok(path) } else { Err(format!("{name}: must start with a slash").into()) }
        };
        let timeout = Duration::from_secs(parse("PROXY_TIMEOUT", 60)?);
        if timeout.is_zero() {
            return Err("PROXY_TIMEOUT must be greater than 0".into());
        }
        Ok(Some(ProxyOptions {
            routes: parse_routes(&list, &tls)?,
            timeout,
            keepalive: parse("PROXY_KEEPALIVE", 32)?,
            trust_forwarded: flag("PROXY_TRUST_FORWARDED", false)?,
            preserve_host: flag("PROXY_PRESERVE_HOST", true)?,
            fastcgi_keepalive: parse("FASTCGI_KEEPALIVE", 0)?,
            fastcgi_root: path("FASTCGI_ROOT", root)?.trim_end_matches('/').to_owned(),
            fastcgi_index: match var("FASTCGI_INDEX") {
                Some(v) if is_off(&v) => None,
                Some(v) => Some(format!("/{}", v.trim_start_matches('/'))),
                None => Some("/index.php".to_owned()),
            },
            compress: ProxyCompression {
                encodings: if flag("PROXY_COMPRESS", false)? { compress.on_the_fly() } else { vec![] },
                min_size: compress.min_size,
            },
        }))
    }

    /// In the order that Entry::Script and Proxy number them.
    pub fn extensions(&self) -> Vec<String> {
        let extension = |r: &ProxyRoute| match &r.pattern {
            RoutePattern::Extension(e) => Some(e.clone()),
            _ => None,
        };
        self.routes.iter().filter_map(extension).collect()
    }
}

/// Parses "/path=url", ".ext=url" and plain "url", separated by commas.
pub fn parse_routes(list: &str, tls: &impl Fn() -> Result<TlsConnector, Error>) -> Result<Vec<ProxyRoute>, Error> {
    let mut routes: Vec<ProxyRoute> = Vec::new();
    for item in list.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (pattern, url) = match item.split_once('=') {
            Some((pattern, url)) if pattern.starts_with('/') => {
                if !pattern.is_ascii() || pattern.contains(['%', '?', '#', ' ']) {
                    return Err(format!("PROXY: {pattern:?} must be a plain path").into());
                }
                (RoutePattern::Prefix(pattern.trim_end_matches('/').to_owned()), url)
            }
            Some((pattern, url)) if pattern.starts_with('.') => {
                (RoutePattern::Extension(pattern[1..].to_ascii_lowercase()), url)
            }
            _ => (RoutePattern::Fallback, item),
        };
        if routes.iter().any(|r| r.pattern == pattern) {
            return Err(format!("PROXY: {item:?} repeats an earlier rule").into());
        }
        let upstream = UpstreamUrl::parse(url.trim(), tls)?;
        if upstream.path.is_some() && !matches!(pattern, RoutePattern::Prefix(_)) {
            return Err(format!("PROXY: {item:?}: only a /path rule can have a path in its URL").into());
        }
        routes.push(ProxyRoute { pattern, upstream });
    }
    // Never hand out PHP source, which tends to hold passwords, as a download.
    let php = RoutePattern::Extension("php".to_owned());
    if !routes.iter().any(|r| r.pattern == php)
        && let Some(fastcgi) = routes.iter().rev().find(|r| r.upstream.protocol == Protocol::FastCgi)
    {
        let upstream = fastcgi.upstream.clone();
        routes.push(ProxyRoute { pattern: php, upstream });
    }
    Ok(routes)
}

pub enum TlsMode {
    Off,
    Files { cert: PathBuf, key: PathBuf },
    Acme(AcmeOptions),
}

pub struct AcmeOptions {
    pub domains: Vec<String>,
    pub email: Option<String>,
    pub cache: PathBuf,
    pub directory: AcmeDirectory,
    pub ca_file: Option<PathBuf>,
}

pub enum AcmeDirectory {
    LetsEncrypt { production: bool },
    Custom(String),
}

/// An unset variable and an empty one mean the same thing.
fn var(name: &str) -> Option<String> {
    env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn parse<T: FromStr>(name: &str, default: T) -> Result<T, Error> {
    match var(name) {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| format!("{name}: invalid value {v:?}").into()),
    }
}

fn flag(name: &str, default: bool) -> Result<bool, Error> {
    match var(name).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(v) => Err(format!("{name}: expected true or false, got {v:?}").into()),
    }
}

fn is_off(value: &str) -> bool {
    value.eq_ignore_ascii_case("off")
}

fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.parse::<std::net::IpAddr>().is_err()
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn domains() -> Result<Vec<String>, Error> {
    let mut out: Vec<String> = Vec::new();
    for d in var("DOMAIN").unwrap_or_default().split(',').map(str::trim) {
        let d = d.to_ascii_lowercase();
        if d.is_empty() || out.contains(&d) {
            continue;
        }
        if !valid_domain(&d) {
            return Err(format!("DOMAIN: {d:?} is not a public hostname (no wildcards, IPs, ports or URLs)").into());
        }
        out.push(d);
    }
    Ok(out)
}

/// (HTTP, HTTPS) listen addresses.
fn addresses() -> Result<(Option<SocketAddr>, SocketAddr), Error> {
    let ip = parse("LISTEN_IP", IpAddr::from(Ipv6Addr::UNSPECIFIED))?;
    let http = match var("HTTP_PORT") {
        Some(v) if is_off(&v) => None,
        _ => Some(SocketAddr::new(ip, parse("HTTP_PORT", 80)?)),
    };
    let https = SocketAddr::new(ip, parse("HTTPS_PORT", 443)?);
    if http.is_some_and(|http| http == https) {
        return Err("HTTP_PORT and HTTPS_PORT must differ".into());
    }
    Ok((http, https))
}

impl Config {
    pub fn from_env() -> Result<Self, Error> {
        let domains = domains()?;
        let (http_addr, https_addr) = addresses()?;
        let mut trusted_cert = true;
        let tls = match (var("TLS_CERT"), var("TLS_KEY")) {
            (Some(cert), Some(key)) => TlsMode::Files { cert: cert.into(), key: key.into() },
            (None, None) if domains.is_empty() => TlsMode::Off,
            (None, None) => {
                let directory = match var("ACME_DIRECTORY") {
                    Some(url) => AcmeDirectory::Custom(url),
                    None => {
                        let production = !flag("ACME_STAGING", false)?;
                        trusted_cert = production;
                        AcmeDirectory::LetsEncrypt { production }
                    }
                };
                TlsMode::Acme(AcmeOptions {
                    domains,
                    email: var("ACME_EMAIL"),
                    cache: var("ACME_CACHE").unwrap_or_else(|| "/data".into()).into(),
                    directory,
                    ca_file: var("ACME_CA_FILE").map(Into::into),
                })
            }
            _ => return Err("TLS_CERT and TLS_KEY must be set together".into()),
        };

        let header = |name: &str, default: Option<&str>| -> Result<Option<HeaderValue>, Error> {
            match var(name).or(default.map(Into::into)) {
                Some(v) if is_off(&v) => Ok(None),
                Some(v) => match HeaderValue::from_str(&v) {
                    Ok(v) => Ok(Some(v)),
                    Err(_) => Err(format!("{name}: not a valid header value").into()),
                },
                None => Ok(None),
            }
        };
        // Browsers remember HSTS, so never send it alongside a test certificate.
        let hsts =
            if matches!(tls, TlsMode::Off) || !trusted_cert { None } else { header("HSTS", Some("max-age=31536000"))? };

        let root = var("ROOT").unwrap_or_else(|| "/www".into());
        let compress = Compression::from_env()?;
        let proxy = ProxyOptions::from_env(&root, &compress)?;
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        let config = Config {
            root: root.into(),
            http_addr,
            https_addr,
            https_public_port: parse("HTTPS_PUBLIC_PORT", 443)?,
            https_redirect: flag("HTTPS_REDIRECT", true)?,
            tls,
            tls13_only: match var("TLS_MIN_VERSION").as_deref() {
                None | Some("1.2") => false,
                Some("1.3") => true,
                Some(v) => return Err(format!("TLS_MIN_VERSION: expected 1.2 or 1.3, got {v:?}").into()),
            },
            threads: parse("THREADS", cpus)?.max(1),
            max_connections: parse("MAX_CONNECTIONS", 10_000)?,
            idle_timeout: Duration::from_secs(parse("IDLE_TIMEOUT", 60)?),
            site: SiteOptions {
                spa: flag("SPA", false)?,
                live: flag("LIVE", false)?,
                deny: Deny::parse(&var("DENY").unwrap_or_default())?,
                compress,
                max_file: parse("CACHE_MAX_FILE", 8 << 20)?,
                max_total: parse("CACHE_MAX_TOTAL", 256 << 20)?,
                cache_control: header("CACHE_CONTROL", Some("public, max-age=3600"))?
                    .unwrap_or_else(|| HeaderValue::from_static("no-store")),
                hsts,
                csp: header("CSP", None)?,
                scripts: proxy.as_ref().map_or_else(Vec::new, |p| p.extensions()),
            },
            proxy,
        };
        if config.http_addr.is_none() && matches!(config.tls, TlsMode::Off) {
            return Err("HTTP_PORT=off needs TLS: set DOMAIN, or TLS_CERT and TLS_KEY".into());
        }
        if config.idle_timeout.is_zero() || config.max_connections == 0 {
            return Err("IDLE_TIMEOUT and MAX_CONNECTIONS must be greater than 0".into());
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_list() {
        let (br, gz) = (Encoding::Brotli { level: 5 }, Encoding::Gzip { level: 6 });
        for (value, expected) in [
            ("", Some(vec![br, gz])),
            ("true", Some(vec![br, gz])),
            ("off", Some(vec![])),
            ("gzip", Some(vec![gz])),
            ("gzip, BR,gzip", Some(vec![gz, br])),
            ("zip", None),
            ("br,", None),
        ] {
            assert_eq!(parse_encodings(value, br, gz).ok(), expected, "{value:?}");
        }
    }

    #[test]
    fn proxy_routes() {
        let show = |list: &str| -> Result<Vec<String>, String> {
            let tls = || Ok(TlsConnector::from(Arc::new(crate::tls::client_config(None)?)));
            let routes = parse_routes(list, &tls).map_err(|e| e.to_string())?;
            Ok(routes.iter().map(|r| format!("{:?} {}", r.pattern, r.upstream)).collect())
        };
        assert_eq!(show("http://app").unwrap(), ["Fallback http://app:80"]);
        assert_eq!(
            show("/api/=http://api:3000/v1, .cgi=fastcgi://[::1]:9000,https://example.com").unwrap(),
            [
                "Prefix(\"/api\") http://api:3000/v1",
                "Extension(\"cgi\") fastcgi://[::1]:9000",
                "Fallback https://example.com:443",
                // PHP source is protected even if nobody asked.
                "Extension(\"php\") fastcgi://[::1]:9000",
            ]
        );
        assert_eq!(show(".php=http://unix:/run/a.sock").unwrap(), ["Extension(\"php\") http://unix:/run/a.sock"]);
        for bad in [
            "app:3000",
            "fastcgi://php",
            "ftp://x:1",
            "http://",
            "http://a:99999",
            "http://a,http://b",
            "http://a/path",
            "/a=fastcgi://b:1/path",
            "/a%20b=http://c",
            "http://user@host",
        ] {
            assert!(show(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn domain_validation() {
        for ok in ["example.com", "a-b.example.co.uk", "xn--bcher-kva.example"] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in [
            "localhost",
            "*.example.com",
            "https://example.com",
            "example.com:443",
            "1.2.3.4",
            "a..b",
            "-a.com",
            "example.com.",
        ] {
            assert!(!valid_domain(bad), "{bad}");
        }
    }
}
