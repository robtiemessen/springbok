//! All configuration comes from environment variables.

use std::{
    env,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use hyper::header::HeaderValue;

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
}

#[derive(Clone)]
pub struct SiteOptions {
    pub spa: bool,
    pub compress: Compression,
    pub max_file: u64,
    pub max_total: u64,
    pub cache_control: HeaderValue,
    pub hsts: Option<HeaderValue>,
    pub csp: Option<HeaderValue>,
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

        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        let config = Config {
            root: var("ROOT").unwrap_or_else(|| "/www".into()).into(),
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
                compress: Compression::from_env()?,
                max_file: parse("CACHE_MAX_FILE", 8 << 20)?,
                max_total: parse("CACHE_MAX_TOTAL", 256 << 20)?,
                cache_control: header("CACHE_CONTROL", Some("public, max-age=3600"))?
                    .unwrap_or_else(|| HeaderValue::from_static("no-store")),
                hsts,
                csp: header("CSP", None)?,
            },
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
    use super::{Encoding, parse_encodings, valid_domain};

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
