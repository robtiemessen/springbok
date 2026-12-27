//! TLS configuration, from certificate files or from Let's Encrypt.

use std::{fs, os::unix::fs::DirBuilderExt, path::Path, sync::Arc};

use futures_util::StreamExt;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    version::{TLS12, TLS13},
};
use rustls_acme::{AcmeConfig, AcmeState, CertType, KeyType, caches::DirCache};

use crate::config::{AcmeDirectory, AcmeOptions, Error};

static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&TLS13];
static TLS12_UP: &[&SupportedProtocolVersion] = &[&TLS13, &TLS12];

type State = AcmeState<std::io::Error>;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn finish(mut config: ServerConfig) -> Result<Arc<ServerConfig>, Error> {
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Stateless resumption with rotating keys. 0-RTT stays off: it is replayable.
    config.ticketer = aws_lc_rs::Ticketer::new()?;
    Ok(Arc::new(config))
}

fn versions(tls13_only: bool) -> &'static [&'static SupportedProtocolVersion] {
    if tls13_only { TLS13_ONLY } else { TLS12_UP }
}

pub fn from_files(cert: &Path, key: &Path, tls13_only: bool) -> Result<Arc<ServerConfig>, Error> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    finish(
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(versions(tls13_only))?
            .with_no_client_auth()
            .with_single_cert(chain, key)?,
    )
}

pub struct Acme {
    pub server: Arc<ServerConfig>,
    /// Answers the CA's TLS-ALPN-01 validation connections.
    pub challenge: Arc<ServerConfig>,
    pub state: State,
}

pub fn acme(opts: &AcmeOptions, tls13_only: bool) -> Result<Acme, Error> {
    // Losing certificates on every restart runs into the CA's rate limits, so
    // refuse to start without a writable cache.
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&opts.cache)
        .and_then(|()| {
            let probe = opts.cache.join(".write-test");
            fs::write(&probe, b"")?;
            fs::remove_file(probe)
        })
        .map_err(|e| format!("ACME_CACHE {} must be a writable directory: {e}", opts.cache.display()))?;

    let config = match &opts.ca_file {
        None => AcmeConfig::new_with_provider(&opts.domains, provider()),
        Some(file) => {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_file_iter(file).map_err(|e| format!("{}: {e}", file.display()))? {
                roots.add(cert?)?;
            }
            let client = ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            AcmeConfig::new_with_client_config(&opts.domains, Arc::new(client))
        }
    };
    let config = match &opts.directory {
        AcmeDirectory::LetsEncrypt { production } => config.directory_lets_encrypt(*production),
        AcmeDirectory::Custom(url) => config.directory(url),
    };
    let state = config
        // P-256 signs several times faster than P-384 or RSA.
        .certs([CertType::new(KeyType::EcdsaP256)])
        .contact(opts.email.iter().map(|e| format!("mailto:{e}")))
        .cache(DirCache::new(opts.cache.clone()))
        .state();

    let server = finish(
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(versions(tls13_only))?
            .with_no_client_auth()
            .with_cert_resolver(state.resolver()),
    )?;
    Ok(Acme { server, challenge: state.challenge_rustls_config(), state })
}

/// Obtains and renews certificates for as long as the process lives.
pub async fn run_acme(mut state: State) {
    while let Some(event) = state.next().await {
        match event {
            Ok(ok) => println!("acme: {ok:?}"),
            Err(e) => eprintln!("acme: {e}"),
        }
    }
}
