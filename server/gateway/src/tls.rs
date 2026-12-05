//! TLS on the server's own listener (design §7.5), for deployments without a terminating proxy.
//!
//! TLS 1.3 only, with rustls on aws-lc-rs: the key exchange prefers the hybrid post-quantum group X25519MLKEM768
//! and falls back to X25519 (or P-256) for clients that don't offer it. The certificate chain and key are read from
//! PEM files and read again every `reload` while the server runs, so a renewed certificate is picked up without a
//! restart; a file that fails to load keeps the last good pair serving.
//!
//! Handshakes run beside the accept loop, at most [`MAX_HANDSHAKES`] at once and each within
//! [`HANDSHAKE_TIMEOUT`], so a slow or silent client never holds up others.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use axum::serve::Listener;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::{debug, warn};

/// Handshakes in progress at once; further connections wait in the kernel's accept queue.
pub const MAX_HANDSHAKES: usize = 1024;
/// A handshake that hasn't finished by then is dropped.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Finished handshakes waiting for the server to take them.
const READY_QUEUE: usize = 256;

/// Where the certificate chain and private key are, and how often to read them again.
#[derive(Clone, Debug)]
pub struct TlsFiles {
    /// PEM: the leaf certificate first, then intermediates.
    pub cert: PathBuf,
    /// PEM: the private key (PKCS#8, SEC1 or PKCS#1).
    pub key: PathBuf,
    /// How often to read the files again; zero never does.
    pub reload: Duration,
}

/// The server's TLS settings: TLS 1.3, the aws-lc-rs provider (post-quantum hybrid key exchange first) and a
/// certificate that follows the files.
pub fn server_config(files: &TlsFiles) -> io::Result<Arc<rustls::ServerConfig>> {
    let resolver = Arc::new(Reloading::load(files)?);
    if !files.reload.is_zero() {
        let (r, files) = (Arc::clone(&resolver), files.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(files.reload);
            tick.tick().await;
            loop {
                tick.tick().await;
                r.reload(&files);
            }
        });
    }
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// The current certificate, replaced when the files change.
struct Reloading {
    current: RwLock<Arc<CertifiedKey>>,
}

impl fmt::Debug for Reloading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reloading").finish_non_exhaustive()
    }
}

impl Reloading {
    fn load(files: &TlsFiles) -> io::Result<Self> {
        Ok(Self { current: RwLock::new(Arc::new(read_pair(files)?)) })
    }

    fn reload(&self, files: &TlsFiles) {
        match read_pair(files) {
            Ok(k) => {
                let mut cur = self.current.write().unwrap_or_else(PoisonError::into_inner);
                if cur.cert != k.cert {
                    debug!("tls certificate reloaded");
                    *cur = Arc::new(k);
                }
            }
            Err(e) => warn!("tls certificate not reloaded, the last one keeps serving: {e}"),
        }
    }
}

impl ResolvesServerCert for Reloading {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner)))
    }
}

/// Reads and checks a chain and its key. Errors name the file, never key material.
fn read_pair(files: &TlsFiles) -> io::Result<CertifiedKey> {
    let bad = |what: &str, p: &PathBuf| io::Error::new(io::ErrorKind::InvalidData, format!("{what}: {}", p.display()));
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&files.cert)
        .map_err(|_| bad("can't read the certificate chain", &files.cert))?
        .collect::<Result<_, _>>()
        .map_err(|_| bad("the certificate chain is not valid PEM", &files.cert))?;
    if chain.is_empty() {
        return Err(bad("no certificate in", &files.cert));
    }
    let key = PrivateKeyDer::from_pem_file(&files.key).map_err(|_| bad("can't read the private key", &files.key))?;
    let provider = aws_lc_rs::default_provider();
    let signer = provider.key_provider.load_private_key(key).map_err(|_| bad("unsupported private key", &files.key))?;
    let pair = CertifiedKey::new(chain, signer);
    pair.keys_match().map_err(|_| bad("the private key does not match the certificate", &files.key))?;
    Ok(pair)
}

/// A listener that hands out TLS streams. Plain connections are accepted by `inner` and shaken hands with off the
/// accept path.
pub struct TlsListener<L: Listener> {
    ready: mpsc::Receiver<(TlsStream<L::Io>, L::Addr)>,
    local: io::Result<L::Addr>,
}

impl<L: Listener> fmt::Debug for TlsListener<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsListener").finish_non_exhaustive()
    }
}

impl<L: Listener> TlsListener<L>
where
    L::Addr: Clone + fmt::Debug,
{
    /// Starts accepting on `inner` with `config`. Must be called inside a Tokio runtime.
    pub fn new(mut inner: L, config: Arc<rustls::ServerConfig>) -> Self {
        let local = inner.local_addr();
        let (tx, ready) = mpsc::channel(READY_QUEUE);
        let acceptor = TlsAcceptor::from(config);
        let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    p = Arc::clone(&slots).acquire_owned() => p,
                    () = tx.closed() => return,
                };
                // The semaphore is never closed.
                let Ok(permit) = permit else { return };
                let (io, addr) = tokio::select! {
                    a = inner.accept() => a,
                    () = tx.closed() => return,
                };
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(io)).await {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, addr)).await;
                        }
                        Ok(Err(e)) => debug!(?addr, "tls handshake failed: {e}"),
                        Err(_) => debug!(?addr, "tls handshake timed out"),
                    }
                    drop(permit);
                });
            }
        });
        Self { ready, local }
    }
}

impl<L: Listener> Listener for TlsListener<L>
where
    L::Addr: Clone,
{
    type Io = TlsStream<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(c) => c,
            // The accept task only ends when this listener is dropped, so this never resolves in practice.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        match &self.local {
            Ok(a) => Ok(a.clone()),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        }
    }
}
