//! The server's own TLS listener: TLS 1.3 with the hybrid post-quantum group negotiated, a classical client still
//! served, a silent client not holding up others, and a renewed certificate picked up without a restart.
//! The PEM files under `tests/tls` are test-only fixtures (a CA and two localhost leaves, P-256).
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::routing::get;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{NamedGroup, ProtocolVersion};
use teisync_gateway::{IdleListener, TlsFiles, TlsListener, tls_server_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tls").join(name)
}

fn files(dir: &Path, leaf: &str, reload: Duration) -> TlsFiles {
    std::fs::copy(fixture(&format!("{leaf}.pem")), dir.join("cert.pem")).unwrap();
    std::fs::copy(fixture(&format!("{leaf}.key.pem")), dir.join("key.pem")).unwrap();
    TlsFiles { cert: dir.join("cert.pem"), key: dir.join("key.pem"), reload }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("teisync-tls-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Serves `GET /` over TLS on a free port; returns the address.
async fn serve(files: &TlsFiles) -> std::net::SocketAddr {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = TlsListener::new(IdleListener::new(tcp, Duration::from_secs(30)), tls_server_config(files).unwrap());
    let app = axum::Router::new().route("/", get(|| async { "ok" }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn client(provider: rustls::crypto::CryptoProvider) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(fixture("ca.pem")).unwrap()).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Every connection is a full handshake, so it sees the certificate served now.
    cfg.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(cfg))
}

/// Connects, sends one request and returns the stream's negotiated group, protocol and the response.
async fn get_root(
    addr: std::net::SocketAddr,
    connector: &TlsConnector,
) -> (Option<NamedGroup>, Option<ProtocolVersion>, Vec<u8>, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let (group, version, cert) = {
        let (_, c) = tls.get_ref();
        let cert = c.peer_certificates().unwrap()[0].to_vec();
        (c.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name), c.protocol_version(), cert)
    };
    tls.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await.unwrap();
    let mut body = String::new();
    tls.read_to_string(&mut body).await.ok();
    (group, version, cert, body)
}

#[tokio::test]
async fn tls13_with_the_post_quantum_hybrid_group() {
    let dir = temp_dir("pq");
    let addr = serve(&files(&dir, "leaf", Duration::ZERO)).await;
    let (group, version, _, body) = get_root(addr, &client(aws_lc_rs::default_provider())).await;
    assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
    assert!(body.starts_with("HTTP/1.1 200") && body.ends_with("ok"), "{body}");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_classical_client_still_connects() {
    let dir = temp_dir("classic");
    let addr = serve(&files(&dir, "leaf", Duration::ZERO)).await;
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let (group, _, _, body) = get_root(addr, &client(provider)).await;
    assert_eq!(group, Some(NamedGroup::X25519));
    assert!(body.ends_with("ok"));
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_silent_client_does_not_hold_up_others() {
    let dir = temp_dir("silent");
    let addr = serve(&files(&dir, "leaf", Duration::ZERO)).await;
    let _silent: Vec<TcpStream> = futures_util::future::join_all((0..8).map(|_| TcpStream::connect(addr)))
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    let connector = client(aws_lc_rs::default_provider());
    let answer = tokio::time::timeout(Duration::from_secs(5), get_root(addr, &connector)).await.unwrap();
    assert!(answer.3.ends_with("ok"));
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_renewed_certificate_is_served_without_a_restart() {
    let dir = temp_dir("reload");
    let f = files(&dir, "leaf", Duration::from_millis(200));
    let addr = serve(&f).await;
    let connector = client(aws_lc_rs::default_provider());
    let first = get_root(addr, &connector).await.2;
    // A broken file keeps the last good certificate serving.
    std::fs::write(&f.cert, b"not a certificate").unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(get_root(addr, &connector).await.2, first);
    files(&dir, "leaf2", Duration::ZERO);
    let mut renewed = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if get_root(addr, &connector).await.2 != first {
            renewed = true;
            break;
        }
    }
    assert!(renewed, "the renewed certificate was never served");
    std::fs::remove_dir_all(dir).ok();
}
