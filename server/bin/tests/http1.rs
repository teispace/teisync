//! The public listener without TLS speaks HTTP/1.1 only: an HTTP/2 client is turned away at once, and requests, upgrade
//! offers and WebSockets are served as ever.
#![allow(clippy::unwrap_used)]

mod common;

use std::time::Duration;

use reqwest::Version;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SCHEMA: &str = "version = 1\n[collections.note]\nid = 1\nfields = { body = { tag = 1, type = \"text\" } }\n";
/// What an HTTP/2 client that asks for nothing first starts with (RFC 9113 §3.4).
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Its settings frame, empty.
const SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];

/// What the server says to `parts`, sent one after the other, until it closes the connection.
async fn said(addr: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    for part in parts {
        // The server may have closed it before the last part.
        let _ = tcp.write_all(part).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut out = Vec::new();
    let end = tcp.read_to_end(&mut out);
    // However it ends: closed with bytes unread, it is a reset.
    let _ = tokio::time::timeout(Duration::from_secs(5), end).await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_public_listener_speaks_http1_only() {
    let server = common::start(SCHEMA).await;
    let (addr, url) = (&server.addr, format!("http://{}/readyz", server.addr));

    // HTTP/2 without asking first: closed at once, however its first bytes arrive.
    let h2 = reqwest::Client::builder().http2_prior_knowledge().build().unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(5), h2.get(&url).send()).await.unwrap();
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(said(addr, &[PREFACE, &SETTINGS]).await, b"");
    assert_eq!(said(addr, &[&PREFACE[..3], &PREFACE[3..20], &PREFACE[20..], &SETTINGS]).await, b"");

    // HTTP/1.1, also from a client that would rather have HTTP/2.
    let http = reqwest::Client::new();
    let ok = http.get(&url).send().await.unwrap();
    assert_eq!((ok.version(), ok.status().as_u16()), (Version::HTTP_11, 200));
    let offer = b"GET /readyz HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings, close\r\nUpgrade: h2c\r\n\
        HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n";
    let answer = said(addr, &[offer]).await;
    assert!(answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
    // A request that arrives in pieces and begins like the preface, on a connection used twice.
    let twice = said(addr, &[b"P", b"OST /readyz HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", offer]).await;
    let twice = String::from_utf8_lossy(&twice);
    assert!(twice.starts_with("HTTP/1.1 405") && twice.contains("HTTP/1.1 200"), "{twice}");

    // The sync WebSocket, and the metrics listener.
    let (_ws, hello) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/sync")).await.unwrap();
    assert_eq!(hello.status().as_u16(), 101);
    for path in ["healthz", "readyz", "metrics"] {
        let ok = http.get(format!("http://{}/{path}", server.metrics)).send().await.unwrap();
        assert_eq!((ok.version(), ok.status().as_u16()), (Version::HTTP_11, 200), "{path}");
    }
}
