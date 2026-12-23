//! The filesystem store through its own signed routes.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use futures_util::TryStreamExt;
use teisync_blobstore::{BlobStore, FsBlobStore, PutLimits, check_key, fs_routes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn http(addr: &str, method: &str, url: &str, body: &[u8]) -> (u16, Vec<u8>) {
    http_typed(addr, method, url, None, body).await
}

async fn http_typed(addr: &str, method: &str, url: &str, ty: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
    let path = url.split_once(addr).unwrap().1;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let ty = ty.map(|t| format!("Content-Type: {t}\r\n")).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{ty}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    // A server that refuses early (413) answers and closes without reading the body: the write or the read can
    // then see a reset after the answer arrived, so keep whatever was read.
    let _ = s.write_all(body).await;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if !out.is_empty() && e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => panic!("{e}"),
        }
    }
    let status = std::str::from_utf8(&out[9..12]).unwrap().parse().unwrap();
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    (status, out[at..].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_and_download_through_signed_urls() {
    let dir = std::env::temp_dir().join(format!("teisync-fs-{}", uuid::Uuid::new_v4()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store = Arc::new(FsBlobStore::new(&dir, format!("http://{addr}"), [3; 32]));
    let http_task = tokio::spawn(axum::serve(listener, fs_routes(store.clone())).into_future());
    let key = "00ff/b/0011/c/abcd";

    assert_eq!(store.head(key).await.unwrap(), None);
    let put = store.presign_put(key, PutLimits::bytes(5), Duration::from_secs(60)).await.unwrap();
    assert_eq!(http(&addr, "PUT", &put.url, b"too long").await.0, 413, "over the signed size");
    assert_eq!(http(&addr, "PUT", &put.url.replace("s=", "s=00"), b"hello").await.0, 403, "bad signature");
    assert_eq!(http(&addr, "PUT", &put.url, b"hello").await.0, 200);
    assert_eq!(store.head(key).await.unwrap(), Some(5));

    let get = store.presign_get(key, Duration::from_secs(60)).await.unwrap();
    assert_eq!(http(&addr, "GET", &get.url, b"").await, (200, b"hello".to_vec()));
    // The server reads it itself, too.
    let pieces: Vec<_> = store.get(key).await.unwrap().unwrap().try_collect().await.unwrap();
    assert_eq!(pieces.concat(), b"hello");
    assert!(store.get("00ff/b/0011/c/abce").await.unwrap().is_none());
    assert!(store.get("../etc/passwd").await.is_err());
    let other = get.url.replace("/c/abcd", "/c/abce");
    assert_eq!(http(&addr, "GET", &other, b"").await.0, 403, "a URL is for one key");
    assert_eq!(http(&addr, "PUT", &get.url, b"x").await.0, 403, "a GET URL can't upload");

    let expired = store.presign_get(key, Duration::ZERO).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(http(&addr, "GET", &expired.url, b"").await.0, 403);

    store.delete(key).await.unwrap();
    store.delete(key).await.unwrap();
    assert_eq!(store.head(key).await.unwrap(), None);
    assert!(check_key("../etc/passwd").is_err() && check_key("a//b").is_err() && check_key("A/b").is_err());
    http_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_url_holds_its_content_type() {
    let dir = std::env::temp_dir().join(format!("teisync-fs-{}", uuid::Uuid::new_v4()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store = Arc::new(FsBlobStore::new(&dir, format!("http://{addr}"), [3; 32]));
    let http_task = tokio::spawn(axum::serve(listener, fs_routes(store.clone())).into_future());
    let key = "00ff/b/0011/d";
    let ty = "text/plain; charset=utf-8";
    let put = store.presign_put(key, PutLimits::typed(5, ty), Duration::from_secs(60)).await.unwrap();
    // The device is told to send it.
    assert_eq!(put.headers, vec![("content-type".to_owned(), ty.to_owned())]);
    assert_eq!(http(&addr, "PUT", &put.url, b"hello").await.0, 415, "no type");
    assert_eq!(http_typed(&addr, "PUT", &put.url, Some("image/png"), b"hello").await.0, 415, "another type");
    let other = put.url.replace("t=text", "t=image");
    assert_eq!(http_typed(&addr, "PUT", &other, Some("image/plain; charset=utf-8"), b"hello").await.0, 403);
    assert_eq!(http_typed(&addr, "PUT", &put.url, Some(ty), b"hello!").await.0, 413, "over the size");
    assert_eq!(http_typed(&addr, "PUT", &put.url, Some(ty), b"hello").await.0, 200);
    assert_eq!(store.head(key).await.unwrap(), Some(5));
    assert!(store.presign_put(key, PutLimits::typed(5, "a/b\r\nx: y"), Duration::from_secs(60)).await.is_err());
    http_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn delete_prefix_removes_whole_segments() {
    let dir = std::env::temp_dir().join(format!("teisync-fs-{}", uuid::Uuid::new_v4()));
    let store = FsBlobStore::new(&dir, "http://unused", [3; 32]);
    for key in ["t/b/1/c/aa", "t/b/1/m/bb", "t/b/1/d", "t/b/10/d", "t/b/2/d"] {
        let path = dir.join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"x").unwrap();
    }
    assert_eq!(store.delete_prefix("t/b/1").await.unwrap(), 3);
    assert_eq!(store.head("t/b/1/d").await.unwrap(), None);
    assert_eq!(store.head("t/b/10/d").await.unwrap(), Some(1), "a longer name is another object");
    assert_eq!(store.delete_prefix("t/b/1").await.unwrap(), 0, "nothing left");
    assert!(store.delete_prefix("../x").await.is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn put_and_list_whole_segments() {
    let dir = std::env::temp_dir().join(format!("teisync-fs-{}", uuid::Uuid::new_v4()));
    let store = FsBlobStore::new(&dir, "http://unused", [3; 32]);
    for key in ["ledger/e/2.jsonl", "ledger/e/1.jsonl", "ledger/f/3.jsonl", "ledgers/x"] {
        store.put(key, key.as_bytes().to_vec()).await.unwrap();
    }
    store.put("ledger/e/1.jsonl", b"again".to_vec()).await.unwrap();
    assert_eq!(store.list("ledger").await.unwrap(), ["ledger/e/1.jsonl", "ledger/e/2.jsonl", "ledger/f/3.jsonl"]);
    assert_eq!(store.list("nothing").await.unwrap(), Vec::<String>::new());
    let parts: Vec<_> = store.get("ledger/e/1.jsonl").await.unwrap().unwrap().try_collect().await.unwrap();
    let body: Vec<u8> = parts.concat();
    assert_eq!(body, b"again", "a put replaces");
    assert!(store.put("../x", vec![]).await.is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_objects_stream_back_whole_with_their_length() {
    let dir = std::env::temp_dir().join(format!("teisync-fs-{}", uuid::Uuid::new_v4()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store = Arc::new(FsBlobStore::new(&dir, format!("http://{addr}"), [3; 32]));
    let http_task = tokio::spawn(axum::serve(listener, fs_routes(store.clone())).into_future());
    let key = "00ff/b/0011/c/beef";
    // Many download pieces, the last one short.
    let bytes: Vec<u8> = (0..1_000_003u32).map(|i| (i % 251) as u8).collect();
    let put = store.presign_put(key, PutLimits::bytes(bytes.len() as u64), Duration::from_secs(60)).await.unwrap();
    assert_eq!(http(&addr, "PUT", &put.url, &bytes).await.0, 200);

    let get = store.presign_get(key, Duration::from_secs(60)).await.unwrap();
    let path = get.url.split_once(&addr).unwrap().1.to_owned();
    let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&out[..at]).to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains(&format!("content-length: {}", bytes.len())), "sent with its length, not chunked: {head}");
    assert!(out[at..] == bytes[..], "the same bytes back");
    http_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

/// A GET with a `Range` header: status, `Content-Range`, body.
async fn get_range(addr: &str, url: &str, range: &str) -> (u16, String, Vec<u8>) {
    let path = url.split_once(addr).unwrap().1;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nRange: {range}\r\nConnection: close\r\n\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let status = std::str::from_utf8(&out[9..12]).unwrap().parse().unwrap();
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&out[..at]).to_ascii_lowercase();
    let cr = head.lines().find_map(|l| l.strip_prefix("content-range: ")).unwrap_or("").trim().to_owned();
    (status, cr, out[at..].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunks_must_match_their_address_and_downloads_resume() {
    use sha2::Digest;
    let dir = std::env::temp_dir().join(format!("teisync-fs-{}", uuid::Uuid::new_v4()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store = Arc::new(FsBlobStore::new(&dir, format!("http://{addr}"), [3; 32]));
    let http_task = tokio::spawn(axum::serve(listener, fs_routes(store.clone())).into_future());
    let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let hex = |b: &[u8]| {
        b.iter().fold(String::new(), |mut out, x| {
            use std::fmt::Write;
            let _ = write!(out, "{x:02x}");
            out
        })
    };
    let key = format!("00ff/b/0011/c/{}", hex(&sha2::Sha256::digest(&body)));
    let ttl = Duration::from_secs(60);

    // Bytes that don't hash to the address are refused and leave nothing behind.
    let wrong = format!("00ff/b/0011/m/{}", hex(&[7; 32]));
    let put = store.presign_put(&wrong, PutLimits::bytes(10), ttl).await.unwrap();
    assert_eq!(http(&addr, "PUT", &put.url, b"not those").await.0, 400);
    assert_eq!(store.head(&wrong).await.unwrap(), None);
    let put = store.presign_put(&key, PutLimits::bytes(body.len() as u64), ttl).await.unwrap();
    assert_eq!(http(&addr, "PUT", &put.url, &body).await.0, 200);

    // A download resumes where it stopped.
    let get = store.presign_get(&key, ttl).await.unwrap();
    let (st, cr, rest) = get_range(&addr, &get.url, "bytes=150000-").await;
    assert_eq!((st, cr.as_str()), (206, "bytes 150000-199999/200000"));
    assert_eq!(rest, &body[150_000..]);
    let (st, _, part) = get_range(&addr, &get.url, "bytes=10-19").await;
    assert_eq!((st, part.as_slice()), (206, &body[10..20]));
    let (st, _, tail) = get_range(&addr, &get.url, "bytes=-5").await;
    assert_eq!((st, tail.as_slice()), (206, &body[199_995..]));
    let (st, cr, _) = get_range(&addr, &get.url, "bytes=200000-").await;
    assert_eq!((st, cr.as_str()), (416, "bytes */200000"));
    http_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}
