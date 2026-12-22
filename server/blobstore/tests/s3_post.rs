//! S3 POST policy uploads against a fake S3 that checks forms as S3 does: the Signature Version 4 signature over the
//! policy, its expiration, and every condition (bucket, key, `content-length-range`, `Content-Type`, and that each
//! form field is covered by one). CI runs no S3; this checks what the store signs and how a device sends it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use object_store::aws::AmazonS3Builder;
use sha2::Sha256;
use teisync_blobstore::{BlobStore, PutLimits, S3BlobStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &str = "a-test-secret";
const REGION: &str = "eu-central-1";

type Objects = Arc<Mutex<BTreeMap<String, (String, Vec<u8>)>>>;

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut out, x| {
        use std::fmt::Write;
        let _ = write!(out, "{x:02x}");
        out
    })
}

/// The parts of a `multipart/form-data` body: (name, bytes), in order.
fn parts(content_type: &str, body: &[u8]) -> Vec<(String, Vec<u8>)> {
    let boundary = content_type.split("boundary=").nth(1).unwrap().trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    let find = |from: usize, pat: &[u8]| body[from..].windows(pat.len()).position(|w| w == pat).map(|p| p + from);
    while let Some(start) = find(at, &delim) {
        let after = start + delim.len();
        if body[after..].starts_with(b"--") {
            break;
        }
        let head_end = find(after, b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&body[after..head_end]).to_string();
        let name = head.split("name=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        let next = find(head_end + 4, &[b"\r\n".as_slice(), &delim].concat()).unwrap();
        out.push((name, body[head_end + 4..next].to_vec()));
        at = next + 2;
    }
    out
}

/// S3's checks of a POST upload, as far as teisync's forms use them.
async fn post(
    State(objects): State<Objects>,
    Path(bucket): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, String) {
    let ct = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    let all = parts(ct, &body);
    let Some((last, file)) = all.last() else { return (StatusCode::BAD_REQUEST, "no parts".into()) };
    assert_eq!(last, "file", "the file goes last");
    let fields: BTreeMap<String, String> =
        all[..all.len() - 1].iter().map(|(k, v)| (k.to_lowercase(), String::from_utf8(v.clone()).unwrap())).collect();
    let policy = &fields["policy"];
    let date = &fields["x-amz-date"][..8];
    let mut key = format!("AWS4{SECRET}").into_bytes();
    for part in [date, REGION, "s3", "aws4_request"] {
        key = hmac(&key, part.as_bytes());
    }
    if hex(&hmac(&key, policy.as_bytes())) != fields["x-amz-signature"] {
        return (StatusCode::FORBIDDEN, "SignatureDoesNotMatch".into());
    }
    let doc: serde_json::Value =
        serde_json::from_slice(&base64::engine::general_purpose::STANDARD.decode(policy).unwrap()).unwrap();
    assert!(doc["expiration"].as_str().unwrap() > "2025", "{doc}");
    let mut covered = vec!["policy".to_owned(), "x-amz-signature".to_owned()];
    for c in doc["conditions"].as_array().unwrap() {
        if let Some(range) = c.as_array() {
            assert_eq!(range[0], "content-length-range");
            let (min, max) = (range[1].as_u64().unwrap(), range[2].as_u64().unwrap());
            if (file.len() as u64) < min || file.len() as u64 > max {
                return (StatusCode::BAD_REQUEST, "EntityTooLarge".into());
            }
            continue;
        }
        let (name, want) = c.as_object().unwrap().iter().next().unwrap();
        let name = name.to_lowercase();
        let got = if name == "bucket" { Some(&bucket) } else { fields.get(&name) };
        if got.map(String::as_str) != want.as_str() {
            return (StatusCode::FORBIDDEN, format!("AccessDenied: condition {name}"));
        }
        covered.push(name);
    }
    if let Some(extra) = fields.keys().find(|k| !covered.contains(k)) {
        return (StatusCode::FORBIDDEN, format!("AccessDenied: {extra} is not in the policy"));
    }
    let ty = fields.get("content-type").cloned().unwrap_or_default();
    objects.lock().unwrap().insert(fields["key"].clone(), (ty, file.clone()));
    (StatusCode::NO_CONTENT, String::new())
}

/// Sends `fields` and then `file` as a device does: a `multipart/form-data` POST.
async fn send(url: &str, fields: &[(String, String)], file: &[u8]) -> (u16, String) {
    let boundary = "teisync-test-boundary";
    let mut body = Vec::new();
    for (k, v) in fields {
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes(),
        );
    }
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob\"\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').unwrap();
    let mut s = tokio::net::TcpStream::connect(host).await.unwrap();
    let head = format!(
        "POST /{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(&body).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let status = std::str::from_utf8(&out[9..12]).unwrap().parse().unwrap();
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    (status, String::from_utf8_lossy(&out[at..]).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_policies_bind_the_key_size_and_type() {
    let objects: Objects = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let app = axum::Router::new().route("/{bucket}", axum::routing::post(post)).with_state(objects.clone());
    let task = tokio::spawn(axum::serve(listener, app).into_future());
    let store = S3BlobStore::from_builder(
        AmazonS3Builder::new()
            .with_bucket_name("files")
            .with_region(REGION)
            .with_endpoint(format!("http://{addr}"))
            .with_allow_http(true)
            .with_access_key_id("AKIDTEST")
            .with_secret_access_key(SECRET),
    )
    .unwrap();
    let ttl = Duration::from_secs(600);
    let key = "00ff/b/0011/d";

    let up = store.presign_put(key, PutLimits::typed(10, "image/png"), ttl).await.unwrap();
    assert_eq!(up.method, "POST");
    assert_eq!(up.url, format!("http://{addr}/files"), "the bucket's URL");
    assert_eq!(up.headers, Vec::<(String, String)>::new());
    assert_eq!(send(&up.url, &up.fields, b"0123456789!").await.0, 400, "one byte over");
    let mut retyped = up.fields.clone();
    retyped.iter_mut().find(|(k, _)| k == "Content-Type").unwrap().1 = "text/html".into();
    assert_eq!(send(&up.url, &retyped, b"png").await.0, 403, "another type");
    let mut rekeyed = up.fields.clone();
    rekeyed.iter_mut().find(|(k, _)| k == "key").unwrap().1 = "00ff/b/0011/c/aa".into();
    assert_eq!(send(&up.url, &rekeyed, b"png").await.0, 403, "another key");
    let mut extra = up.fields.clone();
    extra.insert(1, ("acl".into(), "public-read".into()));
    assert_eq!(send(&up.url, &extra, b"png").await.0, 403, "a field the policy doesn't cover");
    assert!(objects.lock().unwrap().is_empty(), "nothing refused was stored");
    let (st, body) = send(&up.url, &up.fields, b"0123456789").await;
    assert_eq!(st, 204, "{body}");
    assert_eq!(objects.lock().unwrap()[key], ("image/png".to_owned(), b"0123456789".to_vec()));

    // A chunk: a size and no type condition.
    let chunk = store.presign_put("00ff/b/0011/c/bb", PutLimits::bytes(3), ttl).await.unwrap();
    assert!(!chunk.fields.iter().any(|(k, _)| k == "Content-Type"));
    assert_eq!(send(&chunk.url, &chunk.fields, b"abcd").await.0, 400);
    assert_eq!(send(&chunk.url, &chunk.fields, b"abc").await.0, 204);

    // A device too old to send forms gets a presigned PUT, told the type it can't enforce.
    let old = PutLimits { form: false, ..PutLimits::typed(10, "image/png") };
    let p = store.presign_put(key, old, ttl).await.unwrap();
    assert_eq!((p.method, p.headers), ("PUT", vec![("content-type".to_owned(), "image/png".to_owned())]));

    // R2 has no POST policies: PUTs, by default, for its endpoints.
    let r2 = S3BlobStore::from_builder(
        AmazonS3Builder::new()
            .with_bucket_name("files")
            .with_region("auto")
            .with_endpoint("https://account.r2.cloudflarestorage.com")
            .with_access_key_id("AKIDTEST")
            .with_secret_access_key(SECRET),
    )
    .unwrap();
    assert_eq!(r2.upload(), teisync_blobstore::S3Upload::Put);
    assert_eq!(store.upload(), teisync_blobstore::S3Upload::Post);

    // A store set to PUTs gets a presigned PUT, told the type it can't enforce.
    let put = S3BlobStore::from_builder(
        AmazonS3Builder::new()
            .with_bucket_name("files")
            .with_region(REGION)
            .with_endpoint(format!("http://{addr}"))
            .with_allow_http(true)
            .with_access_key_id("AKIDTEST")
            .with_secret_access_key(SECRET),
    )
    .unwrap()
    .with_upload(teisync_blobstore::S3Upload::Put);
    let p = put.presign_put(key, PutLimits::typed(10, "image/png"), ttl).await.unwrap();
    assert_eq!(p.method, "PUT");
    assert!(p.url.contains("/files/00ff/b/0011/d?") && p.url.contains("X-Amz-Signature="), "{}", p.url);
    assert_eq!(p.headers, vec![("content-type".to_owned(), "image/png".to_owned())]);
    assert_eq!(p.fields, Vec::<(String, String)>::new());
    task.abort();
}
