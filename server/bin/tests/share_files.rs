//! Files in a share link through the real binary (#173): the device copies a photo and its thumbnail for the link,
//! sealed under the link's own file key; a responder holding only the URL downloads and opens them (in Rust, and
//! with the browser reader's own script under Node when it is installed). The copies count for quotas; a wrong
//! proof, another link's copy and the original file are never served; the last open still fetches its files; a
//! revoke stops the very next download and frees the copies.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use common::{ADMIN, TENANT, token};
use teisync::keys::AccountKeys;
use teisync::{
    BlobRefBytes, Client, Config, ErrorKind, FileMode, FilesConfig, Schema, ShareContent, ShareFile, ShareOptions,
    SyncStatus, UploadState, Value, WsTransport, read_share_files,
};
use teisync_crypto::share::{FileKey, ShareSecret};

const SCHEMA: &str = r#"
version = 1
[collections.crash]
id = 1
[collections.crash.fields]
note = { tag = 1, type = "text" }
photo = { tag = 2, type = "blob", max_bytes = 150000, types = ["image/jpeg"] }
papers = { tag = 3, type = "blob" }
"#;

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn sha256(b: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(b))
}

/// Runs the reader's own code under Node: opens `url` and every file it shows. `None` without Node.
fn node_files(url: &str) -> Option<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let reader = root.join("gateway/src/reader/reader.js");
    let script = root.join("bin/tests/reader/files.js");
    let out = std::process::Command::new("node").arg(script).arg(reader).arg(url).output().ok()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Some(serde_json::from_slice(&out.stdout).unwrap())
}

/// What a holder learns from one counted open: the sealed body, the payload, and the proof of the open.
struct Opened {
    payload: serde_json::Value,
    proof: String,
    secret: ShareSecret,
    api: String,
}

async fn open_raw(http: &reqwest::Client, url: &str) -> Opened {
    let (base, fragment) = url.split_once('#').unwrap();
    let raw: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(fragment).unwrap().try_into().unwrap();
    let secret = ShareSecret::from_bytes(raw);
    let api = base.replacen("/s/", "/v1/shares/", 1);
    let r = http.post(format!("{api}/open")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let sealed = r.bytes().await.unwrap().to_vec();
    let payload = serde_json::from_slice(&secret.open(&sealed).unwrap()).unwrap();
    let proof = hex(&teisync_crypto::share_proof::live_proof(&secret.id(), &sealed));
    Opened { payload, proof, secret, api }
}

/// `POST …/files/{blob}` with `proof`: the status and the bytes.
async fn fetch(http: &reqwest::Client, api: &str, blob: &str, proof: &str) -> (u16, Vec<u8>) {
    let body = serde_json::json!({ "proof": proof }).to_string();
    let r = http.post(format!("{api}/files/{blob}")).body(body).send().await.unwrap();
    let status = r.status().as_u16();
    if status == 200 {
        let h = r.headers();
        assert_eq!(h["cache-control"], "no-store");
        assert_eq!(h["access-control-allow-origin"], "*");
        assert_eq!(h["content-type"], "application/octet-stream");
    }
    (status, r.bytes().await.unwrap().to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: make, read, refuse, revoke
async fn a_responder_with_only_the_url_downloads_the_photo() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let name = common::subject("share-files");
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
            .path(server.dir.join("rider.db"))
            .token(token(&name))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}"))
            .files(FilesConfig { url: format!("http://{addr}"), dir: server.dir.join("rider-files") }),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    let space = c.create_private_space("ride").await.unwrap();

    // A photo over two chunks of a copy, as large as its field allows (the copy is larger by its seal), and a
    // thumbnail of a type the field doesn't take, recorded as its variant.
    let photo: Vec<u8> = (0..150_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    let thumb: Vec<u8> = (0..3_000u32).map(|i| (i % 7) as u8).collect();
    let original = c.attach(space, &photo, FileMode::Sealed, "image/jpeg", Some("crash.jpg".into())).unwrap();
    let small = c.attach(space, &thumb, FileMode::Sealed, "image/png", None).unwrap();
    let (Value::Blob(photo_ref), Value::Blob(thumb_ref)) = (&original, &small) else { panic!("not files") };
    let mut with_thumb = teisync_blobs::BlobRef::from_bytes(photo_ref).unwrap();
    with_thumb.variants.insert("thumb".into(), teisync_blobs::BlobRef::from_bytes(thumb_ref).unwrap());
    let original_id = hex(with_thumb.blob_id.as_bytes());
    let value = with_thumb.to_bytes().unwrap();
    for v in [&original, &small] {
        assert!(common::eventually(|| c.upload_state(v).unwrap() == Some(UploadState::Done)).await, "uploaded");
    }
    let before = c.file_usage(Some(space)).await.unwrap();
    assert_eq!(before.space_bytes, Some((photo.len() + thumb.len()) as u64));

    let file = ShareFile {
        file: value.clone(),
        field: Some("crash.photo".into()),
        name: Some("crash site.jpg".into()),
        variants: vec!["thumb".into(), "none such".into()],
    };
    let content = ShareContent { content_type: "text/plain".into(), title: "Crash".into(), body: b"km 12".to_vec() };
    let options = |max_opens| ShareOptions {
        ttl: Duration::from_secs(3600),
        max_opens,
        pin: None,
        live: None,
        files: vec![file.clone()],
    };
    let link = c.create_share(space, &content, &options(None)).await.unwrap();

    // The copies count like any file, sealed: a chunk's nonce and tag per 64 KiB, and a version byte.
    let copies = FileKey::sealed_len(photo.len() as u64) + FileKey::sealed_len(thumb.len() as u64);
    let usage = c.file_usage(Some(space)).await.unwrap();
    assert_eq!(usage.space_bytes, Some(before.space_bytes.unwrap() + copies));
    assert_eq!(usage.account_bytes, before.account_bytes + copies);

    // A responder with only the URL: the note, the photo and its thumbnail, opened.
    let (read, files) = read_share_files(&link.url, None).await.unwrap();
    assert_eq!(read.body, b"km 12");
    assert_eq!(files.len(), 1);
    assert_eq!((files[0].name.as_deref(), files[0].media_type.as_str()), (Some("crash site.jpg"), "image/jpeg"));
    assert_eq!(files[0].body, photo);
    assert_eq!(files[0].variants.len(), 1, "a variant the file doesn't have is skipped");
    assert_eq!(
        (files[0].variants["thumb"].media_type.as_str(), &files[0].variants["thumb"].body),
        ("image/png", &thumb)
    );

    // The browser reader's own script does the same.
    if let Some(out) = node_files(&link.url) {
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["files"][0]["sha256"], sha256(&photo), "{out}");
        assert_eq!(out["files"][0]["name"], "crash site.jpg");
        assert_eq!(out["files"][0]["variants"]["thumb"]["sha256"], sha256(&thumb), "{out}");
    }

    // What a holder gets is the copy, sealed: never the original or its key. A wrong proof, another link's copy and
    // the space's own file are refused.
    let http = reqwest::Client::new();
    let first = open_raw(&http, &link.url).await;
    let entry = &first.payload["files"][0];
    let copy_id = entry["blob"].as_str().unwrap().to_owned();
    let thumb_id = entry["variants"]["thumb"]["blob"].as_str().unwrap().to_owned();
    assert_ne!(copy_id, original_id, "a copy of its own");
    let (status, sealed) = fetch(&http, &first.api, &copy_id, &first.proof).await;
    assert_eq!(status, 200);
    assert_eq!(sealed.len() as u64, FileKey::sealed_len(photo.len() as u64));
    assert!(!sealed.windows(64).any(|w| photo.windows(64).next() == Some(w)), "sealed");
    let key = first.secret.file_key().unwrap();
    let blob: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&copy_id[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(key.open(&blob, photo.len() as u64, &sealed).unwrap(), photo);
    assert_eq!(fetch(&http, &first.api, &copy_id, &"00".repeat(32)).await.0, 403, "a wrong proof");
    assert_eq!(fetch(&http, &first.api, &original_id, &first.proof).await.0, 404, "the original isn't the link's");
    let other = c.create_share(space, &content, &options(None)).await.unwrap();
    let second = open_raw(&http, &other.url).await;
    let other_copy = second.payload["files"][0]["blob"].as_str().unwrap().to_owned();
    assert_eq!(fetch(&http, &first.api, &other_copy, &first.proof).await.0, 404, "another link's copy");
    assert_eq!(fetch(&http, &second.api, &copy_id, &second.proof).await.0, 404, "and the other way");
    assert_eq!(fetch(&http, &second.api, &other_copy, &first.proof).await.0, 403, "nor with another link's proof");
    // To the space, a copy isn't a file of its own: members can't download it, a release doesn't take it from the
    // link, and it can't be committed as the space's own.
    let bearer = token(&name);
    let get = serde_json::json!({ "operation": "download", "blob": copy_id, "objects": [{ "kind": "d" }] });
    let (status, body) = common::http(&addr, "POST", "/v1/files/batch", &bearer, &get.to_string()).await;
    assert_eq!(status, 404, "{body}");
    let release = serde_json::json!({ "space": space.to_string(), "blob": copy_id });
    let (status, body) = common::http(&addr, "POST", "/v1/files/release", &bearer, &release.to_string()).await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(fetch(&http, &first.api, &copy_id, &first.proof).await.0, 200, "still the link's");
    let size = FileKey::sealed_len(photo.len() as u64);
    let commit = serde_json::json!({
        "space": space.to_string(), "blob": copy_id, "size": size, "objects": [{ "kind": "d", "size": size }],
    });
    let (status, body) = common::http(&addr, "POST", "/v1/files/commit", &bearer, &commit.to_string()).await;
    assert_eq!(status, 409, "{body}");

    // The link's files open after its last open, for whoever opened it.
    let once = c.create_share(space, &content, &options(Some(1))).await.unwrap();
    let (_, files) = read_share_files(&once.url, None).await.unwrap();
    assert_eq!(files[0].body, photo, "the last open still fetches its files");
    let e = read_share_files(&once.url, None).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound, "no more opens");

    // A revoke stops the very next download, and the copies stop counting at once.
    let in_use = c.file_usage(Some(space)).await.unwrap().space_bytes.unwrap();
    c.revoke_share(space, link.id).await.unwrap();
    assert_eq!(fetch(&http, &first.api, &copy_id, &first.proof).await.0, 404, "revoked");
    assert_eq!(fetch(&http, &first.api, &thumb_id, &first.proof).await.0, 404, "revoked");
    assert_eq!(c.file_usage(Some(space)).await.unwrap().space_bytes, Some(in_use - copies));
    if let Some(out) = node_files(&link.url) {
        assert_eq!(out["ok"], false, "{out}");
    }
    // The other link's copies are its own: still there.
    assert_eq!(fetch(&http, &second.api, &other_copy, &second.proof).await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_need_the_files_api_and_admins_only_commit_copies() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
            .path(server.dir.join("plain.db"))
            .token(token(&common::subject("no-files")))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    let space = c.create_private_space("ride").await.unwrap();
    let file = ShareFile { file: BlobRefBytes(vec![1, 2, 3]), field: None, name: None, variants: vec![] };
    let options =
        ShareOptions { ttl: Duration::from_secs(3600), max_opens: None, pin: None, live: None, files: vec![file] };
    let content = ShareContent { content_type: "text/plain".into(), title: String::new(), body: b"x".to_vec() };
    assert!(c.create_share(space, &content, &options).await.is_err(), "no files API configured");
    assert!(c.shares(space).await.unwrap().is_empty(), "no link is left behind");

    // Only the space's admins commit copies, and only for a link of that space; checked before anything is held.
    let (admin, writer) = (common::subject("admin"), common::subject("writer"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"crashes","mode":"readable","members":[{{"subject":"{admin}","role":1}},{{"subject":"{writer}","role":2}}]}}"#
    );
    let (status, body) = common::http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let readable = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_owned();
    let commit = |objects: serde_json::Value, share: &str| {
        serde_json::json!({
            "space": readable, "blob": "11".repeat(16), "size": 1, "objects": objects, "share": share,
        })
        .to_string()
    };
    let one = serde_json::json!([{ "kind": "d", "size": 1 }]);
    let (status, body) =
        common::http(&addr, "POST", "/v1/files/commit", &token(&writer), &commit(one.clone(), &"22".repeat(16))).await;
    assert_eq!(status, 403, "a writer: {body}");
    let sealed = serde_json::json!([{ "kind": "m", "name": "33".repeat(32), "size": 1 }]);
    let (status, body) =
        common::http(&addr, "POST", "/v1/files/commit", &token(&admin), &commit(sealed, &"22".repeat(16))).await;
    assert_eq!(status, 400, "one direct object: {body}");
    let (status, body) =
        common::http(&addr, "POST", "/v1/files/commit", &token(&admin), &commit(one.clone(), "zz")).await;
    assert_eq!(status, 400, "{body}");
    // An admin's commit for a link the space doesn't have: nothing uploaded, so the objects' check answers first.
    let (status, body) =
        common::http(&addr, "POST", "/v1/files/commit", &token(&admin), &commit(one, &"22".repeat(16))).await;
    assert_eq!(status, 409, "{body}");
}
