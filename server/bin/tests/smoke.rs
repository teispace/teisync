//! The real binary: configure, create a space through the admin API, sync two clients through it.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, Config, FileMode, FilesConfig, Schema, SpaceId, SyncStatus, UploadState, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" }, clip = { tag = 3, type = "blob" } }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: admin, devices, sync, backend writes, files
async fn the_binary_serves_sync_and_admin() {
    let server = common::start(SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    // A user of its own, so the suite can run again on a shared database (an account's identity is pinned).
    let user = format!("user-{}", uuid::Uuid::new_v4());

    // The admin API needs its token.
    let space_json = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    assert_eq!(http(&addr, "POST", "/v1/admin/spaces", "wrong", &space_json).await.0, 401);
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space_json).await;
    assert_eq!(status, 201, "{body}");
    let id: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();

    // A device registers its signing key (certified by the account identity); it can be removed.
    let (me, device) = (teisync_crypto::keys::AccountKeys::generate().unwrap(), teisync::DeviceId::new_random());
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let hex = postcard::to_stdvec(&cert).unwrap().iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    });
    let body = format!(r#"{{"cert":"{hex}"}}"#);
    assert_eq!(http(&addr, "POST", "/v1/devices", "wrong", &body).await.0, 401);
    assert_eq!(http(&addr, "POST", "/v1/devices", &token(&user), &body).await.0, 204);
    assert_eq!(http(&addr, "POST", "/v1/devices", &token(&user), &body).await.0, 204, "idempotent");
    assert_eq!(http(&addr, "POST", "/v1/devices", &token(&user), r#"{"cert":"00"}"#).await.0, 400);
    let gone = format!("/v1/devices/{device}");
    assert_eq!(http(&addr, "DELETE", &gone, &token(&user), "").await.0, 204);
    assert_eq!(http(&addr, "DELETE", &gone, &token(&user), "").await.0, 404);
    assert_eq!(http(&addr, "POST", "/v1/devices", &token(&user), &body).await.0, 403, "removed for good");

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let files = |name: &str| FilesConfig { url: format!("http://{addr}"), dir: dir.join(name) };
    let a =
        Client::open(Config::new(schema.clone()).token(token(&user)).files(files("a-files")), WsTransport::new(&url))
            .unwrap();
    let b =
        Client::open(Config::new(schema).token(token(&user)).files(files("b-files")), WsTransport::new(&url)).unwrap();
    a.start();
    b.start();
    for c in [&a, &b] {
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let (note, _) = a.write(space, |w| w.create("note", [("body", "from the binary".into())])).unwrap();
    let mut ok = false;
    for _ in 0..250 {
        if b.read(|s| s.get(space, "note", note))
            .unwrap()
            .is_some_and(|r| r.get("body") == Value::from("from the binary"))
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "b got the note");

    // The app's backend writes through the admin API; connected devices get it live.
    let rec = "0193a1b2-0000-7000-8000-00000000abcd";
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"note","id":"{rec}","fields":{{"body":"from the backend"}}}}]}}"#
    );
    let (status, body) = http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{body}");
    let rec: teisync::RecordId = rec.parse().unwrap();
    let mut ok = false;
    for _ in 0..250 {
        if a.read(|s| s.get(space, "note", rec))
            .unwrap()
            .is_some_and(|r| r.get("body") == Value::from("from the backend"))
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "a got the backend's note");

    // Files: a sealed photo (two chunks) and a direct clip, both attached from disk without reading them into
    // memory (and the clip uploaded as a stream); the record syncs at once, the bytes follow.
    let photo: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    let clip: Vec<u8> = (0..3_000_000u32).map(|i| (i % 241) as u8).collect();
    let files = std::env::temp_dir().join(format!("teisync-smoke-files-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&files).unwrap();
    std::fs::write(files.join("photo.jpg"), &photo).unwrap();
    std::fs::write(files.join("clip.mp4"), &clip).unwrap();
    let p = a
        .attach_path(space, &files.join("photo.jpg"), FileMode::Sealed, "image/jpeg", Some("photo.jpg".into()))
        .unwrap();
    let c = a.attach_path(space, &files.join("clip.mp4"), FileMode::Direct, "video/mp4", None).unwrap();
    let _ = std::fs::remove_dir_all(&files);
    let (rec, _) = a
        .write(space, |w| w.create("note", [("body", "with files".into()), ("photo", p.clone()), ("clip", c.clone())]))
        .unwrap();
    let mut done = false;
    for _ in 0..500 {
        if a.upload_state(&p).unwrap() == Some(UploadState::Done)
            && a.upload_state(&c).unwrap() == Some(UploadState::Done)
        {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(done, "uploaded: {:?} {:?}", a.upload_state(&p), a.upload_state(&c));
    let mut row = None;
    for _ in 0..250 {
        row = b.read(|s| s.get(space, "note", rec)).unwrap();
        if row.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let row = row.expect("b got the note with files");
    assert_eq!(b.fetch(&row.get("photo")).await.unwrap(), photo, "b downloaded and opened the sealed photo");
    assert_eq!(b.fetch(&row.get("clip")).await.unwrap(), clip, "b downloaded the direct clip");
    assert_eq!(b.fetch(&row.get("clip")).await.unwrap(), clip, "and again from its cache");
    // Large files go straight to disk, checked chunk by chunk.
    let out = std::env::temp_dir().join(format!("teisync-smoke-out-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&out).unwrap();
    // From the network, not b's cache.
    let _ = std::fs::remove_dir_all(dir.join("b-files").join("cache"));
    b.fetch_to_path(&row.get("photo"), &out.join("photo")).await.unwrap();
    assert_eq!(std::fs::read(out.join("photo")).unwrap(), photo);
    b.fetch_to_path(&row.get("clip"), &out.join("clip")).await.unwrap();
    assert_eq!(std::fs::read(out.join("clip")).unwrap(), clip);
    let _ = std::fs::remove_dir_all(&out);

    drop((a, b));
    drop(server);
}
