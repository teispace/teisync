//! Files through the real binary, as a phone uses them: uploads that wait for the network the host reports,
//! releases that free the account's quota, and downloads that resume from what is already on disk.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::{
    Client, Config, FileMode, FilesConfig, Schema, SpaceId, SyncStatus, TransferConditions, TransferPolicy,
    TransferReport, TransferTask, UploadState, Value, WsTransport,
};

const SCHEMA: &str = r#"
version = 1
[collections.paper]
id = 1
fields = { title = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" }, clip = { tag = 3, type = "blob" } }
"#;

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..500 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story, in the order a phone lives it
async fn uploads_follow_the_network_releases_free_quota_and_downloads_resume() {
    let server = common::start(SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let user = format!("user-{}", uuid::Uuid::new_v4());
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"papers","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let files = |name: &str| FilesConfig { url: format!("http://{addr}"), dir: dir.join(name) };
    let open = |name: &str| {
        Client::open(Config::new(schema.clone()).token(token(&user)).files(files(name)), WsTransport::new(&url))
            .unwrap()
    };
    let (a, b) = (open("a-files"), open("b-files"));
    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // On cellular with Data Saver on, a background upload waits; the record syncs at once.
    a.set_transfer_policy(TransferPolicy { on_metered: false, on_low_power: false });
    a.set_transfer_conditions(TransferConditions { online: true, metered: true, low_power: false });
    // Three sealed chunks: two whole, one short.
    let photo: Vec<u8> = (0..9_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let p = a.attach(space, &photo, FileMode::Sealed, "image/jpeg", Some("licence.jpg".into())).unwrap();
    let (rec, _) = a.write(space, |w| w.create("paper", [("title", "licence".into()), ("photo", p.clone())])).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        matches!(a.upload_state(&p).unwrap(), Some(UploadState::Queued { attempts: 0, .. })),
        "{:?}",
        a.upload_state(&p)
    );
    // Wi-Fi: it goes at once (the worker is woken, not polling).
    a.set_transfer_conditions(TransferConditions { online: true, metered: false, low_power: false });
    until("the upload", || a.upload_state(&p).unwrap() == Some(UploadState::Done)).await;
    let usage = a.file_usage(Some(space)).await.unwrap();
    assert_eq!((usage.account_bytes, usage.space_bytes), (photo.len() as u64, Some(photo.len() as u64)));

    // b downloads to disk; a download that stopped after the first chunk (and part of the second) resumes.
    let mut row = None;
    until("the record on b", || {
        row = b.read(|s| s.get(space, "paper", rec)).unwrap();
        row.is_some()
    })
    .await;
    let value = row.unwrap().get("photo");
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let dest = out.join("licence.jpg");
    let Value::Blob(bytes) = &value else { panic!("not a file") };
    let blob = teisync_blobs::BlobRef::from_bytes(bytes).unwrap();
    let part = out.join(format!(".licence.jpg.teisync-{}.part", blob.blob_id.to_hex()));
    let mut torn = photo[..(4 << 20) + 1000].to_vec();
    torn[(4 << 20) + 10] ^= 1; // the torn tail is cut off, so even a bad byte there is harmless
    std::fs::write(&part, &torn).unwrap();
    b.fetch_to_path(&value, &dest).await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), photo);
    assert!(!part.exists(), "the partial file became the file");
    // A partial file with a bad whole chunk is caught by the file's hash and removed.
    let mut bad = photo[..4 << 20].to_vec();
    bad[7] ^= 1;
    std::fs::write(&part, &bad).unwrap();
    let dest2 = out.join("again.jpg");
    let part2 = out.join(format!(".again.jpg.teisync-{}.part", blob.blob_id.to_hex()));
    std::fs::rename(&part, &part2).unwrap();
    assert!(b.fetch_to_path(&value, &dest2).await.is_err());
    assert!(!part2.exists() && !dest2.exists(), "nothing bad is kept");
    b.fetch_to_path(&value, &dest2).await.unwrap();
    assert_eq!(std::fs::read(&dest2).unwrap(), photo);

    // Offloading frees the cached copy; opening the file again downloads it.
    assert_eq!(b.fetch(&value).await.unwrap(), photo);
    assert_eq!(b.offload(&value).unwrap(), photo.len() as u64);
    assert_eq!(b.offload(&value).unwrap(), 0, "nothing left to free");
    assert_eq!(b.fetch(&value).await.unwrap(), photo);

    // Deleting the paper releases its photo: the account's bytes drop at once, once is enough.
    a.write(space, |w| w.delete("paper", rec)).unwrap();
    a.release_file(space, &p).unwrap();
    a.release_file(space, &p).unwrap();
    let mut freed = false;
    for _ in 0..250 {
        if a.file_usage(Some(space)).await.unwrap().account_bytes == 0 {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(freed, "the release reached the server");
    // Still readable during the grace period (undo, and devices that still show it).
    let _ = std::fs::remove_dir_all(dir.join("b-files").join("cache"));
    assert_eq!(b.fetch(&value).await.unwrap(), photo);

    // Releasing a file whose upload never ran drops the upload and its staged bytes.
    a.set_transfer_conditions(TransferConditions { online: false, metered: false, low_power: false });
    let q = a.attach(space, b"a draft scan", FileMode::Sealed, "image/jpeg", None).unwrap();
    assert!(matches!(a.upload_state(&q).unwrap(), Some(UploadState::Queued { .. })));
    assert!(a.offload(&q).is_err(), "this device holds the only copy");
    a.release_file(space, &q).unwrap();
    assert_eq!(a.upload_state(&q).unwrap(), None);
    assert_eq!(std::fs::read_dir(dir.join("a-files").join("up")).unwrap().count(), 0, "staging is empty");

    drop((a, b));
    drop(server);
}

const POLICY_SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
[collections.post.fields]
photo = { tag = 1, type = "blob", upload = "direct", max_bytes = 1000, types = ["image/*"] }
doc = { tag = 2, type = "blob", max_bytes = 100000 }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_policies_refuse_on_the_device_and_name_the_field_to_the_server() {
    let server = common::start(POLICY_SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let user = format!("user-{}", uuid::Uuid::new_v4());
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"posts","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(POLICY_SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let open = |name: &str| {
        let files = FilesConfig { url: format!("http://{addr}"), dir: dir.join(name) };
        Client::open(Config::new(schema.clone()).token(token(&user)).files(files), WsTransport::new(&url)).unwrap()
    };
    let (a, b) = (open("a-files"), open("b-files"));
    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // Refused on the device, before anything is staged: too large, another type, a field that isn't one.
    let err = a.attach_field(space, "post", "photo", &[1; 1001], "image/png", None).unwrap_err();
    assert_eq!(err.kind(), teisync::ErrorKind::TooLarge, "{err}");
    let err = a.attach_field(space, "post", "photo", &[1; 10], "text/plain", None).unwrap_err();
    assert!(matches!(err, teisync::Error::File(_)), "{err}");
    assert!(a.attach_field(space, "post", "nope", &[1; 10], "image/png", None).is_err());
    // A file attached for no field gets the loosest policy (`doc`'s 100000 bytes), as on the server.
    let err = a.attach(space, &vec![1; 100_001], FileMode::Sealed, "image/png", None).unwrap_err();
    assert_eq!(err.kind(), teisync::ErrorKind::TooLarge, "{err}");
    let path = dir.join("big.bin");
    std::fs::write(&path, vec![1u8; 100_001]).unwrap();
    assert!(a.attach_field_path(space, "post", "doc", &path, "application/pdf", None).is_err());
    assert_eq!(std::fs::read_dir(dir.join("a-files").join("up")).unwrap().count(), 0, "nothing was staged");

    // Within the policy: stored the way the field says (direct), uploaded under the field's policy, fetched.
    let png: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
    let photo = a.attach_field(space, "post", "photo", &png, "image/png", Some("p.png".into())).unwrap();
    let Value::Blob(bytes) = &photo else { panic!("not a file") };
    assert_eq!(teisync_blobs::BlobRef::from_bytes(bytes).unwrap().mode(), teisync_blobs::Mode::Direct);
    std::fs::write(&path, vec![2u8; 100_000]).unwrap();
    let doc = a.attach_field_path(space, "post", "doc", &path, "application/pdf", None).unwrap();
    a.write(space, |w| w.create("post", [("photo", photo.clone()), ("doc", doc.clone())])).unwrap();
    until("the uploads", || {
        a.upload_state(&photo).unwrap() == Some(UploadState::Done)
            && a.upload_state(&doc).unwrap() == Some(UploadState::Done)
    })
    .await;
    assert_eq!(b.fetch(&photo).await.unwrap(), png);
    assert_eq!(b.fetch(&doc).await.unwrap(), vec![2u8; 100_000]);

    drop((a, b));
    drop(server);
}

const VARIANTS_SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
[collections.post.fields]
photo = { tag = 1, type = "blob", variants = { thumb = { max = 64, format = "webp" } } }
cover = { tag = 2, type = "blob", upload = "direct", variants = { thumb = { max = 32 } } }
"#;

/// A `width` x `height` PNG.
fn png(width: u32, height: u32) -> Vec<u8> {
    let img = image::RgbaImage::from_fn(width, height, |x, y| image::Rgba([x as u8, y as u8, 200, 255]));
    let mut out = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(img).write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_shows_thumbnails_without_downloading_the_originals() {
    let server = common::start(VARIANTS_SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let user = format!("user-{}", uuid::Uuid::new_v4());
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"posts","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(VARIANTS_SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let open = |name: &str| {
        let files = FilesConfig { url: format!("http://{addr}"), dir: dir.join(name) };
        Client::open(Config::new(schema.clone()).token(token(&user)).files(files), WsTransport::new(&url)).unwrap()
    };
    let (a, b) = (open("a-files"), open("b-files"));
    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // The device makes each variant as its own file, in the original's mode: sealed for the photo, direct for the
    // cover.
    let photo = a.attach_field(space, "post", "photo", &png(300, 200), "image/png", Some("p.png".into())).unwrap();
    let path = dir.join("cover.png");
    std::fs::write(&path, png(100, 400)).unwrap();
    let cover = a.attach_field_path(space, "post", "cover", &path, "image/png", None).unwrap();
    let info = a.file_info(&photo).unwrap();
    assert_eq!(
        (info.dims, info.variants.clone(), info.mode),
        (Some((300, 200)), vec!["thumb".into()], Some(FileMode::Sealed))
    );
    assert_eq!(a.file_info(&cover).unwrap().mode, Some(FileMode::Direct));
    let refs = |v: &Value| {
        let Value::Blob(b) = v else { panic!("not a file") };
        teisync_blobs::BlobRef::from_bytes(b).unwrap()
    };
    let thumb_of = |v: &Value| Value::Blob(refs(v).variants["thumb"].to_bytes().unwrap());
    let (photo_thumb, cover_thumb) = (thumb_of(&photo), thumb_of(&cover));
    assert_eq!(refs(&cover).variants["thumb"].mode(), teisync_blobs::Mode::Direct);
    let (rec, _) = a.write(space, |w| w.create("post", [("photo", photo.clone()), ("cover", cover.clone())])).unwrap();
    until("the uploads", || {
        [&photo, &photo_thumb, &cover, &cover_thumb]
            .iter()
            .all(|v| a.upload_state(v).unwrap() == Some(UploadState::Done))
    })
    .await;

    // Another device lists the post and shows its thumbnails: only the thumbnails come down.
    let mut row = None;
    until("the post on b", || {
        row = b.read(|s| s.get(space, "post", rec)).unwrap();
        row.is_some()
    })
    .await;
    let row = row.unwrap();
    let (listed_photo, listed_cover) = (row.get("photo"), row.get("cover"));
    let thumb = b.fetch_variant(&listed_photo, "thumb").await.unwrap().unwrap();
    let img = image::load_from_memory(&thumb).unwrap();
    assert_eq!((img.width(), img.height()), (64, 43));
    let thumb = b.fetch_variant(&listed_cover, "thumb").await.unwrap().unwrap();
    let img = image::load_from_memory_with_format(&thumb, image::ImageFormat::Jpeg).unwrap();
    assert_eq!((img.width(), img.height()), (8, 32));
    assert_eq!(b.fetch_variant(&listed_photo, "preview").await.unwrap(), None, "no such variant");
    let cache = dir.join("b-files").join("cache");
    let cached = |v: &Value| cache.join(refs(v).blob_id.to_hex()).exists();
    assert!(cached(&photo_thumb) && cached(&cover_thumb), "the thumbnails are cached");
    assert!(!cached(&photo) && !cached(&cover), "the originals never came down");
    let dest = dir.join("thumb.webp");
    assert!(b.fetch_variant_to_path(&listed_photo, "thumb", &dest).await.unwrap());
    assert!(!b.fetch_variant_to_path(&listed_photo, "preview", &dir.join("none")).await.unwrap());
    // Offloading the photo frees its cached thumbnail too (#175), which comes down again when shown.
    let thumb_bytes = std::fs::metadata(cache.join(refs(&photo_thumb).blob_id.to_hex())).unwrap().len();
    assert_eq!(b.offload(&listed_photo).unwrap(), thumb_bytes, "the original was never here; its thumbnail goes");
    assert!(!cached(&photo_thumb) && cached(&cover_thumb));
    assert!(b.fetch_variant(&listed_photo, "thumb").await.unwrap().is_some());
    assert!(cached(&photo_thumb));

    // Releasing the photo releases its thumbnail too: the account keeps only the cover and its thumbnail.
    let held = |v: &Value| refs(v).size;
    let left = held(&cover) + held(&cover_thumb);
    a.write(space, |w| w.set("post", rec, "photo", Value::Null)).unwrap();
    a.release_file(space, &photo).unwrap();
    let mut freed = false;
    for _ in 0..250 {
        if a.file_usage(Some(space)).await.unwrap().account_bytes == left {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(freed, "the photo and its thumbnail were released");

    drop((a, b));
    drop(server);
}

const STORY_SCHEMA: &str = r#"
version = 1
[collections.story]
id = 1
[collections.story.fields]
media = { tag = 1, type = "blob", upload = "direct", retain = "3s" }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_ends_reads_and_devices_drop_their_copies() {
    let server = common::start(STORY_SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let user = format!("user-{}", uuid::Uuid::new_v4());
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"stories","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(STORY_SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let open = |name: &str| {
        let files = FilesConfig { url: format!("http://{addr}"), dir: dir.join(name) };
        Client::open(Config::new(schema.clone()).token(token(&user)).files(files), WsTransport::new(&url)).unwrap()
    };
    let (a, b) = (open("a-files"), open("b-files"));
    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    let story = a.attach_field(space, "story", "media", b"a story", "image/png", None).unwrap();
    let (rec, _) = a.write(space, |w| w.create("story", [("media", story.clone())])).unwrap();
    until("the upload", || a.upload_state(&story).unwrap() == Some(UploadState::Done)).await;
    let mut row = None;
    until("the story on b", || {
        row = b.read(|s| s.get(space, "story", rec)).unwrap();
        row.is_some()
    })
    .await;
    let value = row.unwrap().get("media");
    assert_eq!(b.fetch(&value).await.unwrap(), b"a story");
    let Value::Blob(bytes) = &value else { panic!("not a file") };
    let cached =
        dir.join("b-files").join("cache").join(teisync_blobs::BlobRef::from_bytes(bytes).unwrap().blob_id.to_hex());
    assert!(cached.exists(), "b keeps a copy");

    // Three seconds after the commit the server stops serving it, and b's copy goes without b asking.
    until("b drops its copy", || !cached.exists()).await;
    let e = b.fetch(&value).await.unwrap_err();
    assert_eq!(e.kind(), teisync::ErrorKind::NotFound, "{e}");
    // The record keeps its reference: the app shows the story as expired.
    assert!(b.read(|s| s.get(space, "story", rec)).unwrap().is_some());

    drop((a, b));
    drop(server);
}

/// Runs a background transfer task the way an iOS background session or an Android worker does: the request it
/// names, with the staged file as the body or the body written to its path.
async fn run_task(http: &reqwest::Client, t: &TransferTask) -> Result<(), String> {
    let method = reqwest::Method::from_bytes(t.method.as_bytes()).unwrap();
    let mut req = http.request(method, &t.url);
    for (k, v) in &t.headers {
        req = req.header(k, v);
    }
    if t.upload {
        req = req.body(std::fs::read(&t.path).unwrap());
    }
    let r = req.send().await.map_err(|e| e.to_string())?;
    let status = r.status();
    let body = r.bytes().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("{status}: {}", String::from_utf8_lossy(&body)));
    }
    if !t.upload {
        std::fs::write(&t.path, &body).unwrap();
    }
    Ok(())
}

/// When a presigned URL of the `fs` store stops working (Unix ms).
fn url_expiry(url: &str) -> u64 {
    url.split(['?', '&']).find_map(|p| p.strip_prefix("e=")).unwrap().parse().unwrap()
}

/// Background transfers: the engine plans, a stand-in for the platform moves the bytes, the engine commits. The
/// files are the host's while it has them, a failure goes back to the queue and the next plan sends only what is
/// missing, and downloads land at their path after the engine checked them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story, in the order a phone lives it
async fn background_transfers_are_planned_run_by_the_host_and_committed() {
    let server = common::start(SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let user = format!("user-{}", uuid::Uuid::new_v4());
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"papers","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let files = |name: &str| FilesConfig { url: format!("http://{addr}"), dir: dir.join(name) };
    let open = |name: &str| {
        Client::open(Config::new(schema.clone()).token(token(&user)).files(files(name)), WsTransport::new(&url))
            .unwrap()
    };
    let (a, b) = (open("a-files"), open("b-files"));
    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let http = reqwest::Client::new();

    // On cellular with Data Saver on: this process won't upload; the app hands the files to the OS, which waits for
    // Wi-Fi as the plan's policy says.
    a.set_transfer_policy(TransferPolicy { on_metered: false, on_low_power: false });
    a.set_transfer_conditions(TransferConditions { online: true, metered: true, low_power: false });
    // Three sealed chunks and a manifest, and a direct file.
    let photo: Vec<u8> = (0..9_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 7) as u8).collect();
    let photo_ref = a.attach(space, &photo, FileMode::Sealed, "image/jpeg", Some("ride.jpg".into())).unwrap();
    let clip = b"a short direct clip ".repeat(1000);
    let clip_ref = a.attach(space, &clip, FileMode::Direct, "video/mp4", None).unwrap();
    let (rec, _) = a
        .write(space, |w| {
            w.create("paper", [("title", "ride".into()), ("photo", photo_ref.clone()), ("clip", clip_ref.clone())])
        })
        .unwrap();
    let plan = a.plan_uploads(8).await.unwrap();
    assert_eq!(plan.policy, TransferPolicy { on_metered: false, on_low_power: false });
    assert_eq!(plan.tasks.len(), 5, "{plan:?}");
    assert!(plan.tasks.iter().all(|t| t.upload && t.method == "PUT" && t.path.exists()));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let expiry = url_expiry(&plan.tasks[0].url);
    assert!(expiry > now + 11 * 3_600_000, "URLs that outlive a late start");
    assert!(expiry <= now + 13 * 3_600_000, "half the upload expiry, to leave time to commit");
    let next = plan.next_at_ms.unwrap();
    assert!(next > now + 23 * 3_600_000, "nothing due until the lease ends: {next}");
    // The files are the host's now: Wi-Fi doesn't make this process upload them.
    a.set_transfer_conditions(TransferConditions { online: true, metered: false, low_power: false });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(matches!(a.upload_state(&photo_ref).unwrap(), Some(UploadState::Queued { attempts: 0, .. })));
    assert_eq!(a.plan_uploads(8).await.unwrap().tasks, vec![], "handed out once");
    a.set_transfer_conditions(TransferConditions { online: true, metered: true, low_power: false });

    // The first chunk goes; the second fails (the OS gave up): the photo goes back to the queue with backoff, and
    // the rest of its tasks are void.
    let photo_tasks: Vec<&TransferTask> = plan.tasks.iter().filter(|t| !t.path.ends_with("d")).collect();
    assert_eq!(photo_tasks.len(), 4);
    run_task(&http, photo_tasks[0]).await.unwrap();
    assert_eq!(a.report_transfer(photo_tasks[0].id, None).await.unwrap(), TransferReport::Pending);
    let failed = a.report_transfer(photo_tasks[1].id, Some("NSURLErrorNetworkConnectionLost")).await.unwrap();
    let TransferReport::Retry { at_ms } = failed else { panic!("{failed:?}") };
    assert!(at_ms > now);
    assert_eq!(a.report_transfer(photo_tasks[1].id, None).await.unwrap(), TransferReport::Unknown);
    assert!(matches!(a.upload_state(&photo_ref).unwrap(), Some(UploadState::Queued { attempts: 1, .. })));

    // The direct file: one task, then committed.
    let clip_task = plan.tasks.iter().find(|t| t.path.ends_with("d")).unwrap();
    assert_eq!(clip_task.size, clip.len() as u64);
    run_task(&http, clip_task).await.unwrap();
    assert_eq!(a.report_transfer(clip_task.id, None).await.unwrap(), TransferReport::Done);
    assert_eq!(a.upload_state(&clip_ref).unwrap(), Some(UploadState::Done));

    // When it is due again (the retry, or this process on Wi-Fi), the next plan sends only the chunks the server
    // doesn't have.
    let mut plan = a.plan_uploads(8).await.unwrap();
    for _ in 0..100 {
        if !plan.tasks.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        plan = a.plan_uploads(8).await.unwrap();
    }
    assert_eq!(plan.tasks.len(), 3, "the stored chunk isn't sent again: {plan:?}");
    for (i, t) in plan.tasks.iter().enumerate() {
        run_task(&http, t).await.unwrap();
        let want = if i + 1 == plan.tasks.len() { TransferReport::Done } else { TransferReport::Pending };
        assert_eq!(a.report_transfer(t.id, None).await.unwrap(), want);
    }
    assert_eq!(a.upload_state(&photo_ref).unwrap(), Some(UploadState::Done));
    assert_eq!(std::fs::read_dir(dir.join("a-files").join("up")).unwrap().count(), 0, "staging is empty");
    let usage = a.file_usage(Some(space)).await.unwrap();
    assert_eq!(usage.account_bytes, (photo.len() + clip.len()) as u64);

    // b downloads both in the background: the photo chunk by chunk, the clip whole; each lands at its path only
    // after the engine checked it.
    let mut row = None;
    until("the record on b", || {
        row = b.read(|s| s.get(space, "paper", rec)).unwrap();
        row.is_some()
    })
    .await;
    let row = row.unwrap();
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let dest = out.join("ride.jpg");
    let plan = b.plan_download(&row.get("photo"), &dest).await.unwrap();
    assert_eq!(plan.tasks.len(), 3, "the manifest came with the plan: {plan:?}");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    assert!(url_expiry(&plan.tasks[0].url) < now + 3_600_000, "downloads keep short-lived URLs");
    // A second download of the same file elsewhere doesn't cancel the first.
    let copy = out.join("copy.jpg");
    let second = b.plan_download(&row.get("photo"), &copy).await.unwrap();
    assert_eq!(second.tasks.len(), 3);
    for (i, t) in plan.tasks.iter().enumerate() {
        assert!(!t.upload && t.method == "GET");
        run_task(&http, t).await.unwrap();
        assert!(!dest.exists());
        let want = if i + 1 == plan.tasks.len() { TransferReport::Done } else { TransferReport::Pending };
        assert_eq!(b.report_transfer(t.id, None).await.unwrap(), want);
    }
    assert_eq!(std::fs::read(&dest).unwrap(), photo);
    for t in &second.tasks {
        assert!(t.path.exists(), "the chunks stay for the other download");
        b.report_transfer(t.id, None).await.unwrap();
    }
    assert_eq!(std::fs::read(&copy).unwrap(), photo);
    assert_eq!(std::fs::read_dir(dir.join("b-files").join("down")).unwrap().count(), 0, "nothing left behind");
    let clip_dest = out.join("clip.mp4");
    let plan = b.plan_download(&row.get("clip"), &clip_dest).await.unwrap();
    assert_eq!(plan.tasks.len(), 1);
    // A body that isn't the file is caught by its hash, and nothing is kept.
    std::fs::write(&plan.tasks[0].path, vec![0u8; clip.len()]).unwrap();
    let bad = b.report_transfer(plan.tasks[0].id, None).await.unwrap();
    assert!(matches!(bad, TransferReport::Failed(_)), "{bad:?}");
    assert!(!clip_dest.exists() && !plan.tasks[0].path.exists());
    let plan = b.plan_download(&row.get("clip"), &clip_dest).await.unwrap();
    run_task(&http, &plan.tasks[0]).await.unwrap();
    assert_eq!(b.report_transfer(plan.tasks[0].id, None).await.unwrap(), TransferReport::Done);
    assert_eq!(std::fs::read(&clip_dest).unwrap(), clip);

    drop((a, b));
    drop(server);
}

/// A file's id alone gives nothing (#188): someone outside the space that holds it can't add it to a space of their
/// own (which would keep it from deletion) nor upload into it, and so can't download it. A member of that space
/// adds it to another space as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blob_id_alone_neither_attaches_nor_downloads_a_file() {
    let server = common::start(SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let (owner, eve) = (format!("owner-{}", uuid::Uuid::new_v4()), format!("eve-{}", uuid::Uuid::new_v4()));
    let space_of = |who: &str| {
        let (addr, who) = (addr.clone(), who.to_owned());
        async move {
            let body = format!(
                r#"{{"tenant":"{TENANT}","kind":"papers","mode":"readable","members":[{{"subject":"{who}","role":1}}]}}"#
            );
            let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
            assert_eq!(status, 201, "{out}");
            serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse::<SpaceId>().unwrap()
        }
    };
    let (space, second, evil) = (space_of(&owner).await, space_of(&owner).await, space_of(&eve).await);

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let files = FilesConfig { url: format!("http://{addr}"), dir: dir.join("owner-files") };
    let c = Client::open(
        Config::new(schema).token(token(&owner)).files(files),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    let p = c.attach(space, b"a private scan", FileMode::Direct, "image/png", None).unwrap();
    c.write(space, |w| w.create("paper", [("photo", p.clone())])).unwrap();
    until("the upload", || c.upload_state(&p).unwrap() == Some(UploadState::Done)).await;
    let Value::Blob(bytes) = &p else { panic!("not a file") };
    let blob = teisync_blobs::BlobRef::from_bytes(bytes).unwrap().blob_id.to_hex();

    let commit = |s: SpaceId| {
        serde_json::json!({ "space": s.to_string(), "blob": blob, "size": 14, "objects": [{ "kind": "d" }] })
            .to_string()
    };
    let upload = serde_json::json!({ "operation": "upload", "space": evil.to_string(), "blob": blob,
        "objects": [{ "kind": "v", "name": "thumb", "size": 4 }] })
    .to_string();
    let download =
        serde_json::json!({ "operation": "download", "blob": blob, "objects": [{ "kind": "d" }] }).to_string();
    let eve_token = token(&eve);
    let (status, out) = http(&addr, "POST", "/v1/files/commit", &eve_token, &commit(evil)).await;
    assert_eq!(status, 403, "eve adds the owner's file to her space: {out}");
    let (status, out) = http(&addr, "POST", "/v1/files/batch", &eve_token, &upload).await;
    assert_eq!(status, 403, "eve uploads into the owner's file: {out}");
    let (status, out) = http(&addr, "POST", "/v1/files/batch", &eve_token, &download).await;
    assert_eq!(status, 404, "eve downloads the owner's file: {out}");

    // The owner reads it in the first space, so may add it to the second.
    let owner_token = token(&owner);
    let (status, out) = http(&addr, "POST", "/v1/files/commit", &owner_token, &commit(second)).await;
    assert_eq!(status, 204, "{out}");
    drop(c);
    drop(server);
}

/// A file no space holds yet is its first uploader's (#188). Records sync before their files finish uploading, so a
/// member who sees a record's blob id may neither get upload URLs for it nor commit it into a space of their own
/// before the owner commits it; the owner then uploads and commits as usual, and the member reads it from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_still_uploading_is_its_uploaders_alone() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (owner, eve) = (format!("owner-{}", uuid::Uuid::new_v4()), format!("eve-{}", uuid::Uuid::new_v4()));
    let space_of = |who: &[&str]| {
        let members: Vec<_> = who.iter().map(|w| serde_json::json!({ "subject": w, "role": 1 })).collect();
        let body = serde_json::json!({ "tenant": TENANT, "kind": "papers", "mode": "readable", "members": members });
        let addr = addr.clone();
        async move {
            let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
            assert_eq!(status, 201, "{out}");
            serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse::<SpaceId>().unwrap()
        }
    };
    // Eve is a member of the shared space, so she sees the record that names the file, and has a space of her own.
    let (shared, evil) = (space_of(&[&owner, &eve]).await, space_of(&[&eve]).await);
    let blob = uuid::Uuid::new_v4().simple().to_string();
    let bytes = b"a private scan";
    let upload = |s: SpaceId| {
        serde_json::json!({ "operation": "upload", "space": s.to_string(), "blob": blob,
            "objects": [{ "kind": "d", "size": bytes.len() }] })
        .to_string()
    };
    let commit = |s: SpaceId| {
        serde_json::json!({ "space": s.to_string(), "blob": blob, "size": bytes.len(), "objects": [{ "kind": "d" }] })
            .to_string()
    };
    let (owner_token, eve_token) = (token(&owner), token(&eve));

    // A refused request binds nothing: eve's commit of objects nobody uploaded yet doesn't take the file.
    let (status, out) = http(&addr, "POST", "/v1/files/commit", &eve_token, &commit(evil)).await;
    assert_eq!(status, 409, "{out}");
    // The owner asks to upload first: the file is bound to the owner's account.
    let (status, urls) = http(&addr, "POST", "/v1/files/batch", &owner_token, &upload(shared)).await;
    assert_eq!(status, 200, "{urls}");
    // Eve gets no upload URLs for it, in her space or the shared one.
    for s in [evil, shared] {
        let (status, out) = http(&addr, "POST", "/v1/files/batch", &eve_token, &upload(s)).await;
        assert_eq!(status, 403, "eve uploads into the owner's file: {out}");
    }

    // The owner uploads the bytes.
    let urls: serde_json::Value = serde_json::from_str(&urls).unwrap();
    let action = &urls["objects"][0]["action"];
    let method = reqwest::Method::from_bytes(action["method"].as_str().unwrap().as_bytes()).unwrap();
    let mut put = reqwest::Client::new().request(method, action["url"].as_str().unwrap()).body(bytes.to_vec());
    for h in action["headers"].as_array().into_iter().flatten() {
        put = put.header(h[0].as_str().unwrap(), h[1].as_str().unwrap());
    }
    let sent = put.send().await.unwrap();
    assert!(sent.status().is_success(), "{:?}", sent.text().await);
    // Every object is stored, and still eve commits it nowhere before the owner does.
    for s in [evil, shared] {
        let (status, out) = http(&addr, "POST", "/v1/files/commit", &eve_token, &commit(s)).await;
        assert_eq!(status, 403, "eve commits the owner's file: {out}");
    }
    let (status, out) = http(&addr, "POST", "/v1/files/commit", &owner_token, &commit(shared)).await;
    assert_eq!(status, 204, "{out}");

    // Held by the shared space now: eve reads it there, so she may add it to her own.
    let (status, out) = http(&addr, "POST", "/v1/files/commit", &eve_token, &commit(evil)).await;
    assert_eq!(status, 204, "{out}");
    drop(server);
}
