//! Export through the real binary (#174). A device exports a private space: it decrypts what it holds, downloads
//! and opens the files it no longer has, and the zip imports into a local space that reads the same. The server
//! exports a readable space in the same format (`?format=zip`), and a device imports that too.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::AccountKeys;
use teisync::{
    Client, Config, FileMode, FilesConfig, Points, Schema, SeriesRange, SyncStatus, UploadState, Value, WsTransport,
};

const SCHEMA: &str = r#"
version = 1
[collections.entry]
id = 1
fields = { text = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" }, tags = { tag = 3, type = "set<text>", merge = "set" } }
[collections.prefs]
id = 2
kind = "kv"
[collections.ride]
id = 3
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 4
kind = "append"
parent = "ride"
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_space_exports_decrypted_and_imports_into_a_local_space() {
    let server = common::start(SCHEMA).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
            .path(dir.join("owner.db"))
            .token(common::token(&common::subject("export")))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}"))
            .files(FilesConfig { url: format!("http://{addr}"), dir: dir.join("owner-files") }),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    let space = c.create_private_space("journal").await.unwrap();
    assert!(common::eventually(|| c.has_key(space).unwrap()).await, "the space's key");

    // Two sealed chunks of photo, an entry, a preference and a ride's track.
    let photo: Vec<u8> = (0..5_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let p = c.attach(space, &photo, FileMode::Sealed, "image/jpeg", Some("dawn.jpg".into())).unwrap();
    let ((entry, ride), _) = c
        .write(space, |w| {
            let e = w.create("entry", [("text", "Dear diary".into()), ("photo", p.clone())])?;
            w.set_add("entry", e, "tags", "private")?;
            w.kv_put("prefs", b"lang", "ne", None)?;
            let r = w.create("ride", [("name", "Nagarkot loop".into())])?;
            Ok((e, r))
        })
        .unwrap();
    c.append_series(space, "track", ride, &Points::new(2, vec![0, 10, 1_000, 11, 2_000, 12]).unwrap()).unwrap();
    assert!(common::eventually(|| c.upload_state(&p).unwrap() == Some(UploadState::Done)).await, "the upload");
    assert!(common::eventually(|| c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await, "everything synced");
    // Uploaded files leave staging: the export has to download and open this one.
    let Value::Blob(p_ref) = &p else { panic!("not a file") };
    let id = teisync_blobs::BlobRef::from_bytes(p_ref).unwrap().blob_id.to_hex();
    assert!(!dir.join("owner-files").join("up").join(&id).exists());

    // The next handshake lists the new space with its kind, which the export's manifest carries.
    c.stop();
    c.start();
    assert!(common::eventually(|| c.spaces().unwrap().iter().any(|g| g.space == space)).await, "the grant");

    let dest = dir.join("journal-export.zip");
    let sum = c.export_space(space, &dest).await.unwrap();
    assert_eq!((sum.counts.records, sum.counts.kv, sum.counts.series), (2, 1, 1));
    assert_eq!((sum.files, sum.missing_files.len()), (1, 0));

    let back = c.import_space(&dest).unwrap();
    assert_eq!((back.counts.records, back.counts.skipped, back.files, back.missing_files), (2, 0, 1, 0));
    assert!(c.local_spaces().unwrap().iter().any(|l| l.space == back.space && l.kind == "journal"));
    let was = c.read(|s| s.get(space, "entry", entry)).unwrap().unwrap();
    let now = c.read(|s| s.get(back.space, "entry", entry)).unwrap().unwrap();
    assert_eq!((now.get("text"), now.get("tags")), (was.get("text"), was.get("tags")));
    assert_eq!(c.fetch(&now.get("photo")).await.unwrap(), photo);
    assert_eq!(c.upload_state(&now.get("photo")).unwrap(), None, "the imported file stays on this device");
    assert_eq!(c.read(|s| s.kv_get(back.space, "prefs", b"lang")).unwrap(), Some(Value::from("ne")));
    let track = |s| c.read_series(s, "track", ride, SeriesRange::default()).unwrap();
    assert_eq!(track(back.space).parts[0].points, track(space).parts[0].points);
    // Nothing of the local space reaches the server.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.read(|s| s.pending(back.space, 10)).unwrap().len(), 0, "nothing to upload");
    drop(c);
    drop(server);
}

const READABLE: &str = r#"
version = 1
[collections.entry]
id = 1
fields = { text = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" }, doc = { tag = 3, type = "blob" }, tags = { tag = 4, type = "set<text>", merge = "set" } }
[collections.prefs]
id = 2
kind = "kv"
[collections.ride]
id = 3
fields = { name = { tag = 1, type = "text" }, gate = { tag = 2, type = "text", class = "c4" } }
[collections.track]
id = 4
kind = "append"
parent = "ride"
[collections.log]
id = 5
kind = "append"
[collections.secret]
id = 6
privacy = "private"
fields = { pin = { tag = 1, type = "text" } }
"#;

/// Every audit entry of the test tenant.
async fn audit(addr: &str) -> Vec<serde_json::Value> {
    let (mut out, mut after) = (Vec::new(), String::new());
    loop {
        let path = format!("/v1/admin/audit?tenant={}{after}", common::TENANT);
        let (status, body) = common::http(addr, "GET", &path, common::ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        out.extend(page["entries"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => return out,
        }
    }
}

/// A private space (sealed), an unknown format and a wrong token are refused; the export is audited without values.
async fn refusals_and_audit(addr: &str, space: teisync::SpaceId, sealed_space: teisync::SpaceId) {
    let url = |space: teisync::SpaceId, format: &str| {
        format!("http://{addr}/v1/admin/spaces/{space}/export?tenant={}&format={format}", common::TENANT)
    };
    let http = reqwest::Client::new();
    let get = |u: String| http.get(u).bearer_auth(common::ADMIN).send();
    // Refusals: a private space (sealed), an unknown format, no admin token.
    let res = get(url(sealed_space, "zip")).await.unwrap();
    assert_eq!(res.status(), 409);
    assert_eq!(get(url(space, "csv")).await.unwrap().status(), 400);
    assert_eq!(http.get(url(space, "zip")).bearer_auth("nope").send().await.unwrap().status(), 401);

    // Audited as an export in the zip format, without values.
    let exports: Vec<serde_json::Value> = audit(addr)
        .await
        .into_iter()
        .filter(|e| e["action"] == "space.export" && e["target"] == space.to_string())
        .collect();
    assert_eq!(exports.len(), 1, "{exports:?}");
    assert_eq!((&exports[0]["detail"]["format"], &exports[0]["detail"]["mode"]), (&"zip".into(), &"readable".into()));
    assert!(!exports[0].to_string().contains("diary"));
}

async fn create_space(addr: &str, mode: &str, subject: &str) -> teisync::SpaceId {
    let body = format!(
        r#"{{"tenant":"{}","kind":"journal","mode":"{mode}","members":[{{"subject":"{subject}","role":1}}]}}"#,
        common::TENANT
    );
    let (status, body) = common::http(addr, "POST", "/v1/admin/spaces", common::ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_exports_a_readable_space_that_a_device_imports() {
    let server = common::start(READABLE).await;
    let (addr, dir) = (server.addr.clone(), server.dir.clone());
    let subject = common::subject("server-export");
    let space = create_space(&addr, "readable", &subject).await;
    let sealed_space = create_space(&addr, "private", &subject).await;
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(READABLE).unwrap()))
            .path(dir.join("member.db"))
            .token(common::token(&subject))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}"))
            .files(FilesConfig { url: format!("http://{addr}"), dir: dir.join("member-files") }),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    // A sealed photo of two chunks and two direct files, two entries (one in Trash), preferences (one deleted), a
    // log item, a ride's track in two chunks, and a record of a private collection.
    let photo: Vec<u8> = (0..5_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let doc: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let pic = c.attach(space, &photo, FileMode::Sealed, "image/jpeg", Some("dawn.jpg".into())).unwrap();
    let pdf = c.attach(space, &doc, FileMode::Direct, "application/pdf", Some("plan.pdf".into())).unwrap();
    let scan = c.attach(space, &doc[..30_000], FileMode::Direct, "image/png", None).unwrap();
    let ((entry, gone, ride), _) = c
        .write(space, |w| {
            let e = w.create("entry", [("text", "Dear diary".into()), ("photo", pic.clone()), ("doc", pdf.clone())])?;
            w.set_add("entry", e, "tags", "hills")?;
            let torn = w.create("entry", [("text", "Torn out".into()), ("doc", scan.clone())])?;
            w.delete("entry", torn)?;
            w.kv_put("prefs", b"lang", "ne", None)?;
            w.kv_put("prefs", b"old", "x", None)?;
            w.append("log", vec![Value::from("opened"), Value::I64(7)])?;
            w.create("secret", [("pin", "pin-4321-withheld".into())])?;
            let r = w.create("ride", [("name", "Nagarkot loop".into()), ("gate", "9182-code".into())])?;
            Ok((e, torn, r))
        })
        .unwrap();
    c.write(space, |w| w.kv_del("prefs", b"old")).unwrap();
    c.append_series(space, "track", ride, &Points::new(2, vec![0, 10, 1_000, 11]).unwrap()).unwrap();
    c.append_series(space, "track", ride, &Points::new(2, vec![2_000, 12]).unwrap()).unwrap();
    for f in [&pic, &pdf, &scan] {
        assert!(common::eventually(|| c.upload_state(f).unwrap() == Some(UploadState::Done)).await, "the upload");
    }
    assert!(common::eventually(|| c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await, "everything synced");

    // One file's object is overwritten on the store: its bytes no longer match its reference.
    let Value::Blob(scan_ref) = &scan else { panic!("not a file") };
    let scan_id = teisync_blobs::BlobRef::from_bytes(scan_ref).unwrap().blob_id.to_hex();
    let tenant_hex = common::TENANT.replace('-', "");
    std::fs::write(dir.join("objects").join(&tenant_hex).join("b").join(&scan_id).join("d"), vec![0u8; 30_000])
        .unwrap();

    let url = |space: teisync::SpaceId, format: &str| {
        format!("http://{addr}/v1/admin/spaces/{space}/export?tenant={}&format={format}", common::TENANT)
    };
    let http = reqwest::Client::new();
    let get = |u: String| http.get(u).bearer_auth(common::ADMIN).send();
    let res = get(url(space, "zip")).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "application/zip");
    let bytes = res.bytes().await.unwrap();
    let dest = dir.join("server-export.zip");
    std::fs::write(&dest, &bytes).unwrap();

    // The manifest, as a device writes it, with the private collection withheld.
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes.to_vec())).unwrap();
    let manifest: serde_json::Value = serde_json::from_reader(zip.by_name("export.json").unwrap()).unwrap();
    assert_eq!((&manifest["format"], &manifest["version"]), (&"teisync-export".into(), &1.into()));
    assert_eq!((&manifest["space"], &manifest["kind"]), (&space.to_string().into(), &"journal".into()));
    assert_eq!((&manifest["mode"], &manifest["schema_version"]), (&"readable".into(), &1.into()));
    assert_eq!(manifest["counts"], serde_json::json!({ "records": 3, "items": 1, "kv": 1, "series": 2 }));
    assert_eq!((&manifest["files"], &manifest["missing_files"]), (&2.into(), &serde_json::json!([scan_id])));
    assert_eq!(manifest["withheld"], serde_json::json!(["secret"]));
    let mut data = String::new();
    std::io::Read::read_to_string(&mut zip.by_name("data.jsonl").unwrap(), &mut data).unwrap();
    assert!(!data.contains("pin-4321-withheld"), "a private collection's values stay on the server");
    assert!(!data.contains("9182-code") && !data.contains("gate"), "a secret field isn't exported");

    // A device imports it into a local space that reads the same.
    let back = c.import_space(&dest).unwrap();
    assert_eq!((back.counts.records, back.counts.items, back.counts.kv, back.counts.series), (3, 1, 1, 2));
    assert_eq!((back.counts.skipped, back.files, back.missing_files), (0, 2, 1));
    let was = c.read(|s| s.get(space, "entry", entry)).unwrap().unwrap();
    let now = c.read(|s| s.get(back.space, "entry", entry)).unwrap().unwrap();
    assert_eq!((now.get("text"), now.get("tags")), (was.get("text"), was.get("tags")));
    assert_eq!(c.fetch(&now.get("photo")).await.unwrap(), photo);
    assert_eq!(c.fetch(&now.get("doc")).await.unwrap(), doc);
    let torn = c.read(|s| s.get(back.space, "entry", gone)).unwrap().unwrap();
    assert!(torn.deleted && torn.get("text") == Value::from("Torn out"), "Trash comes along");
    assert_eq!(torn.get("doc"), Value::Null, "a damaged file is listed, not exported");
    assert_eq!(c.read(|s| s.kv_get(back.space, "prefs", b"lang")).unwrap(), Some(Value::from("ne")));
    assert_eq!(c.read(|s| s.kv_get(back.space, "prefs", b"old")).unwrap(), None);
    let track = |s| c.read_series(s, "track", ride, SeriesRange::default()).unwrap();
    let points = |s| track(s).parts.into_iter().map(|p| p.points).collect::<Vec<_>>();
    assert_eq!(points(back.space), points(space));

    refusals_and_audit(&addr, space, sealed_space).await;
    drop(c);
    drop(server);
}
