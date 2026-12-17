//! Device export of a private space through the real binary (#174): the device decrypts what it holds, downloads
//! and opens the files it no longer has, and the zip imports into a local space that reads the same.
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
