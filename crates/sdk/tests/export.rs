//! Export a space as a zip and import it into a local space (#174), offline: the archive is readable JSON plus the
//! files, and what comes back reads the same.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use teisync::{
    BoxFuture, Client, Config, EXPORT_FORMAT, FileMode, FilesConfig, Link, Points, Schema, SeriesRange, SpaceId,
    Transport, Value,
};

const SCHEMA: &str = r#"
version = 3
[collections.note]
id = 1
fields = { title = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" }, stars = { tag = 3, type = "i64" } }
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

struct Offline;

impl Transport for Offline {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "offline")) })
    }
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("teisync-export-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open(dir: &std::path::Path) -> Client {
    // Nothing listens there: every file must come from this device.
    let files = FilesConfig { url: "http://127.0.0.1:9".into(), dir: dir.join("files") };
    let config = Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap())).path(dir.join("db")).files(files);
    Client::open(config, Offline).unwrap()
}

fn entry(zip: &mut zip::ZipArchive<std::fs::File>, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    zip.by_name(name).unwrap().read_to_end(&mut out).unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one story: write, export, read the archive, import, compare
async fn a_space_exports_to_a_zip_and_imports_into_a_local_space() {
    let dir = scratch();
    let c = open(&dir);
    let space = c.create_local_space("journal").unwrap();
    let photo: Vec<u8> = (0..300_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    let p = c.attach(space, &photo, FileMode::Sealed, "image/jpeg", Some("view.jpg".into())).unwrap();
    assert_eq!(c.upload_state(&p).unwrap(), None, "a local space's file is never queued for upload");
    let icon = c.attach(space, b"tiny", FileMode::Inline, "image/png", None).unwrap();
    let lost =
        c.attach(space, &vec![7u8; 50_000], FileMode::Sealed, "application/pdf", Some("gone.pdf".into())).unwrap();
    let ((a, b, gone, ride), _) = c
        .write(space, |w| {
            let a =
                w.create("note", [("title", "Phewa at dawn".into()), ("photo", p.clone()), ("stars", 5i64.into())])?;
            let b = w.create("note", [("title", "icon".into()), ("photo", icon.clone())])?;
            let gone = w.create("note", [("title", "receipt".into()), ("photo", lost.clone())])?;
            w.kv_put("prefs", b"units", "km", None)?;
            let ride = w.create("ride", [("name", "Sarangkot".into())])?;
            Ok((a, b, gone, ride))
        })
        .unwrap();
    c.append_series(space, "track", ride, &Points::new(2, vec![0, 1, 1_000, 2]).unwrap()).unwrap();
    // One file's bytes are gone from this device, and no server answers: the export lists it and goes on.
    let Value::Blob(lost_ref) = &lost else { panic!("not a file") };
    let lost_id = teisync_blobs::BlobRef::from_bytes(lost_ref).unwrap().blob_id.to_hex();
    std::fs::remove_dir_all(dir.join("files").join("up").join(&lost_id)).unwrap();

    let dest = dir.join("journal.zip");
    let sum = c.export_space(space, &dest).await.unwrap();
    assert_eq!((sum.counts.records, sum.counts.kv, sum.counts.series), (4, 1, 1));
    assert_eq!((sum.files, sum.missing_files.clone()), (2, vec![lost_id.clone()]));
    assert!(
        std::fs::read_dir(&dir).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with('.')),
        "no work files left"
    );

    // The archive: a manifest, the data as JSON lines a person can read, and each file's plain bytes.
    let mut zip = zip::ZipArchive::new(std::fs::File::open(&dest).unwrap()).unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(&entry(&mut zip, "export.json")).unwrap();
    assert_eq!(manifest["format"], EXPORT_FORMAT);
    assert_eq!(manifest["version"], 1);
    assert_eq!(manifest["space"], space.to_string());
    assert_eq!(
        (&manifest["kind"], &manifest["mode"], &manifest["schema_version"]),
        (&"journal".into(), &"local".into(), &3.into())
    );
    assert_eq!(manifest["missing_files"], serde_json::json!([lost_id]));
    let data = String::from_utf8(entry(&mut zip, "data.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = data.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let first = lines.iter().find(|l| l["id"] == a.to_string().as_str()).unwrap();
    assert_eq!((&first["type"], &first["collection"]), (&"record".into(), &"note".into()));
    assert_eq!(first["fields"]["title"], "Phewa at dawn");
    let Value::Blob(p_ref) = &p else { panic!("not a file") };
    let p_blob = teisync_blobs::BlobRef::from_bytes(p_ref).unwrap();
    let path = format!("files/{}", p_blob.blob_id.to_hex());
    assert_eq!(first["fields"]["photo"]["file"], path.as_str());
    assert_eq!(first["fields"]["photo"]["name"], "view.jpg");
    assert_eq!(first["fields"]["photo"]["size"], photo.len());
    assert_eq!(entry(&mut zip, &path), photo);
    assert!(data.contains(r#""key":"units""#) && data.contains(r#""points":[[0,1],[1000,2]]"#), "{data}");

    // Imported into a new local space: the same records, entries, series and file bytes.
    let back = c.import_space(&dest).unwrap();
    assert_ne!(back.space, space);
    assert_eq!((back.counts.records, back.counts.kv, back.counts.series, back.counts.skipped), (4, 1, 1, 0));
    assert_eq!((back.files, back.missing_files), (2, 1));
    let locals = c.local_spaces().unwrap();
    assert!(locals.iter().any(|l| l.space == back.space && l.kind == "journal"), "{locals:?}");
    let row = |s: SpaceId, id| c.read(|st| st.get(s, "note", id)).unwrap().unwrap();
    assert_eq!(row(back.space, a).get("title"), Value::from("Phewa at dawn"));
    assert_eq!(row(back.space, a).get("stars"), Value::I64(5));
    let photo_back = row(back.space, a).get("photo");
    assert_eq!(c.fetch(&photo_back).await.unwrap(), photo);
    assert_eq!(c.upload_state(&photo_back).unwrap(), None, "imported files stay on this device");
    assert_eq!(c.fetch(&row(back.space, b).get("photo")).await.unwrap(), b"tiny");
    assert_eq!(row(back.space, gone).get("photo"), Value::Null, "a file the export couldn't get is left empty");
    assert_eq!(c.read(|s| s.kv_get(back.space, "prefs", b"units")).unwrap(), Some(Value::from("km")));
    let track = c.read_series(back.space, "track", ride, SeriesRange::default()).unwrap();
    assert_eq!(track.parts[0].points, Points::new(2, vec![0, 1, 1_000, 2]).unwrap());
    // Deleting the imported space deletes its files' bytes; the original keeps its own.
    let staged = |v: &Value| {
        let Value::Blob(b) = v else { panic!("not a file") };
        dir.join("files").join("up").join(teisync_blobs::BlobRef::from_bytes(b).unwrap().blob_id.to_hex())
    };
    assert!(staged(&photo_back).exists());
    c.delete_local_space(back.space).unwrap();
    assert!(!staged(&photo_back).exists(), "the imported photo went with its space");
    assert!(staged(&p).exists(), "the original's photo stays");

    // Not an export, and an export of a newer major version, are refused; nothing is left behind.
    let before = c.local_spaces().unwrap().len();
    std::fs::write(dir.join("junk.zip"), b"not a zip").unwrap();
    assert!(c.import_space(&dir.join("junk.zip")).is_err());
    let newer = dir.join("newer.zip");
    {
        let mut w = zip::ZipWriter::new(std::fs::File::create(&newer).unwrap());
        w.start_file("export.json", zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, br#"{"format":"teisync-export","version":2}"#).unwrap();
        w.start_file("data.jsonl", zip::write::SimpleFileOptions::default()).unwrap();
        w.finish().unwrap();
    }
    let e = c.import_space(&newer).unwrap_err();
    assert!(e.to_string().contains("version"), "{e}");
    // A bad line removes the space the import made.
    let broken = dir.join("broken.zip");
    {
        let mut w = zip::ZipWriter::new(std::fs::File::create(&broken).unwrap());
        w.start_file("export.json", zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, br#"{"format":"teisync-export","version":1,"kind":"x"}"#).unwrap();
        w.start_file("data.jsonl", zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, b"{\"type\":\"record\",\"collection\":\"note\",\"id\":\"no\"}\n").unwrap();
        w.finish().unwrap();
    }
    assert!(c.import_space(&broken).is_err());
    assert_eq!(c.local_spaces().unwrap().len(), before);

    drop(c);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file a synced space still has to upload survives its local copy's release and its local space's deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_copy_never_takes_a_synced_files_bytes() {
    let dir = scratch();
    let client = open(&dir);
    let synced = SpaceId::new_v7(1);
    let file = client.attach(synced, &vec![3u8; 40_000], FileMode::Sealed, "image/png", None).unwrap();
    let (note, _) = client.write(synced, |w| w.create("note", [("photo", file.clone())])).unwrap();
    let local = client.create_local_space("keep").unwrap();
    client.copy_to_local(local, &teisync::CopyFilter::Space(synced)).unwrap();
    assert!(client.read(|s| s.get(local, "note", note)).unwrap().is_some());

    client.release_file(local, &file).unwrap();
    client.delete_local_space(local).unwrap();
    assert!(client.upload_state(&file).unwrap().is_some(), "still queued");
    assert_eq!(client.fetch(&file).await.unwrap(), vec![3u8; 40_000], "still staged for its upload");
    drop(client);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A wipe that keeps the local spaces (#169, sign-out keeping guest data): the account's records, keys and files go,
/// the local spaces and their files stay for the next client opened on the same path, under a new device id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wipe_keeping_local_spaces_keeps_them_and_their_files() {
    let dir = scratch();
    let c = open(&dir);
    let device = c.read(|s| Ok(s.device_id())).unwrap();
    let account = SpaceId::new_v7(1);
    let theirs = c.attach(account, b"account photo", FileMode::Sealed, "image/jpeg", None).unwrap();
    let (synced, _) =
        c.write(account, |w| w.create("note", [("title", "synced".into()), ("photo", theirs.clone())])).unwrap();
    let guest = c.create_local_space("guest").unwrap();
    let mine = c.attach(guest, b"guest photo", FileMode::Sealed, "image/jpeg", None).unwrap();
    let (note, _) = c.write(guest, |w| w.create("note", [("title", "kept".into()), ("photo", mine.clone())])).unwrap();
    let staged = |v: &Value| {
        let Value::Blob(b) = v else { panic!("not a file") };
        dir.join("files").join("up").join(teisync_blobs::BlobRef::from_bytes(b).unwrap().blob_id.to_hex())
    };
    assert!(staged(&theirs).exists() && staged(&mine).exists());

    c.wipe_keeping_local().unwrap();
    assert!(!staged(&theirs).exists(), "the account's staged upload is gone");
    assert!(staged(&mine).exists(), "the local space's file stays");
    // The client is spent: it reads an empty in-memory database.
    assert!(c.read(|s| s.get(guest, "note", note)).unwrap().is_none());
    drop(c);

    let c = open(&dir);
    assert_ne!(c.read(|s| Ok(s.device_id())).unwrap(), device, "a new device id");
    assert_eq!(c.local_spaces().unwrap().iter().map(|l| l.space).collect::<Vec<_>>(), vec![guest]);
    assert_eq!(c.read(|s| s.get(guest, "note", note)).unwrap().unwrap().get("title"), Value::from("kept"));
    assert_eq!(c.fetch(&mine).await.unwrap(), b"guest photo");
    assert!(c.read(|s| s.get(account, "note", synced)).unwrap().is_none());
    assert!(c.unsynced().unwrap().is_empty(), "nothing of the account is left to upload");
    assert_eq!(c.upload_state(&theirs).unwrap(), None);
    drop(c);
    std::fs::remove_dir_all(&dir).unwrap();
}
