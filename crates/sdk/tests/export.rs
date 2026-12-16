//! Export (#174) through the SDK: a zip with the data and its files, read back into a local space.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use teisync::{BoxFuture, Client, Config, Export, FileMode, FilesConfig, Link, Schema, SpaceId, Transport, Value};
use teisync::{EXPORT_JSON, read_zip};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" } }
"#;

/// Never connects: the test runs offline.
struct Offline;
impl Transport for Offline {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async { Err(std::io::Error::other("offline")) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_holds_the_data_and_its_files_and_reads_back() {
    let dir = std::env::temp_dir().join(format!("teisync-export-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let files = FilesConfig { url: "http://127.0.0.1:9".into(), dir: dir.join("files") };
    let c = Client::open(Config::new(schema).token("t").files(files), Offline).unwrap();
    let space = SpaceId::new_v7(1);
    let photo = c.attach(space, b"tiny jpeg", FileMode::Inline, "image/jpeg", Some("a.jpg".into())).unwrap();
    let (note, _) = c.write(space, |w| w.create("note", [("body", "Trip".into()), ("photo", photo.clone())])).unwrap();

    let zip = dir.join("export.zip");
    let report = c.export_to(space, &zip).await.unwrap();
    assert_eq!((report.items, report.files, report.missing_files), (1, 1, 0));
    let entries = read_zip(&std::fs::read(&zip).unwrap()).unwrap();
    let export = Export::from_json(&entries[EXPORT_JSON]).unwrap();
    assert_eq!(export.files.len(), 1);
    let f = &export.files[0];
    assert_eq!((f.name.as_deref(), f.media_type.as_str(), f.size, &f.value), (Some("a.jpg"), "image/jpeg", 9, &photo));
    assert_eq!(entries[&f.path], b"tiny jpeg");

    let local = c.import_from(&zip).unwrap();
    let row = c.read(|s| s.get(local, "note", note)).unwrap().unwrap();
    assert_eq!((row.get("body"), row.get("photo")), (Value::from("Trip"), photo));
    drop(c);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_out_keeps_the_local_spaces_and_their_files() {
    let dir = std::env::temp_dir().join(format!("teisync-keep-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let files = FilesConfig { url: "http://127.0.0.1:9".into(), dir: dir.join("files") };
    let db = dir.join("device.db");
    let c = Client::open(Config::new(schema.clone()).token("t").path(&db).files(files.clone()), Offline).unwrap();
    let account = SpaceId::new_v7(1);
    let theirs = c.attach(account, b"account photo", FileMode::Sealed, "image/jpeg", None).unwrap();
    c.write(account, |w| w.create("note", [("photo", theirs.clone())])).unwrap();
    let guest = c.create_local_space("guest").unwrap();
    let mine = c.attach(guest, b"guest photo", FileMode::Sealed, "image/jpeg", None).unwrap();
    let (note, _) = c.write(guest, |w| w.create("note", [("body", "kept".into()), ("photo", mine.clone())])).unwrap();

    c.wipe_keeping_local().unwrap();
    assert!(c.fetch(&theirs).await.is_err(), "the account's file is gone");
    assert_eq!(c.fetch(&mine).await.unwrap(), b"guest photo");
    drop(c);

    let c = Client::open(Config::new(schema).token("t").path(&db).files(files), Offline).unwrap();
    assert_eq!(c.local_spaces().unwrap().len(), 1);
    let row = c.read(|s| s.get(guest, "note", note)).unwrap().unwrap();
    assert_eq!(row.get("body"), Value::from("kept"));
    assert_eq!(c.fetch(&mine).await.unwrap(), b"guest photo");
    drop(c);
    std::fs::remove_dir_all(&dir).unwrap();
}
