//! Export (#174): a space's data out as JSON in a zip, and back into a local space.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{BlobRefBytes, Clock, Points, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::{EXPORT_JSON, Export, SeriesRange, Store, StoreError, ZipWriter, read_zip};

const SCHEMA: &str = r#"
version = 3
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, tags = { tag = 2, type = "set<text>" }, likes = { tag = 3, type = "i64", merge = "counter" }, cursor = { tag = 4, type = "i64", local = true }, photo = { tag = 5, type = "blob" } }
[collections.log]
id = 2
kind = "append"
[collections.prefs]
id = 3
kind = "kv"
[collections.ride]
id = 4
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 5
kind = "append"
parent = "ride"
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn device() -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap()
}

#[test]
fn an_export_round_trips_through_a_zip_into_a_local_space() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let photo = Value::Blob(BlobRefBytes(vec![1, 2, 3]));
    let (note, _) = s
        .write(space, |w| {
            let id = w.create("note", [("body", "Trip".into()), ("cursor", 4i64.into()), ("photo", photo.clone())])?;
            w.set_add("note", id, "tags", "travel")?;
            w.add("note", id, "likes", 2)?;
            Ok(id)
        })
        .unwrap();
    let (gone, _) = s.write(space, |w| w.create("note", [("body", "deleted".into())])).unwrap();
    s.write(space, |w| w.delete("note", gone)).unwrap();
    let (entry, _) = s.write(space, |w| w.append("log", vec!["started".into(), 1i64.into()])).unwrap();
    s.write(space, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();
    let (ride, _) = s.write(space, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    let chunks = [Points::new(2, vec![1, 10, 2, 20]).unwrap(), Points::new(2, vec![3, 30]).unwrap()];
    for c in &chunks {
        s.write(space, |w| w.append_series("track", ride, c)).unwrap();
    }

    let export = s.export_space(space).unwrap();
    assert_eq!((export.space, export.schema), (space, 3));
    let notes = &export.collections["note"].records;
    assert_eq!(notes.len(), 1, "deleted records are left out");
    assert_eq!(notes[0].fields["cursor"], Value::I64(4), "local fields are the person's data too");
    assert_eq!(export.blobs(), vec![&photo]);

    // Into a zip with its files, and out again.
    let mut zip = ZipWriter::new(Vec::new());
    zip.add(EXPORT_JSON, &export.to_json().unwrap()).unwrap();
    zip.add("files/photo", b"jpeg bytes").unwrap();
    let files = read_zip(&zip.finish().unwrap()).unwrap();
    let back = Export::from_json(&files[EXPORT_JSON]).unwrap();
    assert_eq!(back, export);

    let mut other = device();
    let local = other.import_export(&back).unwrap();
    assert!(other.is_local_space(local).unwrap());
    let row = other.get(local, "note", note).unwrap().unwrap();
    assert_eq!(row.get("body"), Value::from("Trip"));
    assert_eq!(row.get("tags"), Value::List(vec!["travel".into()]));
    assert_eq!(row.get("likes"), Value::I64(2));
    assert_eq!(row.get("cursor"), Value::I64(4));
    assert_eq!(row.get("photo"), photo);
    assert!(other.get(local, "note", gone).unwrap().is_none());
    assert_eq!(other.kv_get(local, "prefs", b"units").unwrap(), Some(Value::from("km")));
    let track = other.read_series(local, "track", ride, SeriesRange::default()).unwrap();
    assert_eq!(track.parts.into_iter().map(|p| p.points).collect::<Vec<_>>(), chunks.to_vec());
    // The re-export of the imported space holds the same data.
    let again = other.export_space(local).unwrap();
    assert_eq!(again.collections, export.collections);
    assert!(again.collections["log"].records.iter().any(|r| r.id == entry));
}

#[test]
fn an_export_from_another_schema_or_format_is_refused() {
    let mut s = device();
    let mut export = s.export_space(SpaceId::new_v7(1)).unwrap();
    assert_eq!(export.collections, BTreeMap::new());
    let json = String::from_utf8(export.to_json().unwrap()).unwrap();
    assert!(Export::from_json(json.replace("teisync-export", "other").as_bytes()).is_err());
    assert!(Export::from_json(json.replace("\"version\": 1", "\"version\": 99").as_bytes()).is_err());

    let mut s2 = device();
    let space = SpaceId::new_v7(2);
    s2.write(space, |w| w.create("ride", [("name", "x".into())])).unwrap();
    let mut other = s2.export_space(space).unwrap();
    let ride = other.collections.remove("ride").unwrap();
    export.collections.insert("nope".into(), ride.clone());
    assert!(matches!(s.import_export(&export), Err(StoreError::Invalid(_))));
    other.collections.insert("prefs".into(), ride);
    assert!(matches!(s.import_export(&other), Err(StoreError::Invalid(_))), "records in a kv collection");
    assert_eq!(s.local_spaces().unwrap(), vec![], "nothing half-imported");
}
