//! Export as JSON lines and import into a local space (#174): what comes back reads the same.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value as Json};
use teisync_foundation::{BlobRefBytes, Clock, Points, RecordId, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::{SeriesRange, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
[collections.note.fields]
title = { tag = 1, type = "text" }
likes = { tag = 2, type = "i64", merge = "counter" }
tags = { tag = 3, type = "set<text>", merge = "set" }
about = { tag = 4, type = "ref<note>" }
raw = { tag = 5, type = "bytes" }
photo = { tag = 6, type = "blob" }
meta = { tag = 7, type = "map<f64>", merge = "map" }
[collections.prefs]
id = 2
kind = "kv"
[collections.log]
id = 3
kind = "append"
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

fn device(schema: &str) -> Store {
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap()
}

/// Files as `{"file": [the reference's bytes]}`, read back the same way.
fn file_out(b: &BlobRefBytes) -> Json {
    serde_json::json!({ "file": b.0 })
}

fn file_in(o: &Map<String, Json>) -> Option<Result<Value, String>> {
    let bytes: Option<Vec<u8>> =
        o.get("file")?.as_array()?.iter().map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect();
    Some(bytes.map(|b| Value::Blob(BlobRefBytes(b))).ok_or_else(|| "not a file".to_string()))
}

fn export(s: &Store, space: SpaceId) -> (String, teisync_store::ExportCounts) {
    let mut out = Vec::new();
    let n = s.export_lines(space, &mut out, &mut file_out).unwrap();
    (String::from_utf8(out).unwrap(), n)
}

#[test]
fn an_export_round_trips_into_a_local_space() {
    let mut s = device(SCHEMA);
    let space = SpaceId::new_v7(1);
    let (ids, _) = s
        .write(space, |w| {
            let a = w.create("note", [("title", "first".into()), ("likes", 2i64.into())])?;
            w.add("note", a, "likes", 3)?;
            w.set_add("note", a, "tags", "work")?;
            w.set_add("note", a, "tags", "home")?;
            w.set("note", a, "raw", Value::Bytes(vec![0, 7, 255]))?;
            w.set("note", a, "photo", Value::Blob(BlobRefBytes(vec![9, 8, 7])))?;
            w.put("note", a, "meta", "lat", 27.7)?;
            let b = w.create("note", [("title", "second".into()), ("about", Value::Uuid(*a.as_bytes()))])?;
            let gone = w.create("note", [("title", "binned".into())])?;
            w.delete("note", gone)?;
            w.kv_put("prefs", b"theme", "dark", None)?;
            w.kv_put("prefs", &[0xff, 0x00], 5i64, None)?;
            // Untyped bytes and ids come back as bytes and ids, not as a list and text.
            w.kv_put("prefs", b"token", Value::Bytes(vec![1, 2, 3]), None)?;
            w.kv_put("prefs", b"owner", Value::Uuid([4; 16]), None)?;
            let log = w.append("log", vec!["boot".into(), 1i64.into()])?;
            let ride = w.create("ride", [("name", "morning".into())])?;
            Ok((a, b, gone, log, ride))
        })
        .unwrap();
    let (a, b, gone, log, ride) = ids;
    for chunk in [vec![0, 277, 853, 1_000, 278, 851], vec![2_000, 279, 850]] {
        s.write(space, |w| w.append_series("track", ride, &Points::new(3, chunk).unwrap())).unwrap();
    }

    let (lines, n) = export(&s, space);
    assert_eq!((n.records, n.items, n.kv, n.series), (4, 1, 4, 2), "{lines}");
    // Readable: names, UUID text, plain values; Trash marked.
    let first: Json = lines
        .lines()
        .map(|l| serde_json::from_str::<Json>(l).unwrap())
        .find(|l| l["id"] == a.to_string().as_str())
        .unwrap();
    assert_eq!(first["type"], "record");
    assert_eq!(first["collection"], "note");
    assert_eq!(first["fields"]["title"], "first");
    assert_eq!(first["fields"]["likes"], 5);
    assert!(lines.contains(r#""key":"theme""#) && lines.contains(r#""key_bytes":[255,0]"#), "{lines}");
    assert!(lines.contains(r#""deleted":true"#), "{lines}");

    let local = s.create_local_space("restored").unwrap();
    let back = s.import_lines(local, &mut lines.as_bytes(), &mut file_in).unwrap();
    assert_eq!((back.records, back.items, back.kv, back.series, back.skipped), (4, 1, 4, 2, 0));
    assert_eq!(s.pending_spaces().unwrap(), vec![space], "an import into a local space uploads nothing");

    // Every record reads the same, in its own space.
    for (id, coll) in [(a, "note"), (b, "note"), (gone, "note"), (ride, "ride")] {
        let (was, now) = (s.get(space, coll, id).unwrap().unwrap(), s.get(local, coll, id).unwrap().unwrap());
        assert_eq!((was.fields, was.deleted), (now.fields, now.deleted), "{coll} {id}");
    }
    assert_eq!(s.list(local, "note", true).unwrap().len(), 1, "the binned note is in Trash");
    assert_eq!(s.kv_entries(space, "prefs").unwrap(), s.kv_entries(local, "prefs").unwrap());
    let track = |sp| s.read_series(sp, "track", ride, SeriesRange::default()).unwrap();
    assert_eq!(track(space).parts, track(local).parts);
    assert_eq!(track(local).len(), 3);
    // A second export of the import is the same data.
    let again = export(&s, local).0;
    assert_eq!(again, lines);
    assert!(lines.contains(&log.to_string()), "append chunks keep their ids");
}

#[test]
fn an_import_skips_what_the_schema_lacks_and_refuses_bad_lines() {
    let mut s = device(SCHEMA);
    let local = s.create_local_space("guest").unwrap();
    let id = RecordId::new_v7(5);
    let lines = format!(
        "{{\"type\":\"record\",\"collection\":\"note\",\"id\":\"{id}\",\"fields\":{{\"title\":\"x\",\"color\":\"red\"}}}}\n\
         {{\"type\":\"record\",\"collection\":\"gone\",\"id\":\"{id}\",\"fields\":{{}}}}\n\
         {{\"type\":\"reaction\",\"emoji\":\"+1\"}}\n\n"
    );
    let n = s.import_lines(local, &mut lines.as_bytes(), &mut file_in).unwrap();
    assert_eq!((n.records, n.skipped), (1, 3), "an unknown field, collection and line type");
    assert_eq!(s.get(local, "note", id).unwrap().unwrap().get("title"), Value::from("x"));

    for bad in [
        "not json\n".to_string(),
        format!("{{\"type\":\"record\",\"collection\":\"note\",\"id\":\"{id}\",\"fields\":{{\"likes\":\"many\"}}}}\n"),
        "{\"type\":\"record\",\"collection\":\"note\",\"id\":\"nope\",\"fields\":{}}\n".to_string(),
        format!(
            "{{\"type\":\"series\",\"collection\":\"track\",\"parent\":\"{id}\",\"seq\":1,\"points\":[[1,2],[3]]}}\n"
        ),
    ] {
        let err = s.import_lines(local, &mut bad.as_bytes(), &mut file_in).unwrap_err();
        assert!(matches!(err, StoreError::Invalid(ref m) if m.starts_with("line 1")), "{bad}: {err}");
    }

    // Only into a local space.
    let synced = SpaceId::new_v7(9);
    let err = s.import_lines(synced, &mut lines.as_bytes(), &mut file_in).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
}

#[test]
fn secret_fields_stay_out_of_an_export() {
    let mut s = device(
        "version = 1\n[collections.door]\nid = 1\n[collections.door.fields]\n\
         name = { tag = 1, type = \"text\", class = \"c3\" }\ncode = { tag = 2, type = \"text\", class = \"c4\" }\n\
         scan = { tag = 3, type = \"blob\", class = \"c4\" }",
    );
    let space = SpaceId::new_v7(1);
    let scan = BlobRefBytes(vec![9, 8, 7]);
    let fields = [("name", "garage".into()), ("code", "4821".into()), ("scan", Value::Blob(scan.clone()))];
    s.write(space, |w| w.create("door", fields)).unwrap();
    let (lines, n) = export(&s, space);
    assert_eq!(n.records, 1);
    assert!(lines.contains("garage") && !lines.contains("code") && !lines.contains("4821"), "{lines}");
    assert!(!lines.contains("scan"), "{lines}");
    // The file is still in use, so the device must not take it for an orphan.
    let mut held = Vec::new();
    s.file_refs(space, &mut |b| held.push(b.clone())).unwrap();
    assert_eq!(held, [scan]);
}
