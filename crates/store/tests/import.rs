//! `space.import@1` (#169): guest data in a local space merges into a synced space by id and stamp, idempotently,
//! and likely duplicates come back.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{Clock, Points, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::{IMPORT_MUTATION, SeriesRange, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, tags = { tag = 2, type = "set<text>" }, likes = { tag = 3, type = "i64", merge = "counter" }, cursor = { tag = 4, type = "i64", local = true } }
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

fn points(t0: i64) -> Points {
    Points::new(2, (0..10).flat_map(|i| [t0 + i, i * 3]).collect()).unwrap()
}

#[test]
fn guest_data_merges_into_the_account_once() {
    let mut s = device();
    let (guest, account) = (s.create_local_space("guest").unwrap(), SpaceId::new_v7(1));

    // The account already has a list named "Groceries"; the guest made one too, and more.
    let (theirs, _) = s.write(account, |w| w.create("note", [("body", "Groceries".into())])).unwrap();
    let (groceries, _) = s
        .write(guest, |w| {
            let id = w.create("note", [("body", "Groceries".into()), ("cursor", 4i64.into())])?;
            Ok(id)
        })
        .unwrap();
    let (trip, _) = s
        .write(guest, |w| {
            let id = w.create("note", [("body", "Trip".into())])?;
            w.set_add("note", id, "tags", "travel")?;
            w.add("note", id, "likes", 2)?;
            Ok(id)
        })
        .unwrap();
    s.write(guest, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();
    let (ride, _) = s.write(guest, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    s.write(guest, |w| w.append_series("track", ride, &points(0))).unwrap();
    s.write(guest, |w| w.append_series("track", ride, &points(10))).unwrap();
    let before = s.pending(account, 100).unwrap().len();

    let first = s.import_local(guest, account).unwrap();
    assert_eq!((first.records, first.entries, first.chunks), (3, 1, 2));
    assert_eq!(first.duplicates.len(), 1);
    assert_eq!((first.duplicates[0].imported, first.duplicates[0].existing), (groceries, theirs));
    assert_eq!(first.duplicates[0].collection, "note");

    let row = s.get(account, "note", trip).unwrap().unwrap();
    assert_eq!(row.get("body"), Value::from("Trip"));
    assert_eq!(row.get("tags"), Value::List(vec!["travel".into()]));
    assert_eq!(row.get("likes"), Value::I64(2));
    assert_eq!(s.get(account, "note", groceries).unwrap().unwrap().get("cursor"), Value::I64(4), "local field kept");
    assert_eq!(s.kv_get(account, "prefs", b"units").unwrap(), Some(Value::from("km")));
    let track = s.read_series(account, "track", ride, SeriesRange::default()).unwrap();
    assert_eq!(track.parts.len(), 2);

    // The import went up as named changes, without the local field.
    let sent = s.pending(account, 100).unwrap();
    let imports: Vec<_> = sent[before..].iter().filter(|c| c.mutation.is_some()).collect();
    assert!(imports.iter().all(|c| c.mutation.as_ref().unwrap().name == IMPORT_MUTATION));
    assert_ne!(imports.len(), 0);
    let local_tag = teisync_foundation::FieldTag(4);
    assert!(sent.iter().flat_map(|c| c.ops.iter()).all(|op| match op {
        teisync_merge::Op::Create { fields, .. } => fields.iter().all(|(t, _)| *t != local_tag),
        op => op.tag() != Some(local_tag),
    }));

    // Again: nothing new.
    let n = s.pending(account, 1_000).unwrap().len();
    let again = s.import_local(guest, account).unwrap();
    assert_eq!((again.records, again.entries, again.chunks), (0, 0, 0));
    assert_eq!(again.duplicates, first.duplicates);
    assert_eq!(s.pending(account, 1_000).unwrap().len(), n);

    // A later guest edit merges in as that field alone; an older one doesn't.
    s.write(guest, |w| w.set("note", trip, "body", "Trip to Pokhara")).unwrap();
    s.write(account, |w| w.set("note", groceries, "body", "Groceries (shared)")).unwrap();
    let later = s.import_local(guest, account).unwrap();
    assert_eq!(later.records, 1);
    assert_eq!(s.get(account, "note", trip).unwrap().unwrap().get("body"), Value::from("Trip to Pokhara"));
    assert_eq!(s.get(account, "note", groceries).unwrap().unwrap().get("body"), Value::from("Groceries (shared)"));

    // A batch move is an import, then dropping the local space.
    s.delete_local_space(guest).unwrap();
    assert!(s.get(account, "note", trip).unwrap().is_some());
}

#[test]
fn an_import_goes_from_a_local_space_to_a_synced_one() {
    let mut s = device();
    let guest = s.create_local_space("guest").unwrap();
    let other = s.create_local_space("other").unwrap();
    let synced = SpaceId::new_v7(1);
    assert!(matches!(s.import_local(synced, guest), Err(StoreError::Invalid(_))));
    assert!(matches!(s.import_local(guest, other), Err(StoreError::Invalid(_))));
    let empty = s.import_local(guest, synced).unwrap();
    assert_eq!((empty.records, empty.entries, empty.chunks), (0, 0, 0));
    assert_eq!(s.pending(synced, 10).unwrap(), vec![], "an empty import writes nothing");
}

/// Key-value entries, and edits of a record's merge group (which carry the group's other fields as the target has
/// them), go in changes a server takes: 1 MiB each at most.
#[test]
fn an_import_of_large_values_fits_the_byte_limit() {
    let schema = Schema::from_toml(
        r#"
version = 1
[collections.note]
id = 1
fields = { a = { tag = 1, type = "text", merge_group = "g" }, b = { tag = 2, type = "text", merge_group = "g" } }
[collections.prefs]
id = 2
kind = "kv"
"#,
    )
    .unwrap();
    let mut s = Store::open_in_memory(Arc::new(schema), Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap();
    let guest = s.create_local_space("guest").unwrap();
    let into = SpaceId::new_v7(1);
    let large = |c: &str| Value::from(c.repeat(400 << 10));
    let ids: Vec<_> = (0..3)
        .map(|_| s.write(guest, |w| w.create("note", [("a", large("a")), ("b", large("b"))])).unwrap().0)
        .collect();
    for n in 0..100_u8 {
        s.write(guest, |w| w.kv_put("prefs", &[n], "x".repeat(12 << 10), None)).unwrap();
    }
    s.import_local(guest, into).unwrap();
    for id in &ids {
        s.write(guest, |w| {
            w.set("note", *id, "a", large("c"))?;
            w.set("note", *id, "b", large("b"))
        })
        .unwrap();
        // Only `a` is newer in the guest space.
        s.write(into, |w| {
            w.set("note", *id, "a", large("a"))?;
            w.set("note", *id, "b", large("d"))
        })
        .unwrap();
        s.write(guest, |w| w.set("note", *id, "a", large("e"))).unwrap();
    }
    s.import_local(guest, into).unwrap();
    for cs in s.pending(into, 100).unwrap() {
        let n = teisync_proto::change_bytes(&cs).unwrap().len();
        assert!(n < 1 << 20, "{n} bytes in {} ops", cs.ops.len());
    }
    assert_eq!(
        s.pending(into, 100).unwrap().iter().flat_map(|cs| &cs.ops).filter(|op| op.record().is_none()).count(),
        100
    );
}
