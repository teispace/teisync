//! Local-only data (#169): `sync = false` collections and local spaces never reach the outbox; copies into a local
//! space keep their stamps.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{Clock, Seq, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::{CopyFilter, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, cursor = { tag = 2, type = "i64", local = true } }
[collections.capture]
id = 2
sync = false
fields = { peripheral = { tag = 1, type = "text" } }
[collections.prefs]
id = 3
kind = "kv"
[collections.device_prefs]
id = 4
kind = "kv"
sync = false
[collections.ride]
id = 5
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 6
kind = "append"
parent = "ride"
[collections.place]
id = 7
fields = { space = { tag = 1, type = "text" } }
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn device() -> Store {
    device_at(1_000)
}

fn device_at(ms: u64) -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(ms)))).unwrap()
}

#[test]
fn a_sync_false_collection_stays_on_the_device() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let (cap, change) = s.write(space, |w| w.create("capture", [("peripheral", "ble-42".into())])).unwrap();
    assert_eq!(change, None, "nothing to upload");
    assert_eq!(s.get(space, "capture", cap).unwrap().unwrap().get("peripheral"), Value::from("ble-42"));
    let ((), change) = s.write(space, |w| w.kv_put("device_prefs", b"pin", "1234", None)).unwrap();
    assert_eq!(change, None);
    assert_eq!(s.kv_get(space, "device_prefs", b"pin").unwrap(), Some(Value::from("1234")));
    assert_eq!(s.pending_spaces().unwrap(), vec![]);

    // A write that touches both uploads only the synced part.
    let ((note, cap2), change) = s
        .write(space, |w| {
            let n = w.create("note", [("body", "hi".into())])?;
            let c = w.create("capture", [("peripheral", "ble-7".into())])?;
            w.kv_put("device_prefs", b"theme", "dark", None)?;
            Ok((n, c))
        })
        .unwrap();
    let pending = s.pending(space, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(Some(pending[0].change_id), change);
    assert_eq!(pending[0].device_seq.0, 1, "local writes take no turn in the device sequence");
    assert!(pending[0].ops.iter().all(|op| op.record() == Some(note)), "{:?}", pending[0].ops);
    assert!(s.get(space, "capture", cap2).unwrap().is_some());

    // The server never names a local record, so the last page of a snapshot doesn't drop it.
    s.ack(change.unwrap(), Seq(1)).unwrap();
    s.apply_snapshot(space, Seq(1), true, &[], &[], &[], false).unwrap();
    assert!(s.get(space, "capture", cap).unwrap().is_some());
    assert_eq!(s.kv_get(space, "device_prefs", b"pin").unwrap(), Some(Value::from("1234")));
}

#[test]
fn a_local_space_keeps_everything_and_can_go() {
    let mut s = device();
    let guest = s.create_local_space("guest").unwrap();
    assert!(s.is_local_space(guest).unwrap());
    assert!(!s.is_local_space(SpaceId::new_v7(9)).unwrap());
    let listed = s.local_spaces().unwrap();
    assert_eq!((listed.len(), listed[0].space, listed[0].kind.as_str()), (1, guest, "guest"));

    let (note, change) = s
        .write(guest, |w| {
            w.mutation("note.add", 1, Value::Null);
            w.create("note", [("body", "before sign-in".into())])
        })
        .unwrap();
    assert_eq!(change, None, "a local space uploads nothing, not even a mutation");
    assert_eq!(s.pending_spaces().unwrap(), vec![]);
    assert!(s.get(guest, "note", note).unwrap().is_some());

    let (ride, _) = s.write(guest, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    let pts = teisync_foundation::Points::new(2, vec![1, 2, 3, 4]).unwrap();
    s.write(guest, |w| w.append_series("track", ride, &pts)).unwrap();
    let other = s.create_local_space("copy").unwrap();
    assert_eq!(s.copy_to_local(other, &CopyFilter::Space(guest)).unwrap(), 2, "records, not series");

    let tags = s.delete_local_space(guest).unwrap();
    let all = teisync_store::SeriesRange::default();
    assert!(s.read_series(guest, "track", ride, all).unwrap().parts.is_empty(), "the series goes too");
    assert!(!tags.is_empty());
    assert!(s.get(guest, "note", note).unwrap().is_none());
    assert_eq!(s.local_spaces().unwrap().iter().map(|l| l.space).collect::<Vec<_>>(), vec![other]);
    assert!(matches!(s.delete_local_space(SpaceId::new_v7(9)), Err(StoreError::Invalid(_))));
}

#[test]
fn copies_into_a_local_space_keep_their_stamps() {
    let mut s = device();
    let (synced, other) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let keep = s.create_local_space("kept").unwrap();
    let (a, ca) = s.write(synced, |w| w.create("note", [("body", "a".into())])).unwrap();
    let (b, _) = s.write(synced, |w| w.create("note", [("body", "b".into())])).unwrap();
    let ((), _) = s.write(other, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();

    // Not into a space that syncs.
    assert!(matches!(s.copy_to_local(other, &CopyFilter::Pending), Err(StoreError::Invalid(_))));

    // One change.
    assert_eq!(s.copy_to_local(keep, &CopyFilter::Changes(vec![ca.unwrap()])).unwrap(), 1);
    let copy = s.get(keep, "note", a).unwrap().unwrap();
    let orig = s.get(synced, "note", a).unwrap().unwrap();
    assert_eq!(copy.get("body"), Value::from("a"));
    assert_eq!((copy.created, copy.updated), (orig.created, orig.updated), "the copy keeps the stamps");
    assert!(s.get(keep, "note", b).unwrap().is_none());

    // Everything pending: both notes and the kv entry; copying again is the same.
    assert_eq!(s.copy_to_local(keep, &CopyFilter::Pending).unwrap(), 3);
    assert_eq!(s.copy_to_local(keep, &CopyFilter::Pending).unwrap(), 3);
    assert_eq!(s.kv_get(keep, "prefs", b"units").unwrap(), Some(Value::from("km")));
    assert!(s.pending_spaces().unwrap().iter().all(|sp| *sp != keep), "copies don't upload");

    // A whole space, after it synced.
    let other_keep = s.create_local_space("kept-2").unwrap();
    for cs in s.pending(synced, 10).unwrap() {
        let seq = Seq(s.applied_seq(synced).unwrap().0 + 1);
        s.ack(cs.change_id, seq).unwrap();
    }
    assert_eq!(s.copy_to_local(other_keep, &CopyFilter::Space(synced)).unwrap(), 2);
    assert_eq!(s.get(other_keep, "note", b).unwrap().unwrap().get("body"), Value::from("b"));
}

#[test]
fn a_local_field_is_never_uploaded_and_survives_rebuilds() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let (note, change) =
        s.write(space, |w| w.create("note", [("body", "draft".into()), ("cursor", 7i64.into())])).unwrap();
    let sent = s.pending(space, 10).unwrap();
    let teisync_merge::Op::Create { fields, .. } = &sent[0].ops[0] else { panic!("a create") };
    assert_eq!(fields.len(), 1, "the create goes up without its local field: {fields:?}");
    assert_eq!(s.get(space, "note", note).unwrap().unwrap().get("cursor"), Value::I64(7));
    s.ack(change.unwrap(), Seq(1)).unwrap();

    // Writing only a local field uploads nothing.
    let ((), change) = s.write(space, |w| w.set("note", note, "cursor", 12i64)).unwrap();
    assert_eq!(change, None);
    assert_eq!(s.pending(space, 10).unwrap(), vec![]);

    // A refused change rebuilds the record from the confirmed base: the local field comes back with it.
    let ((), bad) = s.write(space, |w| w.set("note", note, "body", "refused")).unwrap();
    s.reject(bad.unwrap(), "forbidden", "no").unwrap();
    let row = s.get(space, "note", note).unwrap().unwrap();
    assert_eq!((row.get("body"), row.get("cursor")), (Value::from("draft"), Value::I64(12)));

    // Another device's edit merges in; the local field stays.
    let mut other = device_at(60_000);
    let ((), theirs) = other.write(space, |w| w.set("note", note, "body", "edited elsewhere")).unwrap();
    let cs = other.pending(space, 1).unwrap().remove(0);
    assert_eq!(Some(cs.change_id), theirs);
    s.apply_remote(space, &[(Seq(2), cs)]).unwrap();
    let row = s.get(space, "note", note).unwrap().unwrap();
    assert_eq!((row.get("body"), row.get("cursor")), (Value::from("edited elsewhere"), Value::I64(12)));
}

#[test]
fn a_wipe_can_keep_the_local_spaces() {
    let dir = std::env::temp_dir().join(format!("teisync-keep-local-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("app.db");
    let open = || {
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        Store::open(&path, schema, Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap()
    };
    let mut s = open();
    let account = SpaceId::new_v7(1);
    let (mine, _) =
        s.write(account, |w| w.create("note", [("body", "copied".into()), ("cursor", 3i64.into())])).unwrap();
    s.write(account, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();
    let kept = s.create_local_space("kept").unwrap();
    assert_eq!(s.copy_to_local(kept, &CopyFilter::Pending).unwrap(), 2, "keep a copy of what didn't sync");
    let (other, _) = s.write(account, |w| w.create("note", [("body", "account-only-words".into())])).unwrap();
    s.write(account, |w| w.create("capture", [("peripheral", "account-capture".into())])).unwrap();
    s.set_keyring_secret("device", b"sealed key material").unwrap();
    let (draft, _) = s.write(kept, |w| w.create("note", [("body", "draft".into())])).unwrap();
    s.write(kept, |w| w.set("note", draft, "cursor", 7i64)).unwrap();
    let ride = s.write(kept, |w| w.create("ride", [("name", "Hills".into())])).unwrap().0;
    let pts = teisync_foundation::Points::new(2, vec![1, 2]).unwrap();
    s.write(kept, |w| w.append_series("track", ride, &pts)).unwrap();
    // A field named `space` doesn't confuse which space a record is in.
    let (place, _) = s.write(kept, |w| w.create("place", [("space", "home".into())])).unwrap();
    let device = s.device_id();
    let on_disk = || {
        let mut raw = std::fs::read(&path).unwrap();
        raw.extend(std::fs::read(dir.join("app.db-wal")).unwrap_or_default());
        raw
    };
    let holds = |raw: &[u8], what: &[u8]| raw.windows(what.len()).any(|w| w == what);
    assert!(holds(&on_disk(), b"account-only-words"), "the check below can see the file's text");

    s.wipe_keeping_local().unwrap();
    // This store goes on in memory, empty: a late call writes nothing to the file.
    assert_eq!(s.local_spaces().unwrap(), vec![]);
    assert!(s.get(kept, "note", draft).unwrap().is_none());
    assert_ne!(s.device_id(), device);
    drop(s);
    for suffix in ["-wal", "-journal"] {
        let f = dir.join(format!("app.db{suffix}"));
        assert!(!f.exists() || std::fs::metadata(&f).unwrap().len() == 0, "app.db{suffix} holds nothing");
    }
    let raw = on_disk();
    for gone in [&b"account-only-words"[..], b"account-capture", b"sealed key material"] {
        assert!(!holds(&raw, gone), "the file no longer holds {gone:?}");
    }

    // Opened again, the file holds the local spaces and nothing of the account, under a new device id.
    let s = open();
    assert_ne!(s.device_id(), device, "a new device id");
    assert_eq!(s.local_spaces().unwrap().iter().map(|l| l.space).collect::<Vec<_>>(), vec![kept]);
    let row = s.get(kept, "note", draft).unwrap().unwrap();
    assert_eq!((row.get("body"), row.get("cursor")), (Value::from("draft"), Value::I64(7)));
    let copy = s.get(kept, "note", mine).unwrap().unwrap();
    assert_eq!((copy.get("body"), copy.get("cursor")), (Value::from("copied"), Value::I64(3)), "the copy");
    assert_eq!(s.kv_get(kept, "prefs", b"units").unwrap(), Some(Value::from("km")));
    let track = s.read_series(kept, "track", ride, teisync_store::SeriesRange::default()).unwrap();
    assert_eq!(track.parts.len(), 1);
    assert_eq!(s.get(kept, "place", place).unwrap().unwrap().get("space"), Value::from("home"));
    assert!(s.get(account, "note", mine).unwrap().is_none());
    assert!(s.get(account, "note", other).unwrap().is_none());
    assert_eq!(s.kv_get(account, "prefs", b"units").unwrap(), None);
    assert_eq!(s.pending_count().unwrap(), 0);
    assert_eq!(s.pending_spaces().unwrap(), vec![]);
    assert_eq!(s.keyring_secret("device").unwrap(), None);
    drop(s);
    std::fs::remove_dir_all(&dir).unwrap();
}
