//! kv collections that keep only their latest entries (#263, design §5): one key per write, and entries that lapse
//! `ttl_ms` after their write.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::Seq;
use teisync_foundation::{Clock, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::{Quarantined, SnapshotTook, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[collections.position]
id = 2
kind = "kv"
log = "latest"
ttl_ms = 1000
[collections.flags]
id = 3
kind = "kv"
log = "latest"
"#;

/// A clock the test moves by hand.
struct TestClock(Arc<AtomicU64>);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn device() -> (Store, Arc<AtomicU64>) {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let now = Arc::new(AtomicU64::new(10_000));
    (Store::open_in_memory(schema, Arc::new(TestClock(now.clone()))).unwrap(), now)
}

#[test]
fn a_write_carries_one_key_and_nothing_else() {
    let (mut s, _) = device();
    let space = SpaceId::new_v7(1);
    let invalid = |r: Result<_, StoreError>| matches!(r, Err(StoreError::Invalid(why)) if why.contains("one key"));

    assert!(invalid(s.write(space, |w| {
        w.kv_put("position", b"ana", "27.7,85.3", None)?;
        w.kv_put("position", b"bo", "27.6,85.2", None)
    })));
    assert!(invalid(s.write(space, |w| {
        w.kv_put("position", b"ana", "27.7,85.3", None)?;
        w.create("note", [("body", "hi".into())]).map(|_| ())
    })));
    assert!(invalid(s.write(space, |w| {
        w.kv_put("position", b"ana", "27.7,85.3", None)?;
        w.kv_put("flags", b"ana", true, None)
    })));
    assert!(s.pending(space, 10).unwrap().is_empty(), "a refused write leaves nothing behind");

    // One key goes, a put or a delete.
    s.write(space, |w| w.kv_put("position", b"ana", "27.8,85.3", None)).unwrap();
    s.write(space, |w| w.kv_del("flags", b"ana")).unwrap();
    assert_eq!(s.pending(space, 10).unwrap().len(), 2);
    assert_eq!(s.kv_get(space, "position", b"ana").unwrap(), Some(Value::from("27.8,85.3")));

    // A local space keeps everything, so the rule doesn't apply there.
    let local = s.create_local_space("guest").unwrap();
    s.write(local, |w| {
        w.kv_put("position", b"ana", "1", None)?;
        w.kv_put("position", b"bo", "2", None)
    })
    .unwrap();
    assert_eq!(s.kv_entries(local, "position").unwrap().len(), 2);
}

#[test]
fn entries_lapse_ttl_ms_after_their_write() {
    let (mut s, now) = device();
    let space = SpaceId::new_v7(1);
    s.write(space, |w| w.kv_put("position", b"ana", "27.7,85.3", None)).unwrap();
    s.write(space, |w| w.kv_put("flags", b"ana", true, None)).unwrap();
    now.store(10_500, Ordering::Relaxed);
    s.write(space, |w| w.kv_put("position", b"bo", "27.6,85.2", Some(10_700))).unwrap();
    assert_eq!(s.kv_entries(space, "position").unwrap().len(), 2);

    // A put's own expiry comes first when it is sooner.
    now.store(10_700, Ordering::Relaxed);
    assert_eq!(s.kv_get(space, "position", b"bo").unwrap(), None);
    assert_eq!(s.kv_get(space, "position", b"ana").unwrap(), Some(Value::from("27.7,85.3")));

    // The collection's TTL counts from the write.
    now.store(11_000, Ordering::Relaxed);
    assert_eq!(s.kv_get(space, "position", b"ana").unwrap(), None);
    assert!(s.kv_entries(space, "position").unwrap().is_empty());

    // Without a TTL an entry stays until it is replaced or deleted.
    now.store(u64::from(u32::MAX), Ordering::Relaxed);
    assert_eq!(s.kv_get(space, "flags", b"ana").unwrap(), Some(Value::Bool(true)));
}

#[test]
fn an_import_writes_one_key_per_change() {
    let (mut s, now) = device();
    let (guest, account) = (s.create_local_space("guest").unwrap(), SpaceId::new_v7(1));
    s.write(guest, |w| {
        w.kv_put("flags", b"a", 1i64, None)?;
        w.kv_put("flags", b"b", 2i64, None)?;
        w.kv_put("flags", b"c", 3i64, None)?;
        w.kv_put("position", b"ana", "27.7,85.3", None)
    })
    .unwrap();
    now.store(10_600, Ordering::Relaxed);
    s.write(guest, |w| w.kv_put("position", b"bo", "27.6,85.2", None)).unwrap();
    // The account holds an older position for Cy, which the guest's newer one, lapsed by now, hid.
    now.store(10_700, Ordering::Relaxed);
    s.write(account, |w| w.kv_put("position", b"cy", "1,1", None)).unwrap();
    now.store(10_800, Ordering::Relaxed);
    s.write(guest, |w| w.kv_put("position", b"cy", "2,2", Some(10_900))).unwrap();

    // Ana's position lapsed at 11 000 and stays out; Bo's keeps the time it lapses at, 11 600.
    now.store(11_000, Ordering::Relaxed);
    let imported = s.import_local(guest, account).unwrap();
    assert_eq!(imported.entries, 5);
    let pending = s.pending(account, 10).unwrap();
    assert_eq!(pending.len(), 6, "Cy's own put, then one change per imported key");
    assert!(pending.iter().all(|cs| cs.kv_key().is_some()));
    assert_eq!(s.kv_entries(account, "flags").unwrap().len(), 3);
    assert_eq!(s.kv_get(account, "position", b"ana").unwrap(), None);
    assert_eq!(s.kv_get(account, "position", b"cy").unwrap(), None, "the older position stays hidden");
    assert_eq!(s.kv_get(account, "position", b"bo").unwrap(), Some(Value::from("27.6,85.2")));
    now.store(11_600, Ordering::Relaxed);
    assert_eq!(s.kv_get(account, "position", b"bo").unwrap(), None);
}

/// A bootstrap snapshot brings latest kv entries as the change each key keeps (#299): they merge like pulled changes
/// and keep their TTL from the write, the applied seq moves only at the last page, changes this device can't open
/// wait in quarantine without moving it (and keep every entry while they wait), and entries no page named go unless a
/// local write waits on them.
#[test]
fn a_snapshot_brings_the_kept_kv_changes_and_drops_the_rest() {
    let (mut s, now) = device();
    let (mut other, _) = device();
    let space = SpaceId::new_v7(1);
    let mut wrote = |coll: &str, key: &[u8], v: &str| {
        other.write(space, |w| w.kv_put(coll, key, v, None)).unwrap();
        other.pending(space, 100).unwrap().pop().unwrap()
    };
    let (old, gone, both) = (wrote("flags", b"ana", "old"), wrote("flags", b"gone", "x"), wrote("flags", b"both", "r"));
    s.apply_remote(space, &[(Seq(1), old.clone()), (Seq(2), gone), (Seq(3), both)]).unwrap();
    s.write(space, |w| w.kv_put("flags", b"both", "local", None)).unwrap();
    let (new, bo, sealed) =
        (wrote("flags", b"ana", "new"), wrote("position", b"bo", "27.6,85.2"), wrote("flags", b"gone", "y"));
    let get = |s: &Store, coll: &str, key: &[u8]| s.kv_get(space, coll, key).unwrap();

    // The first snapshot holds a change this device can't open yet.
    let held = Quarantined { space, seq: Seq(8), change_id: sealed.change_id, reason: "no key".into(), body: vec![1] };
    let kv = [(Seq(4), new.clone()), (Seq(1), old)];
    let page = s.apply_snapshot_page(space, Seq(9), true, b"", b"p1", &[], &kv, &[held], true).unwrap();
    assert_eq!(page, SnapshotTook::More);
    assert_eq!(get(&s, "flags", b"ana"), Some(Value::from("new")), "merged at once; the older one changes nothing");
    assert_eq!(s.applied_seq(space).unwrap(), Seq(3), "the applied seq waits for the last page");
    assert_eq!(s.quarantined().unwrap().iter().map(|q| q.seq).collect::<Vec<_>>(), vec![Seq(0)]);
    let kv = [(Seq(5), bo.clone())];
    let last = s.apply_snapshot_page(space, Seq(9), false, b"p1", b"p2", &[], &kv, &[], false).unwrap();
    assert_eq!(last, SnapshotTook::Done);
    assert_eq!(s.applied_seq(space).unwrap(), Seq(9));
    assert_eq!(get(&s, "flags", b"gone"), Some(Value::from("x")), "the held change may write it: it stays");

    // Once it opens it applies, and leaves quarantine without moving the applied seq.
    s.apply_remote(space, &[(Seq(0), sealed)]).unwrap();
    assert_eq!((get(&s, "flags", b"gone"), s.applied_seq(space).unwrap()), (Some(Value::from("y")), Seq(9)));
    assert_eq!(s.quarantined().unwrap(), vec![]);

    // A later snapshot that doesn't name it drops it; a local write keeps its key.
    let kv = [(Seq(4), new), (Seq(5), bo)];
    assert_eq!(
        s.apply_snapshot_page(space, Seq(12), true, b"", b"q1", &[], &kv, &[], false).unwrap(),
        SnapshotTook::Done
    );
    assert_eq!(s.applied_seq(space).unwrap(), Seq(12));
    assert_eq!(get(&s, "flags", b"ana"), Some(Value::from("new")));
    assert_eq!(get(&s, "flags", b"gone"), None, "no page named it");
    assert_eq!(get(&s, "flags", b"both"), Some(Value::from("local")), "a local write waits on it");
    assert_eq!(get(&s, "position", b"bo"), Some(Value::from("27.6,85.2")));
    // The entry lapses its TTL after its write, not after the snapshot.
    now.store(10_000 + 1_000, Ordering::Relaxed);
    assert_eq!(get(&s, "position", b"bo"), None);
}
