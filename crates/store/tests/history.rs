//! History, undo and Trash on devices (#172): history survives restarts and is pruned on time; undo converges.
#![allow(clippy::unwrap_used, clippy::many_single_char_names)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{Clock, Seq, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::{HISTORY_PER_RECORD, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
history_days = 90
fields = { body = { tag = 1, type = "text" }, tags = { tag = 2, type = "set<text>" }, likes = { tag = 3, type = "i64", merge = "counter" }, best = { tag = 4, type = "i64", merge = "max" } }
[collections.scratch]
id = 2
fields = { body = { tag = 1, type = "text" } }
"#;

const DAY_MS: u64 = 86_400_000;

struct TestClock(Arc<AtomicU64>);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml(SCHEMA).unwrap())
}

fn device_at(ms: u64) -> (Store, Arc<AtomicU64>) {
    let t = Arc::new(AtomicU64::new(ms));
    (Store::open_in_memory(schema(), Arc::new(TestClock(t.clone()))).unwrap(), t)
}

/// Moves `cs` from `from`'s outbox to `to` (as the server would), acknowledging it at `seq`.
fn deliver(from: &mut Store, to: &mut [&mut Store], space: SpaceId, seq: u64) {
    let cs = from.pending(space, 1).unwrap().remove(0);
    from.ack(cs.change_id, Seq(seq)).unwrap();
    for s in to {
        s.apply_remote(space, &[(Seq(seq), cs.clone())]).unwrap();
    }
}

#[test]
fn history_lists_who_changed_what_and_survives_a_restart() {
    let path = std::env::temp_dir().join(format!("teisync-history-{}.db", SpaceId::new_v7(1)));
    let space = SpaceId::new_v7(1);
    let t = Arc::new(AtomicU64::new(1_000));
    let mut a = Store::open(&path, schema(), Arc::new(TestClock(t.clone()))).unwrap();
    let (mut b, _) = device_at(5_000);
    let (note, created) = a.write(space, |w| w.create("note", [("body", "draft".into())])).unwrap();
    deliver(&mut a, &mut [&mut b], space, 1);
    let ((), edited) = b.write(space, |w| w.set("note", note, "body", "final")).unwrap();
    deliver(&mut b, &mut [&mut a], space, 2);
    let (scratch, _) = a.write(space, |w| w.create("scratch", [("body", "x".into())])).unwrap();

    let h = a.history(space, "note", note).unwrap();
    assert_eq!(h.len(), 2);
    assert_eq!((h[0].change_id, h[0].device), (edited.unwrap(), b.device_id()));
    assert_eq!((h[0].fields[0].field.as_str(), &h[0].fields[0].before), ("body", &Value::from("draft")));
    assert_eq!(h[0].fields[0].after, Value::from("final"));
    assert!(h[1].created && h[1].change_id == created.unwrap());
    assert_eq!(a.history(space, "scratch", scratch).unwrap(), vec![], "scratch keeps no history");

    drop(a);
    let a = Store::open(&path, schema(), Arc::new(TestClock(t))).unwrap();
    assert_eq!(a.history(space, "note", note).unwrap(), h, "history survives a restart");
    drop(a);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn history_is_pruned_by_age_and_count() {
    let (mut s, t) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "0".into())])).unwrap();
    t.fetch_add(91 * DAY_MS, Ordering::Relaxed);
    s.write(space, |w| w.set("note", note, "body", "1")).unwrap();
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(h.len(), 1, "the create is older than 90 days");
    assert!(!h[0].created);

    for i in 2..(HISTORY_PER_RECORD + 10) {
        s.write(space, |w| w.set("note", note, "body", i.to_string())).unwrap();
    }
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(h.len(), HISTORY_PER_RECORD as usize);
    assert_eq!(h[0].fields[0].after, Value::from((HISTORY_PER_RECORD + 9).to_string()));
}

#[test]
fn undo_converges_across_devices_and_never_overwrites_a_later_edit() {
    let (mut a, _) = device_at(1_000);
    let (mut b, _) = device_at(2_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = a
        .write(space, |w| {
            let id = w.create("note", [("body", "one".into()), ("best", 5i64.into())])?;
            w.set_add("note", id, "tags", "x")?;
            Ok(id)
        })
        .unwrap();
    deliver(&mut a, &mut [&mut b], space, 1);
    let ((), edit) = a
        .write(space, |w| {
            w.set("note", note, "body", "two")?;
            w.add("note", note, "likes", 4)?;
            w.set_add("note", note, "tags", "y")?;
            w.set_remove("note", note, "tags", "x")?;
            w.set("note", note, "best", 9i64)
        })
        .unwrap();
    deliver(&mut a, &mut [&mut b], space, 2);

    // B undoes A's edit: everything goes back but `best`, a `max` field.
    let undone = b.undo(edit.unwrap()).unwrap();
    assert_eq!(undone.skipped, vec![("note".to_owned(), note, "best".to_owned())]);
    assert!(undone.change.is_some());
    deliver(&mut b, &mut [&mut a], space, 3);
    for s in [&a, &b] {
        let row = s.get(space, "note", note).unwrap().unwrap();
        assert_eq!(row.get("body"), Value::from("one"));
        assert_eq!(row.get("likes"), Value::I64(0));
        assert_eq!(row.get("tags"), Value::List(vec!["x".into()]));
        assert_eq!(row.get("best"), Value::I64(9));
    }
    assert_eq!(a.get(space, "note", note).unwrap(), b.get(space, "note", note).unwrap(), "both converge");

    // A later edit to a field stays: undoing the older change skips it.
    let ((), retitle) = a.write(space, |w| w.set("note", note, "body", "three")).unwrap();
    a.write(space, |w| w.set("note", note, "body", "four")).unwrap();
    let undone = a.undo(retitle.unwrap()).unwrap();
    assert_eq!((undone.change, undone.skipped.len()), (None, 1));
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("four"));
    assert!(matches!(a.undo(teisync_foundation::ChangeId::new_random()), Err(StoreError::Unknown { .. })));
}

#[test]
fn undo_takes_back_a_create_and_a_delete_and_trash_lists_what_went() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, created) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let ((), deleted) = s.write(space, |w| w.delete("note", note)).unwrap();
    let trash = s.trash(space).unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!((trash[0].0.as_str(), trash[0].1.id), ("note", note));

    s.undo(deleted.unwrap()).unwrap();
    assert!(!s.get(space, "note", note).unwrap().unwrap().deleted, "restored");
    assert_eq!(s.trash(space).unwrap().len(), 0);
    s.undo(created.unwrap()).unwrap();
    assert!(s.get(space, "note", note).unwrap().unwrap().deleted, "an undone create goes to Trash");
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(h.iter().map(|e| e.deleted).collect::<Vec<_>>(), [Some(true), Some(false), Some(true), None]);
}

#[test]
fn a_refused_or_discarded_change_leaves_the_history() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let ((), refused) = s.write(space, |w| w.set("note", note, "body", "b")).unwrap();
    let ((), discarded) = s.write(space, |w| w.set("note", note, "body", "c")).unwrap();
    assert_eq!(s.history(space, "note", note).unwrap().len(), 3);
    s.reject(refused.unwrap(), "forbidden", "no").unwrap();
    s.discard_pending(&[discarded.unwrap()]).unwrap();
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(h.len(), 1);
    assert!(h[0].created);
}
