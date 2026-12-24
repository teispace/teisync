//! History, undo and Trash on devices (#172): history survives restarts and is pruned on time; undo converges;
//! Trash follows `retention_days`.
#![allow(clippy::unwrap_used, clippy::many_single_char_names)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{ChangeId, Clock, ErrorKind, Seq, SpaceId, Value};
use teisync_schema::{HISTORY_PER_RECORD, Schema};
use teisync_store::{SkipReason, Store, StoreError, UndoSkip};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
history_days = 90
retention_days = 30
fields = { body = { tag = 1, type = "text" }, tags = { tag = 2, type = "set<text>", merge = "set" }, likes = { tag = 3, type = "i64", merge = "counter" }, best = { tag = 4, type = "i64", merge = "max" }, meta = { tag = 5, type = "map<text>", merge = "map" }, votes = { tag = 6, type = "map<i64>", merge = "map<counter>" }, reacts = { tag = 7, type = "map<set<text>>", merge = "map<set>" } }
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

fn schema_of(toml: &str) -> Arc<Schema> {
    Arc::new(Schema::from_toml(toml).unwrap())
}

fn device_at(ms: u64) -> (Store, Arc<AtomicU64>) {
    let t = Arc::new(AtomicU64::new(ms));
    (Store::open_in_memory(schema_of(SCHEMA), Arc::new(TestClock(t.clone()))).unwrap(), t)
}

/// Moves the oldest change in `from`'s outbox to `to` (as the server would), acknowledging it at `seq`.
fn deliver(from: &mut Store, to: &mut [&mut Store], space: SpaceId, seq: u64) {
    let cs = from.pending(space, 1).unwrap().remove(0);
    from.ack(cs.change_id, Seq(seq)).unwrap();
    for s in to {
        s.apply_remote(space, &[(Seq(seq), cs.clone())]).unwrap();
    }
}

fn remove_db(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.to_path_buf().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn history_lists_who_changed_what_and_survives_a_restart() {
    let path = std::env::temp_dir().join(format!("teisync-history-{}.db", ChangeId::new_random()));
    let space = SpaceId::new_v7(1);
    let t = Arc::new(AtomicU64::new(1_000));
    let mut a = Store::open(&path, schema_of(SCHEMA), Arc::new(TestClock(t.clone()))).unwrap();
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
    assert!(h[1].created && h[1].change_id == created.unwrap() && h[1].device == a.device_id());
    assert_eq!(b.history(space, "note", note).unwrap(), h, "both devices saw the same changes");
    assert_eq!(a.history(space, "scratch", scratch).unwrap(), vec![], "scratch keeps no history");
    assert!(matches!(a.history(space, "nope", note), Err(StoreError::Unknown { .. })));

    drop(a);
    let a = Store::open(&path, schema_of(SCHEMA), Arc::new(TestClock(t.clone()))).unwrap();
    assert_eq!(a.history(space, "note", note).unwrap(), h, "history survives a restart");
    drop(a);

    // A schema that stops keeping history drops it when the store opens.
    let off = SCHEMA.replace("history_days = 90\n", "").replace("version = 1", "version = 2");
    let a = Store::open(&path, schema_of(&off), Arc::new(TestClock(t.clone()))).unwrap();
    assert_eq!(a.history(space, "note", note).unwrap(), vec![]);
    drop(a);
    let a = Store::open(&path, schema_of(SCHEMA), Arc::new(TestClock(t))).unwrap();
    assert_eq!(a.history(space, "note", note).unwrap(), vec![], "gone for good");
    drop(a);
    remove_db(&path);
}

#[test]
fn history_is_pruned_by_age_and_count() {
    let path = std::env::temp_dir().join(format!("teisync-history-{}.db", ChangeId::new_random()));
    let t = Arc::new(AtomicU64::new(1_000));
    let mut s = Store::open(&path, schema_of(SCHEMA), Arc::new(TestClock(t.clone()))).unwrap();
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "0".into())])).unwrap();
    let (other, _) = s.write(space, |w| w.create("note", [("body", "0".into())])).unwrap();
    t.fetch_add(91 * DAY_MS, Ordering::Relaxed);
    assert_eq!(s.history(space, "note", other).unwrap(), vec![], "out of the window: not listed");
    s.write(space, |w| w.set("note", note, "body", "1")).unwrap();
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(h.len(), 1, "the create is older than 90 days");
    assert!(!h[0].created);
    drop(s);
    // Opening the store drops what is out of the window, records untouched since included.
    let s = Store::open(&path, schema_of(SCHEMA), Arc::new(TestClock(t.clone()))).unwrap();
    let rows = s.query("SELECT count(*) FROM _ts_history", &[]).unwrap();
    assert_eq!(rows[0][0], Value::I64(1));
    drop(s);
    let mut s = Store::open(&path, schema_of(SCHEMA), Arc::new(TestClock(t))).unwrap();

    for i in 2..(HISTORY_PER_RECORD + 10) {
        s.write(space, |w| w.set("note", note, "body", i.to_string())).unwrap();
    }
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(h.len(), HISTORY_PER_RECORD as usize);
    assert_eq!(h[0].fields[0].after, Value::from((HISTORY_PER_RECORD + 9).to_string()));
    drop(s);
    remove_db(&path);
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
            w.put("note", id, "meta", "k", "v")?;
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
            w.put("note", note, "meta", "k", "w")?;
            w.put("note", note, "meta", "n", "new")?;
            w.set("note", note, "best", 9i64)
        })
        .unwrap();
    deliver(&mut a, &mut [&mut b], space, 2);
    // B likes it too, after A's edit: the undo takes back A's 4 only.
    b.write(space, |w| w.add("note", note, "likes", 1)).unwrap();
    deliver(&mut b, &mut [&mut a], space, 3);

    // B undoes A's edit: everything goes back but `best`, a `max` field.
    let undone = b.undo(edit.unwrap()).unwrap();
    let skipped: Vec<(&str, _, Option<&str>, SkipReason)> =
        undone.skipped.iter().map(|s: &UndoSkip| (s.collection.as_str(), s.id, s.field.as_deref(), s.reason)).collect();
    assert_eq!(skipped, [("note", note, Some("best"), SkipReason::CantGoBack)]);
    assert!(undone.undone && undone.change.is_some() && undone.space == Some(space));
    deliver(&mut b, &mut [&mut a], space, 4);
    for s in [&a, &b] {
        let row = s.get(space, "note", note).unwrap().unwrap();
        assert_eq!(row.get("body"), Value::from("one"));
        assert_eq!(row.get("likes"), Value::I64(1));
        assert_eq!(row.get("tags"), Value::List(vec!["x".into()]));
        assert_eq!(row.get("meta"), Value::Map([("k".to_owned(), Value::from("v"))].into()));
        assert_eq!(row.get("best"), Value::I64(9));
    }
    assert_eq!(a.get(space, "note", note).unwrap(), b.get(space, "note", note).unwrap(), "both converge");
    // Both list the undo, written by B, as the newest change.
    assert_eq!(a.history(space, "note", note).unwrap()[0].change_id, undone.change.unwrap());
    assert_eq!(a.history(space, "note", note).unwrap()[0].device, b.device_id());

    // Undoing the undo redoes the edit.
    let redo = a.undo(undone.change.unwrap()).unwrap();
    assert!(redo.undone);
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("two"));
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().get("likes"), Value::I64(5));

    // A later edit to a field stays: undoing the older change skips it.
    let ((), retitle) = a.write(space, |w| w.set("note", note, "body", "three")).unwrap();
    a.write(space, |w| w.set("note", note, "body", "four")).unwrap();
    let undone = a.undo(retitle.unwrap()).unwrap();
    assert_eq!((undone.undone, undone.change, undone.skipped.len()), (false, None, 1));
    assert_eq!(undone.skipped[0].reason, SkipReason::ChangedSince);
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("four"));
    assert!(matches!(a.undo(ChangeId::new_random()), Err(StoreError::Unknown { .. })));
}

#[test]
fn a_set_goes_back_element_by_element() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let ((), tagged) = s
        .write(space, |w| {
            w.set_add("note", note, "tags", "x")?;
            w.set_add("note", note, "tags", "y")
        })
        .unwrap();
    s.write(space, |w| w.set_remove("note", note, "tags", "y")).unwrap();
    let undone = s.undo(tagged.unwrap()).unwrap();
    assert!(undone.undone, "x goes");
    assert_eq!(undone.skipped[0].reason, SkipReason::ChangedSince, "y went already");
    assert_eq!(s.get(space, "note", note).unwrap().unwrap().get("tags"), Value::List(vec![]));
}

/// `map<counter>` and `map<set>` go back key by key: each key's adds by the opposite add, each key's elements as a
/// set's.
#[test]
fn counter_and_set_maps_go_back_key_by_key() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    s.write(space, |w| w.map_set_add("note", note, "reacts", "up", "bo")).unwrap();
    let ((), voted) = s
        .write(space, |w| {
            w.map_add("note", note, "votes", "yes", 2)?;
            w.map_add("note", note, "votes", "no", 1)?;
            w.map_set_add("note", note, "reacts", "up", "ana")?;
            w.map_set_remove("note", note, "reacts", "up", "bo")?;
            w.map_set_add("note", note, "reacts", "heart", "cy")
        })
        .unwrap();
    s.write(space, |w| w.map_add("note", note, "votes", "yes", 5)).unwrap();
    s.write(space, |w| w.map_set_remove("note", note, "reacts", "heart", "cy")).unwrap();
    let undone = s.undo(voted.unwrap()).unwrap();
    assert!(undone.undone);
    assert_eq!(undone.skipped.len(), 1, "cy's ❤️ went already: {:?}", undone.skipped);
    let rec = s.get(space, "note", note).unwrap().unwrap();
    let tally = Value::Map([("no".to_owned(), Value::I64(0)), ("yes".to_owned(), Value::I64(5))].into());
    assert_eq!(rec.get("votes"), tally, "the later add stays");
    assert_eq!(rec.get("reacts"), Value::Map([("up".to_owned(), Value::List(vec!["bo".into()]))].into()));
}

#[test]
fn undo_takes_back_a_create_and_a_delete_and_trash_lists_what_went() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, created) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let (scratch, _) = s.write(space, |w| w.create("scratch", [("body", "b".into())])).unwrap();
    let ((), deleted) = s.write(space, |w| w.delete("note", note)).unwrap();
    s.write(space, |w| w.delete("scratch", scratch)).unwrap();
    let trash = s.trash(space).unwrap();
    assert_eq!(trash.len(), 2);
    assert_eq!((trash[0].collection.as_str(), trash[0].row.id), ("scratch", scratch), "newest delete first");
    assert_eq!((trash[1].collection.as_str(), trash[1].row.id), ("note", note));
    assert_eq!(trash[1].row.get("body"), Value::from("a"), "with the values it had");
    assert_eq!(trash[1].expires_ms, Some(trash[1].deleted_ms + 30 * DAY_MS));
    assert_eq!(trash[0].expires_ms, None, "scratch keeps its Trash until emptied");

    s.undo(deleted.unwrap()).unwrap();
    assert!(!s.get(space, "note", note).unwrap().unwrap().deleted, "restored");
    assert_eq!(s.trash(space).unwrap().len(), 1);
    // A field edit on a record in Trash can't go back until it is restored.
    let ((), edit) = s.write(space, |w| w.set("note", note, "body", "b")).unwrap();
    s.write(space, |w| w.delete("note", note)).unwrap();
    let undone = s.undo(edit.unwrap()).unwrap();
    assert_eq!(
        (undone.undone, undone.skipped[0].reason, undone.skipped[0].field.clone()),
        (false, SkipReason::InTrash, None)
    );
    let ((), restored) = s.write(space, |w| w.restore("note", note)).unwrap();
    // Written since: the create stays.
    let undone = s.undo(created.unwrap()).unwrap();
    assert_eq!(
        (undone.undone, undone.skipped[0].reason, undone.skipped[0].field.clone()),
        (false, SkipReason::ChangedSince, None)
    );
    // The restore was the last write: it goes back to Trash.
    let undone = s.undo(restored.unwrap()).unwrap();
    assert!(undone.undone && undone.skipped.is_empty());
    assert!(s.get(space, "note", note).unwrap().unwrap().deleted);
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(
        h.iter().map(|e| e.deleted).collect::<Vec<_>>(),
        [Some(true), Some(false), Some(true), None, Some(false), Some(true), None]
    );
    // A create nothing wrote since goes to Trash.
    let (fresh, made) = s.write(space, |w| w.create("note", [("body", "c".into())])).unwrap();
    assert!(s.undo(made.unwrap()).unwrap().undone);
    assert!(s.get(space, "note", fresh).unwrap().unwrap().deleted, "an undone create goes to Trash");
    // Undoing it again finds it gone: nothing to do, and it says why.
    let again = s.undo(made.unwrap()).unwrap();
    assert_eq!((again.undone, again.skipped[0].reason), (false, SkipReason::ChangedSince));
}

#[test]
fn trash_expires_after_retention_days_and_an_expired_record_cant_come_back() {
    let (mut s, t) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let (scratch, _) = s.write(space, |w| w.create("scratch", [("body", "b".into())])).unwrap();
    let ((), deleted) = s.write(space, |w| w.delete("note", note)).unwrap();
    s.write(space, |w| w.delete("scratch", scratch)).unwrap();
    t.fetch_add(30 * DAY_MS, Ordering::Relaxed);
    let trash = s.trash(space).unwrap();
    assert_eq!(trash.len(), 1, "the note expired; scratch has no retention_days");
    assert_eq!(trash[0].row.id, scratch);
    let refused = s.write(space, |w| w.restore("note", note)).unwrap_err();
    assert!(matches!(refused, StoreError::Expired { .. }));
    assert_eq!(refused.kind(), ErrorKind::NotFound, "as the server refuses it");
    let undone = s.undo(deleted.unwrap()).unwrap();
    assert_eq!((undone.undone, undone.skipped[0].reason), (false, SkipReason::Expired));
    s.write(space, |w| w.restore("scratch", scratch)).unwrap();
    assert!(!s.get(space, "scratch", scratch).unwrap().unwrap().deleted);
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
    assert!(matches!(s.undo(refused.unwrap()), Err(StoreError::Unknown { .. })));
}

#[test]
fn a_local_space_keeps_history_and_undo_stays_on_the_device() {
    let (mut s, _) = device_at(1_000);
    let space = s.create_local_space("drafts").unwrap();
    let (note, created) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    assert_eq!(created, None, "nothing syncs from a local space");
    let h = s.history(space, "note", note).unwrap();
    assert_eq!(h.len(), 1);
    let undone = s.undo(h[0].change_id).unwrap();
    assert!(undone.undone && undone.change.is_none());
    assert!(s.get(space, "note", note).unwrap().unwrap().deleted);
    assert_eq!(s.pending(space, 10).unwrap(), vec![]);
    s.delete_local_space(space).unwrap();
    assert_eq!(s.query("SELECT count(*) FROM _ts_history", &[]).unwrap()[0][0], Value::I64(0));
}

#[test]
fn undo_puts_a_merge_group_back_whole() {
    let toml = r#"
version = 1
[collections.place]
id = 1
history_days = 30
fields = { lat = { tag = 1, type = "f64", merge_group = "pos" }, lon = { tag = 2, type = "f64", merge_group = "pos" } }
"#;
    let mut s = Store::open_in_memory(schema_of(toml), Arc::new(TestClock(Arc::new(AtomicU64::new(1_000))))).unwrap();
    let space = SpaceId::new_v7(1);
    let (p, _) = s.write(space, |w| w.create("place", [("lat", 27.7.into()), ("lon", 85.3.into())])).unwrap();
    let ((), moved) = s.write(space, |w| w.set("place", p, "lat", 28.2)).unwrap();
    let h = s.history(space, "place", p).unwrap();
    assert_eq!(h[0].fields.len(), 1, "lon was written again with the value it had: no change");
    let undone = s.undo(moved.unwrap()).unwrap();
    assert!(undone.undone && undone.skipped.is_empty());
    let row = s.get(space, "place", p).unwrap().unwrap();
    assert_eq!((row.get("lat"), row.get("lon")), (Value::F64(27.7), Value::F64(85.3)));
    let cs = s.pending(space, 10).unwrap();
    let last = cs.last().unwrap();
    assert_eq!(last.ops.len(), 2, "the undo writes the whole group");
}

#[test]
fn a_merge_group_written_since_stays_whole() {
    let toml = r#"
version = 1
[collections.place]
id = 1
history_days = 30
fields = { lat = { tag = 1, type = "f64", merge_group = "pos" }, lon = { tag = 2, type = "f64", merge_group = "pos" } }
"#;
    let mut s = Store::open_in_memory(schema_of(toml), Arc::new(TestClock(Arc::new(AtomicU64::new(1_000))))).unwrap();
    let space = SpaceId::new_v7(1);
    let (p, _) = s.write(space, |w| w.create("place", [("lat", 0.0.into()), ("lon", 0.0.into())])).unwrap();
    let ((), moved) = s
        .write(space, |w| {
            w.set("place", p, "lat", 1.0)?;
            w.set("place", p, "lon", 1.0)
        })
        .unwrap();
    // A later edit moves lat only; lon is written again with the value it had.
    s.write(space, |w| w.set("place", p, "lat", 2.0)).unwrap();
    let undone = s.undo(moved.unwrap()).unwrap();
    assert!(!undone.undone);
    assert_eq!(undone.skipped.iter().map(|k| k.reason).collect::<Vec<_>>(), [SkipReason::ChangedSince; 2]);
    let row = s.get(space, "place", p).unwrap().unwrap();
    assert_eq!((row.get("lat"), row.get("lon")), (Value::F64(2.0), Value::F64(1.0)), "never half of each edit");
}

#[test]
fn history_follows_what_the_server_confirmed() {
    let (mut a, _) = device_at(1_000);
    let (mut b, _) = device_at(2_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = a.write(space, |w| w.create("note", [("body", "a".into()), ("likes", 0i64.into())])).unwrap();
    deliver(&mut a, &mut [&mut b], space, 1);
    // A's pending edit, which the server will refuse, and B's edit that the server takes meanwhile.
    let ((), refused) = a.write(space, |w| w.set("note", note, "body", "bad")).unwrap();
    let ((), ok) = b.write(space, |w| w.set("note", note, "body", "ok")).unwrap();
    deliver(&mut b, &mut [&mut a], space, 2);
    a.reject(refused.unwrap(), "forbidden", "no").unwrap();
    let h = a.history(space, "note", note).unwrap();
    assert_eq!(h[0].change_id, ok.unwrap());
    assert_eq!(h[0].fields[0].before, Value::from("a"), "the refused value never was");
    a.undo(ok.unwrap()).unwrap();
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("a"));

    // The server re-runs a change and replaces its ops: its entry follows what the server made of it.
    let ((), liked) = a.write(space, |w| w.add("note", note, "likes", 5)).unwrap();
    let liked = liked.unwrap();
    assert_eq!(a.history(space, "note", note).unwrap()[0].fields[0].after, Value::I64(5));
    for cs in a.pending(space, 10).unwrap().iter().filter(|cs| cs.change_id != liked) {
        a.ack(cs.change_id, Seq(3)).unwrap();
    }
    let ops = vec![teisync_merge::Op::Add {
        coll: teisync_foundation::CollectionId(1),
        rec: note,
        tag: teisync_foundation::FieldTag(3),
        delta: 3,
    }];
    a.rewritten(liked, Seq(4), ops).unwrap();
    let h = a.history(space, "note", note).unwrap();
    assert_eq!(
        (h[0].change_id, h[0].fields[0].before.clone(), h[0].fields[0].after.clone()),
        (liked, Value::I64(0), Value::I64(3))
    );
    a.undo(liked).unwrap();
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().get("likes"), Value::I64(0));
}

#[test]
fn undoing_a_restore_with_an_edit_takes_back_both() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    s.write(space, |w| w.delete("note", note)).unwrap();
    let ((), back) = s
        .write(space, |w| {
            w.restore("note", note)?;
            w.set("note", note, "body", "b")
        })
        .unwrap();
    let undone = s.undo(back.unwrap()).unwrap();
    assert!(undone.undone && undone.skipped.is_empty());
    let row = s.get(space, "note", note).unwrap().unwrap();
    assert!(row.deleted);
    assert_eq!(row.get("body"), Value::from("a"));
}

#[test]
fn an_old_delete_isnt_undone_over_a_later_one() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let ((), first) = s.write(space, |w| w.delete("note", note)).unwrap();
    s.write(space, |w| w.restore("note", note)).unwrap();
    s.write(space, |w| w.delete("note", note)).unwrap();
    let undone = s.undo(first.unwrap()).unwrap();
    assert_eq!((undone.undone, undone.skipped[0].reason), (false, SkipReason::ChangedSince));
    assert!(s.get(space, "note", note).unwrap().unwrap().deleted, "the later delete stands");
}

const RESTORED: &str = r#"
version = 1
[collections.note]
id = 1
history_days = 90
fields = { body = { tag = 1, type = "text" }, tags = { tag = 2, type = "set<text>", merge = "set" }, draft = { tag = 3, type = "text", local = true } }
"#;

/// After a server restore (#184), the changes going again keep one history entry each (a device's local fields
/// included), an undo stays undone, and one the server refuses leaves the history with its effects.
#[test]
fn changes_going_again_after_a_restore_keep_one_entry_and_an_undo_stays() {
    let t = Arc::new(AtomicU64::new(1_000));
    let schema = schema_of(RESTORED);
    let mut s = Store::open_in_memory(schema.clone(), Arc::new(TestClock(t))).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([1; 16]).unwrap());
    let (note, created) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let ((), edited) = s
        .write(space, |w| {
            w.set("note", note, "body", "b")?;
            w.set("note", note, "draft", "mine")
        })
        .unwrap();
    let ((), tagged) = s.write(space, |w| w.set_add("note", note, "tags", "x")).unwrap();
    let mut sent = s.pending(space, 10).unwrap();
    for (i, cs) in sent.iter().enumerate() {
        s.ack(cs.change_id, Seq(i as u64 + 1)).unwrap();
    }
    let undone = s.undo(edited.unwrap()).unwrap();
    let undo = undone.change.unwrap();
    sent.extend(s.pending(space, 10).unwrap());
    s.ack(undo, Seq(4)).unwrap();
    let body = |s: &Store| s.get(space, "note", note).unwrap().unwrap().get("body");
    assert_eq!(body(&s), Value::from("a"));
    let before: Vec<_> = s.history(space, "note", note).unwrap();
    assert_eq!(before.len(), 4);

    // The server is restored to just after the create, its log starting above 0: the space comes back as a snapshot.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    assert_eq!(s.repush_count().unwrap(), 4);
    let coll = schema.by_id(teisync_foundation::CollectionId(1)).unwrap();
    let mut rec = teisync_merge::Record::new(coll.id, note);
    rec.apply_change(&sent[0], &|t| coll.merge_kind(t), coll.delete);
    s.apply_snapshot(space, Seq(1), true, b"", b"end", &[rec], false).unwrap();
    assert_eq!(body(&s), Value::from("a"), "the queued changes stay on top, the undo last");

    // The server had the create; the edit comes back on the stream before its answer; the tag is refused; the undo
    // is taken.
    s.ack_duplicate(created.unwrap(), Seq(1)).unwrap();
    s.apply_remote(space, &[(Seq(2), sent[1].clone())]).unwrap();
    s.ack(edited.unwrap(), Seq(2)).unwrap();
    s.reject(tagged.unwrap(), "forbidden", "no").unwrap();
    s.ack(undo, Seq(3)).unwrap();
    s.apply_remote(space, &[(Seq(3), sent[3].clone())]).unwrap();
    assert_eq!(s.repush_count().unwrap(), 0);
    assert_eq!(body(&s), Value::from("a"), "the edit going again doesn't undo the undo");
    assert_eq!(s.get(space, "note", note).unwrap().unwrap().get("tags"), Value::Null, "the refused tag left");

    let after = s.history(space, "note", note).unwrap();
    let ids: Vec<_> = after.iter().map(|e| e.change_id).collect();
    assert_eq!(ids, vec![undo, edited.unwrap(), created.unwrap()], "one entry each; the refused one left");
    let edit = &after[1];
    let fields: Vec<_> = edit.fields.iter().map(|f| (f.field.as_str(), f.before.clone(), f.after.clone())).collect();
    assert_eq!(
        fields,
        vec![("body", Value::from("a"), Value::from("b")), ("draft", Value::Null, Value::from("mine"))],
        "the edit's entry keeps the local field it wrote"
    );
    assert_eq!(after[0].fields[0].before, Value::from("b"));
    assert_eq!(after[0].fields[0].after, Value::from("a"));
}

/// A counter is taken back once per change: undoing the change again leaves it alone, until the undo is undone.
#[test]
fn a_counter_is_taken_back_once() {
    let (mut s, _) = device_at(1_000);
    let space = SpaceId::new_v7(1);
    let (note, _) = s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let ((), liked) = s.write(space, |w| w.add("note", note, "likes", 3)).unwrap();
    let count = |s: &Store| s.get(space, "note", note).unwrap().unwrap().get("likes");
    assert_eq!(count(&s), Value::I64(3));
    let first = s.undo(liked.unwrap()).unwrap();
    assert!(first.undone);
    assert_eq!(count(&s), Value::I64(0));

    let again = s.undo(liked.unwrap()).unwrap();
    assert!(!again.undone && again.change.is_none(), "a second undo does nothing");
    assert_eq!(again.skipped[0].reason, SkipReason::ChangedSince);
    assert_eq!(again.skipped[0].field.as_deref(), Some("likes"));
    assert_eq!(count(&s), Value::I64(0));

    // Undoing the undo redoes the change; then the change can be undone again.
    assert!(s.undo(first.change.unwrap()).unwrap().undone);
    assert_eq!(count(&s), Value::I64(3));
    assert!(s.undo(liked.unwrap()).unwrap().undone);
    assert_eq!(count(&s), Value::I64(0));
}

const RIDES: &str = r#"
version = 1
[collections.ride]
id = 1
history_days = 90
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 2
kind = "append"
parent = "ride"
"#;

/// Undoing a create (or a restore) doesn't delete a record that holds series since: its delete would take the
/// series for good.
#[test]
fn undoing_a_create_keeps_a_record_with_series() {
    let t = Arc::new(AtomicU64::new(1_700_000_000_000));
    let mut s = Store::open_in_memory(schema_of(RIDES), Arc::new(TestClock(t))).unwrap();
    let space = SpaceId::new_v7(1);
    let (ride, created) = s.write(space, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    let points = teisync_foundation::Points::new(2, vec![1_000, 5, 2_000, 6]).unwrap();
    s.write(space, |w| w.append_series("track", ride, &points)).unwrap();
    let undone = s.undo(created.unwrap()).unwrap();
    assert!(!undone.undone);
    assert_eq!(undone.skipped.len(), 1);
    let skip = &undone.skipped[0];
    assert_eq!((skip.id, skip.field.as_deref(), skip.reason), (ride, None, SkipReason::ChangedSince));
    assert!(!s.get(space, "ride", ride).unwrap().unwrap().deleted, "the ride stays");
    let read = s.read_series(space, "track", ride, teisync_store::SeriesRange::default()).unwrap();
    assert_eq!(read.parts.len(), 1, "and so does its track");

    // Without series, a create is undone.
    let (bare, created) = s.write(space, |w| w.create("ride", [("name", "Flat".into())])).unwrap();
    assert!(s.undo(created.unwrap()).unwrap().undone);
    assert!(s.get(space, "ride", bare).unwrap().unwrap().deleted, "to Trash");
}
