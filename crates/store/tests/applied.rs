//! The applied-change dedupe is pruned (#385): a device that lives for years keeps `_ts_applied` bounded, a change
//! the log can still bring is still applied once, and a server restore that reads pruned changes again changes
//! nothing.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{ChangeId, Clock, RecordId, Seq, SpaceId, Value};
use teisync_merge::ChangeSet;
use teisync_schema::Schema;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
history_days = 90
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64", merge = "counter" } }
"#;

const DAY_MS: u64 = 86_400_000;
const HOUR_MS: u64 = 3_600_000;

struct Wall(Arc<AtomicU64>);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml(SCHEMA).unwrap())
}

fn temp_path() -> PathBuf {
    std::env::temp_dir().join(format!("teisync-applied-{}.db", ChangeId::new_random()))
}

fn remove_db(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.to_path_buf().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// Rows in the device's `_ts_applied`.
fn rows(path: &Path) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT count(*) FROM _ts_applied", [], |r| r.get(0)).unwrap()
}

/// Whether `change` has a row in the device's `_ts_applied`.
fn has_row(path: &Path, change: ChangeId) -> bool {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT EXISTS (SELECT 1 FROM _ts_applied WHERE change_id = ?1)", [change.as_bytes()], |r| r.get(0))
        .unwrap()
}

/// The server takes the oldest change in `from`'s outbox at `seq`: `from` gets the ack, then the log brings it to
/// `from` and to `to`. Returns it.
fn deliver(from: &mut Store, to: &mut [&mut Store], space: SpaceId, seq: u64) -> ChangeSet {
    let cs = from.pending(space, 1).unwrap().remove(0);
    from.ack(cs.change_id, Seq(seq)).unwrap();
    from.apply_remote(space, &[(Seq(seq), cs.clone())]).unwrap();
    for s in to {
        s.apply_remote(space, &[(Seq(seq), cs.clone())]).unwrap();
    }
    cs
}

fn stars(s: &Store, space: SpaceId, id: RecordId) -> Value {
    s.get(space, "note", id).unwrap().unwrap().get("stars")
}

/// #384's long run: a ride a day for five years, one change from another device a day, and a counter bumped once a
/// month. What stays is the month's counter changes and this device's own changes of the last 14 days.
#[test]
fn a_five_year_device_keeps_applied_bounded() {
    let path = temp_path();
    let t = Arc::new(AtomicU64::new(DAY_MS));
    let mut s = Store::open(&path, schema(), Arc::new(Wall(t.clone()))).unwrap();
    let mut other = Store::open_in_memory(schema(), Arc::new(Wall(t.clone()))).unwrap();
    let space = SpaceId::new_v7(1);
    let (liked, _) = other.write(space, |w| w.create("note", [("body", "liked".into())])).unwrap();
    let mut seq = 1;
    deliver(&mut other, &mut [&mut s], space, seq);
    let mut counted = 0;
    for day in 0..5 * 365 {
        s.write(space, |w| w.create("note", [("body", format!("ride {day}").into())]).map(|_| ())).unwrap();
        seq += 1;
        deliver(&mut s, &mut [&mut other], space, seq);
        other.write(space, |w| w.set("note", liked, "body", format!("day {day}"))).unwrap();
        seq += 1;
        deliver(&mut other, &mut [&mut s], space, seq);
        if day % 30 == 0 {
            other.write(space, |w| w.add("note", liked, "stars", 1)).unwrap();
            seq += 1;
            deliver(&mut other, &mut [&mut s], space, seq);
            counted += 1;
        }
        t.fetch_add(DAY_MS, Ordering::Relaxed);
    }
    assert!(seq > 3_000);
    let n = rows(&path);
    // The counter changes, ours of the last 14 days (15 days' worth), and what came since the last prune (at most
    // an hour ago: the day's last changes).
    assert!((counted..=counted + 15 + 2).contains(&n), "{n} rows for {seq} changes, {counted} of them counters");
    assert_eq!(stars(&s, space, liked), Value::I64(counted));
    assert_eq!(s.list(space, "note", false).unwrap().len(), 5 * 365 + 1);
    drop(s);
    remove_db(&path);
}

/// A row stays while the log can still bring its change: one of this device's own, acked ahead of the log, is
/// skipped when the log gets to it even after its 14 days to go again ran out, and its row goes once the log is past.
#[test]
fn a_change_the_log_still_brings_is_applied_once() {
    let path = temp_path();
    let t = Arc::new(AtomicU64::new(DAY_MS));
    let mut s = Store::open(&path, schema(), Arc::new(Wall(t.clone()))).unwrap();
    let mut other = Store::open_in_memory(schema(), Arc::new(Wall(t.clone()))).unwrap();
    let space = SpaceId::new_v7(1);

    // Ours, acked at 10 while the log is still at 0.
    s.write(space, |w| w.create("note", [("body", "ours".into())]).map(|_| ())).unwrap();
    let ours = s.pending(space, 1).unwrap().remove(0);
    s.ack(ours.change_id, Seq(10)).unwrap();

    // Weeks go by: its kept copy expires (another ack trims them) and the log moves, a page an hour apart.
    t.fetch_add(15 * DAY_MS, Ordering::Relaxed);
    s.write(space, |w| w.create("note", [("body", "later".into())]).map(|_| ())).unwrap();
    let later = s.pending(space, 1).unwrap().remove(0);
    s.ack(later.change_id, Seq(11)).unwrap();
    for seq in 1..=3 {
        other.write(space, |w| w.create("note", [("body", format!("theirs {seq}").into())]).map(|_| ())).unwrap();
        let cs = other.pending(space, 1).unwrap().remove(0);
        other.ack(cs.change_id, Seq(seq)).unwrap();
        s.apply_remote(space, &[(Seq(seq), cs)]).unwrap();
        t.fetch_add(2 * HOUR_MS, Ordering::Relaxed);
    }
    assert!(has_row(&path, ours.change_id), "the log hasn't brought it yet");

    // The log brings it: nothing to apply.
    assert!(s.apply_remote(space, &[(Seq(10), ours.clone())]).unwrap().is_empty(), "applied once");
    assert_eq!(s.list(space, "note", false).unwrap().len(), 5);

    // Past it, an hour later, its row goes; the one kept to go again after a restore stays.
    t.fetch_add(2 * HOUR_MS, Ordering::Relaxed);
    s.apply_remote(space, &[(Seq(11), later.clone())]).unwrap();
    assert!(!has_row(&path, ours.change_id));
    assert!(has_row(&path, later.change_id), "kept to go again after a restore");
    drop(s);
    remove_db(&path);
}

/// A server restore reads a space from the start: changes whose rows were pruned apply again and change nothing
/// (no counter in them; a remote change's history entry stays), counter changes are still skipped (well past the
/// counter's latest 64, so they would count twice), and this device's recent changes go again as before.
#[test]
fn a_restore_reads_pruned_changes_again_and_nothing_changes() {
    let path = temp_path();
    let t = Arc::new(AtomicU64::new(DAY_MS));
    let mut s = Store::open(&path, schema(), Arc::new(Wall(t.clone()))).unwrap();
    let mut other = Store::open_in_memory(schema(), Arc::new(Wall(t.clone()))).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([1; 16]).unwrap());
    let mut log: Vec<(Seq, ChangeSet)> = Vec::new();
    let (note, _) = other.write(space, |w| w.create("note", [("body", "start".into())])).unwrap();
    log.push((Seq(1), deliver(&mut other, &mut [&mut s], space, 1)));
    for i in 0..70u64 {
        other.write(space, |w| w.add("note", note, "stars", 1)).unwrap();
        let seq = log.len() as u64 + 1;
        log.push((Seq(seq), deliver(&mut other, &mut [&mut s], space, seq)));
        if i % 10 == 0 {
            other.write(space, |w| w.set("note", note, "body", format!("edit {i}"))).unwrap();
            let seq = log.len() as u64 + 1;
            log.push((Seq(seq), deliver(&mut other, &mut [&mut s], space, seq)));
            // This device's own edits, the last ones recent enough to go again after a restore.
            s.write(space, |w| w.set("note", note, "body", format!("mine {i}"))).unwrap();
            let seq = log.len() as u64 + 1;
            log.push((Seq(seq), deliver(&mut s, &mut [&mut other], space, seq)));
        }
        t.fetch_add(DAY_MS / 2, Ordering::Relaxed);
    }
    let pruned = log.len() as i64 - rows(&path);
    assert!(pruned >= 10, "the edits' rows went ({pruned})");
    let before = (s.get(space, "note", note).unwrap(), s.history(space, "note", note).unwrap());
    assert_eq!(stars(&s, space, note), Value::I64(70));

    // The server is restored with its whole log: the device reads it again from the start.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    let queued = s.repush_count().unwrap();
    assert!(queued > 0, "its recent changes go again");
    s.apply_remote(space, &log).unwrap();
    for cs in s.pending_within(space, 100, usize::MAX).unwrap() {
        let seq = log.iter().find(|(_, c)| c.change_id == cs.change_id).unwrap().0;
        s.ack_duplicate(cs.change_id, seq).unwrap();
    }
    assert_eq!(s.repush_count().unwrap(), 0);
    let after = (s.get(space, "note", note).unwrap(), s.history(space, "note", note).unwrap());
    assert_eq!(after, before, "nothing changed, history included");
    assert_eq!(stars(&s, space, note), Value::I64(70), "each star counted once");
    drop(s);
    remove_db(&path);
}

/// A change going again after a server restore that the server takes at a new, higher seq with other ops (a
/// mutation it re-ran, now adding to a counter): its row takes the new seq and keeps the counter, so it stays while
/// the log can bring it, after its kept copy expires too.
#[test]
fn a_change_taken_again_at_a_new_seq_keeps_its_row_until_the_log_passes() {
    let path = temp_path();
    let t = Arc::new(AtomicU64::new(DAY_MS));
    let mut s = Store::open(&path, schema(), Arc::new(Wall(t.clone()))).unwrap();
    let mut other = Store::open_in_memory(schema(), Arc::new(Wall(t.clone()))).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([1; 16]).unwrap());
    let (note, _) = s.write(space, |w| w.create("note", [("body", "start".into())])).unwrap();
    deliver(&mut s, &mut [], space, 1);
    s.write(space, |w| w.set("note", note, "body", "mine")).unwrap();
    let mine = deliver(&mut s, &mut [], space, 2);

    // Restored: it goes again, and the server re-runs it with a counter in it, at seq 5.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    let ops = vec![
        teisync_merge::Op::Set {
            coll: teisync_foundation::CollectionId(1),
            rec: note,
            tag: teisync_foundation::FieldTag(1),
            value: "mine".into(),
        },
        teisync_merge::Op::Add {
            coll: teisync_foundation::CollectionId(1),
            rec: note,
            tag: teisync_foundation::FieldTag(2),
            delta: 1,
        },
    ];
    s.rewritten(mine.change_id, Seq(5), ops.clone()).unwrap();
    let mut rerun = mine.clone();
    rerun.ops = ops;

    // Weeks on its kept copy expires; the log, read again, moves past its old seq an hour at a time.
    t.fetch_add(15 * DAY_MS, Ordering::Relaxed);
    s.write(space, |w| w.set("note", note, "body", "later")).unwrap();
    let later = s.pending(space, 1).unwrap().remove(0);
    s.ack(later.change_id, Seq(6)).unwrap();
    for seq in 1..=4 {
        other.write(space, |w| w.create("note", [("body", format!("theirs {seq}").into())]).map(|_| ())).unwrap();
        let cs = other.pending(space, 1).unwrap().remove(0);
        other.ack(cs.change_id, Seq(seq)).unwrap();
        s.apply_remote(space, &[(Seq(seq), cs)]).unwrap();
        t.fetch_add(2 * HOUR_MS, Ordering::Relaxed);
    }
    assert!(has_row(&path, mine.change_id), "the log hasn't brought it at its new seq");
    assert!(s.apply_remote(space, &[(Seq(5), rerun)]).unwrap().is_empty(), "applied once");
    assert_eq!(stars(&s, space, note), Value::I64(1));
    drop(s);
    remove_db(&path);
}
