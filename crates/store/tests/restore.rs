//! Restore safety (#184): a device keeps what the server accepted for 14 days and, on a new server database id,
//! queues it to go again ahead of its outbox and reads every space from the start.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{ChangeId, Clock, Seq, SpaceId, Value};
use teisync_merge::Record;
use teisync_schema::Schema;
use teisync_store::{ACKED_RETAIN_MS, Quarantined, SnapshotTook, Store};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[test]
fn a_new_backend_epoch_queues_recent_changes_again() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([0; 16]).unwrap(), "no id: nothing to compare");
    assert!(!s.note_backend_epoch([1; 16]).unwrap(), "the first id is only noted");
    assert!(!s.note_backend_epoch([1; 16]).unwrap());

    // Three changes, accepted; the first long ago.
    let mut ids = Vec::new();
    for (i, body) in ["old", "recent", "latest"].into_iter().enumerate() {
        let ((), change) = s.write(space, |w| w.create("note", [("body", body.into())]).map(|_| ())).unwrap();
        s.ack(change.unwrap(), Seq(i as u64 + 1)).unwrap();
        ids.push(change.unwrap());
        if i == 0 {
            wall.0.fetch_add(ACKED_RETAIN_MS + 1, Ordering::Relaxed);
        }
    }
    // One more waits in the outbox.
    let ((), waiting) = s.write(space, |w| w.create("note", [("body", "waiting".into())]).map(|_| ())).unwrap();

    // The server was restored: the two recent changes go again, oldest first, before the outbox.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    assert!(!s.note_backend_epoch([2; 16]).unwrap(), "once");
    assert_eq!(s.repush_count().unwrap(), 2);
    let queue: Vec<_> = s.pending_within(space, 10, usize::MAX).unwrap().into_iter().map(|cs| cs.change_id).collect();
    assert_eq!(queue, vec![ids[1], ids[2], waiting.unwrap()]);
    assert_eq!(s.push_spaces().unwrap(), vec![space]);
    // What the app sees as unsynced is only what never synced.
    let pending: Vec<_> = s.pending(space, 10).unwrap().into_iter().map(|cs| cs.change_id).collect();
    assert_eq!(pending, vec![waiting.unwrap()]);

    // The server takes one back and refuses the other; neither changes what the device shows.
    s.ack(ids[1], Seq(2)).unwrap();
    s.reject(ids[2], "forbidden", "the device was revoked").unwrap();
    assert_eq!(s.repush_count().unwrap(), 0);
    assert_eq!(s.couldnt_sync().unwrap().len(), 1);
    assert_eq!(s.list(space, "note", false).unwrap().len(), 4, "nothing undone");
    let pending: Vec<_> = s.pending(space, 10).unwrap().into_iter().map(|cs| cs.change_id).collect();
    assert_eq!(pending, vec![waiting.unwrap()]);
}

/// A change held in quarantine (it couldn't open yet) came at the old log's seq. After a restore the space reads the
/// restored log from 0, so it is let go of: opened later at its old seq, it would move the applied seq past changes
/// the read hasn't brought yet, and the device would never apply them (#423). The read brings it again if the
/// restored server has it.
#[test]
fn a_new_backend_epoch_lets_go_of_changes_held_from_the_old_log() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([1; 16]).unwrap());
    let held = Quarantined {
        space,
        seq: Seq(9),
        change_id: ChangeId::from_bytes([7; 16]),
        reason: "no key for epoch 0".into(),
        body: vec![1, 2, 3],
    };
    s.apply_remote_quarantining(space, &[], &[held]).unwrap();
    assert_eq!((s.quarantined().unwrap().len(), s.applied_seq(space).unwrap()), (1, Seq(9)));

    assert!(s.note_backend_epoch([2; 16]).unwrap());
    assert_eq!(s.quarantined().unwrap(), Vec::<Quarantined>::new());
    assert_eq!(s.applied_seq(space).unwrap(), Seq::ZERO, "read again from the start");
}

const COUNTED: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64", merge = "counter" } }
"#;

/// After a restore whose read comes as a snapshot (the restored server's log starts above where the device is): the
/// snapshot replaces the confirmed state; the device's own changes queued to go again stay on top until the server
/// takes them; one the server already had isn't counted twice; and another device's change the server lost applies
/// once more when its author pushes it again.
#[test]
fn a_snapshot_read_after_a_restore_keeps_queued_changes_and_counts_once() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let schema = Arc::new(Schema::from_toml(COUNTED).unwrap());
    let mut s = Store::open_in_memory(schema.clone(), wall.clone()).unwrap();
    let mut other = Store::open_in_memory(schema.clone(), wall.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([1; 16]).unwrap());
    let sent = |s: &mut Store, body: &str| {
        let (id, change) = s
            .write(space, |w| {
                let id = w.create("note", [("body", body.into())])?;
                w.add("note", id, "stars", 1)?;
                Ok(id)
            })
            .unwrap();
        let cs = s.pending(space, 10).unwrap().into_iter().find(|cs| Some(cs.change_id) == change).unwrap();
        (id, cs)
    };
    let (a, cs_a) = sent(&mut s, "a");
    s.ack(cs_a.change_id, Seq(1)).unwrap();
    let (b, cs_b) = sent(&mut s, "b");
    s.ack(cs_b.change_id, Seq(2)).unwrap();
    let (c, cs_c) = sent(&mut other, "c");
    s.apply_remote(space, &[(Seq(3), cs_c.clone())]).unwrap();
    let shown = |s: &Store| {
        let mut rows: Vec<_> =
            s.list(space, "note", false).unwrap().into_iter().map(|r| (r.id, r.get("stars"))).collect();
        rows.sort_by_key(|(id, _)| *id);
        rows
    };
    let one = Value::I64(1);
    let mut all = vec![(a, one.clone()), (b, one.clone()), (c, one.clone())];
    all.sort_by_key(|(id, _)| *id);
    assert_eq!(shown(&s), all);

    // The server is restored to just after `a`, and its log starts above 0: the space comes back as a snapshot.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    let coll = schema.by_id(teisync_foundation::CollectionId(1)).unwrap();
    let mut rec = Record::new(coll.id, a);
    rec.apply_change(&cs_a, &|t| coll.merge_kind(t), coll.delete);
    assert_eq!(s.apply_snapshot(space, Seq(1), true, b"", b"end", &[rec], false).unwrap(), SnapshotTook::Done);
    let mut kept = vec![(a, one.clone()), (b, one.clone())];
    kept.sort_by_key(|(id, _)| *id);
    assert_eq!(shown(&s), kept, "b goes again and shows meanwhile; c is gone with the server's copy");

    // The server had `a` (duplicate) and takes `b` back; `c` comes back from its author.
    s.ack_duplicate(cs_a.change_id, Seq(1)).unwrap();
    s.ack(cs_b.change_id, Seq(2)).unwrap();
    assert_eq!(s.repush_count().unwrap(), 0);
    assert_eq!(shown(&s), kept, "counted once each");
    s.apply_remote(space, &[(Seq(2), cs_b), (Seq(3), cs_c)]).unwrap();
    assert_eq!(shown(&s), all, "c applies again, b isn't counted twice");
}

/// A change the server refused for good took its turn in the device sequence. A server restored from before the
/// refusal forgets it and waits for that turn, so an empty copy goes again after a restore, between the accepted
/// changes kept around it, and takes it once more. "Couldn't sync" keeps the change as the refusal listed it, and
/// its effects stay undone whatever the restored server answers.
#[test]
fn a_change_refused_before_a_restore_takes_its_turn_again() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([1; 16]).unwrap());
    let mut ids = Vec::new();
    for body in ["first", "refused", "third"] {
        let ((), change) = s.write(space, |w| w.create("note", [("body", body.into())]).map(|_| ())).unwrap();
        ids.push(change.unwrap());
    }
    s.ack(ids[0], Seq(1)).unwrap();
    s.reject(ids[1], "invalid", "missing_ref: note.pin points at nothing").unwrap();
    s.ack(ids[2], Seq(2)).unwrap();
    assert_eq!(s.list(space, "note", false).unwrap().len(), 2, "the refused create is undone");
    let listed = s.couldnt_sync().unwrap();

    for (epoch, refused_again) in [([2; 16], false), ([3; 16], true)] {
        assert!(s.note_backend_epoch(epoch).unwrap());
        let queue = s.pending_within(space, 10, usize::MAX).unwrap();
        assert_eq!(queue.iter().map(|cs| cs.change_id).collect::<Vec<_>>(), ids, "in device sequence order");
        assert!(queue[1].ops.is_empty() && queue[1].mutation.is_none(), "only its turn goes again");
        assert!(s.pending(space, 10).unwrap().is_empty(), "nothing the app hasn't seen sync");
        s.ack(ids[0], Seq(1)).unwrap();
        if refused_again {
            // A server that still remembers the refusal answers with its code alone.
            s.reject(ids[1], "invalid", "invalid").unwrap();
        } else {
            s.ack(ids[1], Seq(2)).unwrap();
        }
        s.ack(ids[2], Seq(3)).unwrap();
        assert_eq!(s.repush_count().unwrap(), 0);
        assert_eq!(s.couldnt_sync().unwrap(), listed, "listed as the refusal listed it");
        assert_eq!(s.list(space, "note", false).unwrap().len(), 2, "its effects stay undone");
    }
}

/// A change the server accepted, then refused when pushed again after a restore while its effects are still in the
/// confirmed state (read from the log, no snapshot since), stays shown. So it stays kept whole: a second restore,
/// from before it, pushes the whole change again (where its target is live, the server takes it), not just its
/// turn, which would leave the device with values no server has.
#[test]
fn a_change_refused_on_a_push_again_but_still_shown_goes_again_whole() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(!s.note_backend_epoch([1; 16]).unwrap());
    let ((), c) = s.write(space, |w| w.create("note", [("body", "kept".into())]).map(|_| ())).unwrap();
    let c = c.unwrap();
    s.ack(c, Seq(1)).unwrap();

    // The first restore lost it, and the restored server refuses it now: it stays shown, where it was accepted.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    s.reject(c, "invalid", "missing_ref: note.pin points at nothing").unwrap();
    assert_eq!(s.list(space, "note", false).unwrap().len(), 1, "still shown");

    // A second restore, from before it: the whole change goes again, and the server takes it.
    assert!(s.note_backend_epoch([3; 16]).unwrap());
    let queue = s.pending_within(space, 10, usize::MAX).unwrap();
    assert_eq!(queue.iter().map(|cs| cs.change_id).collect::<Vec<_>>(), vec![c]);
    assert!(!queue[0].ops.is_empty(), "the whole change, not only its turn");
    s.ack(c, Seq(1)).unwrap();
    assert_eq!(s.repush_count().unwrap(), 0);
    assert_eq!(s.list(space, "note", false).unwrap().len(), 1);
}

/// A store from before the outbox noted what went up: its outbox changes may have gone up already with no answer
/// back, so after a restore they go again as changes the old server may have taken (#445). A change pushed and
/// answered as not taken doesn't.
#[test]
fn outbox_changes_from_before_the_upgrade_count_as_sent() {
    let path = std::env::temp_dir().join(format!("teisync-sent-{}.db", ChangeId::new_random()));
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let space = SpaceId::new_v7(1);
    let (old, answered) = {
        let mut s = Store::open(&path, schema.clone(), wall.clone()).unwrap();
        assert!(!s.note_backend_epoch([1; 16]).unwrap());
        let ((), old) = s.write(space, |w| w.create("note", [("body", "old".into())]).map(|_| ())).unwrap();
        let ((), answered) = s.write(space, |w| w.create("note", [("body", "answered".into())]).map(|_| ())).unwrap();
        (old.unwrap(), answered.unwrap())
    };
    // The outbox as a store from before the column had it.
    rusqlite::Connection::open(&path).unwrap().execute("ALTER TABLE _ts_outbox DROP COLUMN sent", []).unwrap();
    let mut s = Store::open(&path, schema, wall).unwrap();
    // One of them is answered as not taken (refused for now) on this server.
    s.not_taken(&[answered]).unwrap();
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    assert!(s.pushed_again(old).unwrap(), "may have gone up before");
    assert!(!s.pushed_again(answered).unwrap(), "answered as not taken");
    drop(s);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
