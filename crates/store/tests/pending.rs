//! Sign-out (#170): the pending summary, discarding pending changes, and the full local wipe.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{ChangeId, Clock, ErrorKind, Seq, SpaceId, Value};
use teisync_merge::MAX_CHANGE_OPS;
use teisync_schema::Schema;
use teisync_store::{NewUpload, PendingTarget, Store};

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
[collections.task.fields]
name  = { tag = 1, type = "text" }
views = { tag = 2, type = "i64", merge = "counter" }
[collections.prefs]
id = 2
kind = "kv"
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml(SCHEMA).unwrap())
}

fn clock() -> Arc<TestClock> {
    Arc::new(TestClock(AtomicU64::new(1_000)))
}

fn device() -> Store {
    Store::open_in_memory(schema(), clock()).unwrap()
}

/// Acknowledges every pending change of `space` as the server would, in order.
fn sync(store: &mut Store, space: SpaceId) {
    for cs in store.pending(space, 100).unwrap() {
        let seq = Seq(store.applied_seq(space).unwrap().0 + 1);
        store.ack(cs.change_id, seq).unwrap();
        store.apply_remote(space, &[(seq, cs)]).unwrap();
    }
}

#[test]
fn summary_lists_each_pending_change_with_what_it_touches() {
    let mut s = device();
    let (a, b) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let (task, c1) = s
        .write(a, |w| {
            w.mutation("task.add", 1, Value::Null);
            let t = w.create("task", [("name", "Draft".into())])?;
            w.set("task", t, "name", "Final")?;
            Ok(t)
        })
        .unwrap();
    let ((), c2) = s.write(b, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();
    assert_eq!(s.pending_count().unwrap(), 2);

    let summary = s.pending_summary().unwrap();
    assert_eq!(summary.len(), 2);
    assert_eq!(summary[0].change_id, c1.unwrap());
    assert_eq!(summary[0].space, a);
    assert_eq!(summary[0].mutation.as_deref(), Some("task.add"));
    assert!(summary[0].written_ms >= 1_000);
    assert_eq!(summary[0].touches.len(), 1, "one record, listed once for its two ops");
    assert_eq!(summary[0].touches[0].collection, "task");
    assert_eq!(summary[0].touches[0].target, PendingTarget::Record(task));
    assert_eq!(summary[1].change_id, c2.unwrap());
    assert_eq!(summary[1].mutation, None);
    assert_eq!(summary[1].touches[0].collection, "prefs");
    assert_eq!(summary[1].touches[0].target, PendingTarget::Key(b"units".to_vec()));

    sync(&mut s, a);
    assert_eq!(s.pending_count().unwrap(), 1);
    assert_eq!(s.pending_summary().unwrap()[0].space, b);
}

#[test]
fn discard_undoes_the_change_and_keeps_the_rest() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let (task, _) = s.write(space, |w| w.create("task", [("name", "Synced".into())])).unwrap();
    sync(&mut s, space);

    let ((), rename) = s.write(space, |w| w.set("task", task, "name", "Renamed")).unwrap();
    let ((), count) = s.write(space, |w| w.add("task", task, "views", 3)).unwrap();
    let (fresh, created) = s.write(space, |w| w.create("task", [("name", "New".into())])).unwrap();
    let ((), pref) = s.write(space, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();
    assert_eq!(s.pending_count().unwrap(), 4);
    assert!(s.writes_wait(space).unwrap() && !s.writes_wait(SpaceId::new_v7(2)).unwrap());

    let tags = s.discard_pending(&[rename.unwrap(), created.unwrap(), pref.unwrap(), ChangeId::new_random()]).unwrap();
    assert!(!tags.is_empty());
    let row = s.get(space, "task", task).unwrap().unwrap();
    assert_eq!(row.get("name"), Value::from("Synced"), "back to the confirmed value");
    assert_eq!(row.get("views"), Value::I64(3), "the change still pending stays");
    assert!(s.get(space, "task", fresh).unwrap().is_none(), "a discarded create is gone");
    assert_eq!(s.kv_get(space, "prefs", b"units").unwrap(), None);
    let left = s.pending_summary().unwrap();
    assert_eq!(left.iter().map(|p| p.change_id).collect::<Vec<_>>(), vec![count.unwrap()]);
    assert!(s.couldnt_sync().unwrap().is_empty(), "discarded, not refused");
    // The discarded changes keep their turns, empty: the server takes a device's changes in unbroken order.
    let outbox = s.pending(space, 10).unwrap();
    assert_eq!(outbox.iter().map(|c| c.device_seq.0).collect::<Vec<_>>(), vec![2, 3, 4, 5]);
    assert!(outbox.iter().filter(|c| c.change_id != count.unwrap()).all(|c| c.ops.is_empty() && c.mutation.is_none()));

    assert!(s.writes_wait(space).unwrap(), "the one left");
    let mut other = device();
    let ((), only) = other.write(space, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();
    other.discard_pending(&[only.unwrap()]).unwrap();
    assert!(!other.writes_wait(space).unwrap() && !other.pending(space, 1).unwrap().is_empty());

    // Discarding again, or what already synced, does nothing.
    assert!(s.discard_pending(&[rename.unwrap()]).unwrap().is_empty());
    sync(&mut s, space);
    assert_eq!(s.get(space, "task", task).unwrap().unwrap().get("views"), Value::I64(3));
}

#[test]
fn wipe_removes_the_database_files_and_keys() {
    let dir = std::env::temp_dir().join(format!("teisync-wipe-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("app.db");
    let space = SpaceId::new_v7(1);
    let mut s = Store::open(&path, schema(), clock()).unwrap();
    let device = s.device_id();
    let (task, _) = s.write(space, |w| w.create("task", [("name", "secret".into())])).unwrap();
    s.set_keyring_secret("device", b"sealed key material").unwrap();
    assert!(path.exists());

    s.wipe().unwrap();
    for suffix in ["", "-wal", "-shm"] {
        assert!(!dir.join(format!("app.db{suffix}")).exists(), "app.db{suffix} removed");
    }
    // The store goes on in memory, empty, with a new device id; nothing reaches the disk.
    assert_ne!(s.device_id(), device);
    assert!(s.get(space, "task", task).unwrap().is_none());
    assert_eq!(s.keyring_secret("device").unwrap(), None);
    assert_eq!(s.pending_count().unwrap(), 0);
    s.write(space, |w| w.create("task", [("name", "late".into())])).unwrap();
    assert!(!path.exists());

    // Opening the path again starts from nothing.
    let again = Store::open(&path, schema(), clock()).unwrap();
    assert!(again.get(space, "task", task).unwrap().is_none());
    assert_eq!(again.keyring_secret("device").unwrap(), None);
    drop(again);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn wipe_in_memory_empties_the_store() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    s.write(space, |w| w.kv_put("prefs", b"k", "v", None)).unwrap();
    s.wipe().unwrap();
    assert_eq!(s.kv_get(space, "prefs", b"k").unwrap(), None);
    assert_eq!(s.pending_count().unwrap(), 0);
}

#[test]
fn a_discarded_change_the_server_already_had_comes_back_with_the_stream() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let (task, change) = s.write(space, |w| w.create("task", [("name", "sent".into())])).unwrap();
    // It went up and the server took it, but the answer never came; then the person discarded it.
    let sent = s.pending(space, 1).unwrap().remove(0);
    s.discard_pending(&[change.unwrap()]).unwrap();
    assert!(s.get(space, "task", task).unwrap().is_none());
    // On the next push the server answers "duplicate": the turn is done, and the stream brings the change back.
    s.ack(change.unwrap(), Seq(1)).unwrap();
    assert_eq!(s.pending_count().unwrap(), 0);
    s.apply_remote(space, &[(Seq(1), sent)]).unwrap();
    assert_eq!(s.get(space, "task", task).unwrap().unwrap().get("name"), Value::from("sent"));
}

/// The stream may bring it back before the answer to the push of its turn.
#[test]
fn a_discarded_change_the_stream_brings_before_the_answer_shows() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let (task, change) = s.write(space, |w| w.create("task", [("name", "kept".into())])).unwrap();
    let sent = s.pending(space, 1).unwrap().remove(0);
    s.discard_pending(&[change.unwrap()]).unwrap();
    s.apply_remote(space, &[(Seq(1), sent)]).unwrap();
    assert_eq!(s.get(space, "task", task).unwrap().unwrap().get("name"), "kept".into());
    s.ack_duplicate(change.unwrap(), Seq(1)).unwrap();
    assert_eq!(s.get(space, "task", task).unwrap().unwrap().get("name"), "kept".into());
    assert_eq!(s.pending_count().unwrap(), 0);
}

#[test]
fn a_refused_discarded_change_leaves_no_couldnt_sync_entry() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let ((), change) = s.write(space, |w| w.kv_put("prefs", b"k", "v", None)).unwrap();
    s.discard_pending(&[change.unwrap()]).unwrap();
    s.reject(change.unwrap(), "invalid", "empty").unwrap();
    assert_eq!(s.couldnt_sync().unwrap(), vec![]);
    assert_eq!(s.pending(space, 10).unwrap(), vec![]);
}

#[test]
fn queued_uploads_count_until_done() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let blob = [7u8; 16];
    s.queue_upload(&NewUpload {
        blob,
        space,
        size: 3,
        objects: vec![],
        staged: "up/07".into(),
        field: None,
        media_type: None,
    })
    .unwrap();
    assert_eq!(s.pending_uploads().unwrap(), 1);
    s.upload_done(blob).unwrap();
    assert_eq!(s.pending_uploads().unwrap(), 0);
}

/// A device handing its account over (#126) closes its outbox: a write that would sync is refused and changes nothing,
/// a local space still takes writes, and once opened again writes sync as before.
#[test]
fn a_closed_outbox_refuses_writes_that_would_sync() {
    let mut s = device();
    let account = SpaceId::new_v7(1);
    let local = s.create_local_space("guest").unwrap();
    s.close_outbox(true);
    let refused = s.write(account, |w| w.create("task", [("name", "lost".into())]));
    assert!(matches!(refused, Err(teisync_store::StoreError::Invalid(_))), "{refused:?}");
    assert_eq!(s.pending_count().unwrap(), 0);
    assert_eq!(s.list(account, "task", false).unwrap().len(), 0, "nothing applied");
    let (kept, change) = s.write(local, |w| w.create("task", [("name", "kept".into())])).unwrap();
    assert_eq!(change, None, "local-only");
    assert!(s.get(local, "task", kept).unwrap().is_some());
    s.close_outbox(false);
    let (_, change) = s.write(account, |w| w.create("task", [("name", "synced".into())])).unwrap();
    assert!(change.is_some());
    assert_eq!(s.pending_count().unwrap(), 1);
}

/// A write of more ops than a server takes in one change fails at once and changes nothing; the next one goes on. What
/// never leaves the device has no limit.
#[test]
fn a_write_of_too_many_ops_is_refused_at_once() {
    let mut s = device();
    let space = SpaceId::new_v7(1);
    let names = |s: &mut Store, space, n: usize| {
        s.write(space, |w| (0..n).try_for_each(|i| w.create("task", [("name", format!("{i}").into())]).map(|_| ())))
    };
    let refused = names(&mut s, space, MAX_CHANGE_OPS + 1).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::TooLarge);
    assert_eq!(refused.to_string(), "a write of 10001 ops; at most 10000 go in one (write fewer records at a time)");
    assert_eq!((s.pending_count().unwrap(), s.list(space, "task", false).unwrap().len()), (0, 0));
    names(&mut s, space, MAX_CHANGE_OPS).unwrap();
    let sent = s.pending(space, 10).unwrap();
    assert_eq!((sent.len(), sent[0].device_seq.0, sent[0].ops.len()), (1, 1, MAX_CHANGE_OPS));

    let local = s.create_local_space("t").unwrap();
    names(&mut s, local, MAX_CHANGE_OPS + 1).unwrap();
}

/// A space the account is about to leave takes no writes that would sync, whatever others do, until whoever closed it
/// says that the account stays, or the server lists the account's spaces after it was asked; also after a restart.
#[test]
fn a_closed_space_refuses_writes_until_it_is_opened_or_dropped() {
    use teisync_foundation::{SpaceGrant, SpaceMode, SpaceStatus};
    use teisync_store::Leaving;
    let path = std::env::temp_dir().join(format!("teisync-closed-{}.db", ChangeId::new_random()));
    let open = || teisync_store::Store::open(&path, schema(), clock()).unwrap();
    let mut s = open();
    let (space, other) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let account = teisync_foundation::AccountId::new_random();
    let status = SpaceStatus::Active;
    let grant = SpaceGrant { space, kind: "t".into(), mode: SpaceMode::Private, status, role: 1, parent: None };
    let list = [grant];
    let write = |s: &mut teisync_store::Store, space| s.write(space, |w| w.create("task", [("name", "a".into())]));
    let refused = |s: &mut teisync_store::Store| matches!(write(s, space), Err(teisync_store::StoreError::Invalid(_)));
    s.set_grants(account, &list).unwrap();

    assert!(s.close_space(space).unwrap());
    assert!(!s.close_space(space).unwrap(), "someone else is at it");
    s.set_grants(account, &list).unwrap();
    assert!(refused(&mut s), "a list from before the answer");
    write(&mut s, other).unwrap();
    s.open_space(space).unwrap();
    write(&mut s, space).unwrap();

    // No answer, and still a member by the next list.
    assert!(s.close_space(space).unwrap());
    s.leave_unanswered(space).unwrap();
    assert!(refused(&mut s));
    s.set_grants(account, &list).unwrap();
    write(&mut s, space).unwrap();

    // Stopped before the answer: closed when it starts again, and whoever asks again takes it over.
    assert!(s.close_space(space).unwrap());
    drop(s);
    let mut s = open();
    assert_eq!(s.leaving(space), Some(Leaving::Unanswered));
    assert!(refused(&mut s));
    assert!(s.close_space(space).unwrap());

    // Out: closed until the device drops the space, and nobody asks again.
    s.space_left(space).unwrap();
    assert!(refused(&mut s) && !s.close_space(space).unwrap());
    s.set_grants(account, &[]).unwrap();
    assert_eq!(s.leaving(space), Some(Leaving::Gone));
    write(&mut s, space).unwrap();
    // Back in it later.
    s.set_grants(account, &list).unwrap();
    assert_eq!(s.leaving(space), None);
    drop(s);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
