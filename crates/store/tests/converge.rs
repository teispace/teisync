//! B1 quick test: two devices converge through a fake server (design §13).
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use teisync_foundation::{Clock, Seq, SpaceId, Value};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
[collections.task.fields]
name     = { tag = 1, type = "text" }
score    = { tag = 2, type = "i64", merge = "max" }
views    = { tag = 3, type = "i64", merge = "counter" }
tags     = { tag = 4, type = "set<text>" }
lat      = { tag = 5, type = "f64", merge_group = "position" }
lon      = { tag = 6, type = "f64", merge_group = "position" }
best     = { tag = 7, type = "i64", merge = "max", resettable = true }
handle   = { tag = 8, type = "text", merge = "first_wins" }
votes    = { tag = 9, type = "map<i64>", merge = "map<counter>" }
reacts   = { tag = 10, type = "map<set<text>>", merge = "map<set>" }
[collections.prefs]
id = 2
kind = "kv"
[collections.points]
id = 3
kind = "append"
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

/// A server that only orders change sets per space.
#[derive(Default)]
struct FakeServer {
    log: Vec<(Seq, ChangeSet)>,
}

impl FakeServer {
    fn push(&mut self, store: &mut Store, space: SpaceId) {
        for cs in store.pending(space, 100).unwrap() {
            let seq = Seq(self.log.len() as u64 + 1);
            self.log.push((seq, cs.clone()));
            store.ack(cs.change_id, seq).unwrap();
        }
    }

    fn pull(&self, store: &mut Store, space: SpaceId) {
        let from = store.applied_seq(space).unwrap();
        let tail: Vec<_> = self.log.iter().filter(|(s, _)| *s > from).cloned().collect();
        store.apply_remote(space, &tail).unwrap();
    }

    fn sync(&mut self, store: &mut Store, space: SpaceId) {
        self.push(store, space);
        self.pull(store, space);
    }
}

fn device(start_ms: u64) -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(start_ms)))).unwrap()
}

type Snapshot = Vec<(Vec<u8>, bool, Vec<(String, Value)>)>;

fn snapshot(s: &Store, space: SpaceId) -> Snapshot {
    let mut rows: Vec<_> = s
        .list(space, "task", false)
        .unwrap()
        .into_iter()
        .chain(s.list(space, "task", true).unwrap())
        .map(|r| (r.id.as_bytes().to_vec(), r.deleted, r.fields.into_iter().collect()))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// A resettable `max` (design §4.2): a reset beats every value written before it, larger or not, on both devices,
/// whichever order they hear of the writes in; a set that had seen it merges as `max` again.
#[test]
fn a_reset_beats_the_values_before_it() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(1_000);
    let (task, _) = a.write(space, |w| w.create("task", [("best", 40.into())])).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    let best = |s: &Store| s.get(space, "task", task).unwrap().unwrap().get("best");

    // Offline: `a` starts a new season at 5, `b` (which hadn't seen it) records 90.
    a.write(space, |w| w.reset("task", task, "best", 5)).unwrap();
    assert!(matches!(&a.pending(space, 10).unwrap()[0].ops[..], [Op::Reset { generation: 1, .. }]));
    b.write(space, |w| w.set("task", task, "best", 90)).unwrap();
    assert!(matches!(&b.pending(space, 10).unwrap()[0].ops[..], [Op::Reset { generation: 0, .. }]));
    assert_eq!(best(&b), Value::I64(90));
    for _ in 0..2 {
        server.sync(&mut b, space);
        server.sync(&mut a, space);
    }
    assert_eq!((best(&a), best(&b)), (Value::I64(5), Value::I64(5)), "the reset wins over the larger old value");

    // In the new season the field is a `max` again; a smaller set loses.
    b.write(space, |w| w.set("task", task, "best", 12)).unwrap();
    a.write(space, |w| w.set("task", task, "best", 7)).unwrap();
    for _ in 0..2 {
        server.sync(&mut a, space);
        server.sync(&mut b, space);
    }
    assert_eq!((best(&a), best(&b)), (Value::I64(12), Value::I64(12)));
    assert_eq!(snapshot(&a, space), snapshot(&b, space));

    // Only a resettable field resets, and only on a record the device holds (it can't see the generation of
    // one it doesn't).
    assert!(a.write(space, |w| w.reset("task", task, "score", 1)).is_err());
    let mut c = device(1_000);
    assert!(c.write(space, |w| w.reset("task", task, "best", 1)).is_err());
    assert!(c.write(space, |w| w.set("task", task, "best", 1)).is_err());

    // A reset aimed at a plain `max` (which the server refuses) is skipped on every device alike.
    a.write(space, |w| w.set("task", task, "score", 3)).unwrap();
    server.sync(&mut a, space);
    let score = teisync_foundation::FieldTag(2);
    let rogue = ChangeSet {
        change_id: teisync_foundation::ChangeId::new_random(),
        device_id: teisync_foundation::DeviceId::new_random(),
        ops: vec![Op::Reset {
            coll: teisync_foundation::CollectionId(1),
            rec: task,
            tag: score,
            generation: 9,
            value: 1.into(),
        }],
        ..server.log[0].1.clone()
    };
    let seq = Seq(server.log.len() as u64 + 1);
    server.log.push((seq, rogue));
    server.pull(&mut a, space);
    assert_eq!(a.get(space, "task", task).unwrap().unwrap().get("score"), Value::I64(3));
}

/// `map<counter>` and `map<set>` (design §4.2): each key is a counter or a set. Offline adds to one key all count,
/// a create's keys count once, an add wins over a remove that hadn't seen it, and undo takes a change back key by key.
#[test]
fn counter_and_set_maps_converge_key_by_key() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(1_000);
    let votes0 = Value::Map([("yes".to_owned(), Value::I64(1))].into());
    let reacts0 = Value::Map([("up".to_owned(), Value::List(vec!["ana".into()]))].into());
    let (task, _) = a.write(space, |w| w.create("task", [("votes", votes0), ("reacts", reacts0)])).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    let get = |s: &Store, f: &str| s.get(space, "task", task).unwrap().unwrap().get(f);

    // Offline: both vote yes (one twice in one change), `b` votes no; `a` takes back Ana's 👍 while `b` adds Bo's
    // and then Ana's again (an add `a` hadn't seen).
    a.write(space, |w| {
        w.map_add("task", task, "votes", "yes", 1)?;
        w.map_add("task", task, "votes", "yes", 2)?;
        w.map_set_remove("task", task, "reacts", "up", "ana")
    })
    .unwrap();
    assert!(matches!(
        &a.pending(space, 10).unwrap()[0].ops[..],
        [Op::MapAdd { delta: 3, .. }, Op::MapSetRemove { .. }]
    ));
    b.write(space, |w| {
        w.map_add("task", task, "votes", "yes", 1)?;
        w.map_add("task", task, "votes", "no", -1)?;
        w.map_set_add("task", task, "reacts", "up", "bo")?;
        w.map_set_add("task", task, "reacts", "heart", "ana")
    })
    .unwrap();
    for _ in 0..2 {
        server.sync(&mut a, space);
        server.sync(&mut b, space);
    }
    let votes = Value::Map([("no".to_owned(), Value::I64(-1)), ("yes".to_owned(), Value::I64(5))].into());
    assert_eq!((get(&a, "votes"), get(&b, "votes")), (votes.clone(), votes));
    let reacts = Value::Map(
        [("heart".to_owned(), Value::List(vec!["ana".into()])), ("up".to_owned(), Value::List(vec!["bo".into()]))]
            .into(),
    );
    assert_eq!((get(&a, "reacts"), get(&b, "reacts")), (reacts.clone(), reacts));
    assert_eq!(snapshot(&a, space), snapshot(&b, space));

    // Only their own ops write them: no plain add, put or delete of a key.
    assert!(a.write(space, |w| w.add("task", task, "votes", 1)).is_err());
    assert!(a.write(space, |w| w.put("task", task, "votes", "yes", 1)).is_err());
    assert!(a.write(space, |w| w.del_key("task", task, "reacts", "up")).is_err());
    assert!(a.write(space, |w| w.set_add("task", task, "reacts", "x")).is_err());
    assert!(a.write(space, |w| w.map_add("task", task, "reacts", "up", 1)).is_err());
    assert!(a.write(space, |w| w.map_set_add("task", task, "votes", "yes", "x")).is_err());
}

/// `first_wins` (design §4.2): the server's order decides, whatever order devices hear of the claims in. Each device
/// shows its own claim while it is pending; the loser finds out when its change comes back with its seq, even when its
/// ack runs ahead of the earlier change in the stream.
#[test]
fn the_first_claim_in_the_servers_order_wins() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(5_000);
    let (task, _) = a.write(space, |w| w.create("task", [("name", "t".into())])).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    let handle = |s: &Store| s.get(space, "task", task).unwrap().unwrap().get("handle");

    // Offline, both claim; `b`'s stamp is later but `a` reaches the server first. Each shows its own, tentatively.
    let ((), mine) = b.write(space, |w| w.set("task", task, "handle", "bee")).unwrap();
    a.write(space, |w| w.set("task", task, "handle", "ann")).unwrap();
    assert_eq!((handle(&a), handle(&b)), ("ann".into(), "bee".into()));
    server.push(&mut a, space);
    assert_eq!(handle(&a), "ann".into(), "acked: still a's");
    // `b`'s ack (seq 3) runs ahead of `a`'s change (seq 2) in its stream: it holds the field for now.
    server.push(&mut b, space);
    assert_eq!(handle(&b), "bee".into());
    assert_eq!(b.lost_claims().unwrap(), vec![]);
    server.pull(&mut b, space);
    server.pull(&mut a, space);
    assert_eq!((handle(&a), handle(&b)), ("ann".into(), "ann".into()), "the lowest seq wins on both");
    let lost = b.lost_claims().unwrap();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert_eq!(
        (lost[0].change, lost[0].field.as_str(), &lost[0].value, &lost[0].winner),
        (mine.unwrap(), "handle", &Value::from("bee"), &Value::from("ann"))
    );
    assert_eq!(a.lost_claims().unwrap(), vec![]);

    // A later claim, with the field held, loses as soon as its change comes back; a null claims nothing.
    let ((), late) = b.write(space, |w| w.set("task", task, "handle", "bob")).unwrap();
    b.write(space, |w| w.set("task", task, "handle", Value::Null)).unwrap();
    assert_eq!(handle(&b), "ann".into(), "a pending claim ranks after every sequenced one");
    server.sync(&mut b, space);
    let lost: Vec<_> = b.lost_claims().unwrap().into_iter().map(|l| l.change).collect();
    assert_eq!(lost, vec![mine.unwrap(), late.unwrap()]);
    b.dismiss_lost_claims(&lost).unwrap();
    assert_eq!(b.lost_claims().unwrap(), vec![]);

    // A loss is told once: dismissed, it doesn't come back when the stream brings the change after its ack.
    b.write(space, |w| w.set("task", task, "handle", "zed")).unwrap();
    server.push(&mut b, space);
    let lost: Vec<_> = b.lost_claims().unwrap().into_iter().map(|l| l.change).collect();
    assert_eq!(lost.len(), 1);
    b.dismiss_lost_claims(&lost).unwrap();
    server.pull(&mut b, space);
    assert_eq!(b.lost_claims().unwrap(), vec![]);

    // Claiming the value the field already holds again (a form saved twice) loses nothing.
    a.write(space, |w| w.set("task", task, "handle", "ann")).unwrap();
    server.sync(&mut a, space);
    assert_eq!(a.lost_claims().unwrap(), vec![]);
    server.pull(&mut b, space);
    assert_eq!(snapshot(&a, space), snapshot(&b, space));
}

/// A merge group (design §4.2): each device writes one half of the position offline, and the halves never mix.
#[test]
fn a_merge_group_never_mixes_two_writes() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(1_000);
    let (task, _) = a.write(space, |w| w.create("task", [("lat", 1.0.into())])).unwrap();
    let created = &a.pending(space, 10).unwrap()[0].ops;
    assert!(
        matches!(&created[..], [Op::Create { fields, .. }] if fields.len() == 2),
        "the rest of the group joins the create, so the change stays a create: {created:?}"
    );
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    let pos = |s: &Store| {
        let row = s.get(space, "task", task).unwrap().unwrap();
        (row.get("lat"), row.get("lon"))
    };
    // The create wrote the whole group: the half it left out is null.
    assert_eq!(pos(&b), (Value::F64(1.0), Value::Null));

    a.write(space, |w| w.set("task", task, "lat", 2.0)).unwrap();
    b.write(space, |w| w.set("task", task, "lon", 3.0)).unwrap();
    let sent = b.pending(space, 10).unwrap();
    let tags: Vec<u32> = sent[0].ops.iter().filter_map(Op::tag).map(|t| t.0).collect();
    assert_eq!(tags, vec![6, 5], "the write carries the rest of the group, as the device shows it");
    for _ in 0..2 {
        server.sync(&mut b, space);
        server.sync(&mut a, space);
    }
    assert_eq!(pos(&a), pos(&b));
    let mixed = (Value::F64(2.0), Value::F64(3.0));
    assert_ne!(pos(&a), mixed, "one write's position wins whole");
    assert!([(Value::F64(2.0), Value::Null), (Value::F64(1.0), Value::F64(3.0))].contains(&pos(&a)), "{:?}", pos(&a));

    // A device that doesn't hold the record can't fill in the rest: it writes the whole group.
    let unknown = teisync_foundation::RecordId::new_v7(5);
    let e = a.write(space, |w| w.set("task", unknown, "lat", 1.0)).unwrap_err();
    assert!(e.to_string().contains("lon"), "{e}");
    a.write(space, |w| {
        w.set("task", unknown, "lat", 1.0)?;
        w.set("task", unknown, "lon", 2.0)
    })
    .unwrap();
}

#[test]
fn two_devices_converge_after_offline_edits() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(1_000);

    let (task, _) = a.write(space, |w| w.create("task", [("name", "Draft".into()), ("score", 100i64.into())])).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    assert_eq!(b.get(space, "task", task).unwrap().unwrap().get("name"), Value::from("Draft"));

    // Both offline: concurrent edits.
    a.write(space, |w| {
        w.set("task", task, "name", "Final")?;
        w.set("task", task, "score", 250i64)?;
        w.add("task", task, "views", 2)?;
        w.set_add("task", task, "tags", "home")?;
        w.kv_put("prefs", b"units", "km", None)
    })
    .unwrap();
    b.write(space, |w| {
        w.set("task", task, "score", 240i64)?;
        w.add("task", task, "views", 3)?;
        w.set_add("task", task, "tags", "work")?;
        w.kv_put("prefs", b"units", "mi", None)?;
        w.append("points", vec![Value::F64(27.7), Value::F64(85.3)]).map(|_| ())
    })
    .unwrap();
    assert_eq!(a.pending(space, 10).unwrap().len(), 1);

    // Back online, in either order, more than once.
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    server.sync(&mut a, space);

    assert_eq!(snapshot(&a, space), snapshot(&b, space));
    let row = a.get(space, "task", task).unwrap().unwrap();
    assert_eq!(row.get("score"), Value::I64(250));
    assert_eq!(row.get("views"), Value::I64(5));
    assert_eq!(row.get("tags"), Value::List(vec!["home".into(), "work".into()]));
    assert_eq!(a.kv_get(space, "prefs", b"units").unwrap(), b.kv_get(space, "prefs", b"units").unwrap());
    assert!(a.pending(space, 10).unwrap().is_empty() && b.pending(space, 10).unwrap().is_empty());

    // Typed columns are real SQL.
    let hits = a.query("SELECT name, score FROM c_task WHERE score > ?1", &[Value::I64(200)]).unwrap();
    assert_eq!(hits, vec![vec![Value::from("Final"), Value::I64(250)]]);
    let by_name = a.query("SELECT score FROM c_task WHERE name = ?1", &[Value::from("Final")]).unwrap();
    assert_eq!(by_name, vec![vec![Value::I64(250)]], "text arguments bind as text");
    assert_eq!(a.query("SELECT count(*) FROM c_points", &[]).unwrap(), vec![vec![Value::I64(1)]]);
    assert!(a.query("DELETE FROM c_task", &[]).is_err());

    // A delete converges too.
    b.write(space, |w| w.delete("task", task)).unwrap();
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    assert!(a.get(space, "task", task).unwrap().unwrap().deleted);
    assert_eq!(snapshot(&a, space), snapshot(&b, space));
}

#[test]
fn rejected_and_rewritten_changes_are_undone_cleanly() {
    let space = SpaceId::new_v7(1);
    let mut a = device(1_000);
    let seen = Arc::new(Mutex::new(0));
    let seen2 = seen.clone();
    a.on_change(move |t| {
        *seen2.lock().unwrap() += t.records.values().map(std::collections::BTreeSet::len).sum::<usize>();
    });

    let (keep, _) = a.write(space, |w| w.create("task", [("name", "Keep".into())])).unwrap();
    let (bad, change) = a.write(space, |w| w.create("task", [("name", "Duplicate".into())])).unwrap();
    a.ack(a.pending(space, 1).unwrap()[0].change_id, Seq(1)).unwrap();

    a.reject(change.unwrap(), "invalid", "name taken").unwrap();
    assert!(a.get(space, "task", bad).unwrap().is_none());
    assert_eq!(a.couldnt_sync().unwrap().len(), 1);
    assert_eq!(a.get(space, "task", keep).unwrap().unwrap().get("name"), Value::from("Keep"));

    // The server re-ran a mutation and changed the name it wrote.
    let ((), ch) = a.write(space, |w| w.set("task", keep, "name", "keep ")).unwrap();
    let coll = a.schema().collection("task").unwrap().id;
    let tag = a.schema().collection("task").unwrap().fields["name"].tag;
    a.rewritten(ch.unwrap(), Seq(2), vec![Op::Set { coll, rec: keep, tag, value: "Keep".into() }]).unwrap();
    assert_eq!(a.get(space, "task", keep).unwrap().unwrap().get("name"), Value::from("Keep"));
    assert_eq!(a.pending(space, 10).unwrap(), vec![]);
    assert!(*seen.lock().unwrap() >= 4);
}

#[test]
fn outbox_and_device_survive_a_restart() {
    let path = std::env::temp_dir().join(format!("teisync-store-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let space = SpaceId::new_v7(1);
    let device = {
        let mut s = Store::open(&path, schema.clone(), Arc::new(TestClock(AtomicU64::new(5)))).unwrap();
        s.write(space, |w| w.kv_put("prefs", b"theme", "dark", None)).unwrap();
        s.device_id()
    };
    let s = Store::open(&path, schema, Arc::new(TestClock(AtomicU64::new(1)))).unwrap();
    assert_eq!(s.device_id(), device);
    assert_eq!(s.pending(space, 10).unwrap().len(), 1);
    assert_eq!(s.kv_get(space, "prefs", b"theme").unwrap(), Some("dark".into()));
    drop(s);
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", path.display()));
    }
}

/// Regression: two `add`s to one counter in one transaction showed only the last delta on the writing device
/// (each wrote the change's one delta slot), while the server summed them. The same with a create's initial value.
#[test]
fn adds_in_one_transaction_sum_on_the_writer_too() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(1_000);
    let (task, _) = a
        .write(space, |w| {
            let id = w.create("task", [("name", "x".into()), ("views", 5i64.into())])?;
            w.add("task", id, "views", 2)?;
            w.add("task", id, "views", -1)?;
            Ok(id)
        })
        .unwrap();
    assert_eq!(a.get(space, "task", task).unwrap().unwrap().get("views"), Value::I64(6));
    a.write(space, |w| {
        w.add("task", task, "views", 3)?;
        w.add("task", task, "views", 4)
    })
    .unwrap();
    assert_eq!(a.get(space, "task", task).unwrap().unwrap().get("views"), Value::I64(13));
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    assert_eq!(b.get(space, "task", task).unwrap().unwrap().get("views"), Value::I64(13));
    assert_eq!(snapshot(&a, space), snapshot(&b, space));
}

/// Regression (#99): a transaction that created a record twice and then added to its counter showed the create's
/// value plus the add on the writing device, but the add joined the second create, which other devices skipped
/// (the change had already counted), so they held a different total. Now every contribution of a change to a
/// counter counts, as one sum, on every device.
#[test]
fn a_second_create_and_an_add_in_one_transaction_converge() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(1_000);
    let id = teisync_foundation::RecordId::derived(space, teisync_foundation::CollectionId(1), &[3]);
    a.write(space, |w| {
        w.create_with_id("task", id, [("name", "x".into()), ("views", 1i64.into())])?;
        w.create_with_id("task", id, [("name", "y".into()), ("views", 1i64.into())])?;
        w.add("task", id, "views", 3)
    })
    .unwrap();
    assert_eq!(a.get(space, "task", id).unwrap().unwrap().get("views"), Value::I64(5));
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    assert_eq!(b.get(space, "task", id).unwrap().unwrap().get("views"), Value::I64(5));
    assert_eq!(snapshot(&a, space), snapshot(&b, space));
}

/// Regression: a record holding only a restore (it arrived before the record's create) lost its row, and with it
/// the restore's stamp, so an older delete arriving next deleted it on this device but not on others.
#[test]
fn a_restore_before_the_create_keeps_its_stamp() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(5_000);
    let task = teisync_foundation::RecordId::from_bytes([3; 16]);
    // a deletes early; b restores later (a newer stamp); b hears of the delete only afterwards.
    a.write(space, |w| w.delete("task", task)).unwrap();
    b.write(space, |w| w.restore("task", task)).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    assert!(!b.get(space, "task", task).unwrap().unwrap().deleted, "the newer restore wins");
    assert_eq!(snapshot(&a, space), snapshot(&b, space));
}

/// Design §14.1: two devices that make the one record for a key while offline end up with one record, its fields
/// merged by kind; once a device holds it, ensuring it again leaves its edits.
#[test]
fn offline_ensures_of_one_key_converge_to_one_record() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(5_000);
    let (ida, _) =
        a.write(space, |w| w.ensure("task", b"settings", [("name", "a".into()), ("views", 1i64.into())])).unwrap();
    let (idb, _) =
        b.write(space, |w| w.ensure("task", b"settings", [("name", "b".into()), ("views", 2i64.into())])).unwrap();
    assert_eq!(ida, idb, "every device derives the same id");
    assert_eq!(a.write(space, |w| w.derived_id("task", b"settings")).unwrap().0, ida);
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    let row = a.get(space, "task", ida).unwrap().unwrap();
    assert_eq!(row.get("name"), Value::from("b"), "lww: the later create's value");
    assert_eq!(row.get("views"), Value::I64(3), "a counter counts both creates");
    assert_eq!(a.list(space, "task", false).unwrap().len(), 1, "one record");
    assert_eq!(snapshot(&a, space), snapshot(&b, space));

    // Held now: ensuring it again changes nothing, so an edit stays.
    a.write(space, |w| w.set("task", ida, "name", "edited")).unwrap();
    let (again, change) = a.write(space, |w| w.ensure("task", b"settings", [("name", "default".into())])).unwrap();
    assert_eq!((again, change), (ida, None), "nothing written");
    assert_eq!(a.get(space, "task", ida).unwrap().unwrap().get("name"), Value::from("edited"));
    assert!(a.write(space, |w| w.ensure("prefs", b"k", [])).is_err(), "only table collections");

    // A set on the derived id that arrives before any create leaves a row that is not the record yet: ensure makes it.
    let other = b.write(space, |w| w.derived_id("task", b"other")).unwrap().0;
    b.write(space, |w| w.set("task", other, "name", "early")).unwrap();
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    let (made, change) = a.write(space, |w| w.ensure("task", b"other", [("score", 7i64.into())])).unwrap();
    assert_eq!(made, other);
    assert!(change.is_some(), "created");
    assert_eq!(a.get(space, "task", other).unwrap().unwrap().get("score"), Value::I64(7));
}
