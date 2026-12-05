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
[collections.bike]
id = 1
[collections.bike.fields]
name     = { tag = 1, type = "text" }
odometer = { tag = 2, type = "i64", merge = "max" }
rides    = { tag = 3, type = "i64", merge = "counter" }
tags     = { tag = 4, type = "set<text>" }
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
        .list(space, "bike", false)
        .unwrap()
        .into_iter()
        .chain(s.list(space, "bike", true).unwrap())
        .map(|r| (r.id.as_bytes().to_vec(), r.deleted, r.fields.into_iter().collect()))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

#[test]
fn two_devices_converge_after_offline_edits() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let mut a = device(1_000);
    let mut b = device(1_000);

    let (bike, _) =
        a.write(space, |w| w.create("bike", [("name", "Commuter".into()), ("odometer", 100i64.into())])).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    assert_eq!(b.get(space, "bike", bike).unwrap().unwrap().get("name"), Value::from("Commuter"));

    // Both offline: concurrent edits.
    a.write(space, |w| {
        w.set("bike", bike, "name", "Daily")?;
        w.set("bike", bike, "odometer", 250i64)?;
        w.add("bike", bike, "rides", 2)?;
        w.set_add("bike", bike, "tags", "city")?;
        w.kv_put("prefs", b"units", "km", None)
    })
    .unwrap();
    b.write(space, |w| {
        w.set("bike", bike, "odometer", 240i64)?;
        w.add("bike", bike, "rides", 3)?;
        w.set_add("bike", bike, "tags", "touring")?;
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
    let row = a.get(space, "bike", bike).unwrap().unwrap();
    assert_eq!(row.get("odometer"), Value::I64(250));
    assert_eq!(row.get("rides"), Value::I64(5));
    assert_eq!(row.get("tags"), Value::List(vec!["city".into(), "touring".into()]));
    assert_eq!(a.kv_get(space, "prefs", b"units").unwrap(), b.kv_get(space, "prefs", b"units").unwrap());
    assert!(a.pending(space, 10).unwrap().is_empty() && b.pending(space, 10).unwrap().is_empty());

    // Typed columns are real SQL.
    let hits = a.query("SELECT name, odometer FROM c_bike WHERE odometer > ?1", &[Value::I64(200)]).unwrap();
    assert_eq!(hits, vec![vec![Value::from("Daily"), Value::I64(250)]]);
    let by_name = a.query("SELECT odometer FROM c_bike WHERE name = ?1", &[Value::from("Daily")]).unwrap();
    assert_eq!(by_name, vec![vec![Value::I64(250)]], "text arguments bind as text");
    assert_eq!(a.query("SELECT count(*) FROM c_points", &[]).unwrap(), vec![vec![Value::I64(1)]]);
    assert!(a.query("DELETE FROM c_bike", &[]).is_err());

    // A delete converges too.
    b.write(space, |w| w.delete("bike", bike)).unwrap();
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    assert!(a.get(space, "bike", bike).unwrap().unwrap().deleted);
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

    let (keep, _) = a.write(space, |w| w.create("bike", [("name", "Keep".into())])).unwrap();
    let (bad, change) = a.write(space, |w| w.create("bike", [("name", "Duplicate".into())])).unwrap();
    a.ack(a.pending(space, 1).unwrap()[0].change_id, Seq(1)).unwrap();

    a.reject(change.unwrap(), "invalid", "name taken").unwrap();
    assert!(a.get(space, "bike", bad).unwrap().is_none());
    assert_eq!(a.couldnt_sync().unwrap().len(), 1);
    assert_eq!(a.get(space, "bike", keep).unwrap().unwrap().get("name"), Value::from("Keep"));

    // The server re-ran a mutation and changed the name it wrote.
    let ((), ch) = a.write(space, |w| w.set("bike", keep, "name", "keep ")).unwrap();
    let coll = a.schema().collection("bike").unwrap().id;
    let tag = a.schema().collection("bike").unwrap().fields["name"].tag;
    a.rewritten(ch.unwrap(), Seq(2), vec![Op::Set { coll, rec: keep, tag, value: "Keep".into() }]).unwrap();
    assert_eq!(a.get(space, "bike", keep).unwrap().unwrap().get("name"), Value::from("Keep"));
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
    let (bike, _) = a
        .write(space, |w| {
            let id = w.create("bike", [("name", "x".into()), ("rides", 5i64.into())])?;
            w.add("bike", id, "rides", 2)?;
            w.add("bike", id, "rides", -1)?;
            Ok(id)
        })
        .unwrap();
    assert_eq!(a.get(space, "bike", bike).unwrap().unwrap().get("rides"), Value::I64(6));
    a.write(space, |w| {
        w.add("bike", bike, "rides", 3)?;
        w.add("bike", bike, "rides", 4)
    })
    .unwrap();
    assert_eq!(a.get(space, "bike", bike).unwrap().unwrap().get("rides"), Value::I64(13));
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    assert_eq!(b.get(space, "bike", bike).unwrap().unwrap().get("rides"), Value::I64(13));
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
    let bike = teisync_foundation::RecordId::from_bytes([3; 16]);
    // a deletes early; b restores later (a newer stamp); b hears of the delete only afterwards.
    a.write(space, |w| w.delete("bike", bike)).unwrap();
    b.write(space, |w| w.restore("bike", bike)).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    assert!(!b.get(space, "bike", bike).unwrap().unwrap().deleted, "the newer restore wins");
    assert_eq!(snapshot(&a, space), snapshot(&b, space));
}
