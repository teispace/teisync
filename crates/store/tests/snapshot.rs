//! Taking a bootstrap snapshot (design §6.5): pages in order, a stale page refused, the outbox kept on top, and
//! records the snapshot didn't name dropped at the end unless a local change still waits on them.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{
    ChangeId, Clock, CollectionId, DeviceId, FieldTag, Hlc, RecordId, Seq, SpaceId, Stamp, Value,
};
use teisync_merge::{DeletePolicy, Op, Record};
use teisync_schema::Schema;
use teisync_store::{SnapshotTook, Store};

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
fields = { title = { tag = 1, type = "text" } }
"#;
const TASK: CollectionId = CollectionId(1);

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn task(id: RecordId, title: &str) -> Record {
    let mut r = Record::new(TASK, id);
    let op = Op::Create { coll: TASK, rec: id, fields: vec![(FieldTag(1), Value::from(title))] };
    let stamp = Stamp::new(Hlc::new(1, 0), DeviceId::new_random());
    r.apply(&op, stamp, ChangeId::new_random(), &|_| None, DeletePolicy::DeleteWins).unwrap();
    r
}

fn titles(s: &Store, space: SpaceId) -> Vec<String> {
    let mut t: Vec<String> = s
        .list(space, "task", false)
        .unwrap()
        .into_iter()
        .map(|r| match r.get("title") {
            Value::Text(t) => t,
            v => format!("{v:?}"),
        })
        .collect();
    t.sort();
    t
}

#[test]
fn a_snapshot_replaces_what_the_server_forgot_and_keeps_the_outbox() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall).unwrap();
    let space = SpaceId::new_v7(1);
    let (a, b, forgotten) = (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3));
    // What the device holds before: `forgotten` the server no longer has; a local, unconfirmed edit to it waits;
    // `gone` is confirmed and nothing waits on it.
    let gone = RecordId::new_v7(4);
    let start =
        s.apply_snapshot(space, Seq(5), true, b"p0", b"p1", &[task(forgotten, "old"), task(gone, "gone")], false);
    assert_eq!(start.unwrap(), SnapshotTook::Done);
    s.write(space, |x| x.set("task", forgotten, "title", "mine")).unwrap();
    let (local, _) = s.write(space, |x| x.create("task", [("title", "local".into())])).unwrap();
    assert_eq!(s.applied_seq(space).unwrap(), Seq(5));

    // A new snapshot at 9: first page, then a page that doesn't follow on (refused), then the last.
    let took = s.apply_snapshot(space, Seq(9), true, b"", b"x1", &[task(a, "a")], true).unwrap();
    assert_eq!(took, SnapshotTook::More);
    assert_eq!(
        s.apply_snapshot(space, Seq(9), false, b"zz", b"x2", &[task(b, "b")], false).unwrap(),
        SnapshotTook::Stale
    );
    assert_eq!(
        s.apply_snapshot(space, Seq(8), false, b"x1", b"x2", &[task(b, "b")], false).unwrap(),
        SnapshotTook::Stale
    );
    assert_eq!(s.applied_seq(space).unwrap(), Seq(5), "nothing moves until the last page");
    assert_eq!(
        s.apply_snapshot(space, Seq(9), false, b"x1", b"x2", &[task(b, "b")], false).unwrap(),
        SnapshotTook::Done
    );

    // `gone` went; `forgotten` stays because the device's edit to it waits; the local record stays.
    assert_eq!(titles(&s, space), vec!["a", "b", "local", "mine"]);
    assert!(s.get(space, "task", gone).unwrap().is_none());
    assert!(s.get(space, "task", local).unwrap().is_some());
    assert_eq!(s.applied_seq(space).unwrap(), Seq(9));
    assert_eq!(s.pending(space, 10).unwrap().len(), 2, "the outbox is kept to push again");
    // A page after the last one is refused: the snapshot is over.
    assert_eq!(s.apply_snapshot(space, Seq(9), false, b"x2", b"x3", &[], false).unwrap(), SnapshotTook::Stale);
}
