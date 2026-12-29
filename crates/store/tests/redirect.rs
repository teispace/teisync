//! Redirects (design §4.3): duplicates made offline point at the record that stands for them, and every device
//! resolves them the same way on read.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{Clock, RecordId, Seq, SpaceId, Value};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_store::{Snippet, Store};

const SCHEMA: &str = r#"
version = 1
[collections.bike]
id = 1
fts = ["name"]
[collections.bike.fields]
name  = { tag = 1, type = "text" }
km    = { tag = 2, type = "i64", merge = "counter" }
[collections.ride]
id = 2
[collections.ride.fields]
bike  = { tag = 1, type = "ref<bike>" }
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Default)]
struct FakeServer {
    log: Vec<(Seq, ChangeSet)>,
}

impl FakeServer {
    fn sync(&mut self, store: &mut Store, space: SpaceId) {
        for cs in store.pending(space, 100).unwrap() {
            let seq = Seq(self.log.len() as u64 + 1);
            self.log.push((seq, cs.clone()));
            store.ack(cs.change_id, seq).unwrap();
        }
        let from = store.applied_seq(space).unwrap();
        let tail: Vec<_> = self.log.iter().filter(|(s, _)| *s > from).cloned().collect();
        store.apply_remote(space, &tail).unwrap();
    }
}

fn device(start_ms: u64) -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(start_ms)))).unwrap()
}

fn id(b: u8) -> RecordId {
    RecordId::from_bytes([b; 16])
}

/// What a device shows of the bikes: each id with the id it resolves to and the name `get` answers with.
fn shown(s: &Store, space: SpaceId, ids: &[RecordId]) -> Vec<(RecordId, RecordId, Value)> {
    ids.iter()
        .map(|&i| (i, s.resolve(space, "bike", i).unwrap(), s.get(space, "bike", i).unwrap().unwrap().get("name")))
        .collect()
}

/// Two offline creates of one bike under different ids; one device redirects the larger id to the smaller. Every
/// device converges: the loser is hidden from lists and search, a read of it answers with the winner, and a ride's
/// reference to it resolves to the winner, through a chain too.
#[test]
fn offline_duplicates_converge_through_a_redirect() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let (mut a, mut b, mut c) = (device(1_000), device(5_000), device(9_000));
    let (small, big, third) = (id(1), id(2), id(3));
    a.write(space, |w| w.create_with_id("bike", small, [("name", "trek".into()), ("km", 10i64.into())])).unwrap();
    b.write(space, |w| w.create_with_id("bike", big, [("name", "trek 2".into()), ("km", 5i64.into())])).unwrap();
    b.write(space, |w| w.create("ride", [("bike", Value::Uuid(*big.as_bytes()))])).unwrap();
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    assert_eq!(a.list(space, "bike", false).unwrap().len(), 2, "two bikes before the redirect");

    // A larger target is refused.
    assert!(a.write(space, |w| w.redirect("bike", small, big)).is_err());
    assert!(a.write(space, |w| w.redirect("bike", small, small)).is_err());
    a.write(space, |w| w.redirect("bike", big, small)).unwrap();
    // A late write to the loser from a device that hasn't seen the redirect lands on it, hidden, not lost.
    b.write(space, |w| w.add("bike", big, "km", 1)).unwrap();
    // A third duplicate, made later, chains to the loser.
    c.write(space, |w| w.create_with_id("bike", third, [("name", "trek 3".into())])).unwrap();
    c.write(space, |w| w.redirect("bike", third, big)).unwrap();
    for _ in 0..2 {
        for s in [&mut a, &mut b, &mut c] {
            server.sync(s, space);
        }
    }

    let ids = [small, big, third];
    let want = vec![(small, small, "trek".into()), (big, small, "trek".into()), (third, small, "trek".into())];
    for s in [&a, &b, &c] {
        assert_eq!(shown(s, space, &ids), want);
        let listed: Vec<RecordId> = s.list(space, "bike", false).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(listed, vec![small], "losers are left out of lists");
        let row = s.get(space, "bike", third).unwrap().unwrap();
        assert_eq!((row.id, row.redirected_from), (small, Some(third)));
        assert_eq!(s.get(space, "bike", small).unwrap().unwrap().redirected_from, None);
        let raw = s.get_raw(space, "bike", big).unwrap().unwrap();
        assert_eq!((raw.id, raw.get("name"), raw.get("km")), (big, "trek 2".into(), Value::I64(6)), "kept, unmerged");
        let hits = s.search(Some(space), "bike", "trek", 10, None::<&Snippet>).unwrap();
        assert_eq!(hits.iter().map(|h| h.id).collect::<Vec<_>>(), vec![small], "losers are left out of search");
        // The ride's stored ref is never rewritten; it resolves on read, and app SQL joins through `_redirect`.
        let ride = &s.list(space, "ride", false).unwrap()[0];
        let Value::Uuid(r) = ride.get("bike") else { panic!("{ride:?}") };
        assert_eq!(RecordId::from_bytes(r), big);
        assert_eq!(s.resolve(space, "bike", big).unwrap(), small);
        let joined = s
            .query(
                "SELECT b.name FROM c_ride r JOIN c_bike x ON x.id = r.bike JOIN c_bike b ON b.id = \
                 COALESCE(x._redirect, x.id)",
                &[],
            )
            .unwrap();
        assert_eq!(joined, vec![vec![Value::Text("trek".into())]]);
    }
    let pending: Vec<Op> = a.pending(space, 10).unwrap().into_iter().flat_map(|c| c.ops).collect();
    assert!(pending.is_empty(), "{pending:?}");
    // An export keeps the duplicates and where they point; importing it back resolves them the same way.
    let mut out = Vec::new();
    a.export_lines(space, &mut out, &mut |_| serde_json::Value::Null).unwrap();
    let lines = String::from_utf8(out).unwrap();
    assert!(lines.contains(&format!("\"redirect_to\":\"{small}\"")), "{lines}");
    let local = a.create_local_space("restored").unwrap();
    a.import_lines(local, &mut lines.as_bytes(), &mut |_| None).unwrap();
    assert_eq!(shown(&a, local, &ids), want);
    let raw = a.get_raw(local, "bike", third).unwrap().unwrap();
    assert_eq!((raw.get("name"), raw.redirect_to), ("trek 3".into(), Some(big)));
}

/// Concurrent redirects of one record to two targets keep the smaller target on every device, in either order.
#[test]
fn concurrent_redirects_keep_the_smallest_target() {
    let space = SpaceId::new_v7(1);
    let mut server = FakeServer::default();
    let (mut a, mut b) = (device(1_000), device(5_000));
    for (i, n) in [(id(1), "a"), (id(2), "b"), (id(9), "z")] {
        a.write(space, |w| w.create_with_id("bike", i, [("name", n.into())])).unwrap();
    }
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    // The later stamp names the larger target: the smaller wins anyway.
    a.write(space, |w| w.redirect("bike", id(9), id(1))).unwrap();
    b.write(space, |w| w.redirect("bike", id(9), id(2))).unwrap();
    server.sync(&mut b, space);
    server.sync(&mut a, space);
    server.sync(&mut b, space);
    for s in [&a, &b] {
        assert_eq!(s.resolve(space, "bike", id(9)).unwrap(), id(1));
        let listed: Vec<RecordId> = s.list(space, "bike", false).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(listed, vec![id(1), id(2)]);
    }
}

/// A redirect to a larger id that reaches a device anyway (a rogue device in a private space) is skipped the same
/// way everywhere.
#[test]
fn a_remote_redirect_to_a_larger_id_is_skipped() {
    let space = SpaceId::new_v7(1);
    let mut a = device(1_000);
    a.write(space, |w| w.create_with_id("bike", id(1), [("name", "a".into())])).unwrap();
    a.write(space, |w| w.create_with_id("bike", id(2), [("name", "b".into())])).unwrap();
    let mut server = FakeServer::default();
    server.sync(&mut a, space);
    let rogue = ChangeSet {
        change_id: teisync_foundation::ChangeId::from_bytes([7; 16]),
        device_seq: teisync_foundation::DeviceSeq(1),
        ops: vec![Op::Redirect { coll: teisync_foundation::CollectionId(1), rec: id(1), to: id(2) }],
        ..server.log[0].1.clone()
    };
    a.apply_remote(space, &[(Seq(3), rogue)]).unwrap();
    assert_eq!(a.resolve(space, "bike", id(1)).unwrap(), id(1));
    assert_eq!(a.list(space, "bike", false).unwrap().len(), 2);
}
