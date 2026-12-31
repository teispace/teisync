//! Leaving a space with one's own records (#156): the records a member created move to another space a chunk at a
//! time, others' records stay, other members' edits go with the values, and moving again after a crash writes
//! nothing twice.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{AccountId, Clock, Seq, SpaceId, Value};
use teisync_merge::{MAX_CHANGE_OPS, Op};
use teisync_schema::Schema;
use teisync_store::{Author, LEAVE_MUTATION, RecordRef, Store};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" }, tags = { tag = 3, type = "set<text>", merge = "set" }, votes = { tag = 4, type = "map<i64>", merge = "map<counter>" }, reacts = { tag = 5, type = "map<set<text>>", merge = "map<set>" } }
[collections.log]
id = 2
kind = "append"
[collections.prefs]
id = 3
kind = "kv"
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn device_at(ms: u64) -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(ms)))).unwrap()
}

fn deliver(from: &mut Store, to: &mut Store, space: SpaceId, seq: u64) -> u64 {
    let pending = from.pending(space, 100).unwrap();
    let n = pending.len() as u64;
    let changes: Vec<_> = pending.into_iter().enumerate().map(|(i, cs)| (Seq(seq + i as u64), cs)).collect();
    for (s, cs) in &changes {
        from.ack(cs.change_id, *s).unwrap();
    }
    to.apply_remote(space, &changes).unwrap();
    seq + n
}

#[test]
fn own_records_move_in_chunks_and_others_stay() {
    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let (mut a, mut b) = (device_at(1_000), device_at(5_000));
    a.set_grants(alice, &[]).unwrap();
    b.set_grants(bob, &[]).unwrap();
    let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));

    // Alice writes five notes and a log chunk in the team space; Bob writes one note and edits one of hers.
    let ids: Vec<_> = (0..5)
        .map(|i| {
            a.write(team, |w| w.create("note", [("body", format!("note {i}").into()), ("likes", 2.into())])).unwrap().0
        })
        .collect();
    let (log, _) = a.write(team, |w| w.append("log", vec![Value::from("started")])).unwrap();
    a.write(team, |w| w.kv_put("prefs", b"theme", "dark", None)).unwrap();
    let seq = deliver(&mut a, &mut b, team, 1);
    b.set_authors(team, &[(a.device_id(), alice)], &[a.device_id()]).unwrap();
    let (bobs, _) = b.write(team, |w| w.create("note", [("body", "bob's".into())])).unwrap();
    b.write(team, |w| {
        w.add("note", ids[0], "likes", 3)?;
        w.set_add("note", ids[0], "tags", "seen")
    })
    .unwrap();
    deliver(&mut b, &mut a, team, seq);
    a.set_authors(team, &[(b.device_id(), bob)], &[b.device_id()]).unwrap();

    // Bob's device finds the same records of Alice's as hers does.
    let own = a.records_created_by(team, Author::Account(alice)).unwrap();
    assert_eq!(own.len(), 6, "five notes and the log chunk; the kv entry has no author");
    assert!(own.iter().all(|r| r.id != bobs));
    assert_eq!(b.records_created_by(team, Author::Account(alice)).unwrap(), own);

    // She moves them two at a time: each chunk is one change in her space and one in the team space.
    let before = a.pending(team, 100).unwrap().len();
    let mut moved = 0;
    for chunk in own.chunks(2) {
        moved += a.move_records(team, mine, chunk).unwrap();
    }
    assert_eq!(moved, 6);
    let into = a.pending(mine, 100).unwrap();
    let out = a.pending(team, 100).unwrap();
    assert_eq!((into.len(), out.len() - before), (3, 3));
    assert!(into.iter().chain(&out).all(|cs| cs.mutation.as_ref().is_some_and(|m| m.name == LEAVE_MUTATION)));

    // Her space has them with the values as merged, Bob's edits included; the team space keeps his note.
    let first = a.get(mine, "note", ids[0]).unwrap().unwrap();
    assert_eq!((first.get("body"), first.get("likes")), (Value::from("note 0"), Value::I64(5)));
    assert_eq!(first.get("tags"), Value::List(vec![Value::from("seen")]));
    assert_eq!(first.created_by, Some(Author::Account(alice)));
    assert_eq!(a.list(mine, "note", false).unwrap().len(), 5);
    assert!(a.get(mine, "log", log).unwrap().is_some_and(|r| !r.deleted), "the log chunk went too");
    assert_eq!(a.list(team, "note", true).unwrap().len(), 5, "tombstones in Trash, naming where they went");
    assert_eq!(a.kv_get(team, "prefs", b"theme").unwrap(), Some(Value::from("dark")));

    // Moving again writes nothing: none of hers is live in the team space now.
    assert_eq!(a.records_created_by(team, Author::Account(alice)).unwrap(), vec![]);
    assert_eq!(a.move_records(team, mine, &own).unwrap(), 0);
    assert!(a.move_records(team, team, &own).is_err(), "a move goes to another space");

    // Bob's device sees the tombstones once her changes arrive.
    deliver(&mut a, &mut b, team, 100);
    assert_eq!(b.list(team, "note", false).unwrap().iter().map(|r| r.id).collect::<Vec<_>>(), vec![bobs]);
}

#[test]
fn a_move_cut_short_finishes_without_writing_twice() {
    let alice = AccountId::new_random();
    let mut a = device_at(1_000);
    a.set_grants(alice, &[]).unwrap();
    let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let (note, _) = a.write(team, |w| w.create("note", [("body", "hi".into()), ("likes", 4.into())])).unwrap();
    let rec = RecordRef { collection: "note".into(), id: note };

    // The create reached her space but the tombstone didn't (a crash between the two): simulate with a move whose
    // tombstone is then undone by moving the record back into the team space by hand.
    a.write(mine, |w| w.create_with_id("note", note, [("body", "hi".into()), ("likes", 4.into())])).unwrap();
    let before = a.pending(mine, 100).unwrap().len();
    assert_eq!(a.move_records(team, mine, std::slice::from_ref(&rec)).unwrap(), 1);
    let after = a.pending(mine, 100).unwrap().len();
    assert_eq!(after, before, "her space had every value: nothing new written there");
    let row = a.get(mine, "note", note).unwrap().unwrap();
    assert_eq!((row.get("body"), row.get("likes")), (Value::from("hi"), Value::I64(4)), "the counter isn't doubled");
    assert!(a.get(team, "note", note).unwrap().unwrap().deleted);

    // One deleted in her space since comes back out of Trash when moved again, with the likes the team space gave it
    // meanwhile, counted once.
    a.write(mine, |w| w.delete("note", note)).unwrap();
    a.write(team, |w| {
        w.restore("note", note)?;
        w.add("note", note, "likes", 2)
    })
    .unwrap();
    assert_eq!(a.move_records(team, mine, &[rec]).unwrap(), 1);
    let row = a.get(mine, "note", note).unwrap().unwrap();
    assert!(!row.deleted);
    assert_eq!(row.get("likes"), Value::I64(6));
}

/// A `map<counter>` and a `map<set>` (design §4.2) moved again after a move cut short: each key the source counted
/// since comes along as its difference, a key the target lacks with its whole count, and elements added since come
/// along; nothing counts twice.
#[test]
fn a_move_cut_short_keeps_later_keyed_edits() {
    let alice = AccountId::new_random();
    let mut a = device_at(1_000);
    a.set_grants(alice, &[]).unwrap();
    let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let votes = || Value::Map([("yes".to_owned(), Value::I64(2))].into());
    let reacts = || Value::Map([("up".to_owned(), Value::List(vec!["ana".into()]))].into());
    let (note, _) = a.write(team, |w| w.create("note", [("votes", votes()), ("reacts", reacts())])).unwrap();
    let rec = RecordRef { collection: "note".into(), id: note };

    // The copy reached her space, but the move was cut short; the team space counted more and reacted since.
    a.write(mine, |w| w.create_with_id("note", note, [("votes", votes()), ("reacts", reacts())])).unwrap();
    a.write(team, |w| {
        w.map_add("note", note, "votes", "yes", 3)?;
        w.map_add("note", note, "votes", "no", 1)?;
        w.map_set_add("note", note, "reacts", "up", "bo")?;
        w.map_set_add("note", note, "reacts", "heart", "cy")
    })
    .unwrap();
    assert_eq!(a.move_records(team, mine, std::slice::from_ref(&rec)).unwrap(), 1);
    let row = a.get(mine, "note", note).unwrap().unwrap();
    assert_eq!(
        row.get("votes"),
        Value::Map([("no".to_owned(), Value::I64(1)), ("yes".to_owned(), Value::I64(5))].into())
    );
    let want = Value::Map(
        [
            ("heart".to_owned(), Value::List(vec!["cy".into()])),
            ("up".to_owned(), Value::List(vec!["bo".into(), "ana".into()])),
        ]
        .into(),
    );
    let got = row.get("reacts");
    let sorted = |v: Value| match v {
        Value::Map(m) => Value::Map(
            m.into_iter()
                .map(|(k, v)| match v {
                    Value::List(mut l) => {
                        l.sort_by_key(teisync_foundation::Value::canonical);
                        (k, Value::List(l))
                    }
                    v => (k, v),
                })
                .collect(),
        ),
        v => v,
    };
    assert_eq!(sorted(got), sorted(want));
    assert!(a.get(team, "note", note).unwrap().unwrap().deleted);
}

/// A moved record's strict ref (design §4.2) to a record that stays behind is cleared in the copy, since a readable
/// space's server would refuse a reference to nothing and stop the move; one to a record that comes along stays.
#[test]
fn a_strict_ref_to_a_record_left_behind_is_cleared_in_the_copy() {
    let schema = Arc::new(
        Schema::from_toml(
            r#"version = 1
[collections.event]
id = 1
fields = { name = { tag = 1, type = "text" } }
[collections.rsvp]
id = 2
fields = { event = { tag = 1, type = "ref<event>", strict = true }, also = { tag = 2, type = "ref<event>" } }"#,
        )
        .unwrap(),
    );
    let mut s = Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap();
    let (from, to) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let (event, _) = s.write(from, |w| w.create("event", [("name", "party".into())])).unwrap();
    let id = Value::Uuid(*event.as_bytes());
    let rsvp =
        |s: &mut Store| s.write(from, |w| w.create("rsvp", [("event", id.clone()), ("also", id.clone())])).unwrap().0;
    let refs = |coll: &str, id| RecordRef { collection: coll.into(), id };
    let (alone, together) = (rsvp(&mut s), rsvp(&mut s));
    s.copy_records(from, to, &[refs("rsvp", alone)]).unwrap();
    let copy = s.get(to, "rsvp", alone).unwrap().unwrap();
    assert_eq!((copy.get("event"), copy.get("also")), (Value::Null, id.clone()), "only the strict ref is cleared");
    s.copy_records(from, to, &[refs("rsvp", together), refs("event", event)]).unwrap();
    assert_eq!(s.get(to, "rsvp", together).unwrap().unwrap().get("event"), id);
}

/// A copy of more ops than one change takes goes as several, the records first; an import does the same.
#[test]
fn a_large_copy_or_import_goes_as_several_changes() {
    for import in [false, true] {
        let mut s = device_at(1_000);
        let to = SpaceId::new_v7(2);
        let from = if import { s.create_local_space("t").unwrap() } else { SpaceId::new_v7(1) };
        // The target has the first 99 of 100 notes. Then each gets 110 tags in the source.
        let note = |s: &mut Store| s.write(from, |w| w.create("note", [("body", "a".into())])).unwrap().0;
        let mut refs: Vec<RecordRef> = Vec::new();
        let copy = |s: &mut Store, refs: &[RecordRef]| {
            let before = s.pending(to, 100).unwrap().len();
            if import {
                s.import_local(from, to).unwrap();
            } else {
                s.copy_records(from, to, refs).unwrap();
            }
            s.pending(to, 100).unwrap().split_off(before)
        };
        for n in 0..100 {
            if n == 99 {
                assert_eq!(copy(&mut s, &refs).len(), 1);
            }
            refs.push(RecordRef { collection: "note".into(), id: note(&mut s) });
        }
        for r in &refs {
            let tag = |n: i64| Value::from(format!("{n}"));
            s.write(from, |w| (0..110).try_for_each(|n| w.set_add("note", r.id, "tags", tag(n)))).unwrap();
        }
        let sent = copy(&mut s, &refs);
        // 110 elements for each of the 99, and the last note whole.
        assert_eq!(sent.iter().map(|cs| cs.ops.len()).collect::<Vec<_>>(), [MAX_CHANGE_OPS, 891]);
        if !import {
            assert!(matches!(sent[0].ops[0], Op::Create { rec, .. } if rec == refs[99].id));
        }
        assert_eq!(copy(&mut s, &refs), []);
    }
}
