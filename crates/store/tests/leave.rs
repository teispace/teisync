//! Leaving a space with one's own records (#156): the records a member created move to another space a chunk at a
//! time, others' records stay, other members' edits go with the values, and moving again after a crash writes
//! nothing twice.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{AccountId, Clock, RecordId, Seq, SpaceId, Value};
use teisync_merge::{MAX_CHANGE_OPS, Op};
use teisync_schema::Schema;
use teisync_store::{Author, LEAVE_CHUNK, LEAVE_MUTATION, RecordRef, Store};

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

const LINKED: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, next = { tag = 2, type = "ref<note>", strict = true }, likes = { tag = 3, type = "i64", merge = "counter" }, tags = { tag = 4, type = "set<text>", merge = "set" } }
"#;

/// A member of a team space who leaves for a space of their own, with notes that have strict refs.
fn linked() -> (Store, AccountId, SpaceId, SpaceId) {
    let schema = Arc::new(Schema::from_toml(LINKED).unwrap());
    let mut s = Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap();
    let alice = AccountId::new_random();
    s.set_grants(alice, &[]).unwrap();
    (s, alice, SpaceId::new_v7(1), SpaceId::new_v7(2))
}

fn at(id: RecordId) -> Value {
    Value::Uuid(*id.as_bytes())
}

fn note(id: RecordId) -> RecordRef {
    RecordRef { collection: "note".into(), id }
}

/// An app built before moves went in the order of their strict refs wrote null for one to a record of a later change
/// and was stopped halfway. Going on, the ref is written: into the copy of a record still in the source, and into
/// the copy of one the source already let go of. A ref cleared in the target since stays cleared.
#[test]
fn a_half_done_move_gets_the_strict_refs_it_lost_back() {
    let (mut s, alice, team, mine) = linked();
    let (last, _) = s.write(team, |w| w.create("note", [("body", "last".into())])).unwrap();
    let ids: Vec<_> = (0..3)
        .map(|_| s.write(team, |w| w.create("note", [("body", "a".into()), ("next", at(last))])).unwrap().0)
        .collect();
    // As that app wrote it: the copies with null, and the tombstone of the first two.
    s.write(mine, |w| {
        w.mutation(LEAVE_MUTATION, 1, Value::Null);
        ids.iter().try_for_each(|id| w.create_with_id("note", *id, [("body", "a".into()), ("next", Value::Null)]))
    })
    .unwrap();
    assert_eq!(s.mark_moved(team, mine, &[note(ids[0]), note(ids[1])]).unwrap(), 2);
    // The person has since pointed the second at nothing on purpose.
    s.write(mine, |w| w.set("note", ids[1], "next", Value::Null)).unwrap();

    let own = s.records_created_by(team, Author::Account(alice)).unwrap();
    assert_eq!(own.len(), 2);
    for chunk in s.move_chunks(team, mine, &own).unwrap() {
        s.copy_records(team, mine, &chunk).unwrap();
    }
    assert_eq!(s.finish_moved(team, mine, Author::Account(alice)).unwrap(), 1);
    let next = |s: &Store, id| s.get(mine, "note", id).unwrap().unwrap().get("next");
    assert_eq!([next(&s, ids[0]), next(&s, ids[1]), next(&s, ids[2])], [at(last), Value::Null, at(last)]);

    // Nothing is written twice.
    let before = s.pending(mine, 100).unwrap();
    for chunk in s.move_chunks(team, mine, &own).unwrap() {
        s.copy_records(team, mine, &chunk).unwrap();
    }
    assert_eq!(s.finish_moved(team, mine, Author::Account(alice)).unwrap(), 0);
    assert_eq!(s.pending(mine, 100).unwrap(), before);
}

/// The chunks of a move: each record in the same one as those its strict refs point at, or a later one; a circle in
/// one, however many it has; and otherwise in the order they came.
#[test]
fn the_chunks_of_a_move_follow_strict_refs() {
    let (mut s, alice, team, mine) = linked();
    let ids: Vec<_> = (0..900).map(RecordId::new_v7).collect();
    // The first 300 have none; a chain of 300, each pointing at the next; a circle of 300.
    let next = |i: usize| match i {
        0..300 | 599 => Value::Null,
        899 => at(ids[600]),
        _ => at(ids[i + 1]),
    };
    s.write(team, |w| {
        ids.iter().enumerate().try_for_each(|(i, id)| w.create_with_id("note", *id, [("next", next(i))]))
    })
    .unwrap();
    let own = s.records_created_by(team, Author::Account(alice)).unwrap();
    let chunks = s.move_chunks(team, mine, &own).unwrap();
    assert_eq!(chunks.iter().map(Vec::len).collect::<Vec<_>>(), [LEAVE_CHUNK, LEAVE_CHUNK, LEAVE_CHUNK, 300]);
    let chunk_of = |id: &RecordId| chunks.iter().position(|c| c.iter().any(|r| r.id == *id)).unwrap();
    for i in 300..899 {
        if i != 599 {
            assert!(chunk_of(&ids[i + 1]) <= chunk_of(&ids[i]), "note {i}");
        }
    }
    assert_eq!(chunks[0], own[..LEAVE_CHUNK]);
}

/// The copies a stop leaves half written are complete as far as they go, and moving on writes only the rest.
#[test]
fn a_move_stopped_between_chunks_goes_on_with_its_strict_refs() {
    let (mut s, alice, team, mine) = linked();
    let ids: Vec<_> = (0..500).map(RecordId::new_v7).collect();
    let next = |i: usize| ids.get(i + 1).map_or(Value::Null, |id| at(*id));
    s.write(team, |w| {
        ids.iter().enumerate().try_for_each(|(i, id)| w.create_with_id("note", *id, [("next", next(i))]))
    })
    .unwrap();
    for stop in [1, usize::MAX] {
        let own = s.records_created_by(team, Author::Account(alice)).unwrap();
        for chunk in s.move_chunks(team, mine, &own).unwrap().iter().take(stop) {
            s.copy_records(team, mine, chunk).unwrap();
        }
        let copies = s.list(mine, "note", false).unwrap();
        assert_eq!(copies.len(), if stop == 1 { LEAVE_CHUNK } else { 500 });
        for row in copies {
            let i = ids.iter().position(|id| *id == row.id).unwrap();
            assert_eq!(row.get("next"), next(i), "note {i}, stop {stop}");
        }
    }
    let made: usize = s.pending(mine, 100).unwrap().iter().map(|cs| cs.ops.len()).sum();
    assert_eq!(made, 500, "one create each");
}

/// Which refusals of a move still matter: those whose records are missing in the target, or that this device shows
/// though the server doesn't have them.
#[test]
fn a_refused_copy_counts_until_its_records_are_there() {
    let (mut s, _, team, mine) = linked();
    s.note_backend_epoch([1; 16]).unwrap();
    let make = |s: &mut Store, body: &str| s.write(team, |w| w.create("note", [("body", body.into())])).unwrap().0;
    let [first, marked, gone] = ["a", "b", "c"].map(|n| make(&mut s, n));
    let refuse = |s: &mut Store, space| {
        let change = s.pending(space, 100).unwrap().last().unwrap().change_id;
        s.reject(change, "forbidden", "not yet").unwrap();
    };
    s.copy_records(team, mine, &[note(first)]).unwrap();
    refuse(&mut s, mine);
    assert_eq!(s.refused_copies(team, mine).unwrap(), 1);
    // Copied again, it counts no more, and neither does the tombstone after its own second try.
    s.copy_records(team, mine, &[note(first)]).unwrap();
    assert_eq!(s.refused_copies(team, mine).unwrap(), 0);
    s.mark_moved(team, mine, &[note(first)]).unwrap();
    refuse(&mut s, team);
    assert_eq!((s.refused_copies(team, mine).unwrap(), s.refused_marks(team, mine).unwrap()), (0, 1));
    s.mark_moved(team, mine, &[note(first)]).unwrap();
    assert_eq!((s.refused_copies(team, mine).unwrap(), s.refused_marks(team, mine).unwrap()), (0, 0));

    // Marked before its copy was refused: live in neither space, so it counts.
    s.move_records(team, mine, &[note(marked)]).unwrap();
    refuse(&mut s, mine);
    assert_eq!(s.refused_copies(team, mine).unwrap(), 1);
    // Edits of a copy the server refused count too, until they are there.
    s.write(team, |w| w.restore("note", marked)).unwrap();
    s.copy_records(team, mine, &[note(marked)]).unwrap();
    assert_eq!(s.refused_copies(team, mine).unwrap(), 0);
    s.write(team, |w| w.set("note", marked, "body", "edited")).unwrap();
    s.copy_records(team, mine, &[note(marked)]).unwrap();
    refuse(&mut s, mine);
    assert_eq!(s.refused_copies(team, mine).unwrap(), 2, "both changes wrote a record that lacks something");
    s.copy_records(team, mine, &[note(marked)]).unwrap();
    assert_eq!(s.refused_copies(team, mine).unwrap(), 0);

    // Deleted where it was: nothing to bring over any more.
    s.copy_records(team, mine, &[note(gone)]).unwrap();
    refuse(&mut s, mine);
    assert_eq!(s.refused_copies(team, mine).unwrap(), 1);
    s.write(team, |w| w.delete("note", gone)).unwrap();
    assert_eq!(s.refused_copies(team, mine).unwrap(), 0);

    // Taken once and refused after a server restore: shown here, but the server doesn't have it.
    // A counter names no change it counted, and what the device notes about a create it is done with goes in time.
    let mut seq = 0;
    let mut take = |s: &mut Store| {
        for cs in s.pending(mine, 100).unwrap() {
            seq += 1;
            s.ack(cs.change_id, Seq(seq)).unwrap();
        }
        seq
    };
    let shown = make(&mut s, "d");
    s.copy_records(team, mine, &[note(shown)]).unwrap();
    take(&mut s);
    s.write(team, |w| w.add("note", shown, "likes", 1)).unwrap();
    s.copy_records(team, mine, &[note(shown)]).unwrap();
    take(&mut s);
    s.note_backend_epoch([2; 16]).unwrap();
    let queue = s.pending_within(mine, 100, usize::MAX).unwrap();
    let [.., created, liked] = &queue[..] else { panic!("{queue:?}") };
    s.reject(liked.change_id, "forbidden", "no").unwrap();
    assert_eq!(s.refused_copies(team, mine).unwrap(), 1, "the like");
    s.reject(created.change_id, "forbidden", "no").unwrap();
    assert_eq!(s.refused_copies(team, mine).unwrap(), 2, "and the note");
    assert!(s.get(mine, "note", shown).unwrap().is_some_and(|r| !r.deleted));
}

/// A part refused as too large goes again in smaller ones with the stamp it had, so what was written since stays:
/// edits made here, and ones another device made that arrive only later.
#[test]
fn a_refused_part_goes_again_with_its_stamp() {
    let (mut s, _, _, mine) = linked();
    let ids: Vec<_> = (0..4).map(RecordId::new_v7).collect();
    let ((), change) = s
        .write(mine, |w| {
            w.mutation(LEAVE_MUTATION, 1, Value::Null);
            ids.iter().try_for_each(|id| w.create_with_id("note", *id, [("body", "x".repeat(100).into())]))
        })
        .unwrap();
    let hlc = s.pending(mine, 1).unwrap()[0].hlc;
    s.write(mine, |w| w.set("note", ids[1], "body", "newer")).unwrap();
    s.reject(change.unwrap(), "too_large", "").unwrap();
    let sent = s.pending(mine, 100).unwrap();
    assert!(sent.len() >= 3 && sent[1..].iter().all(|cs| cs.hlc == hlc), "{sent:?}");
    assert_eq!((sent.iter().map(|cs| cs.ops.len()).sum::<usize>(), s.couldnt_sync().unwrap()), (5, vec![]));
    let body = |s: &Store, i: usize| s.get(mine, "note", ids[i]).unwrap().unwrap().get("body");
    assert_eq!((body(&s, 1), body(&s, 0)), ("newer".into(), "x".repeat(100).into()));
}

/// What was taken out of a set while the part that added it waited stays out when that part goes again, as a new
/// change the removal couldn't name; what was added to it stays.
#[test]
fn an_element_removed_while_its_part_waited_stays_out() {
    let mut s = device_at(1_000);
    let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let ids: Vec<_> = (0..2)
        .map(|_| {
            let (id, _) = s.write(team, |w| w.create("note", [("body", "x".repeat(100).into())])).unwrap();
            for tag in ["out", "in"] {
                s.write(team, |w| {
                    w.set_add("note", id, "tags", tag)?;
                    w.map_set_add("note", id, "reacts", "up", tag)
                })
                .unwrap();
            }
            id
        })
        .collect();
    let refs: Vec<_> = ids.iter().map(|id| note(*id)).collect();
    s.copy_records(team, mine, &refs).unwrap();
    s.write(mine, |w| {
        w.set_remove("note", ids[0], "tags", "out")?;
        w.map_set_remove("note", ids[0], "reacts", "up", "out")?;
        w.set_add("note", ids[0], "tags", "new")
    })
    .unwrap();
    let show = |s: &Store| {
        let row = s.get(mine, "note", ids[0]).unwrap().unwrap();
        (row.get("tags"), row.get("reacts"))
    };
    let before = show(&s);
    let copy = s.pending(mine, 1).unwrap().remove(0);
    s.reject(copy.change_id, "too_large", "").unwrap();
    assert!(s.pending(mine, 10).unwrap().len() >= 3, "it went again in parts");
    assert_eq!(show(&s), before);
    assert_eq!(s.copy_records(team, mine, &refs).unwrap(), 0, "nothing more to bring over");
    assert_eq!(show(&s), before);
}

/// A store in a file, and the plain connection to it that the tests below make writes fail with.
struct Filed {
    path: std::path::PathBuf,
    clock: Arc<TestClock>,
    db: rusqlite::Connection,
}

impl Filed {
    fn new() -> (Self, Store) {
        let path =
            std::env::temp_dir().join(format!("teisync-leave-{}.db", teisync_foundation::ChangeId::new_random()));
        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        let s = Self::store(&path, &clock);
        let db = rusqlite::Connection::open(&path).unwrap();
        (Self { path, clock, db }, s)
    }

    fn store(path: &std::path::Path, clock: &Arc<TestClock>) -> Store {
        Store::open(path, Arc::new(Schema::from_toml(LINKED).unwrap()), clock.clone()).unwrap()
    }

    /// Lets the next `n` rows be written, and no more until [`Filed::heal`].
    fn fail_after(&self, n: i64) {
        let tables = "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '\\_ts\\_%' ESCAPE '\\'";
        let names: Vec<String> =
            self.db.prepare(tables).unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        self.db.execute_batch(&format!("CREATE TABLE fault (n); INSERT INTO fault VALUES ({n})")).unwrap();
        for name in names {
            for what in ["INSERT", "UPDATE", "DELETE"] {
                let trigger = format!(
                    "CREATE TRIGGER fault_{what}_{name} BEFORE {what} ON {name} BEGIN UPDATE fault SET n = n - 1; \
                     SELECT RAISE(ABORT, 'no more') FROM fault WHERE n < 0; END"
                );
                self.db.execute_batch(&trigger).unwrap();
            }
        }
    }

    fn heal(&self) {
        let triggers = "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'fault\\_%' ESCAPE '\\'";
        let names: Vec<String> =
            self.db.prepare(triggers).unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        for name in names {
            self.db.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
        }
        self.db.execute_batch("DROP TABLE fault").unwrap();
    }
}

impl Drop for Filed {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
        }
    }
}

/// The database fails at any one write while the store takes in a refusal and writes the change again: nothing of it
/// happened then, also after a restart, and when the server refuses it once more all of it does. So no move finds half
/// of what a part held, and nothing taken out of a set comes back.
#[test]
fn a_refusal_is_taken_in_whole_or_not_at_all() {
    for circle in [false, true] {
        let mut stopped = 0;
        for n in 0.. {
            assert!(n < 2_000, "it never got through");
            let (file, mut s) = Filed::new();
            let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
            let ids: Vec<_> = (0..4).map(RecordId::new_v7).collect();
            s.write(team, |w| {
                ids.iter().try_for_each(|id| {
                    w.create_with_id("note", *id, [("body", "x".repeat(100).into())])?;
                    w.set_add("note", *id, "tags", "out")?;
                    w.set_add("note", *id, "tags", "kept")
                })
            })
            .unwrap();
            if circle {
                s.write(team, |w| {
                    w.set("note", ids[0], "next", at(ids[3]))?;
                    w.set("note", ids[3], "next", at(ids[0]))
                })
                .unwrap();
            }
            // The copies, in two parts as an older build cut them, or in one that is too large.
            for part in ids.chunks(if circle { 2 } else { 4 }) {
                let tags = || Value::List(vec!["kept".into(), "out".into()]);
                let next =
                    |id| [(ids[0], ids[3]), (ids[3], ids[0])].iter().find(|(a, _)| *a == id).map(|(_, b)| at(*b));
                s.write(mine, |w| {
                    w.mutation(LEAVE_MUTATION, 1, Value::from(mine.to_string()));
                    part.iter().try_for_each(|id| {
                        let next = next(*id).filter(|_| circle).unwrap_or_default();
                        let fields = [("body", "x".repeat(100).into()), ("tags", tags()), ("next", next)];
                        w.create_with_id("note", *id, fields)
                    })
                })
                .unwrap();
            }
            s.write(mine, |w| ids.iter().try_for_each(|id| w.set_remove("note", *id, "tags", "out"))).unwrap();
            let state = |s: &Store| {
                let rows = s.list(mine, "note", false).unwrap();
                let rows: Vec<_> = rows.iter().map(|r| (r.id, r.get("next"), r.get("tags"))).collect();
                (rows, s.couldnt_sync().unwrap(), s.refused_copies(team, mine).unwrap())
            };
            let (before, waiting) = (state(&s), s.pending(mine, 100).unwrap());
            let refused = waiting[0].change_id;
            let code = if circle { "invalid" } else { "too_large" };

            file.fail_after(n);
            let failed = s.reject(refused, code, "no").is_err();
            file.heal();
            if failed {
                stopped += 1;
                assert_eq!((state(&s), s.pending(mine, 100).unwrap()), (before.clone(), waiting.clone()), "at {n}");
                drop(s);
                s = Filed::store(&file.path, &file.clock);
                assert_eq!((state(&s), s.pending(mine, 100).unwrap()), (before.clone(), waiting), "at {n}, restarted");
                s.reject(refused, code, "no").unwrap();
            }
            assert_eq!(state(&s), before, "at {n}");
            assert!(s.pending(mine, 100).unwrap().iter().all(|cs| cs.change_id != refused));
            let refs: Vec<_> = ids.iter().map(|id| note(*id)).collect();
            assert_eq!(s.copy_records(team, mine, &refs).unwrap(), 0, "nothing is left to bring, at {n}");
            if !failed {
                break;
            }
        }
        assert!(stopped > 10, "{stopped}");
    }
}

/// A record that went round by other spaces and comes to one it was in before: what it counted and held there came back
/// with it, so nothing counts twice, whether or not anyone wrote on it since.
#[test]
fn a_record_that_comes_back_by_way_of_others_counts_once() {
    for written in [true, false] {
        let mut s = device_at(1_000);
        let spaces: Vec<_> = (1..=3).map(SpaceId::new_v7).collect();
        let (id, _) = s.write(spaces[0], |w| w.create("note", [("likes", 3.into())])).unwrap();
        s.write(spaces[0], |w| {
            w.set_add("note", id, "tags", "first")?;
            w.map_add("note", id, "votes", "a", 2)
        })
        .unwrap();
        let (mut likes, mut votes) = (3, 2);
        for (from, to) in [(0, 2), (2, 1), (1, 0), (0, 2), (2, 1), (1, 2), (2, 0)] {
            if written {
                likes += 10;
                votes += 1;
                s.write(spaces[from], |w| {
                    w.add("note", id, "likes", 10)?;
                    w.map_add("note", id, "votes", "a", 1)
                })
                .unwrap();
            }
            assert_eq!(s.move_records(spaces[from], spaces[to], &[note(id)]).unwrap(), 1, "{from} to {to}, {written}");
            let row = s.get(spaces[to], "note", id).unwrap().unwrap();
            assert!(!row.deleted, "{from} to {to}, {written}");
            let want =
                (likes.into(), Value::List(vec!["first".into()]), Value::Map([("a".into(), votes.into())].into()));
            assert_eq!((row.get("likes"), row.get("tags"), row.get("votes")), want, "{from} to {to}, {written}");
        }
    }
}

/// What was taken out of a set while a record was in other spaces stays out when it comes back to one where it was still
/// in: also a set, or a key of a map, that the last of them never saw anything in.
#[test]
fn an_element_taken_out_on_the_way_stays_out() {
    let mut s = device_at(1_000);
    let (a, b, c) = (SpaceId::new_v7(1), SpaceId::new_v7(2), SpaceId::new_v7(3));
    let (id, _) = s.write(a, |w| w.create("note", [("body", "x".into())])).unwrap();
    let refs = [note(id)];
    s.move_records(a, b, &refs).unwrap();
    for tag in ["out", "kept"] {
        s.write(b, |w| {
            w.set_add("note", id, "tags", tag)?;
            w.map_set_add("note", id, "reacts", "up", tag)
        })
        .unwrap();
    }
    s.write(b, |w| w.map_set_add("note", id, "reacts", "down", "out")).unwrap();
    s.move_records(b, c, &refs).unwrap();
    s.write(c, |w| {
        w.set_remove("note", id, "tags", "out")?;
        w.map_set_remove("note", id, "reacts", "up", "out")?;
        w.map_set_remove("note", id, "reacts", "down", "out")
    })
    .unwrap();
    s.move_records(c, a, &refs).unwrap();
    s.move_records(a, b, &refs).unwrap();
    let row = s.get(b, "note", id).unwrap().unwrap();
    let kept = Value::List(vec!["kept".into()]);
    assert_eq!((row.deleted, row.get("tags")), (false, kept.clone()));
    let Value::Map(mut reacts) = row.get("reacts") else { panic!("{row:?}") };
    reacts.retain(|_, of| *of != Value::List(vec![]));
    assert_eq!(reacts, [("up".into(), kept)].into());
}

/// An unsent copy, and what the source counted after it was made, is refused, and goes again or is made anew: it counts
/// once. So does what was counted on a copy this build made.
#[test]
fn a_copy_refused_after_more_came_to_it_counts_once() {
    for (code, older, more) in
        [("too_large", 0), ("too_large", 1), ("too_large", 2), ("forbidden", 0), ("forbidden", 1), ("forbidden", 2)]
            .into_iter()
            .flat_map(|(code, older)| [false, true].map(|more| (code, older, more)))
    {
        let what = format!("{code}, {older} copies by an older build, more: {more}");
        let (file, mut s) = Filed::new();
        let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let ids = [RecordId::new_v7(1), RecordId::new_v7(2)];
        let refs = ids.map(note);
        s.write(team, |w| {
            let fields = || [("likes", 3.into()), ("body", "x".repeat(500).into())];
            ids.iter().try_for_each(|id| w.create_with_id("note", *id, fields()))
        })
        .unwrap();
        for round in 1..=2 {
            s.copy_records(team, mine, &refs).unwrap();
            if older >= round {
                file.db.execute_batch("DELETE FROM _ts_brought").unwrap();
            }
            if round == 1 && more {
                s.write(team, |w| w.add("note", ids[0], "likes", 100)).unwrap();
            }
        }
        let copy = s.pending(mine, 1).unwrap()[0].change_id;
        s.reject(copy, code, "").unwrap();
        let waiting = if code == "too_large" { 2 } else { 0 } + usize::from(more);
        assert_eq!(s.pending(mine, 9).unwrap().len(), waiting, "{what}");
        s.write(team, |w| w.add("note", ids[0], "likes", 10)).unwrap();
        let counted = older == 0;
        if counted {
            s.write(mine, |w| w.add("note", ids[0], "likes", 5)).unwrap();
        }
        let want = 13 + if more { 100 } else { 0 } + if counted { 5 } else { 0 };
        for _ in 0..2 {
            s.copy_records(team, mine, &refs).unwrap();
            let likes = ids.map(|id| s.get(mine, "note", id).unwrap().unwrap().get("likes"));
            assert_eq!(likes, [want.into(), 3.into()], "{what}");
        }
        assert_eq!(s.mark_moved(team, mine, &refs).unwrap(), 2, "{what}");
    }
}

/// An element taken out of a record in the source, or added again, while the record moves back to a space it was in: the
/// copy follows, also when it had that element from before.
#[test]
fn a_copy_follows_its_elements_during_a_move_back() {
    for first in [false, true] {
        let mut s = device_at(1_000);
        let (a, b) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let (id, _) = s.write(a, |w| w.create("note", [("body", "x".into())])).unwrap();
        let put = |s: &mut Store, there: bool| {
            s.write(a, |w| {
                if there {
                    w.set_add("note", id, "tags", "x")?;
                    w.map_set_add("note", id, "reacts", "up", "x")
                } else {
                    w.set_remove("note", id, "tags", "x")?;
                    w.map_set_remove("note", id, "reacts", "up", "x")
                }
            })
            .unwrap();
        };
        put(&mut s, true);
        s.move_records(a, b, &[note(id)]).unwrap();
        s.move_records(b, a, &[note(id)]).unwrap();
        if first {
            s.copy_records(a, b, &[note(id)]).unwrap();
        }
        for there in [false, true, false, true] {
            put(&mut s, there);
            s.copy_records(a, b, &[note(id)]).unwrap();
            let row = s.get(b, "note", id).unwrap().unwrap();
            let Value::Map(reacts) = row.get("reacts") else { panic!("{row:?}") };
            let none = Value::List(vec![]);
            let want = if there { Value::List(vec!["x".into()]) } else { none.clone() };
            assert_eq!((row.get("tags"), reacts.get("up").unwrap_or(&none)), (want.clone(), &want), "{first}");
        }
        assert_eq!(s.mark_moved(a, b, &[note(id)]).unwrap(), 1);
    }
}

/// Two devices of an account on one clock, and a note they move between three spaces.
struct Two {
    devices: [Store; 2],
    clock: Arc<TestClock>,
    spaces: [SpaceId; 3],
    id: RecordId,
    seq: u64,
}

impl Two {
    fn new() -> Self {
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        let devices = [(); 2].map(|()| Store::open_in_memory(schema.clone(), clock.clone()).unwrap());
        let mut two = Self { devices, clock, spaces: [1, 2, 3].map(SpaceId::new_v7), id: RecordId::new_v7(1), seq: 1 };
        let (space, id) = (two.spaces[0], two.id);
        two.devices[0].write(space, |w| w.create_with_id("note", id, [("body", "x".into())])).unwrap();
        two.write(0, 0, 3, "first");
        two.sync();
        two
    }

    /// Device `i`'s changes in `space` reach the other, and a while passes.
    fn send(&mut self, i: usize, space: usize) {
        let [a, b] = &mut self.devices;
        let (from, to) = if i == 0 { (a, b) } else { (b, a) };
        self.seq = deliver(from, to, self.spaces[space], self.seq);
        self.clock.0.fetch_add(1_000, Ordering::Relaxed);
    }

    fn sync(&mut self) {
        for space in 0..3 {
            self.send(0, space);
            self.send(1, space);
        }
    }

    fn write(&mut self, i: usize, space: usize, likes: i64, tag: &str) {
        let id = self.id;
        self.devices[i]
            .write(self.spaces[space], |w| {
                w.add("note", id, "likes", likes)?;
                w.set_add("note", id, "tags", tag)?;
                w.map_set_add("note", id, "reacts", "up", tag)
            })
            .unwrap();
    }

    fn copy(&mut self, i: usize, from: usize, to: usize) {
        self.devices[i].copy_records(self.spaces[from], self.spaces[to], &[note(self.id)]).unwrap();
    }

    fn mark(&mut self, i: usize, from: usize, to: usize) -> usize {
        self.devices[i].mark_moved(self.spaces[from], self.spaces[to], &[note(self.id)]).unwrap()
    }

    /// The note in `space`, live there on both devices: its likes and its tags.
    fn there(&self, space: usize) -> (Value, BTreeSet<String>) {
        let [a, b] = self.devices.each_ref().map(|d| d.get(self.spaces[space], "note", self.id).unwrap().unwrap());
        assert!(!a.deleted && !b.deleted);
        for field in ["likes", "tags", "reacts"] {
            assert_eq!(a.get(field), b.get(field));
        }
        let (Value::List(tags), Value::Map(reacts)) = (a.get("tags"), a.get("reacts")) else { panic!("{a:?}") };
        assert_eq!(reacts.get("up"), Some(&Value::List(tags.clone())));
        let text = |v: Value| if let Value::Text(t) = v { t } else { panic!("{v:?}") };
        (a.get("likes"), tags.into_iter().map(text).collect())
    }
}

/// A device copies a note with what it just added to it, and goes offline before the source hears of that. Another
/// goes on with the move: what the source doesn't know stays in the copy. What was taken out in the source goes.
#[test]
fn going_on_with_another_devices_move_keeps_what_the_source_hasnt_heard_of() {
    for been_there in [false, true] {
        let mut two = Two::new();
        if been_there {
            for (from, to) in [(0, 1), (1, 0)] {
                two.copy(0, from, to);
                two.sync();
                assert_eq!(two.mark(0, from, to), 1);
                two.sync();
            }
        }
        two.write(0, 0, 0, "out");
        two.sync();
        two.copy(0, 0, 1);
        two.sync();
        two.write(0, 0, 0, "new");
        two.copy(0, 0, 1);
        two.send(0, 1);
        // The other device, which took nothing of the last write in the source but its copy.
        let (source, id) = (two.spaces[0], two.id);
        two.devices[1]
            .write(source, |w| {
                w.set_remove("note", id, "tags", "out")?;
                w.map_set_remove("note", id, "reacts", "up", "out")
            })
            .unwrap();
        two.copy(1, 0, 1);
        assert_eq!(two.mark(1, 0, 1), 1);
        two.sync();
        for i in [0, 1] {
            two.copy(i, 0, 1);
            two.mark(i, 0, 1);
            two.sync();
        }
        let tags: &[&str] = if been_there { &["first", "new", "out"] } else { &["first", "new"] };
        assert_eq!(two.there(1), (3.into(), tags.iter().map(|t| (*t).to_owned()).collect()), "{been_there}");
    }
}

/// The server refuses a copy, and takes what the app counted on it before the copy goes again. Another device of the
/// account goes on with the move: what was counted on the copy stays.
#[test]
fn what_is_counted_on_a_copy_before_it_arrives_stays() {
    let mut two = Two::new();
    two.copy(0, 0, 1);
    two.write(0, 1, 5, "early");
    let (target, seq) = (two.spaces[1], two.seq);
    let mut sent = two.devices[0].pending(target, 10).unwrap();
    assert_eq!(sent.len(), 2);
    sent.reverse();
    for (i, cs) in sent.into_iter().enumerate() {
        let seq = Seq(seq + i as u64);
        two.devices[0].ack(cs.change_id, seq).unwrap();
        two.devices[1].apply_remote(target, &[(seq, cs)]).unwrap();
    }
    two.seq += 2;
    two.write(1, 0, 10, "more");
    two.copy(1, 0, 1);
    assert_eq!(two.mark(1, 0, 1), 1);
    two.sync();
    let tags = ["first", "early", "more"].map(str::to_owned);
    assert_eq!(two.there(1), (18.into(), tags.into()));
}

/// A device copies a note, and another moves the copy on before the first wrote its tombstone. The note comes back to
/// where it was first: with everything once, whether or not anyone wrote on it since.
#[test]
fn a_record_comes_back_past_a_late_tombstone() {
    for (been_there, written) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut two = Two::new();
        if been_there {
            for (from, to) in [(0, 1), (1, 0)] {
                two.copy(0, from, to);
                two.sync();
                assert_eq!(two.mark(0, from, to), 1);
                two.sync();
            }
        }
        two.write(0, 0, 100, "then");
        two.sync();
        two.copy(0, 0, 1);
        two.sync();
        two.copy(1, 1, 2);
        assert_eq!(two.mark(1, 1, 2), 1);
        two.clock.0.fetch_add(1_000, Ordering::Relaxed);
        two.mark(0, 0, 1);
        two.sync();
        let (mut likes, mut tags) = (103, BTreeSet::from(["first".to_owned(), "then".to_owned()]));
        if written {
            two.write(0, 2, 10, "more");
            two.sync();
            likes += 10;
            tags.insert("more".into());
        }
        two.copy(0, 2, 0);
        assert_eq!(two.mark(0, 2, 0), 1, "{been_there}, {written}");
        two.sync();
        assert_eq!(two.there(0), (likes.into(), tags), "{been_there}, {written}");
    }
}

/// A copy this device knows nothing about (an older build made it, or it came with a snapshot) gets what it lacks, as it
/// did from older builds: each count becomes the source's, also with what another device counted there before the copy
/// was made and this one hears of after, and elements are added, but not taken out.
#[test]
fn a_copy_nothing_is_known_about_gets_what_it_lacks() {
    for on_the_copy in [false, true] {
        let (file, mut s) = Filed::new();
        let (_other, mut other) = Filed::new();
        let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let fields = [("likes", 3.into()), ("tags", Value::List(vec!["out".into()]))];
        let (id, _) = s.write(team, |w| w.create("note", fields)).unwrap();
        let seq = deliver(&mut s, &mut other, team, 1);
        other.write(team, |w| w.add("note", id, "likes", 100)).unwrap();
        other.write(team, |w| w.add("note", id, "likes", 1_000)).unwrap();
        file.clock.0.fetch_add(60_000, Ordering::Relaxed);
        s.copy_records(team, mine, &[note(id)]).unwrap();
        file.db.execute_batch("DELETE FROM _ts_brought").unwrap();
        let has = |s: &Store| {
            let row = s.get(mine, "note", id).unwrap().unwrap();
            (row.get("likes"), row.get("tags"))
        };
        if on_the_copy {
            s.write(mine, |w| w.add("note", id, "likes", 5)).unwrap();
        }
        // One after the other, each after a round.
        let late = (seq..).map(Seq).zip(other.pending(team, 9).unwrap());
        for (change, likes) in late.zip([103, 1_103]) {
            s.apply_remote(team, &[change]).unwrap();
            s.copy_records(team, mine, &[note(id)]).unwrap();
            assert_eq!(has(&s), (likes.into(), Value::List(vec!["out".into()])), "{on_the_copy}");
        }
        s.write(team, |w| {
            w.set_remove("note", id, "tags", "out")?;
            w.set_add("note", id, "tags", "new")
        })
        .unwrap();
        s.copy_records(team, mine, &[note(id)]).unwrap();
        assert_eq!(has(&s), (1_103.into(), Value::List(vec!["new".into(), "out".into()])), "{on_the_copy}");
        assert_eq!(s.copy_records(team, mine, &[note(id)]).unwrap(), 0);
        assert_eq!(s.mark_moved(team, mine, &[note(id)]).unwrap(), 1);
    }
}

/// A change that points at a waiting part goes behind it, but not for ever: a server that refuses it whatever it waits
/// for leaves it in "Couldn't sync".
#[test]
fn a_change_refused_over_and_over_is_listed() {
    let (mut s, _, _, mine) = linked();
    let (a, b) = (RecordId::new_v7(1), RecordId::new_v7(2));
    s.write(mine, |w| {
        w.mutation(LEAVE_MUTATION, 1, Value::Null);
        w.create_with_id("note", a, [("body", "a".into())])
    })
    .unwrap();
    s.write(mine, |w| w.create_with_id("note", b, [("next", at(a))])).unwrap();
    let mut times = 0;
    while s.couldnt_sync().unwrap().is_empty() {
        times += 1;
        assert!(times < 50, "it still goes again");
        let last = s.pending(mine, 10).unwrap().pop().unwrap();
        s.reject(last.change_id, "invalid", "missing_ref").unwrap();
    }
    assert!(times > 5, "{times}");
    assert_eq!(s.pending(mine, 10).unwrap().len(), 1);
    assert!(s.get(mine, "note", b).unwrap().is_none());
}

/// On a device that moves nothing: what the app wrote before the change that makes the record it points at goes again
/// behind that one, with its stamp, and shows all along. Refused there too (the record is in Trash by then), it is
/// undone and listed, and waits no more.
#[test]
fn a_write_refused_again_behind_the_record_it_points_at_is_undone_and_listed() {
    let (mut s, _, _, mine) = linked();
    let id = RecordId::new_v7(1);
    s.write(mine, |w| w.set("note", id, "next", at(id))).unwrap();
    s.write(mine, |w| w.create_with_id("note", id, [("body", "a".into())])).unwrap();
    let next = |s: &Store| s.get(mine, "note", id).unwrap().unwrap().get("next");
    let first = s.pending(mine, 10).unwrap().remove(0);
    s.reject(first.change_id, "invalid", "missing_ref").unwrap();
    assert_eq!(next(&s), at(id));
    assert_eq!(s.couldnt_sync().unwrap().len(), 0);
    let waiting = s.pending(mine, 10).unwrap();
    let [made, again] = waiting.as_slice() else { panic!("{waiting:?}") };
    assert_eq!((&again.ops, again.hlc), (&first.ops, first.hlc));

    s.ack(made.change_id, Seq(1)).unwrap();
    s.reject(again.change_id, "invalid", "missing_ref").unwrap();
    assert_eq!(next(&s), Value::Null);
    assert_eq!(s.pending(mine, 10).unwrap().len(), 0);
    let listed = s.couldnt_sync().unwrap();
    assert_eq!(listed.iter().map(|(cs, ..)| &cs.ops).collect::<Vec<_>>(), [&first.ops]);
}

/// What a refused change of a move counted was never brought: copied again, it comes along once, and so does what the
/// source counted since; what was counted on the copy stays.
#[test]
fn a_refused_count_comes_along_with_the_next_copy() {
    let (mut s, _, team, mine) = linked();
    let (id, _) = s.write(team, |w| w.create("note", [("likes", 3.into())])).unwrap();
    let likes = |s: &Store| s.get(mine, "note", id).unwrap().map(|r| r.get("likes"));
    let refuse = |s: &mut Store| {
        let last = s.pending(mine, 100).unwrap().pop().unwrap();
        s.reject(last.change_id, "forbidden", "").unwrap();
    };
    s.copy_records(team, mine, &[note(id)]).unwrap();
    refuse(&mut s);
    assert_eq!(likes(&s), None);
    s.copy_records(team, mine, &[note(id)]).unwrap();
    assert_eq!(likes(&s), Some(3.into()));
    s.write(team, |w| w.add("note", id, "likes", 2)).unwrap();
    s.copy_records(team, mine, &[note(id)]).unwrap();
    assert_eq!(likes(&s), Some(5.into()));
    refuse(&mut s);
    s.write(mine, |w| w.add("note", id, "likes", 10)).unwrap();
    s.write(team, |w| w.add("note", id, "likes", 1)).unwrap();
    s.copy_records(team, mine, &[note(id)]).unwrap();
    assert_eq!(likes(&s), Some(16.into()));
    assert_eq!(s.mark_moved(team, mine, &[note(id)]).unwrap(), 1);

    // Back to the team, and away again: every like counts once, wherever it was given.
    s.write(mine, |w| w.add("note", id, "likes", 1)).unwrap();
    assert_eq!(s.move_records(mine, team, &[note(id)]).unwrap(), 1);
    assert_eq!(s.get(team, "note", id).unwrap().unwrap().get("likes"), 17.into());
    s.write(team, |w| w.add("note", id, "likes", 1)).unwrap();
    assert_eq!(s.move_records(team, mine, &[note(id)]).unwrap(), 1);
    assert_eq!(likes(&s), Some(18.into()));
}

/// The same long after, when the device no longer notes which changes it had applied: the copy itself tells.
#[test]
fn a_refused_copy_still_shown_counts_for_good() {
    let schema = Arc::new(Schema::from_toml(LINKED).unwrap());
    let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
    let open = || Store::open_in_memory(schema.clone(), clock.clone()).unwrap();
    let (mut s, mut other) = (open(), open());
    let (team, mine) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    s.note_backend_epoch([1; 16]).unwrap();
    let (id, _) = s.write(team, |w| w.create("note", [("body", "a".into())])).unwrap();
    s.copy_records(team, mine, &[note(id)]).unwrap();
    let copy = s.pending(mine, 1).unwrap()[0].change_id;
    s.ack(copy, Seq(1)).unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    s.reject(copy, "forbidden", "no").unwrap();
    assert_eq!(s.refused_copies(team, mine).unwrap(), 1);

    clock.0.fetch_add(2 * teisync_store::ACKED_RETAIN_MS, Ordering::Relaxed);
    let (_, late) = s.write(mine, |w| w.create("note", [("body", "b".into())])).unwrap();
    s.ack(late.unwrap(), Seq(2)).unwrap();
    other.write(mine, |w| w.create("note", [("body", "c".into())])).unwrap();
    for seq in [3, 4] {
        let theirs = other.pending(mine, 1).unwrap().remove(0);
        s.apply_remote(mine, &[(Seq(seq), theirs)]).unwrap();
        clock.0.fetch_add(24 * 3_600_000, Ordering::Relaxed);
    }
    assert_eq!(s.refused_copies(team, mine).unwrap(), 1);
}

/// A move that waits for the server marks a record only once no change with its copy is in the outbox any more.
#[test]
fn a_record_is_not_marked_while_its_copy_waits() {
    let (mut s, alice, team, mine) = linked();
    let (id, _) = s.write(team, |w| w.create("note", [("body", "a".into())])).unwrap();
    s.copy_records(team, mine, &[note(id)]).unwrap();
    let mark = |s: &mut Store| s.mark_moved_of(team, mine, Author::Account(alice), &[note(id)]).unwrap();
    assert_eq!(mark(&mut s), 0);
    assert_eq!(s.records_created_by(team, Author::Account(alice)).unwrap(), [note(id)]);
    let copy = s.pending(mine, 10).unwrap().remove(0);
    s.ack(copy.change_id, teisync_foundation::Seq(1)).unwrap();
    assert_eq!(mark(&mut s), 1);
}
