//! Who wrote a record (design §14.1, G1, #156): a device names its own writes at once, others' in readable spaces
//! once the server named their devices, and others' in private spaces from the certificates in the key log; exports
//! carry the names.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{AccountId, Clock, Seq, SpaceId};
use teisync_schema::Schema;
use teisync_store::{Author, KeyringUpdate, Store};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[collections.ride]
id = 2
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 3
kind = "append"
parent = "ride"
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn device() -> Store {
    device_at(1_000)
}

/// A device whose clock starts at `ms`.
fn device_at(ms: u64) -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(ms)))).unwrap()
}

/// Moves `from`'s pending changes in `space` to `to` as the server would, at seqs from `seq`.
fn deliver(from: &mut Store, to: &mut Store, space: SpaceId, seq: u64) {
    let pending = from.pending(space, 100).unwrap();
    let changes: Vec<_> = pending.into_iter().enumerate().map(|(i, cs)| (Seq(seq + i as u64), cs)).collect();
    for (s, cs) in &changes {
        from.ack(cs.change_id, *s).unwrap();
    }
    to.apply_remote(space, &changes).unwrap();
}

#[test]
fn readable_spaces_name_authors_from_the_server() {
    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let (mut a, mut b) = (device(), device_at(5_000));
    a.set_grants(alice, &[]).unwrap();
    b.set_grants(bob, &[]).unwrap();
    let space = SpaceId::new_v7(1);

    // Alice's device names her note's author at once: it wrote it, for the account it is signed in as.
    let (note, _) = a.write(space, |w| w.create("note", [("body", "hi".into())])).unwrap();
    let row = a.get(space, "note", note).unwrap().unwrap();
    assert_eq!((row.created_by, row.updated_by), (Some(Author::Account(alice)), Some(Author::Account(alice))));
    assert_eq!(a.unknown_authors().unwrap(), vec![], "its own writes need no asking");

    // Bob's device knows only the device until the server names it.
    deliver(&mut a, &mut b, space, 1);
    b.write(space, |w| w.set("note", note, "body", "bob's")).unwrap();
    let row = b.get(space, "note", note).unwrap().unwrap();
    assert_eq!((row.created_by, row.updated_by), (None, Some(Author::Account(bob))));
    assert_eq!(b.unknown_authors().unwrap(), vec![(space, vec![a.device_id()])]);
    let heard = Arc::new(std::sync::Mutex::new(Vec::new()));
    let h = heard.clone();
    b.on_change(move |t| h.lock().unwrap().push(t.clone()));
    b.set_authors(space, &[(a.device_id(), alice)], &[a.device_id()]).unwrap();
    let tags = heard.lock().unwrap().pop().expect("listeners hear the names");
    assert!(tags.records.values().any(|ids| ids.contains(&note)), "{tags:?}");
    let row = b.list(space, "note", false).unwrap().remove(0);
    assert_eq!((row.created_by, row.updated_by), (Some(Author::Account(alice)), Some(Author::Account(bob))));
    assert_eq!(b.author(space, a.device_id()).unwrap(), Some(Author::Account(alice)));
    assert_eq!(b.unknown_authors().unwrap(), vec![]);

    // A device the server knows no account of (the server's own, an erased account) isn't asked about again.
    deliver(&mut b, &mut a, space, 2);
    assert_eq!(a.unknown_authors().unwrap(), vec![(space, vec![b.device_id()])]);
    a.set_authors(space, &[], &[b.device_id()]).unwrap();
    assert_eq!(a.unknown_authors().unwrap(), vec![]);
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().updated_by, None);
    let mut out = Vec::new();
    a.export_lines(space, &mut out, &mut |_| serde_json::Value::Null).unwrap();
    let line: serde_json::Value = serde_json::from_slice(out.split(|c| *c == b'\n').next().unwrap()).unwrap();
    assert_eq!(line.get("updated_by"), None, "an unknown author is left out");
    // Until it writes again: the server may know it by then.
    b.write(space, |w| w.set("note", note, "body", "again")).unwrap();
    deliver(&mut b, &mut a, space, 3);
    assert_eq!(a.unknown_authors().unwrap(), vec![(space, vec![b.device_id()])]);
    a.set_authors(space, &[(b.device_id(), bob)], &[b.device_id()]).unwrap();
    assert_eq!(a.get(space, "note", note).unwrap().unwrap().updated_by, Some(Author::Account(bob)));

    // Exports carry the names it knows.
    let mut out = Vec::new();
    b.export_lines(space, &mut out, &mut |_| serde_json::Value::Null).unwrap();
    let line: serde_json::Value = serde_json::from_slice(out.split(|c| *c == b'\n').next().unwrap()).unwrap();
    assert_eq!(
        (line["created_by"].as_str(), line["updated_by"].as_str()),
        (Some(&*alice.to_string()), Some(&*bob.to_string()))
    );
}

#[test]
fn private_spaces_name_authors_from_device_certificates() {
    let (mut a, mut b) = (device(), device());
    a.set_grants(AccountId::new_random(), &[]).unwrap();
    let space = SpaceId::new_v7(2);
    let identity = [0xa1; 32];
    let private =
        |device| KeyringUpdate { private: true, device: Some((device, [7; 32], identity)), ..KeyringUpdate::default() };
    b.keyring_update(space, &private(a.device_id())).unwrap();

    let (note, _) = a.write(space, |w| w.create("note", [("body", "sealed".into())])).unwrap();
    deliver(&mut a, &mut b, space, 1);
    let row = b.get(space, "note", note).unwrap().unwrap();
    assert_eq!((row.created_by, row.updated_by), (Some(Author::Identity(identity)), Some(Author::Identity(identity))));
    assert_eq!(b.unknown_authors().unwrap(), vec![], "nothing to ask the server");

    // A device the key log has no certificate of stays unnamed.
    let mut c = device_at(5_000);
    c.write(space, |w| w.set("note", note, "body", "who?")).unwrap();
    deliver(&mut c, &mut b, space, 2);
    assert_eq!(b.get(space, "note", note).unwrap().unwrap().updated_by, None);
}
