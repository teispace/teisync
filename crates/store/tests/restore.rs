//! Restore safety (#184): a device keeps what the server accepted for 14 days and, on a new server database id,
//! queues it to go again ahead of its outbox and reads every space from the start.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{Clock, Seq, SpaceId};
use teisync_schema::Schema;
use teisync_store::{ACKED_RETAIN_MS, Store};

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
    let pending: Vec<_> = s.pending(space, 10).unwrap().into_iter().map(|cs| cs.change_id).collect();
    assert_eq!(pending, vec![ids[1], ids[2], waiting.unwrap()]);
    assert_eq!(s.pending_spaces().unwrap(), vec![space]);

    // The server takes one back and refuses the other; neither changes what the device shows.
    s.ack(ids[1], Seq(2)).unwrap();
    s.reject(ids[2], "forbidden", "the device was revoked").unwrap();
    assert_eq!(s.repush_count().unwrap(), 0);
    assert_eq!(s.couldnt_sync().unwrap().len(), 1);
    assert_eq!(s.list(space, "note", false).unwrap().len(), 4, "nothing undone");
    let pending: Vec<_> = s.pending(space, 10).unwrap().into_iter().map(|cs| cs.change_id).collect();
    assert_eq!(pending, vec![waiting.unwrap()]);
}
