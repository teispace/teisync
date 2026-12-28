//! The changes a listener hears say when what waits to reach the server moved, even when no data did.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use teisync_foundation::{AccountId, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus, SystemClock};
use teisync_schema::Schema;
use teisync_store::{ChangeTags, NewUpload, Store};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

type Heard = Arc<Mutex<Vec<ChangeTags>>>;

fn device() -> (Store, Heard) {
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), Arc::new(SystemClock)).unwrap();
    let heard: Heard = Arc::default();
    let h = heard.clone();
    s.on_change(move |t| h.lock().unwrap().push(t.clone()));
    (s, heard)
}

#[test]
fn writes_acks_and_refusals_say_the_outbox_moved() {
    let (mut s, heard) = device();
    let space = SpaceId::new_v7(1);
    let take = || std::mem::take(&mut *heard.lock().unwrap());

    s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    let t = take();
    assert!(t.len() == 1 && t[0].outbox && !t[0].outbox_only(), "{t:?}");
    assert_eq!(s.sync_counts().unwrap(), (1, 0));

    // The server takes it: no data moved, only the outbox.
    let cs = s.pending(space, 1).unwrap().remove(0);
    s.ack(cs.change_id, Seq(1)).unwrap();
    let t = take();
    assert!(t.len() == 1 && t[0].outbox_only(), "{t:?}");
    assert_eq!(s.sync_counts().unwrap(), (0, 0));

    // A refusal moves it to "Couldn't sync".
    s.write(space, |w| w.create("note", [("body", "b".into())])).unwrap();
    take();
    let cs = s.pending(space, 1).unwrap().remove(0);
    s.reject(cs.change_id, "forbidden", "no").unwrap();
    assert!(take().iter().any(|t| t.outbox));
    assert_eq!(s.sync_counts().unwrap(), (0, 1));
}

#[test]
fn losing_a_space_and_dropping_a_queued_upload_say_the_outbox_moved() {
    let (mut s, heard) = device();
    let take = || std::mem::take(&mut *heard.lock().unwrap());
    let account = AccountId::new_random();
    let space = SpaceId::new_v7(1);
    let grant = SpaceGrant {
        space,
        kind: "team".into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    s.set_grants(account, &[grant]).unwrap();
    s.write(space, |w| w.create("note", [("body", "a".into())])).unwrap();
    take();

    // The account lost the space: its pending change moves to "Couldn't sync".
    s.set_grants(account, &[]).unwrap();
    assert!(take().iter().any(|t| t.outbox), "dropping the space moved its pending change");
    assert_eq!(s.sync_counts().unwrap(), (0, 1));

    // A queued upload released before it went: one fewer waits.
    let blob = [7u8; 16];
    let up = NewUpload { blob, space, size: 3, objects: vec![], staged: "up/07".into(), field: None, media_type: None };
    s.queue_upload(&up).unwrap();
    assert!(take().iter().any(ChangeTags::outbox_only));
    assert_eq!(s.pending_uploads().unwrap(), 1);
    assert_eq!(s.queue_release(blob, space).unwrap(), Some("up/07".into()));
    assert!(take().iter().any(ChangeTags::outbox_only), "releasing the queued upload dropped it");
    assert_eq!(s.pending_uploads().unwrap(), 0);
    // Released again: nothing waited, nothing to say.
    s.queue_release(blob, space).unwrap();
    assert_eq!(take(), vec![]);
}
