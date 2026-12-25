//! The changes a listener hears say when what waits to reach the server moved, even when no data did.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use teisync_foundation::{Seq, SpaceId, SystemClock};
use teisync_schema::Schema;
use teisync_store::{ChangeTags, Store};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

#[test]
fn writes_acks_and_refusals_say_the_outbox_moved() {
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), Arc::new(SystemClock)).unwrap();
    let heard: Arc<Mutex<Vec<ChangeTags>>> = Arc::default();
    let h = heard.clone();
    s.on_change(move |t| h.lock().unwrap().push(t.clone()));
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
