//! The engine takes key events in order: a gap asks for the missing run, and the run's closing event ends it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Action, Event, Incoming, Keyring, Outgoing, StoreKeyring, SyncEngine};
use teisync_crypto::keys::AccountKeys;
use teisync_foundation::{Seq, SpaceId, SystemClock};
use teisync_schema::Schema;
use teisync_store::Store;

const NONE: Vec<Outgoing> = Vec::new();

fn sent(actions: &[Action]) -> Vec<Outgoing> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn key_events_apply_in_order_and_gaps_pull() {
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ring = Arc::new(StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap());
    let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
    let space = SpaceId::new_v7(1);
    // Genesis, the binding of the creator's ML-KEM key, its device certificate, and the first epoch key.
    let events = ring.create_events(space, 1).unwrap();
    assert_eq!(events.len(), 4);
    let mut step = |store: &mut Store, ev| engine.handle(store, 0, ev).unwrap();
    step(&mut store, Event::Start);
    step(&mut store, Event::Connected);
    step(
        &mut store,
        Event::Received(Incoming::Welcome {
            server_ms: 0,
            account: teisync_foundation::AccountId::from_bytes([1; 16]),
            spaces: vec![],
            feed: None,
            backend_epoch: [0; 16],
        }),
    );

    // The head is ahead: pull from 0.
    let a = step(&mut store, Event::Received(Incoming::KeyPoke { space, seq: Seq(4) }));
    assert_eq!(sent(&a), vec![Outgoing::PullKeys { space, after: Seq::ZERO }]);
    // A live event that follows seq 3 can't apply yet (and the pull is already out).
    let live = Incoming::KeyEvent { space, seq: Seq(5), prev: Seq(3), payload: events[3].clone() };
    assert_eq!(sent(&step(&mut store, Event::Received(live))), NONE);
    assert_eq!(ring.key_cursor(space), Some(Seq::ZERO));

    // The pull's answer: seqs 1 and 2 for us, 3 and 4 not, closed at 4. Event 5 was missed, so pull again.
    let answer = [
        Incoming::KeyEvent { space, seq: Seq(1), prev: Seq(0), payload: events[0].clone() },
        Incoming::KeyEvent { space, seq: Seq(2), prev: Seq(1), payload: events[1].clone() },
        Incoming::KeyEvent { space, seq: Seq(4), prev: Seq(2), payload: vec![] },
    ];
    let mut out = Vec::new();
    for m in answer {
        out.extend(step(&mut store, Event::Received(m)));
    }
    assert_eq!(ring.key_cursor(space), Some(Seq(4)));
    assert_eq!(sent(&out), vec![Outgoing::PullKeys { space, after: Seq(4) }]);
    assert!(ring.is_private(space) && ring.current(space).is_none(), "the key is in event 5");

    let out = step(
        &mut store,
        Event::Received(Incoming::KeyEvent { space, seq: Seq(5), prev: Seq(3), payload: events[3].clone() }),
    );
    assert_eq!(sent(&out), NONE);
    step(&mut store, Event::Received(Incoming::KeyEvent { space, seq: Seq(5), prev: Seq(5), payload: vec![] }));
    assert_eq!(ring.current(space).unwrap().epoch, 0);
    // Old events again change nothing.
    let again = Incoming::KeyEvent { space, seq: Seq(1), prev: Seq(0), payload: events[0].clone() };
    assert_eq!(sent(&step(&mut store, Event::Received(again))), NONE);
    assert_eq!(ring.key_cursor(space), Some(Seq(5)));
}
