//! The engine takes key events in order: a gap asks for the missing run, and the run's closing event ends it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use teisync_client::{About, Action, Event, Incoming, Keyring, Outgoing, StoreKeyring, SyncEngine, WelcomeFeed};
use teisync_crypto::keys::AccountKeys;
use teisync_foundation::{AccountId, ErrorKind, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus, SystemClock};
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

/// A restore lost the account's addition to a private space: the server doesn't know the account there (`not_found`).
/// The device keeps the space with what was written in it, and asks again at each handshake. Once the server says the
/// account is out (`forbidden`), the next list without the space drops it.
#[test]
fn a_space_whose_addition_a_restore_lost_stays_until_the_server_says_the_account_is_out() {
    lost_addition(false);
    lost_addition(true);
}

/// What a list of only the spaces that moved says: `all` the account's spaces, in the digest, and those it `left`.
fn partial(all: &[SpaceId], left: Vec<SpaceId>) -> WelcomeFeed {
    WelcomeFeed {
        cursor: b"cursor".to_vec(),
        partial: true,
        left,
        digest: Some(teisync_foundation::spaces_digest(all.iter().copied())),
        heads: vec![(Seq::ZERO, Seq::ZERO); all.len()],
    }
}

fn lost_addition(feed: bool) {
    let schema = r#"
        version = 1
        [collections.note]
        id = 1
        fields = { body = { tag = 1, type = "text" } }
    "#;
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ring = Arc::new(StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap());
    let engine = RefCell::new(SyncEngine::new(1).with_keyring(ring.clone()));
    let space = SpaceId::new_v7(1);
    for (i, e) in ring.create_events(space, 1).unwrap().iter().enumerate() {
        ring.receive(&mut store, space, Seq(i as u64 + 1), e).unwrap();
    }
    let grant = SpaceGrant {
        space,
        kind: "notes".into(),
        mode: SpaceMode::Private,
        status: SpaceStatus::Active,
        role: 1,
        parent: None,
    };
    let clock = Cell::new(0);
    let connect = |store: &mut Store, spaces: Vec<SpaceGrant>, epoch: u8, answer: Option<ErrorKind>| {
        let mut engine = engine.borrow_mut();
        let now = clock.get() + 100_000;
        engine.handle(store, now, Event::Disconnected).unwrap();
        engine.handle(store, now, Event::Start).unwrap();
        let now = now + 100_000;
        clock.set(now);
        engine.handle(store, now, Event::Tick).unwrap();
        let hello = sent(&engine.handle(store, now, Event::Connected).unwrap());
        // After a list that left out a space kept here, the whole list again.
        let whole = matches!(&hello[..], [Outgoing::Hello { account, .. }] if account.as_deref() != Some(b"cursor"));
        let list = WelcomeFeed {
            cursor: b"cursor".to_vec(),
            partial: false,
            left: vec![],
            digest: None,
            heads: vec![(Seq::ZERO, Seq::ZERO); spaces.len()],
        };
        let welcome = Incoming::Welcome {
            server_ms: now,
            account: AccountId::from_bytes([1; 16]),
            spaces,
            feed: feed.then(|| Box::new(list)),
            backend_epoch: [epoch; 16],
        };
        let mut out = sent(&engine.handle(store, now, Event::Received(welcome)).unwrap());
        if let Some(kind) = answer {
            let about = Some(About::PullKeys(space));
            let refused = Incoming::Error { kind, message: "no".into(), about, retry_after_ms: 0 };
            out.extend(sent(&engine.handle(store, now, Event::Received(refused)).unwrap()));
        }
        (
            out.contains(&Outgoing::PullKeys { space, after: Seq::ZERO }),
            out.iter().any(|m| matches!(m, Outgoing::Push { .. })),
            whole,
        )
    };
    // A list on the open connection: whether the device gives the connection up.
    let closes = |store: &mut Store, spaces: Vec<SpaceGrant>, feed: WelcomeFeed| {
        let welcome = Incoming::Welcome {
            server_ms: clock.get(),
            account: AccountId::from_bytes([1; 16]),
            spaces,
            feed: Some(Box::new(feed)),
            backend_epoch: [2; 16],
        };
        engine.borrow_mut().handle(store, clock.get(), Event::Received(welcome)).unwrap().contains(&Action::Close)
    };
    connect(&mut store, vec![grant.clone()], 1, None);
    let (note, _) = store.write(space, |w| w.create("note", [("body", "mine".into())])).unwrap();

    if feed {
        // The restored server doesn't take the cursor: the device connects again without it.
        assert!(!connect(&mut store, vec![], 2, None).2);
    }
    for _ in 0..3 {
        let (asked, pushed, whole) = connect(&mut store, vec![], 2, Some(ErrorKind::NotFound));
        assert!(asked && !pushed && whole);
        assert!(store.get(space, "note", note).unwrap().is_some());
        assert_eq!((store.pending(space, 10).unwrap().len(), store.left_spaces().unwrap().len()), (1, 0));
        assert_eq!(store.grants().unwrap().len(), 1);
    }
    if feed {
        // Another space moves meanwhile: the server's digest lacks the kept space, and the device stays connected.
        let other = SpaceGrant { space: SpaceId::new_v7(2), mode: SpaceMode::Readable, ..grant };
        assert!(!closes(&mut store, vec![other.clone()], partial(&[other.space], vec![])), "the list matches");
        assert_eq!(store.grants().unwrap().len(), 2);
        // And leaves the list again.
        assert!(!closes(&mut store, vec![], partial(&[], vec![other.space])), "the list matches");
        assert_eq!(store.grants().unwrap().len(), 1);
    }
    assert!(connect(&mut store, vec![], 2, Some(ErrorKind::Forbidden)).0);
    let kept = |store: &Store| store.left_spaces().unwrap().iter().all(|l| l.space != space);
    assert!(kept(&store));
    connect(&mut store, vec![], 2, None);
    assert_eq!((kept(&store), store.couldnt_sync().unwrap().len()), (false, 1));
    assert!(store.get(space, "note", note).unwrap().is_none());
    // It no longer holds the space open, but reads the server's log from its start if the account is let back in.
    assert_eq!(ring.settling_spaces(), Vec::<SpaceId>::new());
    assert_eq!(ring.resyncing(), vec![space]);
}

/// The addition comes back to a server whose key log is shorter than the old one's was: the device reads it to its end
/// and settles there. It doesn't ask for the events up to the old server's head.
#[test]
fn a_kept_space_settles_at_the_restored_servers_head() {
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ring = Arc::new(StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap());
    let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
    let space = SpaceId::new_v7(1);
    let events = ring.create_events(space, 1).unwrap();
    for (i, e) in events.iter().enumerate() {
        ring.receive(&mut store, space, Seq(i as u64 + 1), e).unwrap();
    }
    let grant = SpaceGrant {
        space,
        kind: "notes".into(),
        mode: SpaceMode::Private,
        status: SpaceStatus::Active,
        role: 1,
        parent: None,
    };
    let mut now = 0;
    // The old server's key log has 9 events; the restored one doesn't know the account (the second time it lists it).
    for (epoch, spaces) in [(1, vec![grant]), (2, vec![]), (2, vec![])] {
        engine.handle(&mut store, now, Event::Disconnected).unwrap();
        engine.handle(&mut store, now, Event::Start).unwrap();
        now += 100_000;
        engine.handle(&mut store, now, Event::Tick).unwrap();
        engine.handle(&mut store, now, Event::Connected).unwrap();
        let feed =
            WelcomeFeed { cursor: vec![1], heads: vec![(Seq::ZERO, Seq(9)); spaces.len()], ..Default::default() };
        let welcome = Incoming::Welcome {
            server_ms: now,
            account: AccountId::from_bytes([1; 16]),
            spaces,
            feed: Some(Box::new(feed)),
            backend_epoch: [epoch; 16],
        };
        engine.handle(&mut store, now, Event::Received(welcome)).unwrap();
        if epoch == 2 {
            let about = Some(About::PullKeys(space));
            let refused = Incoming::Error { kind: ErrorKind::NotFound, message: "no".into(), about, retry_after_ms: 0 };
            engine.handle(&mut store, now, Event::Received(refused)).unwrap();
        }
    }
    assert_eq!(ring.settling_spaces(), vec![space]);
    // A member's device posted the addition back: its log has 4 events now.
    let mut got = |m| sent(&engine.handle(&mut store, now, Event::Received(m)).unwrap());
    let pull = Outgoing::PullKeys { space, after: Seq::ZERO };
    assert_eq!(got(Incoming::KeyPoke { space, seq: Seq(4) }), vec![pull]);
    for (i, e) in events.iter().enumerate() {
        let (seq, prev) = (Seq(i as u64 + 1), Seq(i as u64));
        assert_eq!(got(Incoming::KeyEvent { space, seq, prev, payload: e.clone() }), NONE);
    }
    let asked = got(Incoming::KeyEvent { space, seq: Seq(4), prev: Seq(4), payload: vec![] });
    assert!(!asked.iter().any(|m| matches!(m, Outgoing::PullKeys { .. })), "{asked:?}");
    assert_eq!(ring.settling_spaces(), vec![]);
}

/// What is written to a space this device created, while the server lists it as readable and its key log hasn't started,
/// waits here. It goes up once there is a key, and only sealed.
#[test]
fn writes_to_a_created_space_listed_as_readable_wait_and_go_up_sealed() {
    let schema = r#"
        version = 1
        [collections.note]
        id = 1
        fields = { body = { tag = 1, type = "text" } }
    "#;
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ring = Arc::new(StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap());
    let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
    let space = SpaceId::new_v7(1);
    ring.start_private(&mut store, space, true).unwrap();
    let grant = SpaceGrant {
        space,
        kind: "notes".into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 1,
        parent: None,
    };
    let welcome = Incoming::Welcome {
        server_ms: 0,
        account: AccountId::from_bytes([1; 16]),
        spaces: vec![grant],
        feed: None,
        backend_epoch: [0; 16],
    };
    let mut step = |store: &mut Store, ev| sent(&engine.handle(store, 0, ev).unwrap());
    step(&mut store, Event::Start);
    step(&mut store, Event::Connected);
    step(&mut store, Event::Received(welcome));
    store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
    let pushes = |out: Vec<Outgoing>| -> Vec<_> {
        let changes = out.into_iter().filter_map(|m| match m {
            Outgoing::Push { changes, .. } => Some(changes),
            _ => None,
        });
        changes.flatten().collect()
    };
    assert_eq!(pushes(step(&mut store, Event::LocalWrite(space))), []);
    assert_eq!(store.pending(space, 10).unwrap().len(), 1);
    let mut went = Vec::new();
    for (seq, payload) in (1..).zip(ring.create_events(space, 1).unwrap()) {
        let event = Incoming::KeyEvent { space, seq: Seq(seq), prev: Seq(seq - 1), payload };
        went.extend(pushes(step(&mut store, Event::Received(event))));
    }
    assert!(matches!(&went[..], [teisync_client::Envelope::Sealed(_)]), "{went:?}");
}

/// A space the app opened private, which the server lists as readable, is plain again at the next handshake once the writes
/// that waited in it are discarded. What came for it meanwhile is applied then.
#[test]
fn a_space_listed_as_readable_is_plain_again_once_its_waiting_writes_are_discarded() {
    let schema = r#"
        version = 1
        [collections.note]
        id = 1
        fields = { body = { tag = 1, type = "text" } }
    "#;
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    let open = || Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let (mut store, mut other) = (open(), open());
    let ring = Arc::new(StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap());
    let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
    let space = SpaceId::new_v7(1);
    ring.open_private(&mut store, space).unwrap();
    let (_, waits) = store.write(space, |w| w.create("note", [("body", "meant to be private".into())])).unwrap();
    let (note, _) = other.write(space, |w| w.create("note", [("body", "plain".into())])).unwrap();
    let plain = teisync_client::Envelope::Plain(other.pending(space, 1).unwrap().remove(0));
    let mut connect = |store: &mut Store, first: bool| {
        let (kind, mode, status) = ("notes".into(), SpaceMode::Readable, SpaceStatus::Active);
        let welcome = Incoming::Welcome {
            server_ms: 0,
            account: AccountId::from_bytes([1; 16]),
            spaces: vec![SpaceGrant { space, kind, mode, status, role: 1, parent: None }],
            feed: None,
            backend_epoch: [0; 16],
        };
        let changes = vec![(Seq(1), plain.clone())];
        let came = first.then_some(Incoming::Changes { space, after: Seq(0), changes });
        let events = [Event::Start, Event::Connected, Event::Received(welcome)];
        for ev in events.into_iter().chain(came.map(Event::Received)) {
            engine.handle(store, 0, ev).unwrap();
        }
        engine.handle(store, 0, Event::Stop).unwrap();
    };
    connect(&mut store, true);
    assert!(ring.is_private(space) && store.get(space, "note", note).unwrap().is_none());

    store.discard_pending(&[waits.unwrap()]).unwrap();
    connect(&mut store, false);
    assert!(!ring.is_private(space));
    assert_eq!(store.get(space, "note", note).unwrap().unwrap().get("body"), "plain".into());
    assert_eq!(store.quarantined().unwrap(), []);
}
