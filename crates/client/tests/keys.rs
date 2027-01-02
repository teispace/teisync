//! The engine takes key events in order: a gap asks for the missing run, and the run's closing event ends it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use teisync_client::{
    About, Action, Envelope, Event, Incoming, Keyring, Outgoing, PushOutcome, StoreKeyring, SyncEngine, WelcomeFeed,
};
use teisync_crypto::keys::AccountKeys;
use teisync_foundation::{AccountId, ErrorKind, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus, SystemClock};
use teisync_schema::Schema;
use teisync_store::Store;

const NONE: Vec<Outgoing> = Vec::new();

const NOTES: &str = r#"
    version = 1
    [collections.note]
    id = 1
    fields = { body = { tag = 1, type = "text" } }
"#;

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

/// What the app says in an ephemeral message.
const TEXT: &[u8] = b"here";

fn says(space: SpaceId) -> Event {
    Event::Ephemeral { space, channel: "location".into(), payload: TEXT.to_vec(), ttl_ms: 1000, seq: 1, links: vec![] }
}

/// The server's list of this account's spaces: one of `mode`, or none.
fn lists(space: SpaceId, mode: Option<SpaceMode>, partial: bool) -> Event {
    let (kind, status) = ("notes".to_owned(), SpaceStatus::Active);
    let spaces: Vec<_> =
        mode.map(|mode| SpaceGrant { space, kind, mode, status, role: 2, parent: None }).into_iter().collect();
    let feed = partial.then(|| {
        Box::new(WelcomeFeed {
            cursor: b"cursor".to_vec(),
            partial: true,
            left: vec![],
            digest: None,
            heads: vec![(Seq::ZERO, Seq::ZERO); spaces.len()],
        })
    });
    let account = AccountId::from_bytes([1; 16]);
    Event::Received(Incoming::Welcome { server_ms: 0, account, spaces, feed, backend_epoch: [0; 16] })
}

/// The changes `actions` push, and the payloads of their ephemeral messages.
fn went(actions: &[Action]) -> (Vec<Envelope>, Vec<Vec<u8>>) {
    let (mut pushed, mut said) = (vec![], vec![]);
    for m in sent(actions) {
        match m {
            Outgoing::Push { changes, .. } => pushed.extend(changes),
            Outgoing::Ephemeral { payload, .. } => said.push(payload),
            _ => {}
        }
    }
    (pushed, said)
}

/// The key log of `space`, started by another device of `account`, as the server sends it to the device of `ring`.
fn key_log(account: &Arc<AccountKeys>, ring: &StoreKeyring, space: SpaceId) -> Vec<Event> {
    let schema = Arc::new(Schema::from_toml(NOTES).unwrap());
    let mut first = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let first = StoreKeyring::open(&mut first, account.clone()).unwrap();
    let mut events = first.create_events(space, 1).unwrap();
    events.push(ring.device_event(1).unwrap());
    let event =
        |seq, prev, payload| Event::Received(Incoming::KeyEvent { space, seq: Seq(seq), prev: Seq(prev), payload });
    let last = u64::try_from(events.len()).unwrap();
    let mut log: Vec<_> = (1..).zip(events).map(|(seq, payload)| event(seq, seq - 1, payload)).collect();
    log.push(event(last + 1, last, vec![]));
    log
}

/// A space the server lists as private is private here from that list on, before its key log is read: what was written
/// before, offline or not, and what is written now waits and goes up sealed. However the list comes: at the first
/// connection, at a later one, or on an open connection, whole or only what moved.
#[test]
fn a_space_listed_as_private_is_private_before_its_key_log_is_read() {
    let schema = Arc::new(Schema::from_toml(NOTES).unwrap());
    for how in ["first", "later", "open", "partial"] {
        for before in [true, false] {
            let case = format!("{how}, written before the list: {before}");
            let account = Arc::new(AccountKeys::generate().unwrap());
            let mut store = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
            let ring = Arc::new(StoreKeyring::open(&mut store, account.clone()).unwrap());
            let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
            let space = SpaceId::new_v7(1);
            let note = |store: &mut Store| {
                store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
            };
            let mut now = 0;
            let mut step = |store: &mut Store, ev| {
                now += 1;
                went(&engine.handle(store, now, ev).unwrap())
            };
            step(&mut store, Event::Start);
            if how != "first" {
                step(&mut store, Event::Connected);
                step(&mut store, lists(space, None, false));
                if how == "later" {
                    step(&mut store, Event::Stop);
                    step(&mut store, Event::Start);
                }
            }
            if before {
                note(&mut store);
            }
            if matches!(how, "first" | "later") {
                step(&mut store, Event::Connected);
            }
            let listed = step(&mut store, lists(space, Some(SpaceMode::Private), how == "partial"));
            assert_eq!(listed, (vec![], vec![]), "{case}");
            assert!(ring.is_private(space) && store.space_is_private(space).unwrap(), "{case}");
            if !before {
                note(&mut store);
            }
            for ev in [Event::LocalWrite(space), says(space)] {
                assert_eq!(step(&mut store, ev), (vec![], vec![]), "{case}");
            }
            assert_eq!(store.pending(space, 10).unwrap().len(), 1, "{case}");

            // Its key log comes, started by another device of the account.
            let mut pushed = Vec::new();
            for ev in key_log(&account, &ring, space) {
                pushed.extend(step(&mut store, ev).0);
            }
            assert!(matches!(&pushed[..], [Envelope::Sealed(_)]), "{case}: {pushed:?}");
        }
    }
}

/// What is written in a space the device doesn't know yet, which the server then lists as readable, goes up as written.
#[test]
fn a_space_listed_as_readable_takes_what_was_written_before_the_list() {
    let mut store = Store::open_in_memory(Arc::new(Schema::from_toml(NOTES).unwrap()), Arc::new(SystemClock)).unwrap();
    let ring = Arc::new(StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap());
    let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
    let space = SpaceId::new_v7(1);
    store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
    engine.handle(&mut store, 0, Event::Start).unwrap();
    engine.handle(&mut store, 0, Event::Connected).unwrap();
    let (pushed, _) = went(&engine.handle(&mut store, 0, lists(space, Some(SpaceMode::Readable), false)).unwrap());
    assert!(matches!(&pushed[..], [Envelope::Plain(_)]), "{pushed:?}");
    assert!(!ring.is_private(space));
}

/// The keyring has the private spaces of the stored list once it is opened.
#[test]
fn a_keyring_knows_the_private_spaces_of_the_list_kept() {
    let mut store = Store::open_in_memory(Arc::new(Schema::from_toml(NOTES).unwrap()), Arc::new(SystemClock)).unwrap();
    let [private, readable] = [1, 2].map(SpaceId::new_v7);
    let listed = |space, mode| SpaceGrant {
        space,
        kind: "notes".into(),
        mode,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    let grants = [listed(private, SpaceMode::Private), listed(readable, SpaceMode::Readable)];
    store.set_grants(AccountId::from_bytes([1; 16]), &grants).unwrap();
    let ring = StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap();
    assert!(ring.is_private(private) && !ring.is_private(readable));
    assert!(store.space_is_private(private).unwrap() && !store.space_is_private(readable).unwrap());
}

/// An app without account keys can't seal: what it writes in a space listed as private stays on the device, and so do
/// its ephemeral messages there.
#[test]
fn without_keys_nothing_goes_up_in_a_space_listed_as_private() {
    let mut store = Store::open_in_memory(Arc::new(Schema::from_toml(NOTES).unwrap()), Arc::new(SystemClock)).unwrap();
    let mut engine = SyncEngine::new(1);
    let space = SpaceId::new_v7(1);
    store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
    let listed = lists(space, Some(SpaceMode::Private), false);
    for ev in [Event::Start, Event::Connected, listed, Event::LocalWrite(space), says(space)] {
        assert_eq!(went(&engine.handle(&mut store, 0, ev).unwrap()), (vec![], vec![]));
    }
    assert_eq!(store.pending(space, 10).unwrap().len(), 1);
}

/// Writes that wait from when a space wasn't private here go up sealed once it is listed as private: in one that was
/// plain again because it was listed as readable, in one whose start was taken back before any list, and when one of
/// them was on its way or is to go again. Also after a restart.
#[test]
fn writes_that_wait_from_before_a_space_was_private_go_up_sealed() {
    for (how, restart) in [
        ("readable", false),
        ("readable", true),
        ("taken back", false),
        ("taken back", true),
        ("lost", false),
        ("lost", true),
        ("again", false),
        ("again late", false),
    ] {
        let case = format!("{how}, restarted: {restart}");
        let account = Arc::new(AccountKeys::generate().unwrap());
        let mut store =
            Store::open_in_memory(Arc::new(Schema::from_toml(NOTES).unwrap()), Arc::new(SystemClock)).unwrap();
        let mut ring = Arc::new(StoreKeyring::open(&mut store, account.clone()).unwrap());
        let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
        let space = SpaceId::new_v7(1);
        let note = |store: &mut Store| {
            store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
        };
        let private = || lists(space, Some(SpaceMode::Private), false);
        let nothing = (vec![], vec![]);

        ring.open_private(&mut store, space).unwrap();
        if how == "taken back" {
            ring.undo_start(&mut store, space).unwrap();
        } else {
            for ev in [Event::Start, Event::Connected, lists(space, Some(SpaceMode::Readable), false)] {
                engine.handle(&mut store, 0, ev).unwrap();
            }
        }
        assert!(!ring.is_private(space), "{case}");

        let on_its_way = matches!(how, "lost" | "again" | "again late");
        note(&mut store);
        if on_its_way {
            // Listed as readable: it goes as written, and the server hasn't answered yet.
            let (pushed, _) = went(&engine.handle(&mut store, 0, Event::LocalWrite(space)).unwrap());
            assert!(matches!(&pushed[..], [Envelope::Plain(_)]), "{case}: {pushed:?}");
            note(&mut store);
        }
        if how.starts_with("again") {
            let again = PushOutcome::Rejected { kind: ErrorKind::Retry, message: "later".into(), retryable: true };
            let results = vec![(store.pending(space, 1).unwrap()[0].change_id, again)];
            let answer = Event::Received(Incoming::PushResult { space, results });
            let evs = if how == "again" { [answer, private()] } else { [private(), answer] };
            for ev in evs {
                assert_eq!(went(&engine.handle(&mut store, 0, ev).unwrap()), nothing, "{case}");
            }
        } else {
            engine.handle(&mut store, 0, Event::Stop).unwrap();
            if restart {
                ring = Arc::new(StoreKeyring::open(&mut store, account.clone()).unwrap());
                engine = SyncEngine::new(1).with_keyring(ring.clone());
            }
            for ev in [Event::Start, Event::Connected, private()] {
                assert_eq!(went(&engine.handle(&mut store, 0, ev).unwrap()), nothing, "{case}");
            }
        }
        assert!(ring.is_private(space) && store.space_is_private(space).unwrap(), "{case}");
        let waits = 1 + usize::from(on_its_way);
        for ev in [Event::LocalWrite(space), Event::Tick, Event::KeysChanged] {
            assert_eq!(went(&engine.handle(&mut store, 30_000, ev).unwrap()), nothing, "{case}");
        }
        assert_eq!(store.pending(space, 10).unwrap().len(), waits, "{case}");

        let mut pushed = Vec::new();
        for ev in key_log(&account, &ring, space).into_iter().chain([Event::Tick]) {
            pushed.extend(went(&engine.handle(&mut store, 30_000, ev).unwrap()).0);
        }
        assert_eq!(pushed.len(), waits, "{case}");
        assert!(pushed.iter().all(|e| matches!(e, Envelope::Sealed(_))), "{case}: {pushed:?}");
        assert_eq!(store.couldnt_sync().unwrap(), [], "{case}");
    }
}

/// A space a list had as private once is private here for good, though a later list leaves it out or has it as readable:
/// what is written there waits. With account keys and without, opened by the app or not, and after a restart.
#[test]
fn a_space_listed_as_private_once_stays_private() {
    for with_keys in [true, false] {
        for (opened, restart) in [(false, false), (false, true), (true, false), (true, true)] {
            for then in [None, Some(SpaceMode::Readable)] {
                let case = format!("keys: {with_keys}, opened: {opened}, restarted: {restart}, then {then:?}");
                let account = Arc::new(AccountKeys::generate().unwrap());
                let schema = Arc::new(Schema::from_toml(NOTES).unwrap());
                let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
                let space = SpaceId::new_v7(1);
                let open = |store: &mut Store| {
                    if !with_keys {
                        return SyncEngine::new(1);
                    }
                    let ring = Arc::new(StoreKeyring::open(store, account.clone()).unwrap());
                    if opened {
                        ring.open_private(store, space).unwrap();
                    }
                    SyncEngine::new(1).with_keyring(ring)
                };
                let mut engine = open(&mut store);
                for ev in [Event::Start, Event::Connected, lists(space, Some(SpaceMode::Private), false)] {
                    engine.handle(&mut store, 0, ev).unwrap();
                }
                if restart {
                    engine = open(&mut store);
                    for ev in [Event::Start, Event::Connected] {
                        engine.handle(&mut store, 0, ev).unwrap();
                    }
                }
                for _ in 0..2 {
                    engine.handle(&mut store, 0, lists(space, then, false)).unwrap();
                }
                store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
                for ev in [Event::LocalWrite(space), says(space), Event::Stop, Event::Start, Event::Connected] {
                    assert_eq!(went(&engine.handle(&mut store, 0, ev).unwrap()), (vec![], vec![]), "{case}");
                }
                let went = went(&engine.handle(&mut store, 0, lists(space, then, false)).unwrap());
                assert_eq!(went, (vec![], vec![]), "{case}");
                assert!(store.only_sealed(space).unwrap(), "{case}");
            }
        }
    }
}

/// Lists, writes, discards, messages, the server's answers, opens, key logs and restarts in random orders (fixed seeds), with and
/// without account keys: once any list had a space as private, nothing of it goes plain.
#[test]
fn in_any_order_nothing_goes_plain_once_listed_as_private() {
    let schema = Arc::new(Schema::from_toml(NOTES).unwrap());
    let account = Arc::new(AccountKeys::generate().unwrap());
    let spaces = [1, 2].map(SpaceId::new_v7);
    let (mut plain, mut sealed) = (0, 0);
    for seed in 1..=60u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut pick = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) % n
        };
        let with_keys = pick(3) > 0;
        let mut store = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
        let open = |store: &mut Store| {
            let ring = with_keys.then(|| Arc::new(StoreKeyring::open(store, account.clone()).unwrap()));
            let engine = SyncEngine::new(1);
            (ring.clone(), if let Some(ring) = ring { engine.with_keyring(ring) } else { engine })
        };
        let (mut ring, mut engine) = open(&mut store);
        let (mut private, mut keyed, mut on_its_way) = ([false; 2], [false; 2], [0; 2]);
        let (mut now, mut steps) = (0, Vec::new());
        for _ in 0..40 {
            now += [1, 500, 40_000][pick(3) as usize];
            let i = pick(2) as usize;
            let space = spaces[i];
            let step = pick(13);
            let events = match step {
                0 | 1 => {
                    store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
                    vec![Event::LocalWrite(space)]
                }
                2..=4 => {
                    let mode = [None, Some(SpaceMode::Readable), Some(SpaceMode::Private)][pick(3) as usize];
                    private[i] |= mode == Some(SpaceMode::Private);
                    vec![Event::Start, Event::Connected, lists(space, mode, pick(2) == 0)]
                }
                5 => vec![Event::Tick, Event::KeysChanged],
                6 => vec![says(space)],
                7 | 8 => {
                    let results = store.pending(space, std::mem::take(&mut on_its_way[i])).unwrap();
                    let refused = |kind, retryable| PushOutcome::Rejected { kind, message: "no".into(), retryable };
                    let mut answer = |_| match pick(4) {
                        0 => refused(ErrorKind::Retry, true),
                        1 => refused(ErrorKind::Invalid, false),
                        _ => PushOutcome::Accepted(Seq(1)),
                    };
                    let results = results.iter().map(|cs| (cs.change_id, answer(cs))).collect::<Vec<_>>();
                    if results.is_empty() {
                        vec![]
                    } else {
                        vec![Event::Received(Incoming::PushResult { space, results })]
                    }
                }
                9 => vec![Event::Stop],
                12 => {
                    let waits: Vec<_> = store.pending(space, 99).unwrap().iter().map(|cs| cs.change_id).collect();
                    store.discard_pending(&waits).unwrap();
                    vec![]
                }
                10 => {
                    (ring, engine) = open(&mut store);
                    vec![]
                }
                _ => match &ring {
                    Some(ring) if private[i] && !keyed[i] => {
                        keyed[i] = true;
                        key_log(&account, ring, space)
                    }
                    Some(ring) => {
                        ring.open_private(&mut store, space).unwrap();
                        vec![]
                    }
                    None => vec![],
                },
            };
            steps.push((step, i, private));
            for ev in events {
                for m in sent(&engine.handle(&mut store, now, ev).unwrap()) {
                    let (space, clear) = match m {
                        Outgoing::Push { space, changes, .. } => {
                            on_its_way[usize::from(space == spaces[1])] = changes.len();
                            (space, changes.iter().any(|e| matches!(e, Envelope::Plain(_))))
                        }
                        Outgoing::Ephemeral { space, payload, .. } => (space, payload == TEXT),
                        _ => continue,
                    };
                    let listed = private[usize::from(space == spaces[1])];
                    assert!(!(clear && listed), "seed {seed}, keys: {with_keys}: {steps:?}");
                    if clear { plain += 1 } else { sealed += 1 }
                }
            }
        }
    }
    assert!(plain > 20 && sealed > 20, "{plain} {sealed}: it has to send both");
}

/// A space the app opened private, that a list had as private once and a later one has as readable, doesn't become plain
/// when no write waits in it any more: the app discarded them, or a list without the space moved them to "Couldn't
/// sync". What comes for it plain stays set aside.
#[test]
fn a_space_listed_as_private_once_stays_private_when_no_write_waits() {
    for how in ["discarded", "left out"] {
        for restart in [false, true] {
            let case = format!("{how}, restarted: {restart}");
            let schema = Arc::new(Schema::from_toml(NOTES).unwrap());
            let account = Arc::new(AccountKeys::generate().unwrap());
            let open = || Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
            let (mut store, mut other) = (open(), open());
            let mut ring = Arc::new(StoreKeyring::open(&mut store, account.clone()).unwrap());
            let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
            let space = SpaceId::new_v7(1);
            ring.open_private(&mut store, space).unwrap();
            let (_, waits) = store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
            for ev in [Event::Start, Event::Connected, lists(space, Some(SpaceMode::Private), false)] {
                engine.handle(&mut store, 0, ev).unwrap();
            }
            if how == "discarded" {
                store.discard_pending(&[waits.unwrap()]).unwrap();
            } else {
                engine.handle(&mut store, 0, lists(space, None, false)).unwrap();
                assert_eq!(store.couldnt_sync().unwrap().len(), 1, "{case}");
            }
            assert!(!store.writes_wait(space).unwrap(), "{case}");
            if restart {
                ring = Arc::new(StoreKeyring::open(&mut store, account.clone()).unwrap());
                engine = SyncEngine::new(1).with_keyring(ring.clone());
                for ev in [Event::Start, Event::Connected] {
                    engine.handle(&mut store, 0, ev).unwrap();
                }
            }
            let (note, _) = other.write(space, |w| w.create("note", [("body", "plain".into())])).unwrap();
            let changes = vec![(Seq(1), Envelope::Plain(other.pending(space, 1).unwrap().remove(0)))];
            let readable = || lists(space, Some(SpaceMode::Readable), false);
            let plain = Event::Received(Incoming::Changes { space, after: Seq(0), changes });
            for ev in [readable(), plain, readable()] {
                assert_eq!(went(&engine.handle(&mut store, 0, ev).unwrap()), (vec![], vec![]), "{case}");
            }
            store.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
            assert_eq!(
                went(&engine.handle(&mut store, 0, Event::LocalWrite(space)).unwrap()),
                (vec![], vec![]),
                "{case}"
            );
            assert!(ring.is_private(space) && store.space_is_private(space).unwrap(), "{case}");
            assert!(store.get(space, "note", note).unwrap().is_none(), "{case}");
            assert_eq!(store.quarantined().unwrap().len(), 1, "{case}");
        }
    }
}
