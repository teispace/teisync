//! Two devices sync through a fake server using the real state machine.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_client::{Action, Envelope, Event, Incoming, Outgoing, PushOutcome, SyncEngine, SyncStatus};
use teisync_foundation::{Clock, ErrorKind, Seq, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64", merge = "counter" } }
[collections.capture]
id = 2
sync = false
fields = { peripheral = { tag = 1, type = "text" } }
"#;

struct Wall(Arc<AtomicU64>);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct Device {
    store: Store,
    engine: SyncEngine,
    online: bool,
    inbox: Vec<Incoming>,
}

#[derive(Default)]
struct Server {
    logs: BTreeMap<SpaceId, Vec<(Seq, Envelope)>>,
    refuse_body: Option<String>,
    /// Pushes before this time are refused for now (`clock_ahead`).
    later_until: u64,
    /// Answers handshakes that ask for it with the account feed: the spaces written since the cursor, with heads.
    feed: bool,
    /// Accepted pushes so far (the feed's clock), and when each space last took one.
    tick: u64,
    touched: BTreeMap<SpaceId, u64>,
    /// Archived spaces (listed so, and sleeping on the device).
    archived: Vec<SpaceId>,
    /// Per handshake: how many positions it carried and its account cursor.
    hellos: Vec<(usize, Option<Vec<u8>>)>,
    /// Takes no cursor (as for one of another database): the whole list, with heads and no changes.
    reject_cursor: bool,
    /// A partial list's digest is of another list.
    wrong_digest: bool,
    /// The database's id; a restore from a backup changes it.
    epoch: [u8; 16],
}

impl Server {
    /// Handles one message from device `i`; returns (to sender, pokes to everyone else).
    fn handle(&mut self, msg: Outgoing, now: u64) -> (Vec<Incoming>, Vec<Incoming>) {
        match msg {
            Outgoing::Hello { cursors, account, .. } => {
                self.hellos.push((cursors.len(), account.clone()));
                if let (true, Some(cursor)) = (self.feed, account) {
                    return (self.feed_hello(&cursors, &cursor, now), vec![]);
                }
                let mut out = vec![Incoming::Welcome {
                    server_ms: now,
                    account: teisync_foundation::AccountId::from_bytes([1; 16]),
                    spaces: self.logs.keys().map(|&space| grant(space)).collect(),
                    feed: None,
                    backend_epoch: self.epoch,
                }];
                for (space, after) in cursors {
                    out.push(self.changes(space, after));
                }
                for space in self.logs.keys() {
                    out.push(self.changes(*space, Seq(0)));
                }
                (out, vec![])
            }
            Outgoing::Push { space, changes, .. } => {
                let log = self.logs.entry(space).or_default();
                let mut results = Vec::new();
                for env in changes {
                    let Envelope::Plain(cs) = env else { panic!("this server takes plain changes") };
                    if now < self.later_until {
                        let later = PushOutcome::Rejected {
                            kind: ErrorKind::ClockAhead,
                            message: "the device clock is ahead".into(),
                            retryable: true,
                        };
                        results.push((cs.change_id, later));
                        break;
                    }
                    let refused = self
                        .refuse_body
                        .as_ref()
                        .is_some_and(|b| cs.ops.iter().any(|o| format!("{o:?}").contains(b.as_str())));
                    if refused {
                        results.push((
                            cs.change_id,
                            PushOutcome::Rejected { kind: ErrorKind::Invalid, message: "no".into(), retryable: false },
                        ));
                        continue;
                    }
                    if let Some((s, _)) = log.iter().find(|(_, c)| c.change_id() == cs.change_id) {
                        results.push((cs.change_id, PushOutcome::Duplicate(*s)));
                        continue;
                    }
                    let seq = Seq(log.len() as u64 + 1);
                    log.push((seq, Envelope::Plain(cs.clone())));
                    self.tick += 1;
                    self.touched.insert(space, self.tick);
                    results.push((cs.change_id, PushOutcome::Accepted(seq)));
                }
                let head = Seq(log.len() as u64);
                (vec![Incoming::PushResult { space, results }], vec![Incoming::Poke { space, seq: head }])
            }
            Outgoing::Pull { space, after } => (vec![self.changes(space, after)], vec![]),
            Outgoing::Ping => (vec![Incoming::Pong { server_ms: now }], vec![]),
            _ => (vec![], vec![]),
        }
    }

    /// A handshake that asked for the account feed: the spaces written since the cursor, with heads.
    fn feed_hello(&self, cursors: &[(SpaceId, Seq)], cursor: &[u8], now: u64) -> Vec<Incoming> {
        let rejected = self.reject_cursor && !cursor.is_empty();
        let since = <[u8; 8]>::try_from(cursor).map(u64::from_be_bytes).ok().filter(|_| !rejected);
        let listed: Vec<SpaceId> = self
            .logs
            .keys()
            .filter(|s| since.is_none_or(|t| self.touched.get(s).is_some_and(|w| *w > t)))
            .copied()
            .collect();
        let status = |s: &SpaceId| {
            if self.archived.contains(s) {
                teisync_foundation::SpaceStatus::Archived
            } else {
                teisync_foundation::SpaceStatus::Active
            }
        };
        let feed = teisync_client::WelcomeFeed {
            cursor: self.tick.to_be_bytes().to_vec(),
            partial: since.is_some(),
            left: vec![],
            digest: since.map(|_| {
                let mut ids: Vec<SpaceId> = self.logs.keys().copied().collect();
                if self.wrong_digest {
                    ids.push(SpaceId::from_bytes([9; 16]));
                }
                teisync_foundation::spaces_digest(ids)
            }),
            heads: listed.iter().map(|s| (Seq(self.logs[s].len() as u64), Seq::ZERO)).collect(),
        };
        let welcome = Incoming::Welcome {
            server_ms: now,
            account: teisync_foundation::AccountId::from_bytes([1; 16]),
            spaces: listed.iter().map(|s| teisync_foundation::SpaceGrant { status: status(s), ..grant(*s) }).collect(),
            feed: Some(Box::new(feed)),
            backend_epoch: self.epoch,
        };
        // Without a cursor the device said where it is: its changes follow, archived spaces asleep.
        let mut out = vec![welcome];
        if since.is_none() && !rejected {
            for space in listed.iter().filter(|s| !self.archived.contains(s)) {
                let after = cursors.iter().find(|(s, _)| s == space).map_or(Seq(0), |(_, q)| *q);
                out.push(self.changes(*space, after));
            }
        }
        out
    }

    fn changes(&self, space: SpaceId, after: Seq) -> Incoming {
        let changes =
            self.logs.get(&space).map(|l| l.iter().filter(|(s, _)| *s > after).cloned().collect()).unwrap_or_default();
        Incoming::Changes { space, after, changes }
    }
}

fn device(clock: &Arc<AtomicU64>, seed: u64) -> Device {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Device {
        store: Store::open_in_memory(schema, Arc::new(Wall(clock.clone()))).unwrap(),
        engine: SyncEngine::new(seed),
        online: true,
        inbox: vec![],
    }
}

/// Runs events until nothing is left to do.
fn settle(devs: &mut [Device], server: &mut Server, now: u64) {
    for _ in 0..200 {
        let mut busy = false;
        for i in 0..devs.len() {
            let inbox = std::mem::take(&mut devs[i].inbox);
            for msg in inbox {
                busy = true;
                let d = &mut devs[i];
                let acts = d.engine.handle(&mut d.store, now, Event::Received(msg)).unwrap();
                run(devs, server, i, acts, now);
            }
        }
        if !busy {
            return;
        }
    }
    panic!("did not settle");
}

fn run(devs: &mut [Device], server: &mut Server, i: usize, acts: Vec<Action>, now: u64) {
    for a in acts {
        match a {
            Action::Connect if devs[i].online => {
                let d = &mut devs[i];
                let more = d.engine.handle(&mut d.store, now, Event::Connected).unwrap();
                run(devs, server, i, more, now);
            }
            Action::Send(msg) if devs[i].online => {
                let (reply, pokes) = server.handle(msg, now);
                devs[i].inbox.extend(reply);
                for (j, d) in devs.iter_mut().enumerate() {
                    if j != i && d.online && d.engine.status() == SyncStatus::Live {
                        d.inbox.extend(pokes.clone());
                    }
                }
            }
            _ => {}
        }
    }
}

fn act(devs: &mut [Device], server: &mut Server, i: usize, ev: Event, now: u64) {
    let d = &mut devs[i];
    let acts = d.engine.handle(&mut d.store, now, ev).unwrap();
    run(devs, server, i, acts, now);
    settle(devs, server, now);
}

#[test]
fn offline_writes_on_two_devices_meet() {
    let clock = Arc::new(AtomicU64::new(10_000));
    let mut server = Server::default();
    let mut devs = vec![device(&clock, 1), device(&clock, 2)];
    let space = SpaceId::new_v7(1);
    act(&mut devs, &mut server, 0, Event::Start, 10_000);
    act(&mut devs, &mut server, 1, Event::Start, 10_000);
    assert_eq!(devs[0].engine.status(), SyncStatus::Live);

    let (note, _) = devs[0].store.write(space, |w| w.create("note", [("body", "hi".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 10_001);
    assert_eq!(devs[1].store.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("hi"));

    // Both go offline and write.
    for (i, d) in devs.iter_mut().enumerate() {
        d.online = false;
        let acts = d.engine.handle(&mut d.store, 20_000, Event::Disconnected).unwrap();
        assert!(matches!(acts[0], Action::ConnectAfter(ms) if (1_000..=1_250).contains(&ms)), "device {i}: {acts:?}");
        assert_eq!(d.engine.status(), SyncStatus::Offline);
    }
    clock.store(30_000, Ordering::Relaxed);
    devs[0].store.write(space, |w| w.add("note", note, "stars", 2)).unwrap();
    clock.store(31_000, Ordering::Relaxed);
    devs[1]
        .store
        .write(space, |w| {
            w.add("note", note, "stars", 3)?;
            w.set("note", note, "body", "hello")
        })
        .unwrap();

    // Back online: the backoff timer fires.
    for i in 0..2 {
        devs[i].online = true;
        act(&mut devs, &mut server, i, Event::Tick, 40_000);
    }
    for d in &devs {
        let row = d.store.get(space, "note", note).unwrap().unwrap();
        assert_eq!((row.get("stars"), row.get("body")), (Value::I64(5), Value::from("hello")));
        assert_eq!(d.store.pending(space, 10).unwrap(), vec![]);
    }
}

#[test]
fn refused_changes_and_dead_connections() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server { refuse_body: Some("forbidden".into()), ..Server::default() };
    let mut devs = vec![device(&clock, 7)];
    let space = SpaceId::new_v7(1);
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    let (bad, _) = devs[0].store.write(space, |w| w.create("note", [("body", "forbidden".into())])).unwrap();
    let (good, _) = devs[0].store.write(space, |w| w.create("note", [("body", "fine".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 1_001);
    assert!(devs[0].store.get(space, "note", bad).unwrap().is_none());
    assert!(devs[0].store.get(space, "note", good).unwrap().is_some());
    assert_eq!(devs[0].store.couldnt_sync().unwrap().len(), 1);

    // Silence: a ping at 30 s, a close at 75 s.
    let d = &mut devs[0];
    let acts = d.engine.handle(&mut d.store, 31_002, Event::Tick).unwrap();
    assert_eq!(acts, vec![Action::Send(Outgoing::Ping)]);
    let acts = d.engine.handle(&mut d.store, 76_002, Event::Tick).unwrap();
    assert_eq!(acts[0], Action::Close);
    assert!(matches!(acts[1], Action::ConnectAfter(_)));
}

/// A server restored from a backup loses what it accepted after it. Devices see the new database id, read the
/// space again from the start and push their recent changes again: nothing is lost, nothing counted twice.
#[test]
fn a_restored_server_gets_back_what_devices_pushed() {
    restored_server(false);
    // With the account feed too: the handshakes carry a cursor instead of positions.
    restored_server(true);
}

fn restored_server(feed: bool) {
    let clock = Arc::new(AtomicU64::new(10_000));
    let mut server = Server { epoch: [1; 16], feed, ..Server::default() };
    let mut devs = vec![device(&clock, 1), device(&clock, 2)];
    let space = SpaceId::new_v7(1);
    act(&mut devs, &mut server, 0, Event::Start, 10_000);
    act(&mut devs, &mut server, 1, Event::Start, 10_000);
    let (note, _) = devs[0].store.write(space, |w| w.create("note", [("body", "kept".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 10_001);
    devs[0].store.write(space, |w| w.add("note", note, "stars", 2)).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 10_002);
    devs[1].store.write(space, |w| w.set("note", note, "body", "edited")).unwrap();
    act(&mut devs, &mut server, 1, Event::LocalWrite(space), 10_003);
    assert_eq!(server.logs[&space].len(), 3);

    // The server is restored to just after the first change, with a new database id.
    server.logs.get_mut(&space).unwrap().truncate(1);
    server.epoch = [2; 16];
    for d in &mut devs {
        d.online = false;
        d.engine.handle(&mut d.store, 20_000, Event::Disconnected).unwrap();
    }
    for i in 0..2 {
        devs[i].online = true;
        act(&mut devs, &mut server, i, Event::Tick, 30_000);
    }
    act(&mut devs, &mut server, 0, Event::Tick, 31_000);

    let log = &server.logs[&space];
    assert_eq!(log.len(), 3, "both devices pushed what the server lost, the first change only once");
    for d in &devs {
        let row = d.store.get(space, "note", note).unwrap().unwrap();
        assert_eq!((row.get("stars"), row.get("body")), (Value::I64(2), Value::from("edited")));
        assert_eq!(d.store.pending(space, 10).unwrap(), vec![]);
        assert_eq!(d.store.repush_count().unwrap(), 0);
    }
}

fn grant(space: SpaceId) -> teisync_foundation::SpaceGrant {
    teisync_foundation::SpaceGrant {
        space,
        kind: "notes".into(),
        mode: teisync_foundation::SpaceMode::Readable,
        status: teisync_foundation::SpaceStatus::Active,
        role: 1,
        parent: None,
    }
}

/// Changes to a space that takes no writes are refused for now: they wait on the device, and go up at once when the
/// server, on the same connection, lists the space as active again.
#[test]
fn changes_wait_while_their_space_is_not_active() {
    use teisync_foundation::{AccountId, SpaceGrant, SpaceStatus};
    let clock = Arc::new(AtomicU64::new(1_000));
    let Device { mut engine, mut store, .. } = device(&clock, 4);
    let (frozen, open) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let welcome = |status| {
        let spaces = vec![SpaceGrant { status, ..grant(frozen) }, grant(open)];
        Event::Received(Incoming::Welcome {
            server_ms: 1_000,
            account: AccountId::from_bytes([1; 16]),
            spaces,
            feed: None,
            backend_epoch: [0; 16],
        })
    };
    let pushes = |acts: &[Action]| -> Vec<SpaceId> {
        acts.iter()
            .filter_map(|a| if let Action::Send(Outgoing::Push { space, .. }) = a { Some(*space) } else { None })
            .collect()
    };
    for s in [frozen, open] {
        store.write(s, |w| w.create("note", [("body", "x".into())])).unwrap();
    }
    store.subscribe("feed", &BTreeMap::new()).unwrap();
    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    let acts = engine.handle(&mut store, 1_001, welcome(SpaceStatus::Frozen)).unwrap();
    assert_eq!(pushes(&acts), [frozen, open]);
    let id = store.pending(frozen, 1).unwrap()[0].change_id;
    let refused = PushOutcome::Rejected { kind: ErrorKind::Forbidden, message: "frozen".into(), retryable: true };
    let answer = Incoming::PushResult { space: frozen, results: vec![(id, refused)] };
    engine.handle(&mut store, 1_002, Event::Received(answer)).unwrap();
    assert_eq!(store.pending(frozen, 10).unwrap().len(), 1, "kept, not given up on");
    let acts = engine.handle(&mut store, 1_003, Event::LocalWrite(frozen)).unwrap();
    assert_eq!(pushes(&acts), [], "it sits out a pause");
    let acts = engine.handle(&mut store, 1_004, welcome(SpaceStatus::Active)).unwrap();
    assert_eq!(pushes(&acts), [frozen], "and goes up once the space is open; the other push is still in flight");
    assert!(
        !acts.iter().any(|a| matches!(a, Action::Send(Outgoing::Subscribe { .. }))),
        "an open connection keeps its subscriptions"
    );
}

/// Regression: a change the server refused for now (`clock_ahead`) waited until something else happened (a local
/// write, a reconnect). With none, it never went up. Now ticks push it again after a growing pause.
#[test]
fn a_change_refused_for_now_goes_up_again_on_its_own() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server { later_until: 20_000, ..Server::default() };
    let mut devs = vec![device(&clock, 3)];
    let space = SpaceId::new_v7(1);
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    devs[0].store.write(space, |w| w.create("note", [("body", "early".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 1_000);
    assert_eq!(devs[0].store.pending(space, 10).unwrap().len(), 1);

    // Not before the pause: 2 s, then 4 s, 8 s… while the server still refuses.
    let pushes = |acts: &[Action]| acts.iter().filter(|a| matches!(a, Action::Send(Outgoing::Push { .. }))).count();
    let d = &mut devs[0];
    assert_eq!(pushes(&d.engine.handle(&mut d.store, 2_000, Event::Tick).unwrap()), 0);
    let mut sent = 0;
    for now in (3_000..=40_000).step_by(1_000) {
        let d = &mut devs[0];
        let acts = d.engine.handle(&mut d.store, now, Event::Tick).unwrap();
        sent += pushes(&acts);
        run(&mut devs, &mut server, 0, acts, now);
        settle(&mut devs, &mut server, now);
        if devs[0].store.pending(space, 10).unwrap().is_empty() {
            break;
        }
    }
    assert!(devs[0].store.pending(space, 10).unwrap().is_empty(), "the change went up once the server took it");
    assert!((2..=5).contains(&sent), "backed off: {sent} pushes");
}

/// A host that ticks only when the engine asks (`next_tick_ms`) misses nothing: the refused change goes up again
/// on time, pings go out, and a stopped engine names no deadline at all.
#[test]
fn a_host_that_ticks_only_at_deadlines_misses_nothing() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server { later_until: 20_000, ..Server::default() };
    let mut devs = vec![device(&clock, 5)];
    assert_eq!(devs[0].engine.next_tick_ms(), None, "stopped: nothing is due");
    let space = SpaceId::new_v7(1);
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    assert_eq!(devs[0].engine.next_tick_ms(), Some(31_000), "live and idle: the next ping");
    devs[0].store.write(space, |w| w.create("note", [("body", "early".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 1_000);
    assert_eq!(devs[0].engine.next_tick_ms(), Some(3_000), "refused for now: due again after 2 s");

    let mut ticks = 0;
    while !devs[0].store.pending(space, 10).unwrap().is_empty() {
        let now = devs[0].engine.next_tick_ms().unwrap();
        assert!(now <= 40_000, "the change never went up");
        let d = &mut devs[0];
        let acts = d.engine.handle(&mut d.store, now, Event::Tick).unwrap();
        ticks += 1;
        run(&mut devs, &mut server, 0, acts, now);
        settle(&mut devs, &mut server, now);
    }
    assert!((2..=5).contains(&ticks), "{ticks} ticks");

    let d = &mut devs[0];
    d.engine.handle(&mut d.store, 40_000, Event::Stop).unwrap();
    assert_eq!(d.engine.next_tick_ms(), None, "stopped again");
}

#[test]
fn a_server_asking_to_wait_is_obeyed() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server::default();
    let mut devs = vec![device(&clock, 9)];
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    let d = &mut devs[0];
    let slow_down =
        Incoming::Error { kind: ErrorKind::Quota, message: "slow down".into(), about: None, retry_after_ms: 7_000 };
    let acts = d.engine.handle(&mut d.store, 2_000, Event::Received(slow_down)).unwrap();
    assert_eq!(acts[..2], [Action::Close, Action::ConnectAfter(7_000)], "the wait beats the 1 s backoff");
    // A host that ticks every second doesn't bring it back early.
    for now in [3_000, 5_000, 8_000] {
        let acts = d.engine.handle(&mut d.store, now, Event::Tick).unwrap();
        assert!(!acts.contains(&Action::Connect), "at {now}: {acts:?}");
    }
    let acts = d.engine.handle(&mut d.store, 9_000, Event::Tick).unwrap();
    assert!(acts.contains(&Action::Connect), "the wait is over");
    // A link that turns up while it isn't connecting (a stale timer) is closed, not adopted.
    let mut idle = SyncEngine::new(1);
    let acts = idle.handle(&mut d.store, 9_000, Event::Connected).unwrap();
    assert_eq!(acts, [Action::Close]);
}

/// A device the server says was removed (design §8b): the host stops its other work first, then the status says so,
/// and nothing starts the engine again.
#[test]
fn a_removed_device_stops_for_good() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server::default();
    let mut devs = vec![device(&clock, 9)];
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    let d = &mut devs[0];
    let removed = Incoming::DeviceRevoked { message: "this device was removed".into() };
    let acts = d.engine.handle(&mut d.store, 2_000, Event::Received(removed)).unwrap();
    assert_eq!(acts, [Action::Close, Action::Revoked, Action::Status(SyncStatus::Revoked)], "halted, then told");
    assert_eq!(d.engine.status(), SyncStatus::Revoked);
    assert_eq!(d.engine.next_tick_ms(), None, "no reconnect");
    for ev in [Event::Start, Event::Tick, Event::Disconnected] {
        let acts = d.engine.handle(&mut d.store, 3_000, ev).unwrap();
        assert!(!acts.iter().any(|a| matches!(a, Action::Connect | Action::ConnectAfter(_))), "{acts:?}");
    }
    assert_eq!(d.engine.status(), SyncStatus::Revoked);
}

/// Where the clock-jump tests start, and how far back the wall clock jumps (a user sets the time, NTP corrects).
const T0: u64 = 10_000_000;
const HOUR_MS: u64 = 3_600_000;

/// Regression: the reconnect deadline was a wall-clock time, so a clock that went back 1 h while waiting kept the
/// device offline for that hour. It reconnects within the backoff.
#[test]
fn a_clock_that_goes_back_while_waiting_does_not_hold_off_the_reconnect() {
    let clock = Arc::new(AtomicU64::new(T0));
    let Device { mut engine, mut store, .. } = device(&clock, 11);
    engine.handle(&mut store, T0, Event::Start).unwrap();
    let acts = engine.handle(&mut store, T0, Event::Disconnected).unwrap();
    assert!(matches!(acts[0], Action::ConnectAfter(ms) if ms <= 1_250), "{acts:?}");
    let back = T0 - HOUR_MS;
    clock.store(back, Ordering::Relaxed);
    let acts = engine.handle(&mut store, back, Event::Tick).unwrap();
    assert!(!acts.contains(&Action::Connect), "not before the backoff: {acts:?}");
    let due = engine.next_tick_ms().unwrap();
    assert!(due <= back + 1_250, "due {} ms after the jump", due - back);
    let acts = engine.handle(&mut store, due, Event::Tick).unwrap();
    assert!(acts.contains(&Action::Connect), "{acts:?}");
}

/// Regression: while connected, a clock that went back made the silence look like none (`now - last_heard`
/// saturated to 0), so no ping went out and a dead connection went unnoticed for the length of the jump.
#[test]
fn a_clock_that_goes_back_while_live_still_notices_a_dead_connection() {
    let clock = Arc::new(AtomicU64::new(T0));
    let mut server = Server::default();
    let mut devs = vec![device(&clock, 12)];
    act(&mut devs, &mut server, 0, Event::Start, T0);
    assert_eq!(devs[0].engine.status(), SyncStatus::Live);
    let back = T0 - HOUR_MS;
    let d = &mut devs[0];
    // The server goes silent; the host ticks every 5 s of real time, from the jump on.
    let (mut pinged, mut closed) = (None, None);
    for elapsed in (0..=80_000).step_by(5_000) {
        let acts = d.engine.handle(&mut d.store, back + elapsed, Event::Tick).unwrap();
        if acts.contains(&Action::Send(Outgoing::Ping)) {
            pinged.get_or_insert(elapsed);
        }
        if acts.contains(&Action::Close) {
            closed = Some(elapsed);
            break;
        }
    }
    assert_eq!(pinged, Some(30_000), "a ping after 30 s of silence");
    assert_eq!(closed, Some(75_000), "declared dead after 75 s of silence, not an hour more");
}

/// Regression: a change refused for now waited for a wall-clock time, so a clock that went back held it for the
/// length of the jump. It goes up again after its pause.
#[test]
fn a_clock_that_goes_back_does_not_hold_a_refused_change() {
    let clock = Arc::new(AtomicU64::new(T0));
    let mut server = Server { later_until: T0 + 1, ..Server::default() };
    let mut devs = vec![device(&clock, 13)];
    let space = SpaceId::new_v7(1);
    act(&mut devs, &mut server, 0, Event::Start, T0);
    devs[0].store.write(space, |w| w.create("note", [("body", "early".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), T0);
    assert_eq!(devs[0].engine.next_tick_ms(), Some(T0 + 2_000), "refused for now: due again after 2 s");
    server.later_until = 0;
    let back = T0 - HOUR_MS;
    clock.store(back, Ordering::Relaxed);
    for elapsed in [0, 1_000, 2_000] {
        let d = &mut devs[0];
        let acts = d.engine.handle(&mut d.store, back + elapsed, Event::Tick).unwrap();
        run(&mut devs, &mut server, 0, acts, back + elapsed);
        settle(&mut devs, &mut server, back + elapsed);
    }
    assert_eq!(devs[0].store.pending(space, 10).unwrap(), vec![], "it went up after its 2 s pause");
}

/// A window whose checksum the device can't match (its filter let the server skip a record it doesn't hold) is
/// asked for once more with exact fingerprints; a second mismatch is taken as is, so it can't loop.
#[test]
fn a_window_checksum_mismatch_asks_again_exactly_once() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server::default();
    let mut devs = vec![device(&clock, 5)];
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    let d = &mut devs[0];
    let id = d.store.subscribe("feed", &BTreeMap::new()).unwrap();
    let space = SpaceId::new_v7(1);
    let rec = teisync_foundation::RecordId::new_v7(1);
    let window = |checksum| Incoming::Window {
        id,
        space,
        list_version: 1,
        ids: vec![(teisync_foundation::CollectionId(1), rec)],
        records: vec![],
        checksum,
        next_cursor: Vec::new(),
    };
    let resubscribes = |acts: &[Action]| {
        acts.iter()
            .filter(|a| matches!(a, Action::Send(Outgoing::Subscribe { have_filter, .. }) if have_filter.is_empty()))
            .count()
    };
    let acts = d.engine.handle(&mut d.store, 1_001, Event::Received(window(42))).unwrap();
    assert_eq!(resubscribes(&acts), 1, "asked again with exact fingerprints: {acts:?}");
    let acts = d.engine.handle(&mut d.store, 1_002, Event::Received(window(42))).unwrap();
    assert_eq!(resubscribes(&acts), 0, "not twice");
    // A matching (or absent) checksum asks nothing.
    let acts = d.engine.handle(&mut d.store, 1_003, Event::Received(window(0))).unwrap();
    assert_eq!(resubscribes(&acts), 0);

    // Asked again and refused, that ask is over: the next window that doesn't match is asked for again too.
    let acts = d.engine.handle(&mut d.store, 1_004, Event::Received(window(42))).unwrap();
    assert_eq!(resubscribes(&acts), 1);
    let refused = Incoming::StreamError { id, kind: ErrorKind::TooLarge, message: "too large".into() };
    let acts = d.engine.handle(&mut d.store, 1_005, Event::Received(refused)).unwrap();
    assert_eq!(resubscribes(&acts), 0);
    let acts = d.engine.handle(&mut d.store, 1_006, Event::Received(window(42))).unwrap();
    assert_eq!(resubscribes(&acts), 1);
}

#[test]
fn a_push_stops_at_its_byte_budget() {
    use teisync_client::{PUSH_BATCH, PUSH_BATCH_BYTES};
    let clock = Arc::new(AtomicU64::new(1000));
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(Wall(clock))).unwrap();
    let space = SpaceId::new_v7(1);
    // Two of these fit in one push; three don't.
    let body = "x".repeat(PUSH_BATCH_BYTES / 3 + 1);
    for _ in 0..5 {
        store.write(space, |w| w.create("note", [("body", body.as_str().into())])).unwrap();
    }
    assert_eq!(store.pending_within(space, PUSH_BATCH, PUSH_BATCH_BYTES).unwrap().len(), 2);
    assert_eq!(store.pending_within(space, PUSH_BATCH, 1).unwrap().len(), 1, "one change always goes");
    assert_eq!(store.pending_within(space, 1, usize::MAX).unwrap().len(), 1);
    assert_eq!(store.pending(space, PUSH_BATCH).unwrap().len(), 5);

    let pushes = |acts: &[Action]| -> Vec<usize> {
        acts.iter()
            .filter_map(|a| match a {
                Action::Send(Outgoing::Push { changes, .. }) => Some(changes.len()),
                _ => None,
            })
            .collect()
    };
    let mut engine = SyncEngine::new(1);
    let now = 1000;
    engine.handle(&mut store, now, Event::Start).unwrap();
    engine.handle(&mut store, now, Event::Connected).unwrap();
    let welcome = Incoming::Welcome {
        server_ms: now,
        account: teisync_foundation::AccountId::from_bytes([1; 16]),
        spaces: vec![grant(space)],
        feed: None,
        backend_epoch: [0; 16],
    };
    let acts = engine.handle(&mut store, now, Event::Received(welcome)).unwrap();
    assert_eq!(pushes(&acts), vec![2], "the first push carries what fits in its byte budget");
}

const RULES: &str = r#"
version = 1
[spaces.team]
sync = "rules"
[collections.task]
id = 1
fields = { owner = { tag = 1, type = "uuid" }, title = { tag = 2, type = "text" } }
[streams.mine]
collection = "task"
by = { owner = "account" }
"#;

/// A space that syncs by rules is never pulled: no cursor in hello, pokes and changes ignored. Bucket pages are
/// taken in order; one that says more follow, or one that doesn't follow on, makes the device subscribe again
/// from its positions once the stream status arrives.
#[test]
fn a_rule_space_syncs_through_bucket_pages_only() {
    use teisync_foundation::{BucketId, BucketPos, CollectionId, RecordId};
    let clock = Arc::new(AtomicU64::new(1_000));
    let schema = Arc::new(Schema::from_toml(RULES).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(Wall(clock.clone()))).unwrap();
    let mut engine = SyncEngine::new(9);
    let team = SpaceId::new_v7(1);
    let account = teisync_foundation::AccountId::from_bytes([1; 16]);
    let team_grant = teisync_foundation::SpaceGrant { kind: "team".into(), ..grant(team) };
    let sends = |acts: &[Action]| -> Vec<Outgoing> {
        acts.iter().filter_map(|a| if let Action::Send(m) = a { Some(m.clone()) } else { None }).collect()
    };
    let id = store.subscribe("mine", &BTreeMap::new()).unwrap();
    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    let welcome = Incoming::Welcome {
        server_ms: 1_000,
        account,
        spaces: vec![team_grant.clone()],
        feed: None,
        backend_epoch: [0; 16],
    };
    let acts = engine.handle(&mut store, 1_001, Event::Received(welcome.clone())).unwrap();
    assert!(store.syncs_by_rules(team).unwrap());
    let first = sends(&acts);
    assert!(
        matches!(&first[..], [Outgoing::Subscribe { id: i, positions, .. }] if *i == id && positions.is_empty()),
        "{first:?}"
    );

    // A first page with more to come, then the status: the device asks again from where it got to.
    let bucket = BucketId([3; 16]);
    let rec = RecordId::new_v7(2);
    let mut r = teisync_merge::Record::new(CollectionId(1), rec);
    r.created = Some(teisync_foundation::Stamp::new(teisync_foundation::Hlc::new(1, 0), store.device_id()));
    let upto = BucketPos::inside(Seq(4), CollectionId(1), rec).based(Seq(6));
    let page = Incoming::Rows {
        id,
        space: team,
        bucket,
        after: BucketPos::START,
        upto,
        records: vec![r],
        removed: vec![],
        reset: false,
        more: true,
    };
    assert_eq!(sends(&engine.handle(&mut store, 1_002, Event::Received(page)).unwrap()).len(), 0);
    let status = Incoming::StreamStatus { id, buckets: vec![(team, bucket)], since: None };
    let again = sends(&engine.handle(&mut store, 1_003, Event::Received(status.clone())).unwrap());
    assert!(
        matches!(&again[..], [Outgoing::Subscribe { positions, .. }] if *positions == vec![(team, bucket, upto)]),
        "{again:?}"
    );
    assert_eq!(store.rule_held(id).unwrap(), vec![(team, CollectionId(1), rec)]);

    // The log of the space is nobody's business here: a poke pulls nothing.
    let poke = Incoming::Poke { space: team, seq: Seq(9) };
    assert_eq!(sends(&engine.handle(&mut store, 1_004, Event::Received(poke)).unwrap()).len(), 0);

    // A page that skips ahead isn't taken; the device asks again once the status comes.
    let ahead = BucketPos::at(Seq(20));
    let gap = Incoming::Rows {
        id,
        space: team,
        bucket,
        after: ahead,
        upto: BucketPos::at(Seq(21)),
        records: vec![],
        removed: vec![(CollectionId(1), rec)],
        reset: false,
        more: false,
    };
    engine.handle(&mut store, 1_005, Event::Received(gap)).unwrap();
    assert_eq!(store.rule_held(id).unwrap().len(), 1, "the gap page changed nothing");
    let again = sends(&engine.handle(&mut store, 1_006, Event::Received(status)).unwrap());
    assert_eq!(again.len(), 1);

    // Reconnecting: hello carries no cursor for the space.
    engine.handle(&mut store, 1_007, Event::Disconnected).unwrap();
    engine.handle(&mut store, 60_000, Event::Tick).unwrap();
    let hello = sends(&engine.handle(&mut store, 60_001, Event::Connected).unwrap());
    let [Outgoing::Hello { cursors, .. }] = &hello[..] else { panic!("{hello:?}") };
    assert!(cursors.iter().all(|(s, _)| *s != team), "{cursors:?}");

    // The status that no longer lists the space lets go of what the subscription held there.
    let left = Incoming::StreamStatus { id, buckets: vec![], since: None };
    engine.handle(&mut store, 60_002, Event::Received(welcome)).unwrap();
    engine.handle(&mut store, 60_003, Event::Received(left)).unwrap();
    assert_eq!(store.rule_held(id).unwrap(), vec![]);
    assert_eq!(store.list(team, "task", false).unwrap().len(), 0);
}

/// Own writes in a space that syncs by rules stay until a stream status lets go of those no subscription holds, so
/// the device reads its subscriptions again once its push queue drains. A queue whose last batch the server only
/// refused for good (a strict ref at a record in Trash) drains too: the device still reads them again, or an own
/// write acknowledged earlier stays for ever.
#[test]
fn a_push_queue_that_ends_in_a_refusal_still_reads_the_subscriptions_again() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let schema = Arc::new(Schema::from_toml(RULES).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(Wall(clock))).unwrap();
    let mut engine = SyncEngine::new(9);
    let team = SpaceId::new_v7(1);
    let id = store.subscribe("mine", &BTreeMap::new()).unwrap();
    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    let welcome = Incoming::Welcome {
        server_ms: 1_000,
        account: teisync_foundation::AccountId::from_bytes([1; 16]),
        spaces: vec![teisync_foundation::SpaceGrant { kind: "team".into(), ..grant(team) }],
        feed: None,
        backend_epoch: [0; 16],
    };
    engine.handle(&mut store, 1_000, Event::Received(welcome)).unwrap();
    // The subscription has read its bucket in the space.
    let bucket = teisync_foundation::BucketId([3; 16]);
    let upto = teisync_foundation::BucketPos::at(Seq(1));
    let after = teisync_foundation::BucketPos::START;
    let page = Incoming::Rows {
        id,
        space: team,
        bucket,
        after,
        upto,
        records: vec![],
        removed: vec![],
        reset: false,
        more: false,
    };
    engine.handle(&mut store, 1_000, Event::Received(page)).unwrap();
    let status = Incoming::StreamStatus { id, buckets: vec![(team, bucket)], since: None };
    engine.handle(&mut store, 1_000, Event::Received(status)).unwrap();

    // Two writes go up in one push: the server takes the first and asks for the second again (so many per push).
    let mut changes = Vec::new();
    for title in ["taken", "refused"] {
        let ((), c) = store.write(team, |w| w.create("task", [("title", title.into())]).map(|_| ())).unwrap();
        changes.push(c.unwrap());
    }
    let pushed = |acts: &[Action]| {
        acts.iter().any(|a| matches!(a, Action::Send(Outgoing::Push { space, .. }) if *space == team))
    };
    let subscribed = |acts: &[Action]| acts.iter().any(|a| matches!(a, Action::Send(Outgoing::Subscribe { .. })));
    assert!(pushed(&engine.handle(&mut store, 1_001, Event::LocalWrite(team)).unwrap()));
    let later = PushOutcome::Rejected { kind: ErrorKind::Quota, message: "at most 1".into(), retryable: true };
    let results = vec![(changes[0], PushOutcome::Accepted(Seq(1))), (changes[1], later)];
    let acts =
        engine.handle(&mut store, 1_002, Event::Received(Incoming::PushResult { space: team, results })).unwrap();
    assert!(pushed(&acts) && !subscribed(&acts), "the second goes up again at once; the queue hasn't drained");
    assert!(store.holds_own(team).unwrap());

    // The server refuses it for good: the queue has drained, and the subscriptions are read again.
    let refused =
        PushOutcome::Rejected { kind: ErrorKind::Invalid, message: "missing_ref: …".into(), retryable: false };
    let results = vec![(changes[1], refused)];
    let acts =
        engine.handle(&mut store, 1_003, Event::Received(Incoming::PushResult { space: team, results })).unwrap();
    assert!(subscribed(&acts), "{acts:?}");
    assert_eq!(store.couldnt_sync().unwrap().len(), 1);
}

/// After a server restore (design §6.5) the changes going again lead the push and the push says how many they are,
/// so the restored server knows them from new writes (#445): those it took before, and those pushed before it whose
/// answer never came (it may have taken them).
#[test]
fn a_push_after_a_restore_says_which_changes_go_again() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(Wall(clock))).unwrap();
    let mut engine = SyncEngine::new(9);
    let space = SpaceId::new_v7(1);
    let welcome = |epoch: u8| Incoming::Welcome {
        server_ms: 1_000,
        account: teisync_foundation::AccountId::from_bytes([1; 16]),
        spaces: vec![grant(space)],
        feed: None,
        backend_epoch: [epoch; 16],
    };
    let push = |acts: &[Action]| {
        acts.iter().find_map(|a| match a {
            Action::Send(Outgoing::Push { changes, again, .. }) => Some((changes.len(), *again)),
            _ => None,
        })
    };
    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    engine.handle(&mut store, 1_000, Event::Received(welcome(1))).unwrap();
    let ((), taken) = store.write(space, |w| w.create("note", [("body", "taken".into())]).map(|_| ())).unwrap();
    let acts = engine.handle(&mut store, 1_001, Event::LocalWrite(space)).unwrap();
    assert_eq!(push(&acts), Some((1, 0)), "a new write");
    let results = vec![(taken.unwrap(), PushOutcome::Accepted(Seq(1)))];
    engine.handle(&mut store, 1_002, Event::Received(Incoming::PushResult { space, results })).unwrap();

    // Another goes up and its answer is lost: the server may have taken it.
    store.write(space, |w| w.create("note", [("body", "unanswered".into())]).map(|_| ())).unwrap();
    let acts = engine.handle(&mut store, 1_003, Event::LocalWrite(space)).unwrap();
    assert_eq!(push(&acts), Some((1, 0)));

    // Offline, a new write; back on a restored server, the taken change and the unanswered one go again ahead of
    // it.
    engine.handle(&mut store, 1_004, Event::Disconnected).unwrap();
    store.write(space, |w| w.create("note", [("body", "new".into())]).map(|_| ())).unwrap();
    engine.handle(&mut store, 60_000, Event::Tick).unwrap();
    engine.handle(&mut store, 60_001, Event::Connected).unwrap();
    let acts = engine.handle(&mut store, 60_002, Event::Received(welcome(2))).unwrap();
    assert_eq!(push(&acts), Some((3, 2)), "{acts:?}");

    // Pushed to the restored server and unanswered again, the new write stays a new write.
    engine.handle(&mut store, 60_003, Event::Disconnected).unwrap();
    engine.handle(&mut store, 120_000, Event::Tick).unwrap();
    engine.handle(&mut store, 120_001, Event::Connected).unwrap();
    let acts = engine.handle(&mut store, 120_002, Event::Received(welcome(2))).unwrap();
    assert_eq!(push(&acts), Some((3, 2)), "{acts:?}");
}

/// A change the server answered as not taken (refused for now) didn't go into its log on that push: after a restore
/// it goes up as a new write, not as one going again (#445).
#[test]
fn a_change_refused_for_now_does_not_go_again_after_a_restore() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(Wall(clock))).unwrap();
    let mut engine = SyncEngine::new(9);
    let space = SpaceId::new_v7(1);
    let welcome = |epoch: u8| Incoming::Welcome {
        server_ms: 1_000,
        account: teisync_foundation::AccountId::from_bytes([1; 16]),
        spaces: vec![grant(space)],
        feed: None,
        backend_epoch: [epoch; 16],
    };
    let push = |acts: &[Action]| {
        acts.iter().find_map(|a| match a {
            Action::Send(Outgoing::Push { changes, again, .. }) => Some((changes.len(), *again)),
            _ => None,
        })
    };
    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    engine.handle(&mut store, 1_000, Event::Received(welcome(1))).unwrap();
    let ((), c) = store.write(space, |w| w.create("note", [("body", "later".into())]).map(|_| ())).unwrap();
    assert_eq!(push(&engine.handle(&mut store, 1_001, Event::LocalWrite(space)).unwrap()), Some((1, 0)));
    let later = PushOutcome::Rejected { kind: ErrorKind::Quota, message: "slow down".into(), retryable: true };
    let results = vec![(c.unwrap(), later)];
    engine.handle(&mut store, 1_002, Event::Received(Incoming::PushResult { space, results })).unwrap();

    engine.handle(&mut store, 1_003, Event::Disconnected).unwrap();
    engine.handle(&mut store, 60_000, Event::Tick).unwrap();
    engine.handle(&mut store, 60_001, Event::Connected).unwrap();
    let acts = engine.handle(&mut store, 60_002, Event::Received(welcome(2))).unwrap();
    assert_eq!(push(&acts), Some((1, 0)), "{acts:?}");
}

/// Local-only data (#169) never appears in a push: not a `sync = false` collection, not a local space.
#[test]
fn local_data_never_goes_up() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server::default();
    let mut devs = vec![device(&clock, 5)];
    let space = SpaceId::new_v7(1);
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    let guest = devs[0].store.create_local_space("guest").unwrap();
    let (note, _) = devs[0]
        .store
        .write(space, |w| {
            w.create("capture", [("peripheral", "ble-42".into())])?;
            w.create("note", [("body", "shared".into())])
        })
        .unwrap();
    devs[0].store.write(guest, |w| w.create("note", [("body", "guest".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 1_001);
    act(&mut devs, &mut server, 0, Event::LocalWrite(guest), 1_002);

    assert_eq!(server.logs.keys().copied().collect::<Vec<_>>(), vec![space], "nothing from the local space");
    let ops: Vec<_> = server.logs[&space]
        .iter()
        .flat_map(|(_, e)| match e {
            Envelope::Plain(cs) => cs.ops.clone(),
            Envelope::Sealed(_) => panic!("plain"),
        })
        .collect();
    assert_ne!(ops.len(), 0);
    assert!(ops.iter().all(|op| op.record() == Some(note) && op.collection().0 == 1), "{ops:?}");
    assert_eq!(devs[0].store.pending(space, 10).unwrap(), vec![]);
}

#[test]
fn watches_are_told_on_every_connection_and_counts_only_from_the_server_about_us() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut d = device(&clock, 9);
    let space = SpaceId::new_v7(1);
    let watch = |space, channel: &str| Event::Watch { space, channel: channel.into() };
    let watches = |acts: &[Action]| {
        acts.iter().filter(|a| matches!(a, Action::Send(Outgoing::Watch { .. } | Outgoing::Unwatch { .. }))).count()
    };
    // Offline: remembered, not sent.
    assert_eq!(watches(&d.engine.handle(&mut d.store, 1_000, watch(space, "location")).unwrap()), 0);
    assert_eq!(watches(&d.engine.handle(&mut d.store, 1_000, watch(space, "typing")).unwrap()), 0);
    // Connected: both are told after the welcome, and again after every reconnect.
    let welcome = || {
        Event::Received(Incoming::Welcome {
            server_ms: 1_000,
            account: teisync_foundation::AccountId::from_bytes([1; 16]),
            spaces: vec![grant(space)],
            feed: None,
            backend_epoch: [0; 16],
        })
    };
    for _ in 0..2 {
        d.engine.handle(&mut d.store, 1_000, Event::Start).unwrap();
        d.engine.handle(&mut d.store, 1_000, Event::Connected).unwrap();
        assert_eq!(watches(&d.engine.handle(&mut d.store, 1_001, welcome()).unwrap()), 2);
        d.engine.handle(&mut d.store, 1_002, Event::Disconnected).unwrap();
    }
    d.engine.handle(&mut d.store, 1_003, Event::Connected).unwrap();
    d.engine.handle(&mut d.store, 1_003, welcome()).unwrap();
    // Live: a change goes at once; a second watch of the same channel is no news.
    assert_eq!(watches(&d.engine.handle(&mut d.store, 1_004, watch(space, "location")).unwrap()), 0);
    let unwatch = Event::Unwatch { space, channel: "typing".into() };
    assert_eq!(watches(&d.engine.handle(&mut d.store, 1_004, unwatch.clone()).unwrap()), 1);
    assert_eq!(watches(&d.engine.handle(&mut d.store, 1_004, unwatch).unwrap()), 0);

    // A count about this device is handed to the host; one about another device is not.
    let me = d.store.device_id();
    let count = |device| {
        Event::Received(Incoming::Watchers {
            space,
            channel: "location".into(),
            device,
            account: teisync_foundation::AccountId::from_bytes([1; 16]),
            watchers: 3,
        })
    };
    let acts = d.engine.handle(&mut d.store, 1_005, count(me)).unwrap();
    assert!(acts.contains(&Action::Watchers { space, channel: "location".into(), watchers: 3 }), "{acts:?}");
    let acts = d.engine.handle(&mut d.store, 1_005, count(teisync_foundation::DeviceId::new_random())).unwrap();
    assert!(!acts.iter().any(|a| matches!(a, Action::Watchers { .. })), "{acts:?}");
}

/// A store whose schema just lifted a visibility restriction (design §6.3.2), in a readable space whose log it read
/// up to seq 2 without that collection's records.
fn lifted(dir: &std::path::Path, space: SpaceId) -> Store {
    let path = dir.join("db");
    let clock: Arc<dyn Clock> = Arc::new(Wall(Arc::new(AtomicU64::new(1_000))));
    let restricted = "version = 1\n[collections.order]\nid = 1\nvisibility = \"roles:[1]\"\n\
                      fields = { total = { tag = 1, type = \"i64\" } }\n";
    {
        let mut s = Store::open(&path, Arc::new(Schema::from_toml(restricted).unwrap()), clock.clone()).unwrap();
        s.set_grants(teisync_foundation::AccountId::from_bytes([1; 16]), &[grant(space)]).unwrap();
        s.apply_snapshot(space, Seq(2), true, b"", b"p", &[], false).unwrap();
    }
    let open = restricted.replace("visibility = \"roles:[1]\"\n", "").replace("version = 1", "version = 2");
    let s = Store::open(&path, Arc::new(Schema::from_toml(&open).unwrap()), clock).unwrap();
    assert_eq!(s.due_snapshots().unwrap(), vec![space]);
    s
}

fn connect(engine: &mut SyncEngine, store: &mut Store, space: SpaceId) -> Vec<Action> {
    engine.handle(store, 1_000, Event::Start).unwrap();
    engine.handle(store, 1_000, Event::Connected).unwrap();
    let welcome = Incoming::Welcome {
        server_ms: 1_000,
        account: teisync_foundation::AccountId::from_bytes([1; 16]),
        spaces: vec![grant(space)],
        feed: None,
        backend_epoch: [0; 16],
    };
    engine.handle(store, 1_000, Event::Received(welcome)).unwrap()
}

fn sent(acts: &[Action]) -> Vec<&Outgoing> {
    acts.iter().filter_map(|a| if let Action::Send(m) = a { Some(m) } else { None }).collect()
}

#[test]
fn a_lifted_restriction_takes_a_snapshot_with_the_log_held_and_lets_go_when_the_server_has_none() {
    let dir = std::env::temp_dir().join(format!("teisync-lifted-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let space = SpaceId::new_v7(1);
    let mut store = lifted(&dir, space);
    let mut engine = SyncEngine::new(1);
    let acts = connect(&mut engine, &mut store, space);
    let start = teisync_client::SnapshotPos::START;
    let asked = Outgoing::PullSnapshot { space, upto: Seq(2), after: start };
    assert!(sent(&acts).contains(&&asked), "{acts:?}");

    // Until the last page the space's log and pushes wait.
    let changes = Incoming::Changes { space, after: Seq(2), changes: vec![] };
    let none: Vec<&Outgoing> = vec![];
    assert_eq!(sent(&engine.handle(&mut store, 1_000, Event::Received(changes)).unwrap()), none);
    let poke = Incoming::Poke { space, seq: Seq(3) };
    assert_eq!(sent(&engine.handle(&mut store, 1_000, Event::Received(poke)).unwrap()), none);
    store.write(space, |w| w.create("order", [("total", Value::I64(1))])).unwrap();
    assert_eq!(sent(&engine.handle(&mut store, 1_000, Event::LocalWrite(space)).unwrap()), none);

    // The last page settles it; the log goes on after the snapshot, and the write goes up.
    let page =
        Incoming::Snapshot { space, upto: Seq(2), after: start, next: start, records: vec![], kv: vec![], more: false };
    let acts = engine.handle(&mut store, 1_000, Event::Received(page)).unwrap();
    let acts = sent(&acts);
    assert_eq!(acts[0], &Outgoing::Pull { space, after: Seq(2) });
    assert!(matches!(acts[1], Outgoing::Push { space: s, .. } if *s == space), "{acts:?}");
    assert_eq!(store.due_snapshots().unwrap(), Vec::<SpaceId>::new());
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();

    // A server that can't send one: the space is no longer due, and it syncs on from its log.
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = lifted(&dir, space);
    let mut engine = SyncEngine::new(1);
    connect(&mut engine, &mut store, space);
    let refused = Incoming::Error {
        kind: ErrorKind::Unsupported,
        message: "this space has no server snapshot".into(),
        about: Some(teisync_client::About::Pull(space)),
        retry_after_ms: 0,
    };
    let acts = engine.handle(&mut store, 1_000, Event::Received(refused)).unwrap();
    assert_eq!(store.due_snapshots().unwrap(), Vec::<SpaceId>::new());
    assert_eq!(sent(&acts), [&Outgoing::Pull { space, after: Seq(2) }], "still followed");

    // A page of another run (the log's floor passed the device meanwhile): the one asked for here stops rather
    // than start over, so the two can't keep restarting each other; it stays due until a snapshot ends.
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = lifted(&dir, space);
    let mut engine = SyncEngine::new(1);
    connect(&mut engine, &mut store, space);
    let other = teisync_client::SnapshotPos { coll: teisync_foundation::CollectionId(1), after: None };
    let stale =
        Incoming::Snapshot { space, upto: Seq(9), after: other, next: other, records: vec![], kv: vec![], more: true };
    let acts = engine.handle(&mut store, 1_000, Event::Received(stale)).unwrap();
    assert_eq!(sent(&acts), Vec::<&Outgoing>::new());
    assert_eq!(store.due_snapshots().unwrap(), vec![space]);
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A page of `space`'s snapshot at `upto`, from place `from` (0: the start) to the next.
fn snapshot_page(space: SpaceId, upto: u64, from: u32, more: bool) -> Event {
    let (after, next) = (place(from), place(from + 1));
    Event::Received(Incoming::Snapshot { space, upto: Seq(upto), after, next, records: vec![], kv: vec![], more })
}

fn place(n: u32) -> teisync_client::SnapshotPos {
    teisync_client::SnapshotPos { coll: teisync_foundation::CollectionId(n), after: None }
}

/// A device that never read `space`, on a new connection.
fn new_device(space: SpaceId) -> (SyncEngine, Store) {
    let clock: Arc<dyn Clock> = Arc::new(Wall(Arc::new(AtomicU64::new(1_000))));
    let schema = "version = 1\n[collections.note]\nid = 1\nfields = { body = { tag = 1, type = \"text\" } }\n";
    let mut store = Store::open_in_memory(Arc::new(Schema::from_toml(schema).unwrap()), clock).unwrap();
    let mut engine = SyncEngine::new(1);
    connect(&mut engine, &mut store, space);
    (engine, store)
}

/// What a change elsewhere has the device ask for.
fn asks_on_poke(engine: &mut SyncEngine, store: &mut Store, space: SpaceId) -> Vec<Outgoing> {
    let poke = Event::Received(Incoming::Poke { space, seq: Seq(99) });
    sent(&engine.handle(store, 1_000, poke).unwrap()).into_iter().cloned().collect()
}

/// A snapshot that came with the handshake is read to its end whatever is written meanwhile, then the log after it.
#[test]
fn a_change_during_the_handshakes_snapshot_starts_no_second_one() {
    let space = SpaceId::new_v7(1);
    let (mut engine, mut store) = new_device(space);
    let mut take = |event| engine.handle(&mut store, 1_000, event).unwrap();
    assert_eq!(
        sent(&take(snapshot_page(space, 5, 0, true))),
        [&Outgoing::PullSnapshot { space, upto: Seq(5), after: place(1) }]
    );
    assert_eq!(sent(&take(Event::Received(Incoming::Poke { space, seq: Seq(6) }))), Vec::<&Outgoing>::new());
    let live = Incoming::Changes { space, after: Seq(6), changes: vec![] };
    assert_eq!(sent(&take(Event::Received(live))), Vec::<&Outgoing>::new());
    assert_eq!(sent(&take(snapshot_page(space, 5, 1, false))), [&Outgoing::Pull { space, after: Seq(5) }]);
    // The log's answer ends the read: the next change starts one again.
    take(Event::Received(Incoming::Changes { space, after: Seq(5), changes: vec![] }));
    assert_eq!(asks_on_poke(&mut engine, &mut store, space), [Outgoing::Pull { space, after: Seq(5) }]);
}

/// Two runs, as when a change comes before the handshake's first page: the later one goes on and the other's pages are
/// let go of, instead of each starting the other over.
#[test]
fn a_page_of_a_replaced_snapshot_does_not_start_over() {
    let space = SpaceId::new_v7(1);
    let (mut engine, mut store) = new_device(space);
    assert_eq!(asks_on_poke(&mut engine, &mut store, space), [Outgoing::Pull { space, after: Seq(0) }]);
    let mut take = |page| engine.handle(&mut store, 1_000, page).unwrap();
    take(snapshot_page(space, 5, 0, true));
    let acts = take(snapshot_page(space, 6, 0, true));
    assert_eq!(sent(&acts), [&Outgoing::PullSnapshot { space, upto: Seq(6), after: place(1) }]);
    assert_eq!(sent(&take(snapshot_page(space, 5, 1, true))), Vec::<&Outgoing>::new());
    let acts = take(snapshot_page(space, 6, 1, true));
    assert_eq!(sent(&acts), [&Outgoing::PullSnapshot { space, upto: Seq(6), after: place(2) }]);
    assert_eq!(sent(&take(snapshot_page(space, 6, 2, false))), [&Outgoing::Pull { space, after: Seq(6) }]);
}

/// However a snapshot is cut short, the space is read again after.
#[test]
fn a_snapshot_cut_short_leaves_the_space_free_to_be_read() {
    let space = SpaceId::new_v7(1);
    let from_the_start = [Outgoing::Pull { space, after: Seq(0) }];
    let begun = || {
        let (mut engine, mut store) = new_device(space);
        engine.handle(&mut store, 1_000, snapshot_page(space, 5, 0, true)).unwrap();
        assert_eq!(asks_on_poke(&mut engine, &mut store, space), []);
        (engine, store)
    };

    // The very page asked for doesn't follow on: this device's place is gone (another process took the snapshot).
    let (mut engine, mut store) = begun();
    store.apply_snapshot(space, Seq(4), true, b"", b"elsewhere", &[], true).unwrap();
    let acts = engine.handle(&mut store, 1_000, snapshot_page(space, 5, 1, true)).unwrap();
    assert_eq!(sent(&acts), [&from_the_start[0]]);

    // The server refuses the next page for good.
    let (mut engine, mut store) = begun();
    let refused = Incoming::Error {
        kind: ErrorKind::Forbidden,
        message: "not a member".into(),
        about: Some(teisync_client::About::Pull(space)),
        retry_after_ms: 0,
    };
    engine.handle(&mut store, 1_000, Event::Received(refused)).unwrap();
    assert_eq!(asks_on_poke(&mut engine, &mut store, space), from_the_start);

    // The connection ends.
    let (mut engine, mut store) = begun();
    engine.handle(&mut store, 1_000, Event::Disconnected).unwrap();
    engine.handle(&mut store, 60_000, Event::Tick).unwrap();
    connect(&mut engine, &mut store, space);
    assert_eq!(asks_on_poke(&mut engine, &mut store, space), from_the_start);

    // The account leaves the space and is let back in, on the same connection.
    let (mut engine, mut store) = begun();
    for spaces in [vec![], vec![grant(space)]] {
        let welcome = Incoming::Welcome {
            server_ms: 1_000,
            account: teisync_foundation::AccountId::from_bytes([1; 16]),
            spaces,
            feed: None,
            backend_epoch: [0; 16],
        };
        engine.handle(&mut store, 1_000, Event::Received(welcome)).unwrap();
    }
    assert_eq!(asks_on_poke(&mut engine, &mut store, space), from_the_start);
}

/// A record with one text field, as the server sends it in a window or a bucket page.
fn record(coll: u32, id: teisync_foundation::RecordId, tag: u32, text: &str) -> teisync_merge::Record {
    use teisync_foundation::{ChangeId, CollectionId, DeviceId, FieldTag, Hlc, Stamp};
    let coll = CollectionId(coll);
    let mut r = teisync_merge::Record::new(coll, id);
    let op = teisync_merge::Op::Create { coll, rec: id, fields: vec![(FieldTag(tag), Value::from(text))] };
    let stamp = Stamp::new(Hlc::new(1, 0), DeviceId::new_random());
    r.apply(&op, stamp, ChangeId::new_random(), &|_| None, teisync_merge::DeletePolicy::DeleteWins).unwrap();
    r
}

/// A window's records in a space this device syncs in full stay past the window TTL: its log has moved past them
/// and wouldn't bring them back (#301). In a space read only through a window (no grant), they go.
#[test]
fn window_records_stay_past_the_ttl_in_a_space_synced_in_full() {
    use teisync_foundation::{AccountId, CollectionId, RecordId};
    let clock = Arc::new(AtomicU64::new(1_000));
    let Device { mut engine, mut store, .. } = device(&clock, 6);
    let (home, public) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let (a, b) = (RecordId::new_v7(1), RecordId::new_v7(2));
    let home_feed = store.subscribe("home_feed", &BTreeMap::new()).unwrap();
    let public_feed = store.subscribe("public_feed", &BTreeMap::new()).unwrap();
    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    // The account is a member of `home` only; `public` is a server space it reads through a feed.
    let welcome = Incoming::Welcome {
        server_ms: 1_000,
        account: AccountId::from_bytes([1; 16]),
        spaces: vec![grant(home)],
        feed: None,
        backend_epoch: [0; 16],
    };
    engine.handle(&mut store, 1_000, Event::Received(welcome)).unwrap();
    assert!(store.syncs_in_full(home).unwrap() && !store.syncs_in_full(public).unwrap());
    let window = |id, space, list_version, listed: &[RecordId]| Incoming::Window {
        id,
        space,
        list_version,
        ids: listed.iter().map(|&r| (CollectionId(1), r)).collect(),
        records: listed.iter().map(|&r| record(1, r, 1, "hi")).collect(),
        checksum: 0,
        next_cursor: Vec::new(),
    };
    engine.handle(&mut store, 1_000, Event::Received(window(home_feed, home, 1, &[a]))).unwrap();
    engine.handle(&mut store, 1_000, Event::Received(window(public_feed, public, 1, &[b]))).unwrap();

    // A week on, both feeds have moved on.
    let later = 1_000 + teisync_store::WINDOW_TTL_MS + 1;
    clock.store(later, Ordering::Relaxed);
    engine.handle(&mut store, later, Event::Received(window(home_feed, home, 2, &[]))).unwrap();
    engine.handle(&mut store, later, Event::Received(window(public_feed, public, 2, &[]))).unwrap();
    assert!(store.get(home, "note", a).unwrap().is_some(), "the space syncs in full: the record stays");
    assert!(store.get(public, "note", b).unwrap().is_none(), "read only through a window: it went");
}

/// What a sync-rule subscription lets go of leaves a space that syncs by rules, but stays in one this device syncs in
/// full (#301), whether a stream status drops the bucket or the subscription ends and its TTL runs out.
#[test]
fn records_a_subscription_lets_go_of_stay_in_a_space_synced_in_full() {
    use teisync_foundation::{AccountId, BucketId, BucketPos, RecordId};
    let clock = Arc::new(AtomicU64::new(1_000));
    let schema = Arc::new(Schema::from_toml(RULES).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(Wall(clock.clone()))).unwrap();
    let mut engine = SyncEngine::new(7);
    // `notes` (the kind of `grant`) syncs in full; `team` by rules. The stream reads both.
    let (team, notes) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let grants = vec![teisync_foundation::SpaceGrant { kind: "team".into(), ..grant(team) }, grant(notes)];
    let id = store.subscribe("mine", &BTreeMap::new()).unwrap();
    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    let welcome = Incoming::Welcome {
        server_ms: 1_000,
        account: AccountId::from_bytes([1; 16]),
        spaces: grants,
        feed: None,
        backend_epoch: [0; 16],
    };
    engine.handle(&mut store, 1_000, Event::Received(welcome)).unwrap();
    assert!(store.syncs_in_full(notes).unwrap() && !store.syncs_in_full(team).unwrap());

    let (tb, nb) = (BucketId([1; 16]), BucketId([2; 16]));
    let page = |space, bucket, rec, after: u64| Incoming::Rows {
        id,
        space,
        bucket,
        after: if after == 0 { BucketPos::START } else { BucketPos::at(Seq(after)) },
        upto: BucketPos::at(Seq(after + 1)),
        records: vec![record(1, rec, 2, "task")],
        removed: vec![],
        reset: false,
        more: false,
    };
    let has = |s: &Store, space, rec| s.get(space, "task", rec).unwrap().is_some();
    let (t1, n1) = (RecordId::new_v7(1), RecordId::new_v7(2));
    engine.handle(&mut store, 1_001, Event::Received(page(team, tb, t1, 0))).unwrap();
    engine.handle(&mut store, 1_001, Event::Received(page(notes, nb, n1, 0))).unwrap();
    assert!(has(&store, team, t1) && has(&store, notes, n1));

    // The stream no longer reads either space (a bucket removal): the subscription lets go of both.
    let status = Incoming::StreamStatus { id, buckets: vec![], since: None };
    engine.handle(&mut store, 1_002, Event::Received(status)).unwrap();
    assert!(!has(&store, team, t1), "a space that syncs by rules keeps only what a subscription holds");
    assert!(has(&store, notes, n1), "a space synced in full keeps it");

    // Read again, then unsubscribed: once the TTL has passed, the same.
    let (t2, n2) = (RecordId::new_v7(3), RecordId::new_v7(4));
    engine.handle(&mut store, 1_003, Event::Received(page(team, tb, t2, 0))).unwrap();
    engine.handle(&mut store, 1_003, Event::Received(page(notes, nb, n2, 0))).unwrap();
    store.unsubscribe(id).unwrap();
    engine.handle(&mut store, 1_003, Event::Unsubscribed(id)).unwrap();
    let later = 1_003 + teisync_store::WINDOW_TTL_MS + 1;
    clock.store(later, Ordering::Relaxed);
    store.evict_windows().unwrap();
    assert!(!has(&store, team, t2));
    assert!(has(&store, notes, n2) && has(&store, notes, n1));
}

/// A space the account lost access to (#304): the `Welcome` that no longer lists it drops what the device holds of
/// it, reports the change still pending as "Couldn't sync" and sends an empty change in its turn. A space that is
/// only read-only keeps its data, and a dropped connection drops nothing. Back in the space, the device reads its log
/// from the start, so nothing it had is missing.
#[test]
fn a_space_the_account_lost_is_dropped_and_read_from_the_start_when_back() {
    use teisync_foundation::{AccountId, SpaceGrant, SpaceStatus};
    let clock = Arc::new(AtomicU64::new(1_000));
    let Device { mut engine, mut store, .. } = device(&clock, 9);
    let Device { store: mut other, .. } = device(&clock, 10);
    let (home, club) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let welcome = |spaces: Vec<SpaceGrant>| {
        Event::Received(Incoming::Welcome {
            server_ms: 1_000,
            account: AccountId::from_bytes([1; 16]),
            spaces,
            feed: None,
            backend_epoch: [0; 16],
        })
    };
    let notes = |s: &Store, space| s.list(space, "note", false).unwrap().len();
    // What another member wrote in each space, as their logs carry it.
    let mut logs = BTreeMap::new();
    for (space, n) in [(home, 2), (club, 1)] {
        for i in 0..n {
            other.write(space, |w| w.create("note", [("body", format!("note {i}").into())])).unwrap();
        }
        let log: Vec<(Seq, Envelope)> = other
            .pending(space, 10)
            .unwrap()
            .into_iter()
            .enumerate()
            .map(|(i, cs)| (Seq(i as u64 + 1), Envelope::Plain(cs)))
            .collect();
        logs.insert(space, log);
    }
    let changes = |space, after: u64| {
        let changes = logs[&space].iter().filter(|(s, _)| s.0 > after).cloned().collect();
        Event::Received(Incoming::Changes { space, after: Seq(after), changes })
    };

    engine.handle(&mut store, 1_000, Event::Start).unwrap();
    engine.handle(&mut store, 1_000, Event::Connected).unwrap();
    engine.handle(&mut store, 1_000, welcome(vec![grant(home), grant(club)])).unwrap();
    for space in [home, club] {
        engine.handle(&mut store, 1_001, changes(space, 0)).unwrap();
    }
    assert_eq!((notes(&store, home), notes(&store, club)), (2, 1));
    // Written here and on its way when the account is removed.
    let (_, mine) = store.write(home, |w| w.create("note", [("body", "mine".into())])).unwrap();
    let mine = mine.unwrap();
    let acts = engine.handle(&mut store, 1_002, Event::LocalWrite(home)).unwrap();
    assert!(matches!(sent(&acts)[..], [Outgoing::Push { space, .. }] if *space == home));
    let refused =
        PushOutcome::Rejected { kind: ErrorKind::Forbidden, message: "not a member".into(), retryable: false };

    // A dropped connection and a server error say nothing about access: everything stays.
    engine.handle(&mut store, 1_003, Event::Disconnected).unwrap();
    assert_eq!(notes(&store, home), 3);
    engine.handle(&mut store, 3_000, Event::Tick).unwrap();
    engine.handle(&mut store, 3_000, Event::Connected).unwrap();
    let busy = Incoming::Error { kind: ErrorKind::Retry, message: "busy".into(), about: None, retry_after_ms: 0 };
    engine.handle(&mut store, 3_001, Event::Received(busy)).unwrap();
    assert_eq!((notes(&store, home), store.applied_seq(home).unwrap()), (3, Seq(2)));
    engine.handle(&mut store, 9_000, Event::Tick).unwrap();
    let acts = engine.handle(&mut store, 9_000, Event::Connected).unwrap();
    assert!(matches!(sent(&acts)[..], [Outgoing::Hello { cursors, .. }] if cursors.contains(&(home, Seq(2)))));

    engine.handle(&mut store, 9_001, welcome(vec![grant(home), grant(club)])).unwrap();
    let feed = store.subscribe("feed", &BTreeMap::new()).unwrap();
    // The write went up and is to be tried again later (the server's clock is behind).
    let later = PushOutcome::Rejected { kind: ErrorKind::ClockAhead, message: "later".into(), retryable: true };
    let answer = Incoming::PushResult { space: home, results: vec![(mine, later)] };
    engine.handle(&mut store, 9_001, Event::Received(answer)).unwrap();

    // On the open connection, the server lists the spaces again: the account was removed from `home`, and `club`
    // became read-only.
    let readonly = SpaceGrant { status: SpaceStatus::ReadOnly, ..grant(club) };
    let acts = engine.handle(&mut store, 9_001, welcome(vec![readonly.clone()])).unwrap();
    assert_eq!(notes(&store, home), 0, "the records went");
    assert_eq!(store.applied_seq(home).unwrap(), Seq(0));
    assert_eq!(store.left_spaces().unwrap().iter().map(|l| (l.space, l.couldnt_sync)).collect::<Vec<_>>(), [(home, 1)]);
    let couldnt = store.couldnt_sync().unwrap();
    assert_eq!(
        couldnt.iter().map(|(cs, code, _)| (cs.change_id, code.as_str())).collect::<Vec<_>>(),
        [(mine, "forbidden")]
    );
    assert_eq!(store.pending_summary().unwrap(), vec![]);
    // Its turn goes up empty, so the server's device sequence for the space has no gap; and subscriptions are asked
    // for again, since the server counts what they held there as still on the device.
    match &sent(&acts)[..] {
        [Outgoing::Push { space, changes, .. }, Outgoing::Subscribe { id, .. }] => {
            assert_eq!((*space, *id), (home, feed));
            assert!(matches!(&changes[..], [Envelope::Plain(cs)] if cs.change_id == mine && cs.ops.is_empty()));
        }
        other => panic!("{other:?}"),
    }
    let answer = Incoming::PushResult { space: home, results: vec![(mine, refused)] };
    engine.handle(&mut store, 9_002, Event::Received(answer)).unwrap();
    assert_eq!(store.pending(home, 10).unwrap(), vec![]);
    assert_eq!(store.couldnt_sync().unwrap().len(), 1, "the refused empty turn adds nothing");
    assert_eq!((notes(&store, club), store.applied_seq(club).unwrap()), (1, Seq(1)), "read-only keeps its data");

    // Back in `home` on the same connection: the server pokes the space and the device reads it from the start.
    engine.handle(&mut store, 9_003, welcome(vec![grant(home), readonly])).unwrap();
    assert_eq!(store.left_spaces().unwrap(), vec![]);
    let acts = engine.handle(&mut store, 9_003, Event::Received(Incoming::Poke { space: home, seq: Seq(2) })).unwrap();
    assert!(matches!(sent(&acts)[..], [Outgoing::Pull { space, after }] if *space == home && *after == Seq(0)));
    engine.handle(&mut store, 9_004, changes(home, 0)).unwrap();
    assert_eq!((notes(&store, home), store.applied_seq(home).unwrap()), (2, Seq(2)));
}

#[test]
fn with_the_account_feed_a_handshake_carries_no_positions_and_pulls_only_what_moved() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server { feed: true, ..Server::default() };
    let mut devs = vec![device(&clock, 1), device(&clock, 2)];
    let (a, b, old) = (SpaceId::from_bytes([1; 16]), SpaceId::from_bytes([2; 16]), SpaceId::from_bytes([3; 16]));
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    for space in [a, b, old] {
        devs[0].store.write(space, |w| w.create("note", [("body", "first".into())])).unwrap();
        act(&mut devs, &mut server, 0, Event::LocalWrite(space), 1_001);
    }
    server.archived.push(old);

    // The first handshake has no cursor: it says where the device is, gets the whole list with heads, and pulls
    // every space but the archived one, which sleeps.
    act(&mut devs, &mut server, 1, Event::Start, 1_002);
    assert_eq!(server.hellos.last(), Some(&(0, Some(vec![]))));
    assert_eq!(devs[1].store.grants().unwrap().len(), 3);
    for space in [a, b] {
        assert_eq!(devs[1].store.applied_seq(space).unwrap(), Seq(1));
    }
    assert_eq!(devs[1].store.applied_seq(old).unwrap(), Seq(0), "archived spaces sleep");
    assert!(devs[1].store.account_cursor().unwrap().is_some());

    // Offline, then back after a write in one space: the handshake carries the cursor and no positions, the
    // server lists that space only, the device pulls it and keeps the other grants.
    devs[1].online = false;
    let d = &mut devs[1];
    d.engine.handle(&mut d.store, 2_000, Event::Disconnected).unwrap();
    let (note, _) = devs[0].store.write(a, |w| w.create("note", [("body", "second".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(a), 2_001);
    devs[1].online = true;
    act(&mut devs, &mut server, 1, Event::Tick, 10_000);
    let (positions, cursor) = server.hellos.last().unwrap().clone();
    assert_eq!((positions, cursor.map(|c| c.len())), (0, Some(8)));
    assert_eq!(devs[1].store.get(a, "note", note).unwrap().unwrap().get("body"), Value::from("second"));
    assert_eq!(devs[1].store.grants().unwrap().len(), 3, "the spaces that didn't move stay");

    // The app opens the archived space: it is pulled.
    act(&mut devs, &mut server, 1, Event::Wake(old), 10_001);
    assert_eq!(devs[1].store.applied_seq(old).unwrap(), Seq(1));

    // A new device whose app opened the archived space before its first handshake pulls it too.
    devs.push(device(&clock, 3));
    let d = &mut devs[2];
    d.engine.handle(&mut d.store, 10_002, Event::Wake(old)).unwrap();
    act(&mut devs, &mut server, 2, Event::Start, 10_002);
    assert_eq!(devs[2].store.applied_seq(old).unwrap(), Seq(1));
}

#[test]
fn a_cursor_the_server_rejects_or_a_list_that_doesnt_add_up_brings_the_whole_list_again() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server { feed: true, ..Server::default() };
    let mut devs = vec![device(&clock, 1), device(&clock, 2)];
    let space = SpaceId::from_bytes([1; 16]);
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    devs[0].store.write(space, |w| w.create("note", [("body", "first".into())])).unwrap();
    act(&mut devs, &mut server, 0, Event::LocalWrite(space), 1_001);
    act(&mut devs, &mut server, 1, Event::Start, 1_002);
    assert!(devs[1].store.account_cursor().unwrap().is_some());

    // The cursor refused, a list that doesn't add up, a server without the feed.
    for (reject, wrong, feed) in [(true, false, true), (false, true, true), (false, false, false)] {
        (server.reject_cursor, server.wrong_digest, server.feed) = (reject, wrong, feed);
        devs[1].online = false;
        let d = &mut devs[1];
        d.engine.handle(&mut d.store, 2_000, Event::Disconnected).unwrap();
        devs[1].online = true;
        let hellos = server.hellos.len();
        act(&mut devs, &mut server, 1, Event::Tick, 10_000);
        // With the cursor, refused or not adding up: the device forgets it and connects again with positions.
        assert_eq!(server.hellos.len(), hellos + 1);
        assert!(server.hellos.last().unwrap().1.as_ref().is_some_and(|c| !c.is_empty()));
        assert_eq!(devs[1].store.account_cursor().unwrap(), None);
        (server.reject_cursor, server.wrong_digest, server.feed) = (false, false, true);
        act(&mut devs, &mut server, 1, Event::Tick, 20_000);
        assert_eq!(server.hellos.last(), Some(&(1, Some(vec![]))), "positions, no cursor");
        assert!(devs[1].store.account_cursor().unwrap().is_some());
        assert_eq!(devs[1].store.applied_seq(space).unwrap(), Seq(1));
    }
}

#[test]
fn the_last_session_error_stays_until_a_handshake_succeeds() {
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut server = Server::default();
    let mut devs = vec![device(&clock, 3)];
    act(&mut devs, &mut server, 0, Event::Start, 1_000);
    assert_eq!(devs[0].engine.last_error(), None);

    let busy = Incoming::Error { kind: ErrorKind::Retry, message: "draining".into(), about: None, retry_after_ms: 500 };
    let d = &mut devs[0];
    d.engine.handle(&mut d.store, 1_001, Event::Received(busy)).unwrap();
    assert_eq!(d.engine.last_error(), Some((ErrorKind::Retry, "draining")));
    assert_eq!(d.engine.status(), SyncStatus::Offline);
    let (errors, handshakes) = (d.engine.error_seq(), d.engine.handshakes());
    assert_eq!(handshakes, 1);

    act(&mut devs, &mut server, 0, Event::Tick, 60_000);
    assert_eq!(devs[0].engine.status(), SyncStatus::Live);
    assert_eq!(devs[0].engine.last_error(), None);
    assert_eq!(devs[0].engine.handshakes(), handshakes + 1);

    // The same error again counts again, so a host copying it can tell.
    let d = &mut devs[0];
    let busy = Incoming::Error { kind: ErrorKind::Retry, message: "draining".into(), about: None, retry_after_ms: 500 };
    d.engine.handle(&mut d.store, 60_001, Event::Received(busy)).unwrap();
    assert_eq!(d.engine.error_seq(), errors + 1);
}
