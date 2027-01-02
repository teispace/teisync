//! Keys that wait for another key (wraps to an account box key that isn't here yet, the keys of a space under a parent
//! whose key isn't) open with it, also when a write fails or the app ends in between. What a key event leaves on the
//! device, except MLS state, is stored together with the cursor.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use teisync_client::{Keyring, StoreKeyring};
use teisync_crypto::delivery::{AccountBox, KeyPayload};
use teisync_crypto::identity::{IdentityLink, ResetNotice};
use teisync_crypto::invite::{InviteClaim, InviteCode};
use teisync_crypto::keys::AccountKeys;
use teisync_crypto::wrap::Recipient;
use teisync_foundation::{AccountId, DeviceId, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus, SystemClock};
use teisync_schema::Schema;
use teisync_store::Store;

/// A device with its store in a file, which goes with it.
struct Device {
    path: PathBuf,
    account: Arc<AccountKeys>,
    store: Store,
    ring: StoreKeyring,
    /// The newest log of each space it read.
    read: BTreeMap<SpaceId, Vec<Vec<u8>>>,
}

impl Drop for Device {
    fn drop(&mut self) {
        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", self.path.display()));
        }
    }
}

impl Device {
    fn new(account: &Arc<AccountKeys>) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-waiting-{}.db", DeviceId::new_random()));
        let (store, ring) = open(&path, account);
        Self { path, account: account.clone(), store, ring, read: BTreeMap::new() }
    }

    /// The app ends and starts again.
    fn restart(&mut self) {
        (self.store, self.ring) = open(&self.path, &self.account);
    }

    /// Takes what `log` has of `space` after this device's cursor.
    fn sync(&mut self, space: SpaceId, log: &[Vec<u8>]) {
        self.read.insert(space, log.to_vec());
        let at = self.ring.key_cursor(space).unwrap().0;
        for (seq, e) in (1..).zip(log).skip(usize::try_from(at).unwrap()) {
            self.ring.receive(&mut self.store, space, Seq(seq), e).unwrap();
        }
    }

    /// The same as the engine does it: after a write that fails, whatever the cursor hasn't passed comes again. Returns
    /// how many failed.
    fn sync_failing(&mut self, space: SpaceId, log: &[Vec<u8>], write: &str, restarts: bool) -> usize {
        self.fail(write);
        let at = self.ring.key_cursor(space).unwrap().0;
        let failed = (1..)
            .zip(log)
            .skip(usize::try_from(at).unwrap())
            .find(|(seq, e)| self.ring.receive(&mut self.store, space, Seq(*seq), e).is_err());
        self.heal();
        if restarts {
            self.restart();
        }
        self.sync(space, log);
        usize::from(failed.is_some())
    }

    fn key(&self, space: SpaceId, epoch: u32) -> Option<[u8; 32]> {
        self.ring.epoch(space, epoch).map(|k| *k.secret().expose())
    }

    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(&self.path).unwrap().execute_batch(sql).unwrap();
    }

    /// From here on, `write` ("some_table WHEN a condition") fails.
    fn fail(&self, write: &str) {
        self.sql(&format!("CREATE TRIGGER full BEFORE INSERT ON {write} BEGIN SELECT RAISE(ABORT, 'full'); END"));
    }

    fn heal(&self) {
        self.sql("DROP TRIGGER full");
    }
}

fn open(path: &PathBuf, account: &Arc<AccountKeys>) -> (Store, StoreKeyring) {
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store = Store::open(path, schema, Arc::new(SystemClock)).unwrap();
    let ring = StoreKeyring::open(&mut store, account.clone()).unwrap();
    (store, ring)
}

fn new_account() -> Arc<AccountKeys> {
    Arc::new(AccountKeys::generate().unwrap())
}

const FAMILY: fn() -> SpaceId = || SpaceId::from_bytes([1; 16]);
const BIKE: fn() -> SpaceId = || SpaceId::from_bytes([2; 16]);

/// A device of `account` made a family and a bike under it. Returns it with both logs.
fn family(account: &Arc<AccountKeys>) -> (Device, [Vec<Vec<u8>>; 2]) {
    let mut first = Device::new(account);
    let mut logs = [FAMILY(), BIKE()].map(|space| {
        let log = first.ring.create_events(space, 1).unwrap();
        first.sync(space, &log);
        log
    });
    logs[1].extend(first.ring.attach_events(BIKE(), FAMILY()).unwrap());
    first.sync(BIKE(), &logs[1]);
    (first, logs)
}

/// Two devices of an account; the account's box key moved, and both spaces went on to epoch 1. The second device has
/// read both logs, but not the box yet: the family's key waits for it, and the bike's for the family's.
fn behind_on_the_box() -> (Device, Device, AccountBox) {
    let account = new_account();
    let (mut first, mut logs) = family(&account);
    let mut second = Device::new(&account);
    second.sync(FAMILY(), &logs[0]);
    second.sync(BIKE(), &logs[1]);
    let (device, public) = second.ring.cert(1).verify().unwrap();
    let to = (device, Recipient { boxk: public.boxk, pq: public.pq });
    let ab = first.ring.rotate_box(&mut first.store, &[to]).unwrap();
    for (space, log) in [FAMILY(), BIKE()].into_iter().zip(&mut logs) {
        log.extend(first.ring.rekey_events(space).unwrap().unwrap());
        first.sync(space, log);
        if let Some(next) = first.ring.rotate_events(space).unwrap() {
            log.extend(next);
            first.sync(space, log);
        }
        second.sync(space, log);
    }
    for space in [FAMILY(), BIKE()] {
        assert!(first.key(space, 1).is_some() && second.key(space, 1).is_none());
    }
    assert!(second.ring.wants_box());
    (first, second, ab)
}

fn assert_caught_up(first: &Device, second: &Device, what: &str) {
    for space in [FAMILY(), BIKE()] {
        assert_eq!(second.key(space, 1), first.key(space, 1), "{what}");
        assert_eq!(second.ring.current(space).unwrap().epoch, 1, "{what}");
    }
    assert!(!second.ring.wants_box(), "{what}");
}

/// The writes that bring a box key and what it opens.
const WRITES: [&str; 5] = [
    "_ts_meta WHEN NEW.k = 'key:boxes'",
    "_ts_meta WHEN NEW.k = 'key:parked'",
    "_ts_meta WHEN NEW.k = 'key:parked-children'",
    "_ts_key_epoch WHEN NEW.space = X'01010101010101010101010101010101'",
    "_ts_key_epoch WHEN NEW.space = X'02020202020202020202020202020202'",
];

/// Whichever write fails, the device is as it was before the box came, and takes it the next time.
#[test]
fn a_box_key_is_stored_with_the_keys_it_opens_or_not_at_all() {
    for write in WRITES {
        for restarts in [false, true] {
            let what = format!("{write}, restarts: {restarts}");
            let (first, mut second, ab) = behind_on_the_box();
            second.fail(write);
            assert!(second.ring.add_box(&mut second.store, &ab).is_err(), "{what}");
            second.heal();
            if restarts {
                second.restart();
            }
            assert_eq!((second.ring.box_generation(), second.ring.wants_box()), (0, true), "{what}");
            assert!(second.ring.add_box(&mut second.store, &ab).unwrap(), "{what}");
            assert_caught_up(&first, &second, &what);
            second.restart();
            assert_caught_up(&first, &second, &what);
        }
    }
}

/// Leaves `second` as an app that ended right after it stored the box key: the keys that waited for it still do.
fn stop_after_the_box_key(second: &mut Device, ab: &AccountBox) {
    second.sql("CREATE TABLE waited AS SELECT * FROM _ts_meta WHERE k IN ('key:parked', 'key:parked-children')");
    second.ring.add_box(&mut second.store, ab).unwrap();
    second.sql(
        "INSERT OR REPLACE INTO _ts_meta SELECT * FROM waited; DROP TABLE waited; \
         DELETE FROM _ts_key_epoch WHERE epoch = 1",
    );
}

/// A device left in that state by an earlier version opens what waits when the app starts, without a server; when it
/// can't store that, the app starts all the same and the next handshake opens it.
#[test]
fn keys_left_waiting_for_a_box_key_that_is_here_open_at_the_start() {
    for full in [false, true] {
        let what = format!("writes fail at the start: {full}");
        let (first, mut second, ab) = behind_on_the_box();
        stop_after_the_box_key(&mut second, &ab);
        if full {
            second.fail(WRITES[1]);
            second.restart();
            second.heal();
            assert!(second.ring.box_generation() == 1 && second.key(FAMILY(), 1).is_none());
            second.ring.granted(&mut second.store, &[]).unwrap();
        } else {
            second.restart();
        }
        assert_caught_up(&first, &second, &what);
        second.restart();
        assert_caught_up(&first, &second, &what);
    }
}

/// So does one whose account moved to a new root key since.
#[test]
fn keys_left_waiting_for_a_box_key_open_after_the_account_moved_to_a_new_root_key() {
    let (first, mut second, ab) = behind_on_the_box();
    stop_after_the_box_key(&mut second, &ab);
    // (Opened by the version that left it so, which doesn't open them.)
    second.fail(WRITES[1]);
    second.restart();
    second.heal();
    let new = new_account();
    let link = IdentityLink::new(&second.account, &new, 1).unwrap();
    second.ring.adopt_identity(&mut second.store, &new, &link).unwrap();
    // A handshake before the client reopens stores nothing under the old root key.
    second.ring.granted(&mut second.store, &[]).unwrap();
    second.account = new;
    second.restart();
    for space in [FAMILY(), BIKE()] {
        assert!(second.key(space, 1).is_some() && second.key(space, 1) == first.key(space, 1));
    }
}

/// The key of a space under a parent waits for the parent's. When that one comes and the write of what it opens fails,
/// or the app ends there, the space opens at the next handshake or start.
#[test]
fn a_key_that_waits_for_the_parents_opens_after_a_failed_write() {
    for (write, restarts) in [(2, false), (2, true), (4, false), (4, true)] {
        let what = format!("{}, restarts: {restarts}", WRITES[write]);
        let (mut alice, mut logs) = family(&new_account());
        let mut bob = Device::new(&new_account());
        logs[0].extend(alice.ring.add_events(FAMILY(), &bob.ring.card().unwrap(), 2).unwrap());
        alice.sync(FAMILY(), &logs[0]);
        bob.sync(BIKE(), &logs[1]);
        bob.fail(WRITES[write]);
        let failed = (1..).zip(&logs[0]).filter(|(seq, e)| {
            let taken = bob.ring.receive(&mut bob.store, FAMILY(), Seq(*seq), e);
            taken.is_err()
        });
        assert_eq!(failed.count(), 1, "{what}");
        bob.heal();
        assert!(bob.key(FAMILY(), 0).is_some() && bob.key(BIKE(), 0).is_none(), "{what}");
        if restarts {
            bob.restart();
        } else {
            bob.ring.granted(&mut bob.store, &[]).unwrap();
        }
        assert!(bob.key(BIKE(), 0).is_some() && bob.key(BIKE(), 0) == alice.key(BIKE(), 0), "{what}");
    }
}

/// Alice's space with Carol in it, whose box key moved once: her phone has it, her tablet hasn't read the box yet.
/// The tablet reads `log` first, and then `server` from the start.
struct Logs {
    alice: Device,
    phone: Device,
    tablet: Device,
    log: Vec<Vec<u8>>,
    server: Vec<Vec<u8>>,
    ab: AccountBox,
}

fn to(d: &Device) -> (DeviceId, Recipient) {
    let (device, public) = d.ring.cert(1).verify().unwrap();
    (device, Recipient { boxk: public.boxk, pq: public.pq })
}

/// Alice starts the next epoch in `log`: she invites someone without the history.
fn next_epoch(alice: &mut Device, log: &mut Vec<Vec<u8>>) {
    let someone = Device::new(&new_account()).ring.card().unwrap();
    log.extend(alice.ring.invite_events(FAMILY(), &someone, 2, false).unwrap());
    alice.sync(FAMILY(), log);
}

impl Logs {
    /// `before`: `server` is from before Carol's box key moved.
    fn new(before: bool) -> Self {
        let (mut alice, [mut log, _]) = family(&new_account());
        let carol = new_account();
        let [mut phone, tablet] = [(); 2].map(|()| Device::new(&carol));
        log.extend(alice.ring.add_events(FAMILY(), &phone.ring.card().unwrap(), 2).unwrap());
        phone.sync(FAMILY(), &log);
        let start = log.clone();
        let ab = phone.ring.rotate_box(&mut phone.store, &[to(&tablet)]).unwrap();
        log.extend(phone.ring.rekey_events(FAMILY()).unwrap().unwrap());
        alice.sync(FAMILY(), &log);
        let server = if before { start } else { log.clone() };
        Self { alice, phone, tablet, log, server, ab }
    }

    /// Another device of `account`, which knows the server's log alone.
    fn reader(&self, account: &Arc<AccountKeys>) -> Device {
        let mut d = Device::new(account);
        d.sync(FAMILY(), &self.server);
        d
    }

    /// The tablet reads the server's log up to where it takes it for its own.
    fn tablet_takes(&mut self) {
        self.tablet.ring.restore(&mut self.tablet.store).unwrap();
        self.tablet_reads();
        assert_eq!(self.tablet.ring.key_cursor(FAMILY()), Some(Seq(0)), "it reads the log again, as its own");
    }

    fn tablet_reads(&mut self) {
        self.tablet.sync(FAMILY(), &self.server);
        self.tablet.ring.caught_up(&mut self.tablet.store, FAMILY()).unwrap();
    }
}

/// An epoch has one key, also when a wrap of it still waits: as the box comes, and as the app starts with the box here.
#[test]
fn keys_that_wait_follow_the_rules_of_keys_that_come() {
    for box_comes in [true, false] {
        let mut r = Logs::new(true);
        r.tablet.sync(FAMILY(), &r.log);
        r.tablet.sql("CREATE TABLE waited AS SELECT * FROM _ts_meta WHERE k = 'key:parked'");
        let mut alice = r.reader(&r.alice.account);
        next_epoch(&mut alice, &mut r.server);
        let mut phone = r.reader(&r.phone.account);
        let ab = r.phone.ring.account_box(&[to(&phone)]).unwrap().unwrap();
        phone.ring.add_box(&mut phone.store, &ab).unwrap();
        r.server.extend(phone.ring.rekey_events(FAMILY()).unwrap().unwrap());
        phone.sync(FAMILY(), &r.server);
        r.tablet_takes();
        let waits_again = "INSERT OR REPLACE INTO _ts_meta SELECT * FROM waited";
        if box_comes {
            r.tablet.sql(waits_again);
            r.tablet.restart();
        }
        r.tablet_reads();
        assert!(r.tablet.key(FAMILY(), 1).is_some() && r.tablet.ring.wants_box());
        r.tablet.ring.add_box(&mut r.tablet.store, &r.ab).unwrap();
        if !box_comes {
            r.tablet.sql(waits_again);
            r.tablet.restart();
        }
        r.tablet.ring.granted(&mut r.tablet.store, &[]).unwrap();
        for epoch in [1, 2] {
            assert_eq!(r.tablet.key(FAMILY(), epoch), phone.key(FAMILY(), epoch), "{epoch}, box comes: {box_comes}");
        }
        assert!(!r.tablet.ring.wants_box());
    }
}

/// Keys that wait are read again with the log when the device reads it from the start, whichever comes first, the box or
/// the log.
#[test]
fn keys_that_wait_are_read_again_with_the_log() {
    for (box_first, restarts) in [(false, false), (true, false), (true, true)] {
        let mut r = Logs::new(false);
        next_epoch(&mut r.alice, &mut r.log);
        r.tablet.sync(FAMILY(), &r.log);
        let ab = r.phone.ring.rotate_box(&mut r.phone.store, &[to(&r.tablet)]).unwrap();
        r.phone.sync(FAMILY(), &r.server);
        r.server.extend(r.phone.ring.rekey_events(FAMILY()).unwrap().unwrap());
        r.phone.sync(FAMILY(), &r.server);
        r.tablet_takes();
        if restarts {
            r.tablet.restart();
        }
        if box_first {
            r.tablet.ring.add_box(&mut r.tablet.store, &ab).unwrap();
        }
        r.tablet_reads();
        r.tablet.ring.add_box(&mut r.tablet.store, &ab).unwrap();
        assert_eq!(r.tablet.ring.current(FAMILY()).unwrap().epoch, 2);
        assert_eq!(r.tablet.key(FAMILY(), 2), r.phone.key(FAMILY(), 2), "box first: {box_first}, restarts: {restarts}");
    }
}

/// A key waits for the box, not for the log to reach its epoch. `left`: it does, as an earlier version left it.
#[test]
fn a_key_that_waits_is_of_an_epoch_the_log_has() {
    for left in [false, true] {
        let mut r = Logs::new(false);
        next_epoch(&mut r.alice, &mut r.log);
        next_epoch(&mut r.alice, &mut r.log);
        r.tablet.sync(FAMILY(), &r.log);
        r.tablet.sql("CREATE TABLE waited AS SELECT * FROM _ts_meta WHERE k = 'key:parked'");
        let mut alice = r.reader(&r.alice.account);
        next_epoch(&mut alice, &mut r.server);
        r.tablet_takes();
        if left {
            r.tablet.sql("INSERT OR REPLACE INTO _ts_meta SELECT * FROM waited");
            r.tablet.restart();
        }
        r.tablet_reads();
        r.tablet.ring.add_box(&mut r.tablet.store, &r.ab).unwrap();
        for epoch in [2, 3] {
            assert_eq!(r.tablet.key(FAMILY(), epoch), alice.key(FAMILY(), epoch), "epoch {epoch}, left: {left}");
            assert_eq!(r.tablet.ring.current(FAMILY()).unwrap().epoch, epoch, "left: {left}");
            next_epoch(&mut alice, &mut r.server);
            r.tablet.sync(FAMILY(), &r.server);
        }
    }
}

/// A key that waits for a parent's is read again with the log too.
#[test]
fn a_childs_key_that_waits_is_read_again_with_the_log() {
    let (mut alice, mut logs) = family(&new_account());
    let carol = new_account();
    let [mut phone, mut tablet] = [(); 2].map(|()| Device::new(&carol));
    logs[0].extend(alice.ring.add_events(FAMILY(), &phone.ring.card().unwrap(), 2).unwrap());
    alice.sync(FAMILY(), &logs[0]);
    for d in [&mut phone, &mut tablet] {
        d.sync(FAMILY(), &logs[0]);
        d.sync(BIKE(), &logs[1]);
    }
    let ab = phone.ring.rotate_box(&mut phone.store, &[to(&tablet)]).unwrap();
    logs[0].extend(phone.ring.rekey_events(FAMILY()).unwrap().unwrap());
    for d in [&mut alice, &mut phone, &mut tablet] {
        d.sync(FAMILY(), &logs[0]);
    }
    // The bike follows the family to its new epoch.
    let first = [&logs[1][..], &alice.ring.rotate_events(BIKE()).unwrap().unwrap()].concat();
    tablet.sync(BIKE(), &first);
    logs[1].extend(phone.ring.rotate_events(BIKE()).unwrap().unwrap());
    phone.sync(BIKE(), &logs[1]);

    tablet.ring.restore(&mut tablet.store).unwrap();
    for (space, log) in [FAMILY(), BIKE()].into_iter().zip(&logs) {
        tablet.sync(space, log);
        tablet.ring.caught_up(&mut tablet.store, space).unwrap();
    }
    assert_eq!(tablet.ring.key_cursor(BIKE()), Some(Seq(0)), "it reads the log again, as its own");
    tablet.ring.add_box(&mut tablet.store, &ab).unwrap();
    tablet.sync(BIKE(), &logs[1]);
    tablet.ring.caught_up(&mut tablet.store, BIKE()).unwrap();
    assert!(phone.key(BIKE(), 1).is_some() && tablet.key(BIKE(), 1) == phone.key(BIKE(), 1));
    assert_eq!(tablet.ring.current(BIKE()).unwrap().epoch, 1);
}

/// The wraps in a stored list of waiting ones.
fn waits(list: &[u8]) -> Vec<&[u8]> {
    let (mut out, mut rest) = (Vec::new(), list);
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[16..20].try_into().unwrap()) as usize;
        let (one, next) = rest.split_at(20 + len);
        out.push(one);
        rest = next;
    }
    out
}

/// Two wraps wait for one epoch, as an earlier version left them: in either order before the device takes the log, and
/// in the order it read them after that. The key is the log's.
#[test]
fn of_two_waiting_keys_of_an_epoch_the_logs_counts() {
    for (reversed, after) in [(false, false), (true, false), (false, true)] {
        let what = format!("reversed: {reversed}, after: {after}");
        let mut r = Logs::new(false);
        next_epoch(&mut r.alice, &mut r.log);
        r.tablet.sync(FAMILY(), &r.log);
        let first = r.tablet.store.keyring_secret("parked").unwrap().unwrap();
        let mut alice = r.reader(&r.alice.account);
        next_epoch(&mut alice, &mut r.server);
        let mut other = Device::new(&r.phone.account);
        other.sync(FAMILY(), &r.server);
        let second = other.store.keyring_secret("parked").unwrap().unwrap();
        let both = if reversed { [second, first].concat() } else { [first, second].concat() };
        r.tablet.ring.restore(&mut r.tablet.store).unwrap();
        r.tablet.sync(FAMILY(), &r.server);
        if !after {
            r.tablet.store.set_keyring_secret("parked", &both).unwrap();
            r.tablet.restart();
        }
        r.tablet.ring.caught_up(&mut r.tablet.store, FAMILY()).unwrap();
        r.tablet_reads();
        if after {
            r.tablet.store.set_keyring_secret("parked", &both).unwrap();
            r.tablet.restart();
        }
        r.tablet.ring.add_box(&mut r.tablet.store, &r.ab).unwrap();
        assert!(alice.key(FAMILY(), 2).is_some(), "{what}");
        assert_eq!(r.tablet.key(FAMILY(), 2), alice.key(FAMILY(), 2), "{what}");
    }
}

/// A device reads a log it doesn't take, and then its own again: its keys are those of its own, wherever the box comes.
#[test]
fn keys_are_those_of_the_log_the_device_has() {
    for (waits, between) in [(true, true), (true, false), (false, true), (false, false)] {
        let what = format!("waits: {waits}, between: {between}");
        let mut r = Logs::new(false);
        let shared = r.log.len();
        // The tablet's log takes Carol's phone's next box key, which the other log lacks: it isn't taken.
        let ab = r.phone.ring.rotate_box(&mut r.phone.store, &[to(&r.tablet)]).unwrap();
        r.phone.sync(FAMILY(), &r.log);
        r.log.extend(r.phone.ring.rekey_events(FAMILY()).unwrap().unwrap());
        r.phone.sync(FAMILY(), &r.log);
        let mut alice = r.reader(&r.alice.account);
        next_epoch(&mut alice, &mut r.server);
        if waits {
            r.tablet.sync(FAMILY(), &r.log);
        } else {
            // The entries that start the epoch, without its key.
            let entry = |e: &&Vec<u8>| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Member(_)));
            let entries = r.log[shared..].iter().take_while(entry).count();
            r.tablet.sync(FAMILY(), &r.log[..shared + entries]);
            r.tablet.ring.add_box(&mut r.tablet.store, &ab).unwrap();
        }
        assert_eq!(r.tablet.ring.log(FAMILY()).unwrap().epoch(), 2, "{what}");
        r.tablet.ring.restore(&mut r.tablet.store).unwrap();
        r.tablet_reads();
        assert_ne!(r.tablet.ring.key_cursor(FAMILY()), Some(Seq(0)), "{what}: it keeps its own log");
        if between {
            r.tablet.ring.add_box(&mut r.tablet.store, &ab).unwrap();
        }
        r.server = r.log.clone();
        r.tablet.ring.restore(&mut r.tablet.store).unwrap();
        r.tablet_reads();
        r.tablet.ring.add_box(&mut r.tablet.store, &ab).unwrap();
        assert_eq!(r.tablet.ring.current(FAMILY()).unwrap().epoch, 2, "{what}");
        for epoch in [1, 2] {
            assert_eq!(r.tablet.key(FAMILY(), epoch), r.phone.key(FAMILY(), epoch), "{what}, epoch {epoch}");
        }
    }
}

/// The same for the key of a space under a parent.
#[test]
fn a_childs_key_is_that_of_the_log_the_device_has() {
    let (mut alice, [mut family, mut log]) = family(&new_account());
    let [mut bob, mut dan] = [(); 2].map(|()| Device::new(&new_account()));
    family.extend(alice.ring.add_events(FAMILY(), &bob.ring.card().unwrap(), 2).unwrap());
    log.extend(alice.ring.add_events(BIKE(), &dan.ring.card().unwrap(), 2).unwrap());
    let mut laptop = Device::new(&alice.account);
    for d in [&mut alice, &mut laptop, &mut bob] {
        d.sync(FAMILY(), &family);
        d.sync(BIKE(), &log);
    }
    dan.sync(BIKE(), &log);
    let mut other = log.clone();
    let someone = Device::new(&new_account()).ring.card().unwrap();
    other.extend(laptop.ring.invite_events(BIKE(), &someone, 2, false).unwrap());
    laptop.sync(BIKE(), &other);
    log.extend(dan.ring.leave_events(BIKE()).unwrap());
    alice.sync(BIKE(), &log);
    let next = alice.ring.rotate_events(BIKE()).unwrap().unwrap();
    log.push(next[0].clone());
    // Bob has the entry that starts the epoch, and not its key yet.
    bob.sync(BIKE(), &log);
    log.extend_from_slice(&next[1..]);
    alice.sync(BIKE(), &log);
    for read in [&other, &log] {
        bob.ring.restore(&mut bob.store).unwrap();
        bob.sync(FAMILY(), &family);
        bob.sync(BIKE(), read);
        for space in [FAMILY(), BIKE()] {
            bob.ring.caught_up(&mut bob.store, space).unwrap();
        }
    }
    assert!(laptop.key(BIKE(), 1).is_some() && alice.key(BIKE(), 1).is_some());
    assert_eq!(bob.key(BIKE(), 1), alice.key(BIKE(), 1));
    assert_eq!(bob.ring.current(BIKE()).unwrap().epoch, 1);
}

/// The app ends as the device has taken a log and not yet noted so. It goes on with that log at the next handshake, also
/// when an epoch is still due there.
#[test]
fn a_log_taken_as_the_app_ends_is_read_at_the_next_handshake() {
    let mut r = Logs::new(false);
    let mut dan = Device::new(&new_account());
    r.log.extend(r.alice.ring.add_events(FAMILY(), &dan.ring.card().unwrap(), 2).unwrap());
    r.alice.sync(FAMILY(), &r.log);
    dan.sync(FAMILY(), &r.log);
    r.server.clone_from(&r.log);
    next_epoch(&mut r.alice, &mut r.log);
    r.tablet.sync(FAMILY(), &r.log);
    r.server.extend(dan.ring.leave_events(FAMILY()).unwrap());
    r.tablet.ring.restore(&mut r.tablet.store).unwrap();
    r.tablet.sync(FAMILY(), &r.server);
    r.tablet.fail(
        "_ts_meta WHEN NEW.k = 'key:restore-resync' AND EXISTS (SELECT 1 FROM _ts_key_space \
         WHERE space = X'01010101010101010101010101010101' AND cursor = 0)",
    );
    assert!(r.tablet.ring.caught_up(&mut r.tablet.store, FAMILY()).is_err());
    r.tablet.heal();
    r.tablet.restart();
    r.tablet.ring.granted(&mut r.tablet.store, &[]).unwrap();
    r.tablet_reads();
    r.tablet.ring.add_box(&mut r.tablet.store, &r.ab).unwrap();
    assert_eq!(r.tablet.key(FAMILY(), 1), r.alice.key(FAMILY(), 1));
    assert_eq!(r.tablet.ring.pending_rotations(), [FAMILY()], "it starts the epoch that is due");
}

/// A key that waits is there once, however often its log is read again.
#[test]
fn a_key_that_waits_is_there_once_when_its_log_is_read_again() {
    let (_first, mut second, _) = behind_on_the_box();
    let logs = second.read.clone();
    let count =
        |d: &Device| ["parked", "parked-children"].map(|n| waits(&d.store.keyring_secret(n).unwrap().unwrap()).len());
    let before = count(&second);
    for _ in 0..3 {
        second.ring.restore(&mut second.store).unwrap();
        for (space, log) in &logs {
            second.sync(*space, log);
            second.ring.caught_up(&mut second.store, *space).unwrap();
        }
    }
    assert_eq!(count(&second), before);
    second.restart();
    assert_eq!(count(&second), before);
}

/// Another keyring on the same store, still open when the account moved to a new root key, stores nothing under the old
/// one: not at a handshake, nor when the box comes.
#[test]
fn a_keyring_open_since_before_the_account_moved_stores_no_keys() {
    for box_comes in [false, true] {
        let (first, mut second, ab) = behind_on_the_box();
        if !box_comes {
            stop_after_the_box_key(&mut second, &ab);
            second.fail(WRITES[1]);
            second.restart();
        }
        let (mut store, ring) = open(&second.path, &second.account);
        if !box_comes {
            second.heal();
        }
        let new = new_account();
        let link = IdentityLink::new(&second.account, &new, 1).unwrap();
        second.ring.adopt_identity(&mut second.store, &new, &link).unwrap();
        if box_comes {
            assert!(!ring.add_box(&mut store, &ab).unwrap());
        }
        ring.granted(&mut store, &[]).unwrap();
        second.account = new;
        second.restart();
        if !box_comes {
            assert!(second.key(FAMILY(), 1).is_some() && second.key(FAMILY(), 1) == first.key(FAMILY(), 1));
        }
    }
}

/// After its next handshake such a keyring takes no key events either: they come again when the client reopens.
#[test]
fn a_keyring_open_since_before_the_account_moved_takes_no_events_after_a_handshake() {
    let mut device = Device::new(&new_account());
    let (mut store, ring) = open(&device.path, &device.account);
    let log = Device::new(&device.account).ring.create_events(FAMILY(), 1).unwrap();
    let new = new_account();
    let link = IdentityLink::new(&device.account, &new, 1).unwrap();
    device.ring.adopt_identity(&mut device.store, &new, &link).unwrap();
    ring.granted(&mut store, &[]).unwrap();
    for (seq, e) in (1..).zip(&log) {
        assert!(!ring.receive(&mut store, FAMILY(), Seq(seq), e).unwrap());
    }
    device.account = new;
    device.restart();
    device.sync(FAMILY(), &log);
    assert!(device.key(FAMILY(), 0).is_some());
}

/// What a claim of an invite code writes: its id, the claim, and how far the log was read.
const CLAIM_WRITES: [&str; 3] =
    ["_ts_meta WHEN NEW.k = 'key:claim-ids'", "_ts_meta WHEN NEW.k = 'key:claims'", "_ts_key_space"];

/// Whichever write fails as an invite code's claim comes, the claim is kept when it comes again, and acted on once.
#[test]
fn an_invite_claim_is_kept_when_it_comes_again_after_a_failed_write() {
    for write in CLAIM_WRITES {
        for restarts in [false, true] {
            let what = format!("{write}, restarts: {restarts}");
            let (mut alice, [mut log, _]) = family(&new_account());
            let bob = Device::new(&new_account());
            let invite = alice.ring.new_invite(FAMILY(), 2, true).unwrap();
            let code = InviteCode::parse(&invite.code.display()).unwrap();
            let card = bob.ring.card().unwrap().to_bytes().unwrap();
            let mac = code.key().mac(&invite.id, &card);
            let (id, offer, escrow, epoch) = (invite.id, invite.offer, invite.escrow, invite.epoch);
            let claim = InviteClaim { id, offer, escrow, epoch, card, mac };
            log.push(claim.to_bytes().unwrap());
            assert_eq!(alice.sync_failing(FAMILY(), &log, write, restarts), 1, "{what}");
            assert_eq!(alice.ring.claims().len(), 1, "{what}");
            alice.restart();
            assert_eq!(alice.ring.claims().len(), 1, "{what}, after a restart");

            log.extend(alice.ring.claim_events(FAMILY(), &claim).unwrap().unwrap());
            alice.sync(FAMILY(), &log);
            alice.ring.drop_claim(&mut alice.store, FAMILY(), claim.id).unwrap();
            log.push(claim.to_bytes().unwrap());
            alice.sync(FAMILY(), &log);
            assert!(alice.ring.claims().is_empty(), "{what}: put in the log again, it isn't kept");
        }
    }
}

/// Whichever write fails as an epoch's key comes, the device can give the key back to a restored server that lost it.
#[test]
fn a_key_goes_back_to_a_restored_server_after_a_failed_write_when_it_came() {
    for write in ["_ts_meta WHEN NEW.k = 'key:received-wraps'", "_ts_key_epoch", "_ts_key_space"] {
        for restarts in [false, true] {
            let what = format!("{write}, restarts: {restarts}");
            let (mut alice, [mut log, _]) = family(&new_account());
            let mut bob = Device::new(&new_account());
            log.extend(alice.ring.add_events(FAMILY(), &bob.ring.card().unwrap(), 2).unwrap());
            alice.sync(FAMILY(), &log);
            bob.sync(FAMILY(), &log);
            // Carol is invited without the history: a new epoch.
            let mut server = log.clone();
            let carol = Device::new(&new_account()).ring.card().unwrap();
            log.extend(alice.ring.invite_events(FAMILY(), &carol, 2, false).unwrap());
            assert_eq!(bob.sync_failing(FAMILY(), &log, write, restarts), 1, "{what}");
            assert_eq!(bob.ring.current(FAMILY()).unwrap().epoch, 1, "{what}");

            bob.ring.restore(&mut bob.store).unwrap();
            bob.sync(FAMILY(), &server);
            bob.ring.caught_up(&mut bob.store, FAMILY()).unwrap();
            server.extend(bob.ring.relay_events(FAMILY()).unwrap().unwrap());
            bob.sync(FAMILY(), &server);
            let back = bob.ring.wrap_events(FAMILY());
            let epochs = back.iter().filter_map(|b| match KeyPayload::from_bytes(b) {
                Ok(KeyPayload::Epoch(w)) => Some(w.epoch()),
                _ => None,
            });
            assert_eq!(epochs.collect::<Vec<_>>(), [0, 1], "{what}");
        }
    }
}

/// The notice that a member started fresh is listed once, also when a write fails as it comes.
#[test]
fn a_fresh_start_notice_is_listed_once_after_a_failed_write() {
    for write in ["_ts_meta WHEN NEW.k = 'key:resets'", "_ts_key_space"] {
        for restarts in [false, true] {
            let what = format!("{write}, restarts: {restarts}");
            let (mut alice, [mut log, _]) = family(&new_account());
            let card = Device::new(&new_account()).ring.card().unwrap().to_bytes().unwrap();
            let notice = ResetNotice { old: alice.account.identity_public(), card, created_ms: 1 };
            log.push(notice.to_bytes().unwrap());
            assert_eq!(alice.sync_failing(FAMILY(), &log, write, restarts), 1, "{what}");
            assert_eq!(alice.ring.identity_changes(FAMILY()).len(), 1, "{what}");
            alice.restart();
            assert_eq!(alice.ring.identity_changes(FAMILY()).len(), 1, "{what}, after a restart");
        }
    }
}

/// What the server lists as private stays private for good, also when the list comes to such a keyring, or to the one that
/// moved the account before the client reopened. What the other started meanwhile is kept.
#[test]
fn a_space_listed_as_private_after_the_account_moved_stays_private() {
    let (opened, listed) = (FAMILY(), BIKE());
    let [started, late] = [3, 4].map(|i| SpaceId::from_bytes([i; 16]));
    for other in [true, false] {
        let mut device = Device::new(&new_account());
        device.ring.open_private(&mut device.store, opened).unwrap();
        let (mut store, ring) = open(&device.path, &device.account);
        let new = new_account();
        let link = IdentityLink::new(&device.account, &new, 1).unwrap();
        device.ring.adopt_identity(&mut device.store, &new, &link).unwrap();
        device.account = new;
        if other {
            device.restart();
            device.ring.start_private(&mut device.store, started, true).unwrap();
            device.ring.open_private(&mut device.store, late).unwrap();
        }
        let list = |store: &mut Store, ring: &StoreKeyring, mode| {
            let (kind, status) = ("notes", SpaceStatus::Active);
            let grants = [opened, listed, late].map(|space| SpaceGrant {
                space,
                kind: kind.into(),
                mode,
                status,
                role: 1,
                parent: None,
            });
            store.set_grants(AccountId::from_bytes([1; 16]), &grants).unwrap();
            ring.granted(store, &grants).unwrap();
            assert!([opened, listed, late].iter().all(|space| ring.is_private(*space)), "{other} {mode:?}");
        };
        for mode in [SpaceMode::Private, SpaceMode::Readable] {
            if other {
                list(&mut store, &ring, mode);
            } else {
                list(&mut device.store, &device.ring, mode);
            }
        }
        for _ in 0..2 {
            device.restart();
            list(&mut device.store, &device.ring, SpaceMode::Readable);
            assert!(device.ring.start_pending(opened) && !device.ring.start_pending(listed));
            assert!([started, late].iter().all(|space| device.ring.start_pending(*space) == other));
        }
    }
}
