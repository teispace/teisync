//! Keys that wait for another key (wraps to an account box key that isn't here yet, the keys of a space under a parent
//! whose key isn't) open with it, also when a write fails or the app ends in between.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use teisync_client::{Keyring, StoreKeyring};
use teisync_crypto::delivery::AccountBox;
use teisync_crypto::identity::IdentityLink;
use teisync_crypto::keys::AccountKeys;
use teisync_crypto::wrap::Recipient;
use teisync_foundation::{DeviceId, Seq, SpaceId, SystemClock};
use teisync_schema::Schema;
use teisync_store::Store;

/// A device with its store in a file, which goes with it.
struct Device {
    path: PathBuf,
    account: Arc<AccountKeys>,
    store: Store,
    ring: StoreKeyring,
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
        Self { path, account: account.clone(), store, ring }
    }

    /// The app ends and starts again.
    fn restart(&mut self) {
        (self.store, self.ring) = open(&self.path, &self.account);
    }

    /// Takes what `log` has of `space` after this device's cursor.
    fn sync(&mut self, space: SpaceId, log: &[Vec<u8>]) {
        let at = self.ring.key_cursor(space).unwrap().0;
        for (seq, e) in (1..).zip(log).skip(usize::try_from(at).unwrap()) {
            self.ring.receive(&mut self.store, space, Seq(seq), e).unwrap();
        }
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
