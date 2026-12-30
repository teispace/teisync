//! A private space's changes are opened and judged a run at a time, in log order: those the log brings, and those
//! that waited in quarantine.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Event, Incoming, Keyring, MemoryKeyring, SyncEngine, seal};
use teisync_crypto::keys::{DeviceKeys, EpochKey, SignPublic};
use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceGrant, SpaceId,
    SpaceMode, SpaceStatus, SystemClock, Value,
};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_store::Store;

/// Writers may record a ride, and only admins change one.
const CREATE_ONLY: &str = r#"
version = 1
[collections.ride]
id = 1
fields = { title = { tag = 1, type = "text" }, started = { tag = 2, type = "i64" } }
access = { create = ["admin", "writer"], update = ["admin"], delete = ["admin"] }
"#;

/// Rides load by recency.
const RECENT: &str = r#"
version = 1
[collections.ride]
id = 1
load = { instant_within = "90d", by = "started" }
fields = { title = { tag = 1, type = "text" }, started = { tag = 2, type = "i64" } }
"#;

/// A keyring where every other device's account is a writer.
#[derive(Debug)]
struct Writers(MemoryKeyring);

impl Keyring for Writers {
    fn is_private(&self, space: SpaceId) -> bool {
        self.0.is_private(space)
    }
    fn current(&self, space: SpaceId) -> Option<EpochKey> {
        self.0.current(space)
    }
    fn epoch(&self, space: SpaceId, epoch: u32) -> Option<EpochKey> {
        self.0.epoch(space, epoch)
    }
    fn device_keys(&self) -> Option<Arc<DeviceKeys>> {
        self.0.device_keys()
    }
    fn device_public(&self, space: SpaceId, device: DeviceId) -> Option<SignPublic> {
        self.0.device_public(space, device)
    }
    fn may_write(&self, _: SpaceId, _: DeviceId, _: u32, roles: &dyn Fn(u16) -> bool) -> bool {
        roles(2)
    }
}

/// Another member's device.
struct Writer {
    id: DeviceId,
    ring: MemoryKeyring,
    schema: Schema,
}

impl Writer {
    fn seal(&self, change_id: ChangeId, n: u64, ops: Vec<Op>) -> Envelope {
        let cs = ChangeSet {
            change_id,
            space_id: SPACE,
            device_id: self.id,
            device_seq: DeviceSeq(n),
            base_seq: Seq(0),
            hlc: Hlc::new(1_600_000_000_000 + n, 0),
            schema: 1,
            mutation: None,
            ops,
        };
        seal(cs, &self.ring, &self.schema).unwrap()
    }
}

const SPACE: SpaceId = SpaceId::from_bytes([7; 16]);
const RIDE: CollectionId = CollectionId(1);

struct Reader {
    store: Store,
    engine: SyncEngine,
    ring: Arc<Writers>,
}

impl Reader {
    fn handle(&mut self, ev: Event) {
        self.engine.handle(&mut self.store, 0, ev).unwrap();
    }
    fn take(&mut self, changes: Vec<Envelope>) {
        let after = self.store.applied_seq(SPACE).unwrap();
        let changes = (after.0 + 1..).map(Seq).zip(changes).collect();
        self.handle(Event::Received(Incoming::Changes { space: SPACE, after, changes }));
    }
    fn title(&self, ride: RecordId) -> Option<Value> {
        self.store.get(SPACE, "ride", ride).unwrap().map(|r| r.get("title"))
    }
}

/// A live device of a reader that lacks the space's key, that key, and two writers' devices.
fn members(schema: &str) -> (Reader, EpochKey, [Writer; 2]) {
    let parsed = Arc::new(Schema::from_toml(schema).unwrap());
    let key = EpochKey::generate(SPACE, 1).unwrap();
    let ring = Arc::new(Writers(MemoryKeyring::new(Some(Arc::new(DeviceKeys::generate().unwrap())))));
    ring.0.set_private(SPACE);
    let writers = [1, 2].map(|n| {
        let (id, keys) = (DeviceId::from_bytes([n; 16]), DeviceKeys::generate().unwrap());
        ring.0.add_device(SPACE, id, keys.sign_public());
        let own = MemoryKeyring::new(Some(Arc::new(keys)));
        own.add_epoch(key.clone());
        Writer { id, ring: own, schema: Schema::from_toml(schema).unwrap() }
    });
    let store = Store::open_in_memory(parsed, Arc::new(SystemClock)).unwrap();
    let mut reader = Reader { store, engine: SyncEngine::new(1).with_keyring(ring.clone()), ring };
    reader.handle(Event::Start);
    reader.handle(Event::Connected);
    let grant = SpaceGrant {
        space: SPACE,
        kind: "rides".into(),
        mode: SpaceMode::Private,
        status: SpaceStatus::Active,
        role: 3,
        parent: None,
    };
    reader.handle(Event::Received(Incoming::Welcome {
        server_ms: 0,
        account: AccountId::from_bytes([1; 16]),
        spaces: vec![grant],
        feed: None,
        backend_epoch: [0; 16],
    }));
    (reader, key, writers)
}

fn ride(rec: RecordId, title: &str) -> Op {
    let fields = vec![(FieldTag(1), Value::from(title)), (FieldTag(2), Value::I64(1_600_000_000_000))];
    Op::Create { coll: RIDE, rec, fields }
}

/// Two creates of one ride: the first creates it and the second writes over it, which a writer may not do, whether
/// the log brings them together, one by one, or both waited for a key.
#[test]
fn of_two_creates_of_a_record_that_open_together_the_second_is_an_update() {
    let id = RecordId::new_v7(1_600_000_000_000);
    for when in ["together", "one by one", "held"] {
        let (mut reader, key, [ana, bo]) = members(CREATE_ONLY);
        let other = RecordId::new_v7(1_600_000_000_001);
        let first = ana.seal(ChangeId::new_random(), 1, vec![ride(id, "first")]);
        let over = bo.seal(ChangeId::new_random(), 2, vec![ride(id, "over it")]);
        let last = bo.seal(ChangeId::new_random(), 3, vec![ride(other, "another")]);
        let over_id = over.change_id();
        if when != "held" {
            reader.ring.0.add_epoch(key.clone());
        }
        if when == "one by one" {
            for change in [first, over, last] {
                reader.take(vec![change]);
            }
        } else {
            reader.take(vec![first, over, last]);
        }
        if when == "held" {
            assert_eq!(reader.store.quarantined().unwrap().len(), 3);
            reader.ring.0.add_epoch(key);
            reader.handle(Event::KeysChanged);
        }
        assert_eq!(reader.title(id), Some(Value::from("first")), "{when}");
        assert_eq!(reader.title(other), Some(Value::from("another")), "{when}");
        let held: Vec<ChangeId> = reader.store.quarantined().unwrap().iter().map(|q| q.change_id).collect();
        assert_eq!(held, vec![over_id], "{when}");
        // Tried again: refused again.
        reader.handle(Event::KeysChanged);
        assert_eq!(reader.title(id), Some(Value::from("first")), "{when}");
    }
}

/// The months a change's index names are its own: not those of another change of the run that has the same id. A ride
/// changed without its month stays on the device, as the server can't hand that change back.
#[test]
fn a_change_without_a_months_index_isnt_given_another_ones() {
    let (mut reader, key, [ana, bo]) = members(RECENT);
    reader.ring.0.add_epoch(key);
    let id = RecordId::new_v7(1_600_000_000_000);
    let title = |t: &str| Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: Value::from(t) };
    let older = RECENT.replace("load = { instant_within = \"90d\", by = \"started\" }\n", "");
    let bo = Writer { schema: Schema::from_toml(&older).unwrap(), ..bo };
    let shared = ChangeId::new_random();
    let made = ana.seal(ChangeId::new_random(), 1, vec![ride(id, "ride")]);
    let unnamed = bo.seal(shared, 2, vec![title("renamed")]);
    let named = ana.seal(shared, 3, vec![title("again")]);
    assert!(unnamed.months_named().is_none() && named.months_named().is_some());
    reader.take(vec![made, unnamed, named]);
    assert!(!reader.store.is_evicted(SPACE, "ride", id).unwrap());
    assert_eq!(reader.title(id), Some(Value::from("renamed")));
}
