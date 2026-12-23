//! Window records are a cache: they stay while a window lists them and for the TTL after, then go, unless the device
//! syncs their space in full or has a change waiting on them.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, FieldTag, Hlc, RecordId, SpaceGrant, SpaceId, SpaceMode,
    SpaceStatus, Stamp, Value,
};
use teisync_merge::{DeletePolicy, Op, Record};
use teisync_schema::Schema;
use teisync_store::{Store, WINDOW_TTL_MS};

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { text = { tag = 1, type = "text" } }
"#;

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn post(id: RecordId, text: &str) -> Record {
    let mut r = Record::new(CollectionId(1), id);
    let op = Op::Create { coll: CollectionId(1), rec: id, fields: vec![(FieldTag(1), Value::from(text))] };
    r.apply(
        &op,
        Stamp::new(Hlc::new(1, 0), DeviceId::new_random()),
        ChangeId::new_random(),
        &|_| None,
        DeletePolicy::DeleteWins,
    )
    .unwrap();
    r
}

#[test]
fn window_records_go_after_the_ttl_unless_needed() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut store = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap();
    let (feed, synced) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let [a, b, c, d] = [1u8, 2, 3, 4].map(|n| RecordId::from_bytes([n; 16]));
    let has = |db: &Store, space, id| db.get(space, "post", id).unwrap().is_some();
    let id = store.subscribe("feed", &BTreeMap::default()).unwrap();
    let list = |ids: &[RecordId]| ids.iter().map(|&r| (CollectionId(1), r)).collect::<Vec<_>>();

    // The first page lists a, b and c; d sits in a space the device pulls in full.
    store.apply_window(id, feed, 1, &list(&[a, b, c]), &[post(a, "a"), post(b, "b"), post(c, "c")]).unwrap();
    // The handshake granted `synced`: the device follows its log.
    let grant = SpaceGrant {
        space: synced,
        kind: "home".into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    store.set_grants(AccountId::new_random(), &[grant]).unwrap();
    assert!(store.syncs_in_full(synced).unwrap() && !store.syncs_in_full(feed).unwrap());
    let other = store.subscribe("mine", &BTreeMap::default()).unwrap();
    store.apply_window(other, synced, 1, &list(&[d]), &[post(d, "d")]).unwrap();
    store.unsubscribe(other).unwrap();

    // The feed moves on: only c is listed now. A like on b waits in the outbox.
    wall.0.fetch_add(10, Ordering::Relaxed);
    store.apply_window(id, feed, 2, &list(&[c]), &[post(c, "c")]).unwrap();
    store.write(feed, |w| w.set("post", b, "text", "liked")).unwrap();
    assert!(has(&store, feed, a) && has(&store, feed, b), "within the TTL, a post opened from the feed still reads");

    // A week later: a goes; b waits for its change; c is still listed; d's space is synced in full.
    wall.0.fetch_add(WINDOW_TTL_MS, Ordering::Relaxed);
    let gone = store.evict_windows().unwrap();
    assert!(!has(&store, feed, a), "a went");
    assert!(gone.records.values().flatten().eq([&a]), "{gone:?}");
    assert!(has(&store, feed, b) && has(&store, feed, c) && has(&store, synced, d));
    assert!(store.evict_windows().unwrap().is_empty(), "nothing more to go");
}

/// A record a window listed before the device's clock went back (the user set the time, NTP) goes after the TTL
/// counted from the first eviction after that, not from the listing's time ahead.
#[test]
fn the_ttl_of_a_listed_record_counts_from_now_when_the_clock_went_back() {
    const HOUR: u64 = 60 * 60 * 1000;
    let wall = Arc::new(Wall(AtomicU64::new(100 * HOUR)));
    let mut store = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap();
    let feed = SpaceId::new_v7(1);
    let a = RecordId::from_bytes([1; 16]);
    let id = store.subscribe("feed", &BTreeMap::default()).unwrap();
    store.apply_window(id, feed, 1, &[(CollectionId(1), a)], &[post(a, "a")]).unwrap();
    store.apply_window(id, feed, 2, &[], &[]).unwrap();

    wall.0.store(10 * HOUR, Ordering::Relaxed);
    store.evict_windows().unwrap();
    assert!(store.get(feed, "post", a).unwrap().is_some(), "kept for the TTL");
    wall.0.store(10 * HOUR + WINDOW_TTL_MS + 1, Ordering::Relaxed);
    store.evict_windows().unwrap();
    assert!(store.get(feed, "post", a).unwrap().is_none(), "the TTL ran from the eviction after the clock went back");
}
