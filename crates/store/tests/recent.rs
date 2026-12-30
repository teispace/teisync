//! Load by recency (#175): old records leave the device and their changes still merge once they come back; a
//! five-year account stays within a storage bound.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use teisync_foundation::{
    AccountId, BucketId, BucketPos, ChangeId, Clock, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, Points,
    RecordId, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus, Stamp, Value,
};
use teisync_merge::{ChangeSet, DeletePolicy, MergeKind, Op, Record, SeriesChunk};
use teisync_schema::Schema;
use teisync_store::{ChangeTags, Contents, Opened, Quarantined, SeriesRange, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
load = { instant_within = "90d", by = "started" }
fts = ["title"]
fields = { title = { tag = 1, type = "text" }, started = { tag = 2, type = "i64" }, likes = { tag = 3, type = "i64", merge = "counter" } }
[collections.track]
id = 2
kind = "append"
parent = "ride"
[collections.note]
id = 3
fields = { at = { tag = 1, type = "i64" } }
"#;
const RIDE: CollectionId = CollectionId(1);
const TRACK: CollectionId = CollectionId(2);
const DAY: u64 = 86_400_000;

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// The server's side: each record's merged state, and the log.
#[derive(Default)]
struct Server {
    records: BTreeMap<RecordId, Record>,
    seq: u64,
    device: DeviceSeq,
}

impl Server {
    fn change(&mut self, space: SpaceId, at_ms: u64, ops: Vec<Op>) -> (Seq, ChangeSet) {
        self.seq += 1;
        self.device = DeviceSeq(self.device.0 + 1);
        let cs = ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: space,
            device_id: DeviceId::from_bytes([9; 16]),
            device_seq: self.device,
            base_seq: Seq(0),
            hlc: Hlc::new(at_ms, 0),
            schema: 1,
            mutation: None,
            ops,
        };
        let kinds = |t: FieldTag| (t == FieldTag(3)).then_some(MergeKind::Counter);
        for op in &cs.ops {
            if let (Some(id), None, true) = (op.record(), op.series_chunk(), op.collection() == RIDE) {
                let r = self.records.entry(id).or_insert_with(|| Record::new(RIDE, id));
                r.apply(op, Stamp::new(cs.hlc, cs.device_id), cs.change_id, &kinds, DeletePolicy::DeleteWins).unwrap();
            }
        }
        (Seq(self.seq), cs)
    }
}

fn ride(id: RecordId, title: &str, started: u64) -> Op {
    let fields = vec![(FieldTag(1), Value::from(title)), (FieldTag(2), Value::I64(started as i64))];
    Op::Create { coll: RIDE, rec: id, fields }
}

fn chunk(parent: RecordId, start: u64, n: usize) -> Op {
    let values: Vec<i64> = (0..n).flat_map(|i| [start as i64 + i as i64 * 1000, 277_000_000 + i as i64]).collect();
    let points = Points::new(2, values).unwrap().encode();
    Op::Append {
        coll: TRACK,
        rec: RecordId::new_v7(start),
        items: vec![],
        series: Some(SeriesChunk { parent, seq: 1, points }),
    }
}

fn open(now: u64) -> (Store, Arc<Wall>, SpaceId) {
    open_with(SCHEMA, now)
}

fn open_with(schema: &str, now: u64) -> (Store, Arc<Wall>, SpaceId) {
    open_in(schema, now, SpaceMode::Readable)
}

fn open_in(schema: &str, now: u64, mode: SpaceMode) -> (Store, Arc<Wall>, SpaceId) {
    let wall = Arc::new(Wall(AtomicU64::new(now)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(schema).unwrap()), wall.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    let g = SpaceGrant { space, kind: "team".into(), mode, status: SpaceStatus::Active, role: 2, parent: None };
    s.set_grants(AccountId::new_random(), &[g]).unwrap();
    (s, wall, space)
}

fn title(s: &Store, space: SpaceId, id: RecordId) -> Option<Value> {
    s.get(space, "ride", id).unwrap().map(|r| r.get("title"))
}

fn points(s: &Store, space: SpaceId, id: RecordId) -> usize {
    s.read_series(space, "track", id, SeriesRange::default()).unwrap().len()
}

/// Bytes the database's pages hold (free pages left out).
fn used(s: &Store) -> i64 {
    let page = s.query("SELECT page_size FROM pragma_page_size", &[]).unwrap();
    let count = s.query("SELECT page_count FROM pragma_page_count", &[]).unwrap();
    let free = s.query("SELECT freelist_count FROM pragma_freelist_count", &[]).unwrap();
    let n = |v: &Vec<Vec<Value>>| match &v[0][0] {
        Value::I64(n) => *n,
        v => panic!("{v:?}"),
    };
    (n(&count) - n(&free)) * n(&page)
}

/// A ride a day for five years, each with a track of 300 points, the device syncing daily: the bytes its database
/// uses at the end of each year.
fn five_years(schema: &str) -> (Store, SpaceId, Vec<i64>) {
    let (s, space, sizes, _) = five_years_in(schema, SpaceMode::Readable);
    (s, space, sizes)
}

/// [`five_years`] in a space of `mode`; in a private one every change carries its months index. Also returns the
/// log.
fn five_years_in(schema: &str, mode: SpaceMode) -> (Store, SpaceId, Vec<i64>, Vec<(Seq, ChangeSet)>) {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(schema, start, mode);
    let mut server = Server::default();
    let (mut sizes, mut log) = (Vec::new(), Vec::new());
    for day in 0..5 * 365 {
        let now = start + day * DAY;
        wall.0.store(now, Ordering::Relaxed);
        let id = RecordId::new_v7(now);
        let changes = vec![
            server.change(space, now, vec![ride(id, &format!("ride {day}"), now)]),
            server.change(space, now, vec![chunk(id, now, 300)]),
        ];
        if mode == SpaceMode::Private {
            let named = indexed(&s, &changes);
            apply_months(&mut s, space, &changes, &[], &named).unwrap();
        } else {
            s.apply_remote(space, &changes).unwrap();
        }
        log.extend(changes);
        if day % 365 == 364 {
            sizes.push(used(&s));
        }
    }
    (s, space, sizes, log)
}

/// The months index each of `changes` carries when sealed by a device with this store's schema.
fn indexed(s: &Store, changes: &[(Seq, ChangeSet)]) -> Vec<BTreeSet<u32>> {
    changes.iter().map(|(_, c)| teisync_store::recent_months(s.schema(), &c.ops)).collect()
}

/// `cs` as a device opens it, sealed with an index naming `months`.
fn opened(cs: &ChangeSet, months: BTreeSet<u32>) -> Opened {
    Opened::new(cs.clone(), &teisync_proto::change_bytes(cs).unwrap(), months)
}

/// Applies `changes` of a private space's log, the months each named in its index beside them (none past `named`).
fn apply_months(
    s: &mut Store,
    space: SpaceId,
    changes: &[(Seq, ChangeSet)],
    held: &[Quarantined],
    named: &[BTreeSet<u32>],
) -> Result<ChangeTags, StoreError> {
    let changes: Vec<_> = changes
        .iter()
        .enumerate()
        .map(|(i, (seq, cs))| (*seq, opened(cs, named.get(i).cloned().unwrap_or_default())))
        .collect();
    s.apply_remote_months(space, &changes, held)
}

/// Gives the store a server's answer to a fetch in a private space.
fn fetched_changes(
    s: &mut Store,
    space: SpaceId,
    as_of: Seq,
    changes: &[(Seq, ChangeSet)],
    wanted: &[(CollectionId, RecordId)],
    opened: bool,
) -> Result<ChangeTags, StoreError> {
    let changes: Vec<_> = changes.iter().map(|(seq, cs)| (*seq, self::opened(cs, BTreeSet::new()))).collect();
    s.fetched_changes(space, as_of, &changes, wanted, opened)
}

/// The changes of `log` a server hands back for `months` (by their months index): those touching a record made in
/// one of them.
fn of_months(log: &[(Seq, ChangeSet)], months: &[u32]) -> Vec<(Seq, ChangeSet)> {
    log.iter().filter(|(_, c)| c.created_months().iter().any(|m| months.contains(m))).cloned().collect()
}

#[test]
fn a_five_year_account_stays_within_a_bound() {
    let (s, space, sizes) = five_years(SCHEMA);
    let rides = s.list(space, "ride", false).unwrap().len();
    assert!((90..=92).contains(&rides), "the last 90 days: {rides}");
    assert_eq!(s.evicted(space, "ride", 0).unwrap().len(), 5 * 365 - rides);
    // Without load by recency the same account keeps every ride and track.
    let (_, _, whole) = five_years(&SCHEMA.replace("load = { instant_within = \"90d\", by = \"started\" }\n", ""));
    eprintln!("bytes used at the end of each year: by recency {sizes:?}, whole {whole:?}");
    // Past the first year, what stays of an evicted ride is its marker and the ids of its two applied changes
    // (`_ts_applied`, which the device keeps for every change): under 250 bytes, against several KB kept whole.
    let per_ride = (sizes[4] - sizes[0]) / (4 * 365);
    let whole_per_ride = (whole[4] - whole[0]) / (4 * 365);
    assert!(per_ride < 250, "{per_ride} bytes a ride: {sizes:?}");
    assert!(whole_per_ride > 5 * per_ride, "{whole_per_ride} against {per_ride}");
    assert!(sizes[4] * 4 < whole[4], "{sizes:?} against {whole:?}");
}

#[test]
fn opening_an_old_record_takes_it_back_and_a_skipped_change_still_merges() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    let mut server = Server::default();
    let (old, new) = (RecordId::new_v7(1), RecordId::new_v7(2));
    let changes = vec![
        server.change(space, start, vec![ride(old, "old ride", start)]),
        server.change(space, start, vec![chunk(old, start, 50)]),
        server.change(space, start, vec![Op::Add { coll: RIDE, rec: old, tag: FieldTag(3), delta: 2 }]),
    ];
    s.apply_remote(space, &changes).unwrap();
    let found = |s: &Store| s.search(Some(space), "ride", "old", 10, None).unwrap().len();
    assert_eq!(found(&s), 1);

    // 100 days later the ride is past the window: it goes, with its track and its search entry.
    let later = start + 100 * DAY;
    wall.0.store(later, Ordering::Relaxed);
    let c = server.change(space, later, vec![ride(new, "new ride", later)]);
    s.apply_remote(space, &[c]).unwrap();
    s.evict_old().unwrap();
    assert_eq!(title(&s, space, old), None);
    assert_eq!(points(&s, space, old), 0);
    assert_eq!(found(&s), 0, "the search index follows");
    assert!(s.is_evicted(space, "ride", old).unwrap() && !s.is_evicted(space, "ride", new).unwrap());
    assert_eq!(s.evicted(space, "ride", 0).unwrap(), vec![(old, start as i64)]);

    // Another device likes it (seq 5) and this one writes a title while it is gone: neither shows yet.
    let before = server.records[&old].clone();
    let like = server.change(space, later, vec![Op::Add { coll: RIDE, rec: old, tag: FieldTag(3), delta: 1 }]);
    s.apply_remote(space, std::slice::from_ref(&like)).unwrap();
    s.write(space, |w| w.set("ride", old, "title", "renamed")).unwrap();
    assert_eq!(title(&s, space, old), None, "a partial record never shows");
    assert!(s.due_fetches(10).unwrap().is_empty(), "nothing made it recent");

    // A fetch the server answered before the like (as of seq 4) is not taken: the like would be lost.
    s.fetched(space, Seq(4), &[before], &[], &[], true).unwrap();
    assert_eq!(title(&s, space, old), None);
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, old)], "due again");

    // The server's state as of seq 5 is taken: the like merges with what came before, the local title on top,
    // and its track comes back. The like arriving again changes nothing.
    let track = server.change(space, later, vec![chunk(old, start, 50)]).1.ops;
    let back = s.fetched(space, Seq(5), &[server.records[&old].clone()], &[], &track, true).unwrap();
    assert!(back.records.values().flatten().any(|i| *i == old));
    let row = s.get(space, "ride", old).unwrap().unwrap();
    assert_eq!((row.get("likes"), row.get("title")), (Value::I64(3), Value::from("renamed")));
    s.apply_remote(space, &[like]).unwrap();
    assert_eq!(s.get(space, "ride", old).unwrap().unwrap().get("likes"), Value::I64(3));
    assert_eq!(points(&s, space, old), 50);
    assert!(!s.is_evicted(space, "ride", old).unwrap() && s.due_fetches(10).unwrap().is_empty());

    // Opened, it stays for the window TTL (7 days) even though it is old; then it goes again (the local title has
    // uploaded by then).
    let pending = s.pending(space, 10).unwrap();
    for (n, cs) in pending.iter().enumerate() {
        s.ack(cs.change_id, Seq(6 + n as u64)).unwrap();
    }
    s.evict_old().unwrap();
    assert!(title(&s, space, old).is_some());
    wall.0.store(later + 8 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap());
}

#[test]
fn a_change_that_makes_a_record_recent_marks_it_due_and_pins_keep() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    let mut server = Server::default();
    let [a, b, c] = [1u8, 2, 3].map(|n| RecordId::from_bytes([n; 16]));
    let made = [a, b, c].map(|id| server.change(space, start, vec![ride(id, "r", start)]));
    s.apply_remote(space, &made).unwrap();
    s.pin(space, "ride", b).unwrap();
    // A record with no `by` value stays.
    let undated = RecordId::from_bytes([4; 16]);
    let c4 = server.change(space, start, vec![Op::Create { coll: RIDE, rec: undated, fields: vec![] }]);
    s.apply_remote(space, &[c4]).unwrap();
    wall.0.store(start + 91 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", a).unwrap());
    assert!(!s.is_evicted(space, "ride", b).unwrap() && title(&s, space, b).is_some(), "pinned");
    assert!(s.is_evicted(space, "ride", c).unwrap());
    assert!(s.get(space, "ride", undated).unwrap().is_some());

    // Another device moves `a`'s start into the window: due. Pinning `c` makes it due too.
    let now = start + 91 * DAY;
    let moved = server.change(
        space,
        now,
        vec![Op::Set { coll: RIDE, rec: a, tag: FieldTag(2), value: Value::I64(now as i64) }],
    );
    s.apply_remote(space, &[moved]).unwrap();
    s.pin(space, "ride", c).unwrap();
    let due = s.due_fetches(10).unwrap();
    assert_eq!(due[&space], vec![(RIDE, a), (RIDE, c)]);
    assert_eq!(s.evicted(space, "ride", 0).unwrap()[0], (a, now as i64), "listed by its new start");

    // Unpinning `b` lets it go at once; one the server no longer has is forgotten.
    s.unpin(space, "ride", b).unwrap();
    assert!(s.is_evicted(space, "ride", b).unwrap());
    s.fetched(space, Seq(9), &[server.records[&a].clone()], &[(RIDE, c)], &[], false).unwrap();
    assert!(title(&s, space, a).is_some() && !s.is_evicted(space, "ride", c).unwrap());
    s.evict_old().unwrap();
    assert!(title(&s, space, a).is_some(), "recent now");
}

#[test]
fn a_bootstrap_stores_old_records_as_evicted_and_private_spaces_keep_theirs() {
    let start = 1_600_000_000_000;
    let (mut s, _, space) = open(start + 200 * DAY);
    let mut server = Server::default();
    let (old, new) = (RecordId::new_v7(1), RecordId::new_v7(2));
    server.change(space, start, vec![ride(old, "old", start)]);
    server.change(space, start, vec![ride(new, "new", start + 150 * DAY)]);
    let records: Vec<Record> = server.records.values().cloned().collect();
    s.apply_snapshot(space, Seq(2), true, b"", b"", &records, false).unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap() && title(&s, space, old).is_none());
    assert!(title(&s, space, new).is_some());

    // A private space syncs in full too, but its server hands a record back only by the changes of its month, and
    // only when every change of it said its month (`apply_remote_months`): nothing these changes touched goes there.
    let private = SpaceId::new_v7(2);
    let g = |space, mode| SpaceGrant {
        space,
        kind: "team".into(),
        mode,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    s.set_grants(AccountId::new_random(), &[g(space, SpaceMode::Readable), g(private, SpaceMode::Private)]).unwrap();
    let c = server.change(private, start, vec![ride(RecordId::new_v7(3), "sealed", start)]);
    s.apply_remote(private, &[c]).unwrap();
    s.evict_old().unwrap();
    assert_eq!(s.list(private, "ride", false).unwrap().len(), 1);
}

#[test]
fn trash_whole_records_and_a_new_by_field_keep_the_markers_true() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    let mut server = Server::default();
    let [a, b] = [1u8, 2].map(|n| RecordId::from_bytes([n; 16]));
    let made = [a, b].map(|id| server.change(space, start, vec![ride(id, "r", start)]));
    s.apply_remote(space, &made).unwrap();
    wall.0.store(start + 91 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let listed = |s: &Store| s.evicted(space, "ride", 0).unwrap().into_iter().map(|(i, _)| i).collect::<Vec<_>>();
    assert_eq!(listed(&s), vec![a, b]);

    // Another device trashes `a`, then restores it: the list follows, though the record isn't here.
    let del = server.change(space, start + 1, vec![Op::Delete { coll: RIDE, rec: a }]);
    s.apply_remote(space, &[del]).unwrap();
    assert_eq!(listed(&s), vec![b]);
    let back = server.change(space, start + 2, vec![Op::Restore { coll: RIDE, rec: a }]);
    s.apply_remote(space, &[back]).unwrap();
    assert_eq!(listed(&s), vec![a, b]);

    // A bootstrap snapshot that sends `b` whole (a pending write keeps it from going back to evicted) makes it an
    // ordinary record: later changes apply.
    s.write(space, |w| w.set("ride", b, "title", "mine")).unwrap();
    s.apply_snapshot(space, Seq(4), true, b"", b"", &[server.records[&b].clone()], false).unwrap();
    assert!(!s.is_evicted(space, "ride", b).unwrap());
    let like = server.change(space, start, vec![Op::Add { coll: RIDE, rec: b, tag: FieldTag(3), delta: 1 }]);
    s.apply_remote(space, &[like]).unwrap();
    assert_eq!(s.get(space, "ride", b).unwrap().unwrap().get("likes"), Value::I64(1));
}

#[test]
fn a_schema_that_dates_records_by_another_field_makes_them_due() {
    let dir = std::env::temp_dir().join(format!("teisync-recent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    let _ = std::fs::remove_file(&path);
    let start = 1_600_000_000_000;
    let wall = Arc::new(Wall(AtomicU64::new(start + 91 * DAY)));
    let space = SpaceId::new_v7(1);
    let g = SpaceGrant {
        space,
        kind: "team".into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    let id = RecordId::from_bytes([1; 16]);
    {
        let mut s = Store::open(&path, Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap();
        s.set_grants(AccountId::new_random(), &[g]).unwrap();
        let c = Server::default().change(space, start, vec![ride(id, "r", start)]);
        s.apply_remote(space, &[c]).unwrap();
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap() && s.due_fetches(10).unwrap().is_empty());
    }
    let v2 = SCHEMA.replace("version = 1", "version = 2").replace("by = \"started\"", "by = \"likes\"");
    let mut s = Store::open(&path, Arc::new(Schema::from_toml(&v2).unwrap()), wall).unwrap();
    s.evict_old().unwrap();
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
}

#[test]
fn after_a_server_restore_a_fetch_is_judged_against_the_new_log() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let old = RecordId::new_v7(1);
    let c = server.change(space, start, vec![ride(old, "old ride", start)]);
    s.apply_remote(space, &[c]).unwrap();
    let later = start + 100 * DAY;
    wall.0.store(later, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap());

    // The old server's log goes on to seq 5, the last change a like this device skips.
    let restored = server.records[&old].clone();
    let mut changes = Vec::new();
    for n in 2..5 {
        changes.push(server.change(space, later, vec![ride(RecordId::new_v7(n), "new ride", later)]));
    }
    changes.push(server.change(space, later, vec![Op::Add { coll: RIDE, rec: old, tag: FieldTag(3), delta: 1 }]));
    s.apply_remote(space, &changes).unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap());

    // The server is restored to seq 1, losing the like: its answer as of seq 1 is all there is, and is taken,
    // although the old log's seq 5 is higher.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    s.fetched(space, Seq(1), std::slice::from_ref(&restored), &[], &[], true).unwrap();
    assert!(!s.is_evicted(space, "ride", old).unwrap());
    assert_eq!(title(&s, space, old), Some(Value::from("old ride")));

    // Once more, with the like pushed again before the fetch: it lands at the new log's seq 2, and the device,
    // which skipped it once (so takes it as seen), still takes no answer from before it.
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let c = Server::default().change(space, start, vec![ride(old, "old ride", start)]);
    s.apply_remote(space, &[c]).unwrap();
    wall.0.store(later, Ordering::Relaxed);
    s.evict_old().unwrap();
    s.apply_remote(space, &changes).unwrap();
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    let (_, like) = changes.last().unwrap().clone();
    s.apply_remote(space, &[(Seq(2), like)]).unwrap();
    s.fetched(space, Seq(1), &[restored], &[], &[], true).unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap(), "the answer lacks the like");
    s.fetched(space, Seq(2), &[server.records[&old].clone()], &[], &[], true).unwrap();
    assert_eq!(s.get(space, "ride", old).unwrap().unwrap().get("likes"), Value::I64(1));
}

#[test]
fn a_change_pushed_again_after_a_restore_leaves_an_evicted_record_evicted() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let id = RecordId::new_v7(1);
    let c = server.change(space, start, vec![ride(id, "ride", start)]);
    s.apply_remote(space, &[c]).unwrap();
    // A title written 80 days on, taken at seq 2; 11 days later the ride is past its 90 days and goes.
    wall.0.store(start + 80 * DAY, Ordering::Relaxed);
    let ((), mine) = s.write(space, |w| w.set("ride", id, "title", "mine")).unwrap();
    s.ack(mine.unwrap(), Seq(2)).unwrap();
    wall.0.store(start + 91 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());

    // The server is restored to seq 1 and the space read again as a snapshot. Before a page names the ride, the
    // title goes again and is taken: the server holds it now, so the ride stays evicted, not a record with a title
    // and nothing else.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    s.apply_snapshot(space, Seq(1), true, b"", b"next", &[], true).unwrap();
    s.ack(mine.unwrap(), Seq(2)).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());
    assert_eq!(title(&s, space, id), None);
}

#[test]
fn a_snapshot_forgets_evicted_records_the_server_no_longer_has() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    let mut server = Server::default();
    let (kept, lost) = (RecordId::new_v7(1), RecordId::new_v7(2));
    let changes = vec![
        server.change(space, start, vec![ride(kept, "kept", start)]),
        server.change(space, start, vec![ride(lost, "lost", start)]),
    ];
    s.apply_remote(space, &changes).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert_eq!(s.evicted(space, "ride", 0).unwrap().len(), 2);

    // A whole snapshot names only one of them (the other was lost to a restore): the other isn't listed any more.
    let records = vec![server.records[&kept].clone()];
    s.apply_snapshot(space, Seq(1), true, b"", b"", &records, false).unwrap();
    assert_eq!(s.evicted(space, "ride", 0).unwrap(), vec![(kept, start as i64)]);
}

/// Record `id` as a readable space's server holds it once it took `log`.
fn state(log: &[(Seq, ChangeSet)], id: RecordId) -> Record {
    let kinds = |t: FieldTag| (t == FieldTag(3)).then_some(MergeKind::Counter);
    let mut r = Record::new(RIDE, id);
    for (seq, cs) in log {
        r.apply_sequenced(cs, *seq, &kinds, DeletePolicy::DeleteWins);
    }
    r
}

/// `changes` at the seqs a restored server gives them: from `first` on.
fn again_from(first: u64, changes: &[(Seq, ChangeSet)]) -> Vec<(Seq, ChangeSet)> {
    changes.iter().zip(first..).map(|((_, cs), n)| (Seq(n), cs.clone())).collect()
}

fn add_like(id: RecordId) -> Op {
    Op::Add { coll: RIDE, rec: id, tag: FieldTag(3), delta: 1 }
}

fn write_title(id: RecordId, title: &str) -> Op {
    Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: Value::from(title) }
}

fn liked(s: &Store, space: SpaceId, id: RecordId) -> i64 {
    match s.get(space, "ride", id).unwrap().unwrap().get("likes") {
        Value::I64(n) => n,
        Value::Null => 0,
        v => panic!("{v:?}"),
    }
}

/// How many likes the tests give a ride: a counter remembers the ids of its latest 64 changes only.
const MANY: usize = 200;

/// A readable space's server is restored and loses a change; the ride is opened, so it comes back without it; its
/// author pushes it again. It applies to that ride, and not again to the others it touches, which kept it.
#[test]
fn a_readable_record_takes_the_change_a_restore_lost_when_it_goes_again() {
    let start = 1_600_000_000_000;
    let (id, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    for (read_first, left_again) in [(false, false), (true, false), (false, true), (true, true)] {
        let case = format!("log read first: {read_first}, left again: {left_again}");
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let mut kept =
            vec![server.change(space, start, vec![ride(id, "ride", start), ride(other, "other", start + 60 * DAY)])];
        for _ in 0..MANY {
            kept.push(server.change(space, start + 1, vec![add_like(id), add_like(other)]));
        }
        let ops = vec![add_like(id), add_like(other), write_title(id, "edited"), chunk(id, start, 5)];
        let mut lost = vec![server.change(space, start + 2, ops)];
        for _ in 0..MANY {
            lost.push(server.change(space, start + 3, vec![add_like(id), add_like(other)]));
        }
        s.apply_remote(space, &kept).unwrap();
        s.apply_remote(space, &lost).unwrap();
        let end = kept.len() as u64;
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap() && !s.is_evicted(space, "ride", other).unwrap());

        assert!(s.note_backend_epoch([2; 16]).unwrap());
        if read_first {
            s.apply_remote(space, &kept).unwrap();
        }
        s.fetched(space, Seq(end), &[state(&kept, id)], &[], &[], true).unwrap();
        assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("ride".into()), MANY as i64), "{case}");
        if !read_first {
            s.apply_remote(space, &kept).unwrap();
        }
        if left_again {
            wall.0.store(start + 110 * DAY, Ordering::Relaxed);
            s.evict_old().unwrap();
            assert!(s.is_evicted(space, "ride", id).unwrap());
        }
        let back = again_from(end + 1, &lost);
        s.apply_remote(space, &back).unwrap();
        if left_again {
            let all: Vec<_> = kept.iter().chain(&back).cloned().collect();
            s.fetched(space, Seq(end + back.len() as u64), &[state(&all, id)], &[], &[chunk(id, start, 5)], true)
                .unwrap();
        }
        // The same log once more changes nothing.
        s.apply_remote(space, &back).unwrap();
        assert_eq!((title(&s, space, id), points(&s, space, id)), (Some("edited".into()), 5), "{case}");
        let all = 2 * MANY as i64 + 1;
        assert_eq!((liked(&s, space, id), liked(&s, space, other)), (all, all), "{case}");
    }
}

/// The same for this device's own changes, which it pushes again itself: they show on top of the record until the
/// server takes them, whichever of its answer and the log says so first.
#[test]
fn an_own_change_a_restore_lost_stays_on_a_readable_record_that_came_back_without_it() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    for by_log in [false, true] {
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let mut kept = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        kept.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
        s.apply_remote(space, &kept).unwrap();
        let end = kept.len() as u64;
        wall.0.store(start + 95 * DAY, Ordering::Relaxed);
        let mut own = Vec::new();
        for n in 1..=3 {
            s.write(space, |w| {
                w.set("ride", id, "title", format!("mine {n}"))?;
                w.add("ride", id, "likes", 1)
            })
            .unwrap();
            let cs = s.pending(space, 1).unwrap().remove(0);
            s.ack(cs.change_id, Seq(end + n)).unwrap();
            own.push((Seq(end + n), cs));
        }
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap());

        s.note_backend_epoch([2; 16]).unwrap();
        s.fetched(space, Seq(end), &[state(&kept, id)], &[], &[], true).unwrap();
        let all = (Some(Value::from("mine 3")), MANY as i64 + 3);
        let shown = |s: &Store| (title(s, space, id), liked(s, space, id));
        assert_eq!(shown(&s), all, "queued to go again");
        s.apply_remote(space, &kept).unwrap();
        if by_log {
            s.apply_remote(space, &own).unwrap();
        }
        for (seq, cs) in &own {
            s.ack(cs.change_id, *seq).unwrap();
        }
        assert_eq!(shown(&s), all, "taken, log first: {by_log}");
        s.apply_remote(space, &own).unwrap();
        assert_eq!(shown(&s), all, "and brought by the log");
    }
}

/// A restore that lost a record's create too: opened, the server doesn't have it. It comes back with its author's push.
#[test]
fn a_readable_record_a_restore_lost_whole_comes_back_when_it_goes_again() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start, vec![add_like(id)]),
    ];
    s.apply_remote(space, &made).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    s.fetched(space, Seq(0), &[], &[(RIDE, id)], &[], true).unwrap();
    assert!(s.get(space, "ride", id).unwrap().is_none() && !s.is_evicted(space, "ride", id).unwrap());
    s.pin(space, "ride", id).unwrap();
    s.apply_remote(space, &made).unwrap();
    assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("ride".into()), 1));
}

/// An answer read at the server's head holds changes the log here has yet to bring (a long catch-up): each counts once.
#[test]
fn a_readable_record_fetched_ahead_of_the_log_counts_each_change_once() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let made = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    s.apply_remote(space, &made).unwrap();
    let now = start + 100 * DAY;
    wall.0.store(now, Ordering::Relaxed);
    s.evict_old().unwrap();
    let dated = Op::Set { coll: RIDE, rec: id, tag: FieldTag(2), value: Value::I64(now as i64) };
    let mut log = vec![server.change(space, now, vec![dated])];
    log.extend((0..MANY).map(|_| server.change(space, now, vec![add_like(id)])));
    s.apply_remote(space, &log[..1]).unwrap();
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
    // This device's own like, on top: taken past the answer's head, or within it.
    s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
    let own = s.pending(space, 1).unwrap().remove(0);
    let head = Seq(server.seq);
    s.fetched(space, head, &[server.records[&id].clone()], &[], &[], false).unwrap();
    assert_eq!(liked(&s, space, id), MANY as i64 + 1);
    for page in log[1..].chunks(50) {
        s.apply_remote(space, page).unwrap();
        assert_eq!(liked(&s, space, id), MANY as i64 + 1);
    }
    s.ack(own.change_id, Seq(head.0 + 1)).unwrap();
    s.apply_remote(space, &[(Seq(head.0 + 1), own)]).unwrap();
    assert_eq!(liked(&s, space, id), MANY as i64 + 1);
    // And one after it applies.
    let next = server.change(space, now, vec![add_like(id)]);
    s.apply_remote(space, &[(Seq(head.0 + 2), next.1)]).unwrap();
    assert_eq!(liked(&s, space, id), MANY as i64 + 2);
}

/// A device whose database is a file.
struct OnDisk {
    path: std::path::PathBuf,
    wall: Arc<Wall>,
    space: SpaceId,
    s: Store,
}

impl OnDisk {
    fn new(path: &std::path::Path, now: u64) -> Self {
        let (wall, space) = (Arc::new(Wall(AtomicU64::new(now))), SpaceId::new_v7(1));
        let mut s = Self::open(path, &wall);
        let (kind, mode) = ("team".into(), SpaceMode::Readable);
        let g = SpaceGrant { space, kind, mode, status: SpaceStatus::Active, role: 2, parent: None };
        s.set_grants(AccountId::new_random(), &[g]).unwrap();
        s.note_backend_epoch([1; 16]).unwrap();
        Self { path: path.to_owned(), wall, space, s }
    }

    fn open(path: &std::path::Path, wall: &Arc<Wall>) -> Store {
        Store::open(path, Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap()
    }

    /// Closes it, and opens it at `now` as a database from before devices kept where a record's state is from.
    fn reopened_as_older(self, now: u64) -> Store {
        drop(self.s);
        let conn = rusqlite::Connection::open(&self.path).unwrap();
        for sql in [
            "ALTER TABLE _ts_base DROP COLUMN as_log",
            "ALTER TABLE _ts_base DROP COLUMN as_seq",
            "ALTER TABLE _ts_applied DROP COLUMN log",
            "ALTER TABLE _ts_space DROP COLUMN own_seq",
            "DELETE FROM _ts_meta WHERE k = 'server_log'",
        ] {
            conn.execute(sql, []).unwrap();
        }
        drop(conn);
        self.wall.0.store(now, Ordering::Relaxed);
        Self::open(&self.path, &self.wall)
    }
}

/// A database from before devices kept where a record's state is from. What it fetched after a restore may lack changes
/// it applied before: they apply when they go again, and what it applied before doesn't count twice.
#[test]
fn a_record_fetched_before_devices_kept_where_from_takes_what_it_may_lack() {
    let start = 1_600_000_000_000;
    let path = std::env::temp_dir().join(format!("teisync-asof-{}.db", ChangeId::new_random()));
    let mut old = OnDisk::new(&path, start);
    let (s, space) = (&mut old.s, old.space);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let mut kept = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    kept.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
    let lost = vec![server.change(space, start + 1, vec![write_title(id, "edited"), add_like(id)])];
    s.apply_remote(space, &kept).unwrap();
    s.apply_remote(space, &lost).unwrap();
    old.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    s.apply_remote(space, &kept).unwrap();
    let end = Seq(kept.len() as u64);
    s.fetched(space, end, &[state(&kept, id)], &[], &[], true).unwrap();

    let mut s = old.reopened_as_older(start + 100 * DAY);
    let back = again_from(end.0 + 1, &lost);
    s.apply_remote(space, &back).unwrap();
    assert_eq!(title(&s, space, id), Some("edited".into()));
    // A like it may have counted already isn't counted again, so this one may be missing.
    let likes = liked(&s, space, id);
    assert!((MANY as i64..=MANY as i64 + 1).contains(&likes), "{likes}");
    // Restored once more, the whole log read again changes nothing.
    s.note_backend_epoch([3; 16]).unwrap();
    s.apply_remote(space, &kept).unwrap();
    s.apply_remote(space, &back).unwrap();
    assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("edited".into()), likes));
    drop(s);
    std::fs::remove_file(&path).unwrap();
}

/// A change of this device the restored server refuses: a record that came back without it stops showing it, as the
/// server doesn't have it.
#[test]
fn an_own_change_refused_after_a_restore_leaves_a_record_that_came_back_without_it() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let kept = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    s.apply_remote(space, &kept).unwrap();
    s.write(space, |w| w.set("ride", id, "title", "mine")).unwrap();
    let own = s.pending(space, 1).unwrap().remove(0);
    s.ack(own.change_id, Seq(2)).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    // Within the 14 days a device keeps what it pushed.
    wall.0.store(start + DAY, Ordering::Relaxed);
    s.note_backend_epoch([2; 16]).unwrap();
    s.fetched(space, Seq(1), &[state(&kept, id)], &[], &[], true).unwrap();
    assert_eq!(title(&s, space, id), Some("mine".into()));
    s.reject(own.change_id, "forbidden", "no longer an editor").unwrap();
    assert_eq!(title(&s, space, id), Some("ride".into()));
}

/// The same in a private space, whose answers hold sealed changes: those the log has yet to bring come by the log, so
/// each counts once, this device's own among them.
#[test]
fn a_private_record_fetched_ahead_of_the_log_counts_each_change_once() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let (id, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let made = vec![server.change(space, start, vec![ride(id, "ride", start), ride(other, "other", start + 60 * DAY)])];
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap() && !s.is_evicted(space, "ride", other).unwrap());
    let likes: Vec<_> =
        (0..MANY).map(|_| server.change(space, start + 1, vec![add_like(id), add_like(other)])).collect();
    s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
    let own = s.pending(space, 1).unwrap().remove(0);
    let own = (Seq(server.seq + 1), own);
    let answer: Vec<_> = made.iter().chain(&likes).chain([&own]).cloned().collect();
    // The log is read up to some of them when the answer comes.
    take_private(&mut s, space, &likes[..20]);
    fetched_changes(&mut s, space, own.0, &answer, &[(RIDE, id)], true).unwrap();
    let all = MANY as i64 + 1;
    assert_eq!(liked(&s, space, id), 21);
    s.ack(own.1.change_id, own.0).unwrap();
    assert_eq!(liked(&s, space, id), 21);
    let mut read = 20;
    for page in likes[20..].chunks(50) {
        take_private(&mut s, space, page);
        read += page.len() as i64;
        assert_eq!(liked(&s, space, id), read + 1);
    }
    take_private(&mut s, space, std::slice::from_ref(&own));
    assert_eq!((liked(&s, space, id), liked(&s, space, other)), (all, MANY as i64));
    // One past the answer counts.
    let next = (Seq(own.0.0 + 1), server.change(space, start + 2, vec![add_like(id)]).1);
    take_private(&mut s, space, &[next]);
    assert_eq!(liked(&s, space, id), all + 1);
    // A restore in between: what the answer holds doesn't count again either.
    s.note_backend_epoch([2; 16]).unwrap();
    take_private(&mut s, space, &answer);
    assert_eq!((liked(&s, space, id), liked(&s, space, other)), (all + 1, MANY as i64));
}

/// An answer the server sent before it had what the ride held here as it left this device, among it a change of this
/// device's own that the log hasn't brought back: the ride is asked for again.
#[test]
fn an_answer_from_before_a_ride_left_again_is_asked_for_again() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    s.apply_remote(space, &log).unwrap();
    let before = state(&log, id);
    log.push(server.change(space, start + 1, vec![write_title(id, "edited")]));
    s.apply_remote(space, &log[1..]).unwrap();
    s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
    let own = s.pending(space, 1).unwrap().remove(0);
    s.ack(own.change_id, Seq(3)).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    for (as_of, old) in [(1, before), (2, state(&log, id))] {
        s.fetched(space, Seq(as_of), &[old], &[], &[], true).unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap());
        assert_eq!(s.due_fetches(10).unwrap().len(), 1);
    }
    log.push((Seq(3), own));
    s.fetched(space, Seq(3), &[state(&log, id)], &[], &[], true).unwrap();
    s.apply_remote(space, &log[2..]).unwrap();
    assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("edited".into()), 1));
}

/// This device's own likes, acknowledged before a server restore, go again. A ride that comes back meanwhile, as the
/// restored server holds it, shows each once: those the backup had are in it, those the restore lost on top of it.
#[test]
fn own_changes_going_again_after_a_restore_show_once_on_a_record_that_came_back() {
    const OTHERS: usize = 100;
    const OWN: usize = 20;
    let start = 1_600_000_000_000;
    // How the ride comes back; how many own likes the backup had; and what the restored server took since: likes of
    // others, and whether the own ones went again after them.
    for (snapshot, had, more, went) in [
        (false, OWN, 0, false),
        (true, OWN, 0, false),
        (false, OWN / 2, 0, false),
        (true, OWN / 2, 0, false),
        (false, 0, 0, false),
        (false, OWN / 2, 3, true),
        (true, OWN / 2, 3, true),
        (false, 0, OWN + 5, false),
        (true, 0, OWN + 5, false),
    ] {
        let case = format!("snapshot: {snapshot}, had {had}, {more} more, went: {went}");
        let id = RecordId::new_v7(start);
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        log.extend((0..OTHERS).map(|_| server.change(space, start, vec![add_like(id)])));
        s.apply_remote(space, &log).unwrap();
        for _ in 0..OWN {
            s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
            let own = s.pending(space, 1).unwrap().remove(0);
            log.push((Seq(log.len() as u64 + 1), own));
            s.ack(log.last().unwrap().1.change_id, log.last().unwrap().0).unwrap();
        }
        let all = (OTHERS + OWN + more) as i64;
        s.apply_remote(space, &log[OTHERS + 1..]).unwrap();
        assert_eq!(liked(&s, space, id), (OTHERS + OWN) as i64);
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        // Within the 14 days a device keeps what it pushed.
        wall.0.store(start + DAY, Ordering::Relaxed);
        s.note_backend_epoch([2; 16]).unwrap();

        let lost = log.split_off(1 + OTHERS + had);
        log.extend((0..more).map(|_| server.change(space, start, vec![add_like(id)])));
        for (n, entry) in log.iter_mut().enumerate() {
            entry.0 = Seq(n as u64 + 1);
        }
        let mut whole = log.clone();
        whole.extend(again_from(log.len() as u64 + 1, &lost));
        let queued: Vec<ChangeId> =
            s.pending_within(space, 100, usize::MAX).unwrap().iter().map(|c| c.change_id).collect();
        assert_eq!(queued.len(), OWN);
        if went {
            s.pushed(&queued).unwrap();
        }
        let held = if went { &whole } else { &log };
        let end = Seq(held.len() as u64);
        if snapshot {
            s.apply_snapshot(space, end, true, b"", b"", &[state(held, id)], false).unwrap();
        } else {
            s.fetched(space, end, &[state(held, id)], &[], &[], true).unwrap();
        }
        // The restored server took so many since the backup that its log might have the own likes where it had them
        // before: those a counter would have forgotten wait for the log or the server's answer.
        let shown = liked(&s, space, id);
        if had == 0 && more > 0 {
            assert!((all - OWN as i64..=all).contains(&shown), "{shown} of {all}, {case}");
        } else {
            assert_eq!(shown, all, "{case}");
        }
        if !went {
            s.pushed(&queued).unwrap();
        }
        // The ride is shown anew: a like that isn't sent yet.
        s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
        assert_eq!(liked(&s, space, id), shown + 1, "{case}");
        if !snapshot {
            s.apply_remote(space, &log).unwrap();
            assert_eq!(liked(&s, space, id), all + 1, "the log is read, {case}");
        }
        for (seq, own) in whole.iter().filter(|(_, c)| queued.contains(&c.change_id)) {
            if lost.iter().any(|(_, c)| c.change_id == own.change_id) {
                s.ack(own.change_id, *seq).unwrap();
            } else {
                s.ack_duplicate(own.change_id, *seq).unwrap();
            }
        }
        assert_eq!(liked(&s, space, id), all + 1, "the server took them, {case}");
        s.apply_remote(space, &whole[log.len()..]).unwrap();
        assert_eq!(liked(&s, space, id), all + 1, "{case}");
    }
}

/// A ride with 100 likes of others, `edits` of its title and then 20 likes of this device's own, all in the log and
/// applied here.
fn liked_by_both(s: &mut Store, space: SpaceId, start: u64, id: RecordId, edits: usize) -> Vec<(Seq, ChangeSet)> {
    let mut server = Server::default();
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    log.extend((0..100).map(|_| server.change(space, start, vec![add_like(id)])));
    log.extend((0..edits).map(|_| server.change(space, start, vec![write_title(id, "edited")])));
    s.apply_remote(space, &log).unwrap();
    for own in like_it(s, space, id, 20) {
        log.push((Seq(log.len() as u64 + 1), own));
        s.ack(log.last().unwrap().1.change_id, log.last().unwrap().0).unwrap();
    }
    s.apply_remote(space, &log[101 + edits..]).unwrap();
    assert_eq!(liked(s, space, id), 120);
    log
}

/// `n` likes this device writes now.
fn like_it(s: &mut Store, space: SpaceId, id: RecordId, n: usize) -> Vec<ChangeSet> {
    let before = s.pending(space, 1000).unwrap().len();
    for _ in 0..n {
        s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
    }
    s.pending(space, 1000).unwrap().split_off(before)
}

fn ids(changes: &[ChangeSet]) -> Vec<ChangeId> {
    changes.iter().map(|c| c.change_id).collect()
}

/// A snapshot of a restored server lacks this device's own likes, which go again. The log brings them before the
/// server's answer: they show once. So they do when the server took as many likes of others since the restore, as the
/// snapshot may hold the own ones where the log had them before.
#[test]
fn own_changes_going_again_that_the_log_brings_before_their_ack_show_once() {
    let start = 1_600_000_000_000;
    for more in [0, 25] {
        let id = RecordId::new_v7(start);
        let (mut s, _, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let log = liked_by_both(&mut s, space, start, id, 0);
        s.note_backend_epoch([2; 16]).unwrap();
        let (mut kept, mut server) = (log[..101].to_vec(), Server { seq: 101, ..Server::default() });
        kept.extend((0..more).map(|_| server.change(space, start, vec![add_like(id)])));
        let (head, all) = (kept.len() as u64, 120 + more);
        s.apply_snapshot(space, Seq(head), true, b"", b"", &[state(&kept, id)], false).unwrap();
        let shown = liked(&s, space, id);
        assert!(shown == all || (more > 0 && (all - 20..all).contains(&shown)), "{shown} of {all}");
        let again = again_from(head + 1, &log[101..]);
        let own: Vec<ChangeId> = again.iter().map(|(_, c)| c.change_id).collect();
        s.pushed(&own).unwrap();
        for (entry, there) in again.iter().zip(all - 19..) {
            s.apply_remote(space, std::slice::from_ref(entry)).unwrap();
            // Those the log hasn't brought yet may be missing, now that it may hold them, but only where it took others.
            let shown = liked(&s, space, id);
            assert!(shown == all || (more > 0 && (there..all).contains(&shown)), "{shown} of {all} at {:?}", entry.0);
        }
        assert_eq!(liked(&s, space, id), all, "the log brought them");
        for (seq, c) in &again {
            s.ack(c.change_id, *seq).unwrap();
        }
        assert_eq!((liked(&s, space, id), s.repush_count().unwrap()), (all, 0));
    }
}

/// The server is restored twice, and took what this device pushed again in between without its answer coming back: a
/// ride that comes back then holds those likes.
#[test]
fn own_changes_pushed_again_between_two_restores_show_once() {
    // The answer to the second push may be that the server has them, where it does.
    for answered in [false, true] {
        let start = 1_600_000_000_000;
        let id = RecordId::new_v7(start);
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let first = liked_by_both(&mut s, space, start, id, 50);
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        // Within the 14 days a device keeps what it pushed.
        wall.0.store(start + DAY, Ordering::Relaxed);
        s.note_backend_epoch([2; 16]).unwrap();
        // The first restored server had few of them, and took the likes again: this device's own, then the others'. No one
        // pushes the edits again, so its log stays below where the own likes were.
        let own: Vec<ChangeSet> = first[151..].iter().map(|(_, c)| c.clone()).collect();
        s.apply_remote(space, &first[..40]).unwrap();
        s.pushed(&ids(&own)).unwrap();
        let mut log = first[..40].to_vec();
        log.extend(again_from(41, &first[151..]));
        log.extend(again_from(61, &first[40..101]));
        if answered {
            for (seq, c) in &log[40..60] {
                s.ack_duplicate(c.change_id, *seq).unwrap();
            }
        }
        s.note_backend_epoch([3; 16]).unwrap();
        // The second had those all but the last.
        let had = log.len() - 1;
        s.fetched(space, Seq(had as u64), &[state(&log[..had], id)], &[], &[], true).unwrap();
        assert_eq!(liked(&s, space, id), 119);
        s.pushed(&ids(&own)).unwrap();
        s.apply_remote(space, &log).unwrap();
        assert_eq!(liked(&s, space, id), 120);
        for (seq, c) in &log[40..60] {
            s.ack_duplicate(c.change_id, *seq).unwrap();
        }
        assert_eq!(liked(&s, space, id), 120);
    }
}

/// This device likes a ride that isn't here and pushes that; the ride is opened before the server's answer, as the
/// server has it by then: with those likes, without them, or as it took others' in between.
#[test]
fn own_changes_pushed_before_a_ride_is_opened_show_once() {
    let start = 1_600_000_000_000;
    // How many own likes are in the ride as opened, and how many others' came after the push before them.
    for (had, between) in [(20, 0), (0, 0), (20, 5), (7, 5), (0, 5)] {
        let case = format!("{had} in it, {between} between");
        let id = RecordId::new_v7(start);
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        log.extend((0..100).map(|_| server.change(space, start, vec![add_like(id)])));
        s.apply_remote(space, &log).unwrap();
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        let own = like_it(&mut s, space, id, 20);
        assert!(s.is_evicted(space, "ride", id).unwrap());
        s.pushed(&ids(&own)).unwrap();
        log.extend((0..between).map(|_| server.change(space, start, vec![add_like(id)])));
        log.extend(own.iter().zip(log.len() as u64 + 1..).map(|(c, n)| (Seq(n), c.clone())).collect::<Vec<_>>());
        let held = 101 + between + had;
        s.fetched(space, Seq(held as u64), &[state(&log[..held], id)], &[], &[], true).unwrap();
        let (all, shown) = (120 + between as i64, liked(&s, space, id));
        // Those it took since the push may be this device's own: then a like may be missing, never there twice.
        let exact = had == 20 || between == 0;
        assert!(shown == all || (!exact && shown < all && shown >= 100 + between as i64), "{shown} of {all}, {case}");
        // One more, not pushed yet, shows at once.
        let more = like_it(&mut s, space, id, 1).remove(0);
        assert_eq!(liked(&s, space, id), shown + 1, "{case}");
        for (seq, c) in &log[101 + between..] {
            s.ack(c.change_id, *seq).unwrap();
        }
        assert_eq!(liked(&s, space, id), all + 1, "the server took them, {case}");
        // The ride is as of before this one goes: it shows while on its way, though others are written after it.
        s.pushed(&[more.change_id]).unwrap();
        like_it(&mut s, space, id, 1);
        assert_eq!(liked(&s, space, id), all + 2, "{case}");
        s.apply_remote(space, &log[101..]).unwrap();
        assert_eq!(liked(&s, space, id), all + 2, "{case}");
    }
}

/// A like on a ride fetched ahead of this device's log shows while it is on its way, as others are answered: the server
/// hadn't taken it when it sent the ride.
#[test]
fn an_own_change_pushed_after_a_ride_came_back_ahead_of_the_log_shows() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    s.apply_remote(space, &log).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    log.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
    s.fetched(space, Seq(log.len() as u64), &[state(&log, id)], &[], &[], true).unwrap();
    let own = like_it(&mut s, space, id, 20);
    s.pushed(&ids(&own)).unwrap();
    // Each answer lays the ones still on their way on top of the ride again.
    for (n, c) in own.iter().enumerate() {
        assert_eq!(liked(&s, space, id), MANY as i64 + 20, "{n} answered");
        s.ack(c.change_id, Seq((log.len() + 1 + n) as u64)).unwrap();
    }
    assert_eq!(liked(&s, space, id), MANY as i64 + 20);
}

/// The server doesn't take this device's likes yet, and says so once the ride came back from further on in its log than
/// this device knew as it pushed them: that ride lacks them, so all show at once, and still do once the server took them.
#[test]
fn own_changes_refused_for_now_show_on_a_ride_opened_meanwhile() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    log.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
    s.apply_remote(space, &log[..150]).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let own = like_it(&mut s, space, id, 20);
    s.pushed(&ids(&own)).unwrap();
    s.fetched(space, Seq(log.len() as u64), &[state(&log, id)], &[], &[], true).unwrap();
    assert!(liked(&s, space, id) < 220, "it may hold them");
    let heard: Arc<Mutex<Vec<ChangeTags>>> = Arc::default();
    let h = heard.clone();
    s.on_change(move |t| h.lock().unwrap().push(t.clone()));
    s.not_taken(&ids(&own)).unwrap();
    assert_eq!(liked(&s, space, id), 220, "it lacks them");
    assert!(heard.lock().unwrap().iter().any(|t| t.records[&(space, RIDE)].contains(&id)), "the app hears of it");

    s.pushed(&ids(&own)).unwrap();
    log.extend(own.iter().zip(202..).map(|(c, n)| (Seq(n), c.clone())));
    for (seq, c) in &log[201..] {
        s.ack(c.change_id, *seq).unwrap();
        assert_eq!(liked(&s, space, id), 220, "taken at {seq:?}");
    }
    s.apply_remote(space, &log[150..]).unwrap();
    assert_eq!(liked(&s, space, id), 220);
}

/// The first this device has of a space is a subscription's rows. They are as of before a like it pushes after, which
/// shows while it is on its way, as others are answered.
#[test]
fn own_changes_pushed_after_a_spaces_first_rows_show() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    let (mut s, _, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    log.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
    let sub = s.subscribe("rides", &BTreeMap::new()).unwrap();
    let (bucket, upto) = (BucketId([7; 16]), BucketPos::at(Seq(log.len() as u64)));
    s.apply_rows(sub, space, bucket, BucketPos::START, upto, &[state(&log, id)], &[], true).unwrap().unwrap();
    let own = like_it(&mut s, space, id, 20);
    s.pushed(&ids(&own)).unwrap();
    for (n, c) in own.iter().enumerate() {
        assert_eq!(liked(&s, space, id), 220, "{n} answered");
        s.ack(c.change_id, Seq((log.len() + 1 + n) as u64)).unwrap();
    }
    assert_eq!(liked(&s, space, id), 220);
}

/// The old server sent a ride as of further than the restored log goes. That says nothing of where the restored server
/// takes what is pushed to it: a ride opened before the answer holds those likes.
#[test]
fn own_changes_pushed_after_a_restore_to_a_shorter_log_show_once() {
    let start = 1_600_000_000_000;
    let (id, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let mut log: Vec<_> =
        [id, other].iter().map(|r| server.change(space, start, vec![ride(*r, "ride", start)])).collect();
    log.extend((0..100).map(|_| server.change(space, start, vec![add_like(id)])));
    s.apply_remote(space, &log).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    s.fetched(space, Seq(1000), &[state(&log, other)], &[], &[], true).unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    let own = like_it(&mut s, space, id, 20);
    s.pushed(&ids(&own)).unwrap();
    log.extend(own.iter().zip(103..).map(|(c, n)| (Seq(n), c.clone())));
    s.fetched(space, Seq(122), &[state(&log, id)], &[], &[], true).unwrap();
    assert_eq!(liked(&s, space, id), 120);
    for (seq, c) in &log[102..] {
        s.ack(c.change_id, *seq).unwrap();
    }
    s.apply_remote(space, &log).unwrap();
    assert_eq!(liked(&s, space, id), 120);
}

/// A server restored while a like was on its way, which the old one may have taken: a ride opened then may hold it. So
/// it may when the restored log is shorter than the one this device knew as it pushed, and took the like again.
#[test]
fn an_own_change_pushed_as_the_server_was_restored_shows_once() {
    let start = 1_600_000_000_000;
    for edits in [0, 50] {
        let id = RecordId::new_v7(start);
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        log.extend((0..100).map(|_| server.change(space, start, vec![add_like(id)])));
        s.apply_remote(space, &log).unwrap();
        // The restore loses these, and no one pushes them again.
        let edits: Vec<_> = (0..edits).map(|_| server.change(space, start, vec![write_title(id, "edited")])).collect();
        s.apply_remote(space, &edits).unwrap();
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        let own = like_it(&mut s, space, id, 20);
        s.pushed(&ids(&own)).unwrap();
        s.note_backend_epoch([2; 16]).unwrap();
        log.extend(own.iter().zip(102..).map(|(c, n)| (Seq(n), c.clone())));
        s.fetched(space, Seq(121), &[state(&log, id)], &[], &[], true).unwrap();
        assert_eq!(liked(&s, space, id), 120);
        for (seq, c) in &log[101..] {
            s.ack_duplicate(c.change_id, *seq).unwrap();
        }
        assert_eq!(liked(&s, space, id), 120);
        s.apply_remote(space, &log).unwrap();
        assert_eq!(liked(&s, space, id), 120);
    }
}

/// This device's likes went again after one restore, at lower seqs than before it. A second restore keeps them there,
/// so a ride that comes back holds them.
#[test]
fn own_changes_that_went_again_show_once_after_another_restore() {
    let start = 1_600_000_000_000;
    let (id, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    for log_first in [false, true] {
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let mut log = vec![server.change(space, start, vec![ride(id, "ride", start), ride(other, "other", start)])];
        log.extend((0..100).map(|_| server.change(space, start, vec![add_like(id)])));
        let backup = log.clone();
        log.extend((0..30).map(|_| server.change(space, start, vec![add_like(other)])));
        s.apply_remote(space, &log).unwrap();
        let mut own = Vec::new();
        for n in 1..=20 {
            s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
            own.push((Seq(log.len() as u64 + n), s.pending(space, 1).unwrap().remove(0)));
            s.ack(own.last().unwrap().1.change_id, own.last().unwrap().0).unwrap();
        }
        s.apply_remote(space, &own).unwrap();
        s.note_backend_epoch([2; 16]).unwrap();
        let again = again_from(backup.len() as u64 + 1, &own);
        let log = [backup, again.clone()].concat();
        if log_first {
            s.apply_remote(space, &log).unwrap();
        }
        for (seq, c) in &again {
            s.ack(c.change_id, *seq).unwrap();
        }
        if !log_first {
            s.apply_remote(space, &log).unwrap();
        }
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        // Within the 14 days a device keeps what it pushed.
        wall.0.store(start + DAY, Ordering::Relaxed);
        s.note_backend_epoch([3; 16]).unwrap();
        s.fetched(space, Seq(log.len() as u64), &[state(&log, id)], &[], &[], true).unwrap();
        assert_eq!(s.repush_count().unwrap(), 20);
        assert_eq!(liked(&s, space, id), 120);
    }
}

/// A snapshot leaves a ride away for its age. An answer to a fetch from before it, which lacks what the snapshot
/// covers, isn't taken: the log after the snapshot never brings that again.
#[test]
fn an_answer_from_before_a_snapshot_left_the_ride_away_is_asked_for_again() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    s.apply_remote(space, &log).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let before = state(&log, id);
    log.push(server.change(space, start + 1, vec![write_title(id, "edited")]));
    s.apply_snapshot(space, Seq(2), true, b"", b"", &[state(&log, id)], false).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());
    s.fetched(space, Seq(1), &[before], &[], &[], true).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
    s.fetched(space, Seq(2), &[state(&log, id)], &[], &[], true).unwrap();
    assert_eq!(title(&s, space, id), Some("edited".into()));
}

/// The server read a window before it took this device's change, and the window comes after its answer: the record
/// takes the change back once the log brings it.
#[test]
fn a_window_from_before_an_own_change_takes_it_back_from_the_log() {
    let start = 1_600_000_000_000;
    let (mut s, _, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    s.apply_remote(space, &log).unwrap();
    s.write(space, |w| {
        w.set("ride", id, "title", "mine")?;
        w.add("ride", id, "likes", 1)
    })
    .unwrap();
    let own = s.pending(space, 1).unwrap().remove(0);
    s.ack(own.change_id, Seq(2)).unwrap();
    let sub = s.subscribe("rides", &BTreeMap::new()).unwrap();
    s.apply_window(sub, space, 1, &[(RIDE, id)], &[state(&log, id)]).unwrap();
    assert_eq!(title(&s, space, id), Some("ride".into()), "the window has the ride as it was");
    log.push((Seq(2), own));
    s.apply_remote(space, &log[1..]).unwrap();
    assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("mine".into()), 1));
}

/// A device that kept no log numbers applied some likes; once it does, a ride comes back with them. After a restore
/// the log brings those likes again: the ride holds them. One that came back from a restored server that had lost half
/// of them takes that half when it goes again, though another restore came first.
#[test]
fn likes_from_before_devices_kept_their_log_count_once_after_a_restore() {
    let start = 1_600_000_000_000;
    for lost in [false, true] {
        let path = std::env::temp_dir().join(format!("teisync-asof-{}.db", ChangeId::new_random()));
        let mut old = OnDisk::new(&path, start);
        let (space, id) = (old.space, RecordId::new_v7(start));
        let mut server = Server::default();
        let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        log.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
        old.s.apply_remote(space, &log).unwrap();
        let mut s = old.reopened_as_older(start + 100 * DAY);
        s.evict_old().unwrap();
        let mut had = log.len();
        if lost {
            had = MANY / 2;
            s.note_backend_epoch([2; 16]).unwrap();
            s.apply_remote(space, &log[..had]).unwrap();
        }
        s.fetched(space, Seq(had as u64), &[state(&log[..had], id)], &[], &[], true).unwrap();
        s.note_backend_epoch([3; 16]).unwrap();
        s.apply_remote(space, &log).unwrap();
        assert_eq!(liked(&s, space, id), MANY as i64, "lost: {lost}");
        drop(s);
        std::fs::remove_file(&path).unwrap();
    }
}

/// A ride a subscription holds, ahead of the log as the server is restored, stays: its bucket is read again from the
/// start. One nothing holds goes, and is asked for again.
#[test]
fn a_ride_a_subscription_holds_stays_as_the_server_is_restored() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let (held, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let mut log = vec![server.change(space, start, vec![ride(held, "held", start), ride(other, "other", start)])];
    s.apply_remote(space, &log).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    log.push(server.change(space, start + 1, vec![add_like(held), add_like(other)]));
    let sub = s.subscribe("rides", &BTreeMap::new()).unwrap();
    let (bucket, upto) = (BucketId([7; 16]), BucketPos::at(Seq(2)));
    s.apply_rows(sub, space, bucket, BucketPos::START, upto, &[state(&log, held)], &[], true).unwrap().unwrap();
    s.fetched(space, Seq(2), &[state(&log, other)], &[], &[], true).unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    assert!(!s.is_evicted(space, "ride", held).unwrap());
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, other)]);
}

/// After a restore whose log this device read from, a snapshot (it was away too long) replaces the records: what the
/// restore lost applies to them once it goes again.
#[test]
fn a_change_a_restore_lost_applies_after_a_snapshot_of_the_restored_server() {
    let start = 1_600_000_000_000;
    let (mut s, _, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let (id, new) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let mut kept = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    kept.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
    let lost = vec![
        server.change(space, start + 1, vec![add_like(id), write_title(id, "edited")]),
        server.change(space, start + 1, vec![ride(new, "new", start)]),
    ];
    s.apply_remote(space, &kept).unwrap();
    s.apply_remote(space, &lost).unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    s.apply_remote(space, &kept[..3]).unwrap();
    let end = Seq(kept.len() as u64);
    s.apply_snapshot(space, end, true, b"", b"", &[state(&kept, id)], false).unwrap();
    assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("ride".into()), MANY as i64));
    s.apply_remote(space, &again_from(end.0 + 1, &lost)).unwrap();
    assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("edited".into()), MANY as i64 + 1));
    assert_eq!(title(&s, space, new), Some("new".into()));
}

/// A window or a subscription's rows replace a record too, in a space whose log this device follows.
#[test]
fn a_change_a_restore_lost_applies_to_a_record_a_window_or_a_subscription_replaced() {
    let start = 1_600_000_000_000;
    for window in [true, false] {
        let (mut s, _, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let id = RecordId::new_v7(start);
        let mut kept = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        kept.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
        let lost = vec![server.change(space, start + 1, vec![add_like(id), write_title(id, "edited")])];
        s.apply_remote(space, &kept).unwrap();
        s.apply_remote(space, &lost).unwrap();
        s.note_backend_epoch([2; 16]).unwrap();
        let sub = s.subscribe("rides", &BTreeMap::new()).unwrap();
        let end = Seq(kept.len() as u64);
        let sent = [state(&kept, id)];
        if window {
            s.apply_window(sub, space, 1, &[(RIDE, id)], &sent).unwrap();
        } else {
            let (bucket, upto) = (BucketId([7; 16]), BucketPos::at(end));
            s.apply_rows(sub, space, bucket, BucketPos::START, upto, &sent, &[], true).unwrap().unwrap();
        }
        s.unsubscribe(sub).unwrap();
        s.apply_remote(space, &kept).unwrap();
        assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("ride".into()), MANY as i64), "{window}");
        s.apply_remote(space, &again_from(end.0 + 1, &lost)).unwrap();
        assert_eq!(title(&s, space, id), Some("edited".into()), "window: {window}");
        // A window doesn't say how far it reads: a like that may be in it already isn't counted again.
        let likes = liked(&s, space, id) - MANY as i64;
        assert!(likes == 1 || (window && likes == 0), "window: {window}, {likes}");
    }
}

/// Two restores: what the first lost still applies after the second, and what the record holds doesn't count twice.
#[test]
fn a_second_restore_keeps_what_a_readable_record_lacks() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    // The second one comes once the first restored log is read, or before.
    for read in [true, false] {
        let (mut s, wall, space) = open(start);
        s.note_backend_epoch([1; 16]).unwrap();
        let mut server = Server::default();
        let mut kept = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        kept.extend((0..MANY).map(|_| server.change(space, start, vec![add_like(id)])));
        let mut lost = vec![server.change(space, start + 1, vec![write_title(id, "edited"), add_like(id)])];
        lost.extend((0..MANY).map(|_| server.change(space, start + 1, vec![add_like(id)])));
        s.apply_remote(space, &kept).unwrap();
        s.apply_remote(space, &lost).unwrap();
        let (end, all) = (Seq(kept.len() as u64), 2 * MANY as i64 + 1);
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();

        s.note_backend_epoch([2; 16]).unwrap();
        if read {
            s.apply_remote(space, &kept).unwrap();
        }
        s.fetched(space, end, &[state(&kept, id)], &[], &[], true).unwrap();
        let back = again_from(end.0 + 1, &lost);
        if read {
            // Half of what was lost goes again before the second restore, which loses it once more.
            s.apply_remote(space, &back[..MANY / 2]).unwrap();
        } else {
            s.apply_remote(space, &kept[..10]).unwrap();
        }
        s.note_backend_epoch([3; 16]).unwrap();
        if !read {
            // The answer ran ahead of the log, so which changes it holds isn't known: it is asked for again.
            assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
            s.fetched(space, end, &[state(&kept, id)], &[], &[], false).unwrap();
        }
        s.apply_remote(space, &kept).unwrap();
        s.apply_remote(space, &back).unwrap();
        assert_eq!((title(&s, space, id), liked(&s, space, id)), (Some("edited".into()), all), "read: {read}");
    }
}

/// A server restore reads the log again from the start, and changes whose dedupe rows were pruned (#385) apply once
/// more to records evicted meanwhile: an older write of `by`, or an older trash, doesn't undo what came after.
#[test]
fn changes_read_again_after_a_restore_dont_undo_newer_ones_on_evicted_records() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open(start);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let old = RecordId::new_v7(1);
    let note = |n: u8| Op::Create { coll: CollectionId(3), rec: RecordId::from_bytes([n; 16]), fields: vec![] };
    let mut log = vec![server.change(space, start, vec![ride(old, "old ride", start)])];
    s.apply_remote(space, &log).unwrap();
    let later = start + 100 * DAY;
    wall.0.store(later, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap());

    // Another device trashes it, then restores it with a like (a counter: its row stays); an hour on, the trash's
    // and the create's rows are pruned.
    log.push(server.change(space, later + 1, vec![Op::Delete { coll: RIDE, rec: old }]));
    let like = Op::Add { coll: RIDE, rec: old, tag: FieldTag(3), delta: 1 };
    log.push(server.change(space, later + 2, vec![Op::Restore { coll: RIDE, rec: old }, like]));
    s.apply_remote(space, &log[1..]).unwrap();
    wall.0.store(later + 2 * 3_600_000, Ordering::Relaxed);
    log.push(server.change(space, later + 3, vec![note(9)]));
    s.apply_remote(space, &log[3..]).unwrap();
    let listed = |s: &Store| s.evicted(space, "ride", 0).unwrap().into_iter().map(|(i, _)| i).collect::<Vec<_>>();
    assert_eq!(listed(&s), vec![old]);
    assert!(s.due_fetches(10).unwrap().is_empty());

    // Restored with its whole log: read again, nothing changes for the evicted record.
    assert!(s.note_backend_epoch([2; 16]).unwrap());
    s.apply_remote(space, &log).unwrap();
    assert_eq!(listed(&s), vec![old], "not in Trash: the restore came after the trash");
    assert!(s.due_fetches(10).unwrap().is_empty(), "its start didn't change: nothing to fetch");
}

#[test]
fn a_five_year_private_account_stays_within_a_bound_and_takes_old_rides_back_by_month() {
    let (mut s, space, sizes, log) = five_years_in(SCHEMA, SpaceMode::Private);
    let rides = s.list(space, "ride", false).unwrap().len();
    assert!((90..=92).contains(&rides), "the last 90 days: {rides}");
    let evicted = s.evicted(space, "ride", 0).unwrap();
    assert_eq!(evicted.len(), 5 * 365 - rides);
    let (_, _, whole) = five_years(&SCHEMA.replace("load = { instant_within = \"90d\", by = \"started\" }\n", ""));
    eprintln!("private space, bytes used at the end of each year: by recency {sizes:?}, whole {whole:?}");
    let per_ride = (sizes[4] - sizes[0]) / (4 * 365);
    assert!(per_ride < 250, "{per_ride} bytes a ride: {sizes:?}");
    assert!(sizes[4] * 4 < whole[4], "{sizes:?} against {whole:?}");

    // Opening a four-year-old ride: the server hands back its month's changes (about 30 rides and their tracks), and
    // the ride comes back whole from them; the month's other rides stay evicted.
    let (old, _) = evicted[3 * 365];
    let month = old.created_month().unwrap();
    let changes = of_months(&log, &[month]);
    assert!((50..=70).contains(&changes.len()), "{}", changes.len());
    let head = log.last().unwrap().0;
    fetched_changes(&mut s, space, head, &changes, &[(RIDE, old)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", old).unwrap());
    assert!(title(&s, space, old).is_some());
    assert_eq!(points(&s, space, old), 300);
    assert_eq!(s.evicted(space, "ride", 0).unwrap().len(), evicted.len() - 1);
}

#[test]
fn a_private_space_evicts_only_what_its_server_can_hand_back_and_keeps_changes_without_months() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let mut log: Vec<(Seq, ChangeSet)> = Vec::new();
    let mut sent: BTreeSet<ChangeId> = BTreeSet::new();
    // Applies changes as the engine does: `with_months` says whether they carried a months index.
    let mut take =
        |s: &mut Store, changes: Vec<(Seq, ChangeSet)>, with_months: bool, log: &mut Vec<(Seq, ChangeSet)>| {
            let months = if with_months { indexed(s, &changes) } else { Vec::new() };
            if with_months {
                sent.extend(changes.iter().map(|(_, c)| c.change_id));
            }
            apply_months(s, space, &changes, &[], &months).unwrap();
            log.extend(changes);
        };
    let (old, unmarked, derived) =
        (RecordId::new_v7(start), RecordId::new_v7(start + 1), not_v7(RecordId::derived(space, RIDE, b"settings")));
    let made = vec![
        server.change(space, start, vec![ride(old, "old ride", start)]),
        server.change(space, start, vec![chunk(old, start, 50)]),
        server.change(space, start, vec![Op::Add { coll: RIDE, rec: old, tag: FieldTag(3), delta: 2 }]),
        server.change(space, start, vec![ride(derived, "derived", start)]),
    ];
    take(&mut s, made, true, &mut log);
    // Sealed by a device whose schema didn't load rides by recency yet: no months index.
    let c = server.change(space, start, vec![ride(unmarked, "unmarked", start)]);
    take(&mut s, vec![c], false, &mut log);

    let later = start + 100 * DAY;
    wall.0.store(later, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap());
    assert!(!s.is_evicted(space, "ride", unmarked).unwrap(), "a change of it had no months index");
    assert!(!s.is_evicted(space, "ride", derived).unwrap(), "no UUIDv7 id: no month to hand it back by");

    // While it is away, another device likes it (with the index) and an older one renames it (without).
    let like = server.change(space, later, vec![Op::Add { coll: RIDE, rec: old, tag: FieldTag(3), delta: 3 }]);
    take(&mut s, vec![like], true, &mut log);
    let rename = server.change(
        space,
        later,
        vec![Op::Set { coll: RIDE, rec: old, tag: FieldTag(1), value: Value::from("renamed") }],
    );
    let rename_seq = rename.0;
    take(&mut s, vec![rename], false, &mut log);
    assert!(s.is_evicted(space, "ride", old).unwrap());

    // The server's answer for the month: only the changes that said it. One older than a change skipped since is not
    // taken; the right one brings the ride back with what was kept for it.
    let month = old.created_month().unwrap();
    let answer: Vec<(Seq, ChangeSet)> = log
        .iter()
        .filter(|(_, c)| sent.contains(&c.change_id) && c.created_months().contains(&month))
        .cloned()
        .collect();
    assert_eq!(answer.len(), 4, "its create, its chunk and two likes; the derived ride has no month");
    assert_eq!(answer.iter().map(|(seq, _)| seq.0).collect::<Vec<_>>(), vec![1, 2, 3, 6]);
    // An answer short of a change this device applied (a server node that didn't index it) is not taken.
    let short: Vec<(Seq, ChangeSet)> = answer.iter().filter(|(seq, _)| seq.0 != 3).cloned().collect();
    fetched_changes(&mut s, space, log.last().unwrap().0, &short, &[(RIDE, old)], true).unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap(), "the first like is missing");
    // A change kept here that the answer holds too merges once: the likes stay 2 + 3.
    let mut doubled = answer.clone();
    doubled.extend(log.iter().filter(|(seq, _)| *seq == rename_seq).cloned());
    let answer = doubled;
    fetched_changes(&mut s, space, Seq(rename_seq.0 - 1), &answer, &[(RIDE, old)], true).unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap(), "a skipped change is newer than the answer");
    let head = log.last().unwrap().0;
    fetched_changes(&mut s, space, head, &answer, &[(RIDE, old)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", old).unwrap());
    assert_eq!(title(&s, space, old), Some(Value::from("renamed")), "the change kept while it was away merges in");
    let likes = s.get(space, "ride", old).unwrap().unwrap().get("likes");
    assert_eq!(likes, Value::I64(5));
    assert_eq!(points(&s, space, old), 50);

    // It took a change without the index: it stays now, past the window and the opened record's TTL.
    wall.0.store(later + 30 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(!s.is_evicted(space, "ride", old).unwrap());
}

#[test]
fn a_series_delete_kept_while_a_private_record_was_away_still_deletes_its_track() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let old = RecordId::new_v7(start);
    let made = vec![
        server.change(space, start, vec![ride(old, "old ride", start)]),
        server.change(space, start, vec![chunk(old, start, 50)]),
    ];
    let named = indexed(&s, &made);
    apply_months(&mut s, space, &made, &[], &named).unwrap();
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", old).unwrap());
    // An older device (no months index) deletes the track while the ride is away: kept here, and applied in order.
    let gone = vec![server.change(space, start, vec![Op::DeleteSeries { coll: TRACK, parent: old }])];
    apply_months(&mut s, space, &gone, &[], &[]).unwrap();
    let head = Seq(server.seq);
    fetched_changes(&mut s, space, head, &made, &[(RIDE, old)], true).unwrap();
    assert!(title(&s, space, old).is_some());
    assert_eq!(points(&s, space, old), 0, "the track stays deleted");
    // An answer without the ride's create (a server that didn't index it) leaves it evicted.
    let other = RecordId::new_v7(start + 1);
    let made = vec![server.change(space, start, vec![ride(other, "other", start)])];
    let named = indexed(&s, &made);
    apply_months(&mut s, space, &made, &[], &named).unwrap();
    s.evict_old().unwrap();
    let like = vec![server.change(space, start, vec![Op::Add { coll: RIDE, rec: other, tag: FieldTag(3), delta: 1 }])];
    fetched_changes(&mut s, space, Seq(server.seq), &like, &[(RIDE, other)], true).unwrap();
    assert!(s.is_evicted(space, "ride", other).unwrap());
}

/// Applies `changes` to private `space` as the engine does, each naming the months of the records it touches.
fn take_private(s: &mut Store, space: SpaceId, changes: &[(Seq, ChangeSet)]) {
    let named = indexed(s, changes);
    apply_months(s, space, changes, &[], &named).unwrap();
}

#[test]
fn a_private_records_count_survives_its_track_deleted_retries_restores_and_coming_back() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let ride_id = RecordId::new_v7(start);
    let made = vec![
        server.change(space, start, vec![ride(ride_id, "ride", start)]),
        server.change(space, start, vec![chunk(ride_id, start, 50)]),
        server.change(space, start, vec![Op::Add { coll: RIDE, rec: ride_id, tag: FieldTag(3), delta: 1 }]),
    ];
    take_private(&mut s, space, &made);
    // A run met again (a retry after a failed apply, a log read again) counts once.
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap());
    let head = Seq(server.seq);

    // The track is deleted while the ride is away: the server drops the chunk's change. The answer, without it,
    // still holds every change of the ride itself.
    let deleted = vec![server.change(space, start, vec![Op::DeleteSeries { coll: TRACK, parent: ride_id }])];
    take_private(&mut s, space, &deleted);
    let answer: Vec<(Seq, ChangeSet)> = [&made[0], &made[2], &deleted[0]].into_iter().cloned().collect();
    fetched_changes(&mut s, space, Seq(server.seq), &answer, &[(RIDE, ride_id)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", ride_id).unwrap(), "the chunk's change isn't counted");
    assert_eq!(points(&s, space, ride_id), 0);

    // Back, it keeps what the answer held: evicted again, a shorter answer is refused.
    wall.0.store(start + 200 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap());
    let short: Vec<(Seq, ChangeSet)> = vec![made[0].clone()];
    fetched_changes(&mut s, space, Seq(server.seq), &short, &[(RIDE, ride_id)], true).unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap(), "two of its changes are missing");
    let _ = head;
}

#[test]
fn a_change_kept_for_an_evicted_private_record_outlives_a_server_restore() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let ride_id = RecordId::new_v7(start);
    let made = vec![server.change(space, start, vec![ride(ride_id, "ride", start)])];
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    // An older device renames it (no months index): kept here.
    let rename = vec![server.change(
        space,
        start + 1,
        vec![Op::Set { coll: RIDE, rec: ride_id, tag: FieldTag(1), value: Value::from("renamed") }],
    )];
    apply_months(&mut s, space, &rename, &[], &[]).unwrap();
    // The server is restored from a backup: what this device applied stays, as for the records it holds.
    s.note_backend_epoch([1; 16]).unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    fetched_changes(&mut s, space, Seq(server.seq), &made, &[(RIDE, ride_id)], true).unwrap();
    assert_eq!(title(&s, space, ride_id), Some(Value::from("renamed")));
}

fn was_there(s: &Store, space: SpaceId, coll: CollectionId, rec: RecordId, cs: &ChangeSet, made: bool) -> bool {
    s.was_there(space, coll, rec, &Contents::of(cs), made).unwrap()
}

/// `id` with its version bits cleared: one in 64 derived ids happens to read as a UUIDv7.
fn not_v7(id: RecordId) -> RecordId {
    let mut b = *id.as_bytes();
    b[6] &= 0x0f;
    RecordId::from_bytes(b)
}

#[test]
fn a_private_record_fetched_ahead_of_the_log_and_a_held_change_opening_late_count_right() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let ride_id = RecordId::new_v7(start);
    let made = vec![server.change(space, start, vec![ride(ride_id, "ride", start)])];
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    // Opened while the log here is behind: the answer holds a like the log hasn't brought yet.
    let like =
        vec![server.change(space, start, vec![Op::Add { coll: RIDE, rec: ride_id, tag: FieldTag(3), delta: 1 }])];
    let answer: Vec<(Seq, ChangeSet)> = made.iter().chain(&like).cloned().collect();
    fetched_changes(&mut s, space, Seq(server.seq), &answer, &[(RIDE, ride_id)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", ride_id).unwrap());
    // The log brings it now: counted once, so the next answer with both comes back.
    take_private(&mut s, space, &like);
    wall.0.store(start + 200 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap());
    fetched_changes(&mut s, space, Seq(server.seq), &answer, &[(RIDE, ride_id)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", ride_id).unwrap(), "two changes asked for, two held");

    // A change held in quarantine (no key yet) that names no month opens after the log moved past it: the ride
    // stays whole from then on.
    let rename = vec![server.change(
        space,
        start + 1,
        vec![Op::Set { coll: RIDE, rec: ride_id, tag: FieldTag(1), value: Value::from("renamed") }],
    )];
    let (seq, cs) = rename[0].clone();
    let held = teisync_store::Quarantined {
        space,
        seq,
        change_id: cs.change_id,
        reason: "no key yet".into(),
        body: Vec::new(),
    };
    s.apply_remote_quarantining(space, &[], &[held]).unwrap();
    apply_months(&mut s, space, &rename, &[], &[]).unwrap();
    assert_eq!(title(&s, space, ride_id), Some(Value::from("renamed")));
    wall.0.store(start + 400 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(!s.is_evicted(space, "ride", ride_id).unwrap(), "a change of it named no month");
}

#[test]
fn a_private_record_this_device_dates_anew_comes_back_though_its_log_is_behind() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let ride_id = RecordId::new_v7(start);
    let made = vec![server.change(space, start, vec![ride(ride_id, "ride", start)])];
    take_private(&mut s, space, &made);
    let now = start + 100 * DAY;
    wall.0.store(now, Ordering::Relaxed);
    s.evict_old().unwrap();
    // Others wrote seqs 2 to 5, which this device hasn't read; its own change is taken at 6, ahead of its log.
    let ((), change) = s.write(space, |w| w.set("ride", ride_id, "started", Value::I64(now as i64))).unwrap();
    let own = s.pending(space, 10).unwrap().into_iter().find(|c| Some(c.change_id) == change).unwrap();
    s.ack(own.change_id, Seq(6)).unwrap();
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, ride_id)], "it is recent again");
    // An answer read before the server took it: still due, so the next round asks again.
    fetched_changes(&mut s, space, Seq(5), &made, &[(RIDE, ride_id)], false).unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap());
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, ride_id)], "the answer was too old");
    let answer = vec![made[0].clone(), (Seq(6), own.clone())];
    fetched_changes(&mut s, space, Seq(6), &answer, &[(RIDE, ride_id)], false).unwrap();
    assert!(!s.is_evicted(space, "ride", ride_id).unwrap(), "both changes this device applied are in the answer");

    // The log brings its own change again: counted once, so the same answer is whole after the next eviction too, and
    // a shorter one isn't.
    take_private(&mut s, space, &[(Seq(6), own)]);
    wall.0.store(now + 200 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap());
    fetched_changes(&mut s, space, Seq(6), &made, &[(RIDE, ride_id)], true).unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap(), "one change is missing");
    fetched_changes(&mut s, space, Seq(6), &answer, &[(RIDE, ride_id)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", ride_id).unwrap());
}

#[test]
fn a_held_change_that_opens_in_a_fetch_first_counts_once() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let ride_id = RecordId::new_v7(start);
    let made = vec![server.change(space, start, vec![ride(ride_id, "ride", start)])];
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    // A like that doesn't open yet (the app is older than the space's rules, say): the log goes on past it.
    let like =
        vec![server.change(space, start, vec![Op::Add { coll: RIDE, rec: ride_id, tag: FieldTag(3), delta: 1 }])];
    let (seq, cs) = like[0].clone();
    let held =
        teisync_store::Quarantined { space, seq, change_id: cs.change_id, reason: "not yet".into(), body: Vec::new() };
    apply_months(&mut s, space, &[], &[held], &[]).unwrap();
    // The updated app opens the ride before the held change is tried again: it opens in the answer.
    let answer: Vec<(Seq, ChangeSet)> = made.iter().chain(&like).cloned().collect();
    fetched_changes(&mut s, space, seq, &answer, &[(RIDE, ride_id)], true).unwrap();
    take_private(&mut s, space, &like);
    assert_eq!(s.get(space, "ride", ride_id).unwrap().unwrap().get("likes"), Value::I64(1));
    wall.0.store(start + 200 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap());
    fetched_changes(&mut s, space, seq, &made, &[(RIDE, ride_id)], true).unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap(), "the like is missing");
    fetched_changes(&mut s, space, seq, &answer, &[(RIDE, ride_id)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", ride_id).unwrap(), "two changes applied, two in the answer");
    assert_eq!(s.get(space, "ride", ride_id).unwrap().unwrap().get("likes"), Value::I64(1));
}

/// Which change created a record stays known while it is evicted and once it is back: only that change's `Create` is
/// its first, whatever came over it later.
#[test]
fn an_evicted_record_remembers_the_change_that_created_it() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let ride_id = RecordId::new_v7(start);
    // Created again by a device whose clock is behind: applied second, though its stamp is the lowest.
    let made = vec![
        server.change(space, start, vec![ride(ride_id, "ride", start)]),
        server.change(space, start - 5_000, vec![ride(ride_id, "over it", start)]),
    ];
    let [first, second] = [0, 1].map(|i: usize| made[i].1.clone());
    // Its author signs another change with the same clock reading.
    let same_stamp = ChangeSet { change_id: ChangeId::new_random(), ..first.clone() };
    // Another member's device signs one with its id.
    let same_id = ChangeSet { device_id: DeviceId::from_bytes([8; 16]), ..first.clone() };
    // Its author signs one with its id, to write over what came since.
    let later = ChangeSet { hlc: Hlc::new(start + 1, 0), ..first.clone() };
    let there = |s: &Store, cs: &ChangeSet| was_there(s, space, RIDE, ride_id, cs, false);
    assert!(!there(&s, &first), "nothing here yet");
    take_private(&mut s, space, &made);
    let check = |s: &Store, when: &str| {
        assert!(!there(s, &first), "{when}: its own create found nothing");
        assert!(there(s, &second), "{when}: the second found it");
        assert!(there(s, &same_stamp), "{when}: another change with its stamp isn't its create");
        assert!(there(s, &same_id), "{when}: another device's change with its id isn't its create");
        assert!(there(s, &later), "{when}: a later one with its id isn't its create");
    };
    check(&s, "held");
    for round in 1..=2 {
        wall.0.store(start + round * 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", ride_id).unwrap());
        check(&s, "evicted");
        // A restored server's log is read again from the start.
        s.note_backend_epoch([round as u8; 16]).unwrap();
        take_private(&mut s, space, &made);
        check(&s, "read again");
        fetched_changes(&mut s, space, Seq(server.seq), &made, &[(RIDE, ride_id)], true).unwrap();
        assert!(!s.is_evicted(space, "ride", ride_id).unwrap());
        check(&s, "back");
    }
    // In Trash and evicted: the same.
    let gone = vec![server.change(space, start + 1, vec![Op::Delete { coll: RIDE, rec: ride_id }])];
    take_private(&mut s, space, &gone);
    check(&s, "deleted");
    wall.0.store(start + 400 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", ride_id).unwrap());
    check(&s, "deleted and evicted");
}

/// Every record of a private space keeps the change that created it, its collection loading by recency or not, and a
/// ride whose track came first too: met again, that change is still its create, and one signed with its stamp isn't.
#[test]
fn every_private_record_remembers_the_change_that_created_it() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let note = CollectionId(3);
    let [ride_id, with_ride, alone] = std::array::from_fn(|_| RecordId::new_v7(start));
    let create = |rec| Op::Create { coll: note, rec, fields: vec![(FieldTag(1), Value::I64(1))] };
    let track = server.change(space, start, vec![chunk(ride_id, start, 5)]);
    let both = server.change(space, start, vec![ride(ride_id, "ride", start), create(with_ride)]);
    let single = server.change(space, start + 1, vec![create(alone)]);
    let over = server.change(space, start + 2, vec![create(alone)]);
    let edit = Op::Set { coll: note, rec: alone, tag: FieldTag(1), value: Value::I64(2) };
    let edit = server.change(space, start + 3, vec![edit]);
    let all = [track, both.clone(), single.clone(), over.clone(), edit];
    take_private(&mut s, space, &all);
    let check = |s: &Store| {
        let there = |coll, rec, cs| was_there(s, space, coll, rec, cs, false);
        for (coll, rec, by) in [(RIDE, ride_id, &both.1), (note, with_ride, &both.1), (note, alone, &single.1)] {
            assert!(!there(coll, rec, by));
            // Also when another's `Create` of it came just before, in the same run.
            assert!(!was_there(s, space, coll, rec, by, true));
            assert!(there(coll, rec, &over.1));
            let same_stamp = ChangeSet { change_id: ChangeId::new_random(), ..by.clone() };
            assert!(was_there(s, space, coll, rec, &same_stamp, false));
        }
        let new = RecordId::new_v7(start);
        assert!(!there(note, new, &over.1));
        assert!(was_there(s, space, note, new, &over.1, true), "made earlier in the run");
    };
    check(&s);
    // A restored server's log is read again from the start.
    s.note_backend_epoch([1; 16]).unwrap();
    take_private(&mut s, space, &all);
    check(&s);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    check(&s);
}

/// The changes of a space joined since the last handshake come before a handshake lists it: its records remember the
/// changes that created them all the same, those of others and this device's own.
#[test]
fn a_record_that_came_before_its_space_was_listed_remembers_the_change_that_created_it() {
    let start = 1_600_000_000_000;
    let (mut s, _, _) = open_in(SCHEMA, start, SpaceMode::Private);
    let joined = SpaceId::new_v7(start + 1);
    let mut server = Server::default();
    let note = RecordId::new_v7(start);
    let made = server.change(joined, start, vec![Op::Create { coll: CollectionId(3), rec: note, fields: vec![] }]);
    take_private(&mut s, joined, std::slice::from_ref(&made));
    assert!(!was_there(&s, joined, CollectionId(3), note, &made.1, false));
    let own = RecordId::new_v7(start + 1);
    s.write(joined, |w| w.create_with_id("note", own, [("at", Value::I64(1))])).unwrap();
    let cs = s.pending(joined, 10).unwrap().pop().unwrap();
    s.ack(cs.change_id, Seq(2)).unwrap();
    assert!(!was_there(&s, joined, CollectionId(3), own, &cs, false));
    assert!(was_there(&s, joined, CollectionId(3), own, &made.1, false));
}

/// After a restore a snapshot that lacks this device's record comes before the server takes its create again: the
/// record still remembers that change, which the log brings back.
#[test]
fn a_record_whose_create_goes_again_after_a_restore_remembers_it() {
    let start = 1_600_000_000_000;
    let (mut s, _, space) = open_in(SCHEMA, start, SpaceMode::Private);
    s.note_backend_epoch([1; 16]).unwrap();
    let (note, id) = (CollectionId(3), RecordId::new_v7(start));
    s.write(space, |w| w.create_with_id("note", id, [("at", Value::I64(1))])).unwrap();
    let cs = s.pending(space, 10).unwrap().pop().unwrap();
    s.ack(cs.change_id, Seq(1)).unwrap();
    s.note_backend_epoch([2; 16]).unwrap();
    s.apply_snapshot(space, Seq(0), true, b"", b"end", &[], false).unwrap();
    assert!(!was_there(&s, space, note, id, &cs, false));
    s.ack(cs.change_id, Seq(1)).unwrap();
    assert_eq!(s.repush_count().unwrap(), 0);
    assert!(!was_there(&s, space, note, id, &cs, false));
}

/// An answer that gives one change at two seqs, in the place of one it leaves out, is short all the same.
#[test]
fn a_change_an_answer_gives_twice_counts_once() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let title = Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: Value::from("edited") };
    let made =
        vec![server.change(space, start, vec![ride(id, "ride", start)]), server.change(space, start + 1, vec![title])];
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let twice = vec![made[0].clone(), (Seq(2), made[0].1.clone())];
    fetched_changes(&mut s, space, Seq(2), &twice, &[(RIDE, id)], true).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap(), "the edit is missing");
    fetched_changes(&mut s, space, Seq(2), &made, &[(RIDE, id)], true).unwrap();
    assert_eq!(s.get(space, "ride", id).unwrap().unwrap().get("title"), Value::from("edited"));
}

/// A record's create is known by all its device signed: one with the same id, clock reading and device but other
/// contents isn't it, whether the record is held, evicted or back.
#[test]
fn a_create_signed_again_with_other_contents_isnt_the_records_create() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let made = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    let first = made[0].1.clone();
    let others = [
        ChangeSet { ops: vec![ride(id, "another", start)], ..first.clone() },
        ChangeSet { ops: vec![first.ops[0].clone(), chunk(id, start, 5)], ..first.clone() },
        ChangeSet { device_seq: DeviceSeq(99), ..first.clone() },
    ];
    take_private(&mut s, space, &made);
    let check = |s: &Store, when: &str| {
        assert!(!was_there(s, space, RIDE, id, &first, false), "{when}: its create");
        for (i, other) in others.iter().enumerate() {
            assert!(was_there(s, space, RIDE, id, other, false), "{when}: {i} isn't its create");
        }
    };
    check(&s, "held");
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());
    check(&s, "evicted");
    fetched_changes(&mut s, space, Seq(1), &made, &[(RIDE, id)], true).unwrap();
    assert!(!s.is_evicted(space, "ride", id).unwrap());
    check(&s, "back");
}

/// A change kept for an evicted record stands for the same change of an answer only: one that shares its id (another
/// device's, or the same device's with other contents) doesn't take the place of the record's create.
#[test]
fn a_change_kept_for_an_evicted_record_replaces_only_itself_in_an_answer() {
    let start = 1_600_000_000_000;
    for device in [8, 9] {
        let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
        let mut server = Server::default();
        let id = RecordId::new_v7(start);
        let made = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        take_private(&mut s, space, &made);
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        // The next run prunes the applied ids; then a change with the create's id comes, naming no month.
        let other = server.change(space, start, vec![ride(RecordId::new_v7(start), "other", start)]);
        take_private(&mut s, space, &[other]);
        let title = Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: Value::from("renamed") };
        let (seq, cs) = server.change(space, start + 1, vec![title]);
        let device_id = DeviceId::from_bytes([device; 16]);
        let kept = vec![(seq, ChangeSet { change_id: made[0].1.change_id, device_id, ..cs })];
        apply_months(&mut s, space, &kept, &[], &[]).unwrap();
        // The answer holds the kept change too: it merges once.
        let answer = vec![made[0].clone(), kept[0].clone()];
        for answer in [&answer, &made] {
            fetched_changes(&mut s, space, seq, answer, &[(RIDE, id)], true).unwrap();
            assert!(!s.is_evicted(space, "ride", id).unwrap(), "device {device}: its create is in the answer");
            assert_eq!(title_of(&s, space, id), "renamed");
        }
    }
}

fn title_of(s: &Store, space: SpaceId, id: RecordId) -> String {
    match title(s, space, id) {
        Some(Value::Text(t)) => t,
        t => panic!("{t:?}"),
    }
}

/// An answer is whole when it holds each change this device applied to the record, not as many: neither another
/// change with the missing one's id nor one with an id of its own stands in for it.
#[test]
fn another_change_doesnt_stand_in_for_one_an_answer_misses() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let set = |v: &str| Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: Value::from(v) };
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![set("edited")]),
    ];
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let edit = &made[1].1;
    let other_device = ChangeSet { device_id: DeviceId::from_bytes([8; 16]), ops: vec![set("ride")], ..edit.clone() };
    let other_id = ChangeSet { change_id: ChangeId::new_random(), ..other_device.clone() };
    let other_contents = ChangeSet { ops: vec![set("ride")], ..edit.clone() };
    for (what, other) in [("device", other_device), ("id", other_id), ("contents", other_contents)] {
        let short = vec![made[0].clone(), (Seq(2), other)];
        fetched_changes(&mut s, space, Seq(2), &short, &[(RIDE, id)], true).unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap(), "the edit is missing, another {what} is there");
    }
    fetched_changes(&mut s, space, Seq(2), &made, &[(RIDE, id)], true).unwrap();
    assert_eq!(title_of(&s, space, id), "edited");
}

/// After a server restore an answer may lack what the restored log does; once the log read again brings a change, the
/// server owes it as before.
#[test]
fn a_change_a_restored_log_brings_again_is_asked_for_again() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let set = |v: &str| Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: Value::from(v) };
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![set("edited")]),
        server.change(space, start + 2, vec![set("lost")]),
    ];
    take_private(&mut s, space, &made);
    let away = |s: &mut Store, days: u64| {
        wall.0.store(start + days * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap());
    };
    away(&mut s, 100);
    // Restored from a backup without the last change; its log isn't read again yet.
    s.note_backend_epoch([2; 16]).unwrap();
    fetched_changes(&mut s, space, Seq(2), &made[..1], &[(RIDE, id)], true).unwrap();
    assert_eq!(title_of(&s, space, id), "ride", "nothing else is asked for");
    take_private(&mut s, space, &made[..2]);
    away(&mut s, 200);
    fetched_changes(&mut s, space, Seq(2), &made[..1], &[(RIDE, id)], true).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap(), "the log brought the edit");
    fetched_changes(&mut s, space, Seq(2), &made[..2], &[(RIDE, id)], true).unwrap();
    assert_eq!(title_of(&s, space, id), "edited", "the lost one isn't asked for");
}

/// A create that wrote over a record while it was away is one of its changes like any other: an answer without it is
/// short.
#[test]
fn a_create_over_an_evicted_record_is_asked_for() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![ride(id, "over it", start)]),
    ];
    take_private(&mut s, space, &made[..1]);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    take_private(&mut s, space, &made[1..]);
    for short in [&made[..1], &made[1..]] {
        fetched_changes(&mut s, space, Seq(2), short, &[(RIDE, id)], true).unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap(), "one of its creates is missing");
    }
    fetched_changes(&mut s, space, Seq(2), &made, &[(RIDE, id)], true).unwrap();
    assert_eq!(title_of(&s, space, id), "over it");
}

/// A store on disk that an app opens with one schema after another: a private or readable space whose log it follows.
struct App {
    path: std::path::PathBuf,
    wall: Arc<Wall>,
    space: SpaceId,
    account: AccountId,
    mode: SpaceMode,
}

impl App {
    fn new(name: &str, mode: SpaceMode, now: u64) -> Self {
        let dir = std::env::temp_dir().join(format!("teisync-recent-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            path: dir.join("store.db"),
            wall: Arc::new(Wall(AtomicU64::new(now))),
            space: SpaceId::new_v7(1),
            account: AccountId::new_random(),
            mode,
        }
    }

    fn open(&self, schema: &str) -> Store {
        let schema = Arc::new(Schema::from_toml(schema).unwrap());
        let mut s = Store::open(&self.path, schema, self.wall.clone()).unwrap();
        let (space, mode) = (self.space, self.mode);
        let g = SpaceGrant { space, kind: "team".into(), mode, status: SpaceStatus::Active, role: 2, parent: None };
        s.set_grants(self.account, &[g]).unwrap();
        s
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.path.parent().map(std::fs::remove_dir_all);
    }
}

/// [`SCHEMA`] as a later version `n`, with `load` as given in place of its line (empty: dropped).
fn version(n: u32, load: &str) -> String {
    let load = if load.is_empty() { String::new() } else { format!("load = {load}\n") };
    SCHEMA
        .replace("version = 1", &format!("version = {n}"))
        .replace("load = { instant_within = \"90d\", by = \"started\" }\n", &load)
}

fn like(id: RecordId) -> Op {
    Op::Add { coll: RIDE, rec: id, tag: FieldTag(3), delta: 1 }
}

fn likes(s: &Store, space: SpaceId, id: RecordId) -> Value {
    s.get(space, "ride", id).unwrap().unwrap().get("likes")
}

#[test]
fn a_schema_that_drops_load_brings_a_private_spaces_records_back_whole() {
    let start = 1_600_000_000_000;
    let app = App::new("drops", SpaceMode::Private, start);
    let (space, id) = (app.space, RecordId::new_v7(start));
    let mut server = Server::default();
    let mut log = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![chunk(id, start, 5)]),
        server.change(space, start + 2, vec![like(id)]),
    ];
    {
        let mut s = app.open(SCHEMA);
        take_private(&mut s, space, &log);
        app.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap());
    }
    // The last pass was just now: the new schema has one run all the same.
    let mut s = app.open(&version(2, ""));
    s.evict_old_if_due().unwrap();
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
    // Changes that come before the record is back, one from a device whose schema has no `load` either (no months
    // index: the server can't hand it back), and one written here: none shows until the record is whole.
    let by_index = server.change(space, start + 3, vec![like(id)]);
    let unindexed = server.change(space, start + 4, vec![like(id), chunk(id, start + 10_000, 5)]);
    let month = BTreeSet::from([id.created_month().unwrap()]);
    let both = [by_index.clone(), unindexed];
    apply_months(&mut s, space, &both, &[], &[month, BTreeSet::new()]).unwrap();
    s.write(space, |w| w.set("ride", id, "title", "written here")).unwrap();
    assert!(s.get(space, "ride", id).unwrap().is_none() && points(&s, space, id) == 0);

    // An answer from before them, or without the one the server can hand back, isn't the whole record.
    fetched_changes(&mut s, space, Seq(3), &log, &[(RIDE, id)], false).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)], "asked for again");
    fetched_changes(&mut s, space, Seq(5), &log, &[(RIDE, id)], false).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());

    log.push(by_index);
    fetched_changes(&mut s, space, Seq(5), &log, &[(RIDE, id)], false).unwrap();
    assert!(!s.is_evicted(space, "ride", id).unwrap());
    assert_eq!(title_of(&s, space, id), "written here");
    assert_eq!((likes(&s, space, id), points(&s, space, id)), (Value::I64(3), 10));
    app.wall.0.store(start + 200 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(!s.is_evicted(space, "ride", id).unwrap(), "it stays from then on");
}

#[test]
fn a_change_after_load_was_dropped_waits_for_a_readable_spaces_record_to_come_back() {
    let start = 1_600_000_000_000;
    let app = App::new("drops-readable", SpaceMode::Readable, start);
    let (space, id) = (app.space, RecordId::new_v7(start));
    let mut server = Server::default();
    {
        let mut s = app.open(SCHEMA);
        s.apply_remote(space, &[server.change(space, start, vec![ride(id, "ride", start)])]).unwrap();
        app.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap());
    }
    let before = server.records[&id].clone();
    let mut s = app.open(&version(2, ""));
    s.evict_old().unwrap();
    s.apply_remote(space, &[server.change(space, start + 1, vec![like(id)])]).unwrap();
    assert!(s.get(space, "ride", id).unwrap().is_none(), "not a record of its count alone");
    let ((), own) = s.write(space, |w| w.set("ride", id, "title", "refused")).unwrap();
    s.write(space, |w| w.set("ride", id, "started", 1)).unwrap();
    s.reject(own.unwrap(), "denied", "").unwrap();
    assert!(s.get(space, "ride", id).unwrap().is_none(), "nor of those written here, one of them refused");
    s.fetched(space, Seq(1), &[before], &[], &[], false).unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap(), "an answer from before the change isn't taken");
    s.fetched(space, Seq(2), &[server.records[&id].clone()], &[], &[], false).unwrap();
    assert_eq!((title_of(&s, space, id), likes(&s, space, id)), ("ride".into(), Value::I64(1)));
}

#[test]
fn a_schema_that_loads_by_recency_again_keeps_a_private_record_changed_meanwhile() {
    let start = 1_600_000_000_000;
    let app = App::new("again", SpaceMode::Private, start);
    let (space, id, later) = (app.space, RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let mut server = Server::default();
    take_private(&mut app.open(SCHEMA), space, &[server.change(space, start, vec![ride(id, "ride", start)])]);
    {
        // Nothing sealed for this schema names months, so the server can't hand this change back.
        let mut s = app.open(&version(2, ""));
        take_private(&mut s, space, &[server.change(space, start + 1, vec![like(id)])]);
    }
    let mut s = app.open(&version(3, "{ instant_within = \"90d\", by = \"started\" }"));
    take_private(&mut s, space, &[server.change(space, start + 2, vec![ride(later, "later", start)])]);
    app.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(!s.is_evicted(space, "ride", id).unwrap());
    assert_eq!(likes(&s, space, id), Value::I64(1));
    assert!(s.is_evicted(space, "ride", later).unwrap(), "one made since is let go of");
}

#[test]
fn a_schema_that_gains_load_keeps_the_private_records_already_there() {
    let start = 1_600_000_000_000;
    let app = App::new("gains", SpaceMode::Private, start);
    let (space, id, later) = (app.space, RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let mut server = Server::default();
    let made = server.change(space, start, vec![ride(id, "ride", start)]);
    take_private(&mut app.open(&version(1, "")), space, &[made]);
    let mut s = app.open(&version(2, "{ instant_within = \"90d\", by = \"started\" }"));
    let more = [
        server.change(space, start + 1, vec![like(id)]),
        server.change(space, start + 2, vec![ride(later, "later", start)]),
    ];
    take_private(&mut s, space, &more);
    app.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(!s.is_evicted(space, "ride", id).unwrap(), "its create named no month");
    assert!(s.is_evicted(space, "ride", later).unwrap());
    fetched_changes(&mut s, space, Seq(3), &more, &[(RIDE, later)], false).unwrap();
    assert_eq!(title_of(&s, space, later), "later");
}

#[test]
fn a_private_record_a_schema_dates_or_keeps_otherwise_comes_back_whole() {
    let start = 1_600_000_000_000;
    for (name, load, kept) in [
        ("window", "{ instant_within = \"150d\", by = \"started\" }", true),
        ("by", "{ instant_within = \"90d\", by = \"likes\" }", false),
    ] {
        let app = App::new(name, SpaceMode::Private, start);
        let (space, id) = (app.space, RecordId::new_v7(start));
        let mut server = Server::default();
        let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
        {
            let mut s = app.open(SCHEMA);
            take_private(&mut s, space, &log);
            app.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
            s.evict_old().unwrap();
        }
        let mut s = app.open(&version(2, load));
        s.evict_old_if_due().unwrap();
        assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)], "{name}");
        log.push(server.change(space, start + 1, vec![like(id)]));
        take_private(&mut s, space, &log[1..]);
        fetched_changes(&mut s, space, Seq(2), &log, &[(RIDE, id)], false).unwrap();
        assert_eq!((title_of(&s, space, id), likes(&s, space, id)), ("ride".into(), Value::I64(1)), "{name}");
        // Dated by its likes now, it is old again: it goes once more, and isn't asked for over and over.
        s.evict_old().unwrap();
        assert_eq!(s.is_evicted(space, "ride", id).unwrap(), !kept, "{name}");
        s.evict_old().unwrap();
        assert!(s.due_fetches(10).unwrap().is_empty(), "{name}");
    }
}

#[test]
fn an_evicted_record_waits_while_the_schema_doesnt_have_its_collection() {
    let start = 1_600_000_000_000;
    let app = App::new("removed", SpaceMode::Private, start);
    let (space, id) = (app.space, RecordId::new_v7(start));
    let mut server = Server::default();
    let log = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![like(id)]),
        server.change(space, start + 2, vec![set_started(id, start + 100 * DAY)]),
    ];
    {
        let mut s = app.open(SCHEMA);
        take_private(&mut s, space, &log[..2]);
        app.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap());
        take_private(&mut s, space, &log[2..]);
        assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
    }
    {
        let without = "version = 2\n[collections.note]\nid = 3\nfields = { at = { tag = 1, type = \"i64\" } }\n";
        let mut s = app.open(without);
        s.evict_old().unwrap();
        assert!(s.due_fetches(10).unwrap().is_empty(), "nothing here could make it again");
        // Asked for by the schema before, answered under this one: it isn't made again without its fields.
        fetched_changes(&mut s, space, Seq(3), &log, &[(RIDE, id)], false).unwrap();
        assert_eq!((rows(&s, "_ts_evicted"), rows(&s, "_ts_base")), (1, 0));
        apply_months(&mut s, space, &[server.change(space, start + 3, vec![like(id)])], &[], &[BTreeSet::new()])
            .unwrap();
    }
    let mut s = app.open(&version(3, ""));
    assert!(s.get(space, "ride", id).unwrap().is_none());
    s.evict_old().unwrap();
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
    fetched_changes(&mut s, space, Seq(4), &log, &[(RIDE, id)], false).unwrap();
    assert_eq!((title_of(&s, space, id), likes(&s, space, id)), ("ride".into(), Value::I64(2)));
}

/// A private space's record evicted by a device that then learns of a server restore: the ride made by `made`'s first
/// change, with `made` applied, the rest of them after the hourly prune of the applied ids. `wall` is 100 days on.
fn evicted_then_restored(made: &[(Seq, ChangeSet)], start: u64, id: RecordId) -> (Store, Arc<Wall>, SpaceId) {
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    s.note_backend_epoch([1; 16]).unwrap();
    take_private(&mut s, space, &made[..1]);
    take_private(&mut s, space, &made[1..]);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());
    s.note_backend_epoch([2; 16]).unwrap();
    (s, wall, space)
}

/// How many rows of `table` the device keeps.
fn rows(s: &Store, table: &str) -> i64 {
    match s.query(&format!("SELECT count(*) FROM {table}"), &[]).unwrap()[0][0] {
        Value::I64(n) => n,
        ref v => panic!("{v:?}"),
    }
}

fn set_title(id: RecordId, title: &str) -> Op {
    Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: Value::from(title) }
}

fn set_started(id: RecordId, at: u64) -> Op {
    Op::Set { coll: RIDE, rec: id, tag: FieldTag(2), value: Value::I64(at as i64) }
}

/// A server restore loses a change, and its author pushes it again after the record came back without it: it applies to
/// that record, once, and not again to the others it touches.
#[test]
fn a_change_a_restore_lost_applies_to_a_record_that_came_back_without_it() {
    let start = 1_600_000_000_000;
    let space = SpaceId::new_v7(1);
    let (id, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let mut server = Server::default();
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start), ride(other, "other", start + 60 * DAY)]),
        server.change(space, start + 1, vec![like(id), like(other), set_title(id, "edited"), chunk(id, start, 5)]),
        server.change(space, start + 2, vec![chunk(id, start + 10_000, 5)]),
        server.change(space, start + 3, vec![set_title(id, "last")]),
    ];
    // The open answered before the log was read again, or after; the record may leave once more before they come.
    for (read_first, left_again) in [(false, false), (true, false), (false, true)] {
        let (mut s, wall, space) = evicted_then_restored(&made, start, id);
        let restored = &made[..1];
        if read_first {
            take_private(&mut s, space, restored);
        }
        fetched_changes(&mut s, space, Seq(1), restored, &[(RIDE, id)], true).unwrap();
        assert_eq!((title_of(&s, space, id), likes(&s, space, id)), ("ride".into(), Value::Null));
        if !read_first {
            take_private(&mut s, space, restored);
        }
        // A second restore forgets nothing of what is missing.
        s.note_backend_epoch([3; 16]).unwrap();
        take_private(&mut s, space, restored);
        if left_again {
            wall.0.store(start + 110 * DAY, Ordering::Relaxed);
            s.evict_old().unwrap();
            assert!(s.is_evicted(space, "ride", id).unwrap());
        }
        take_private(&mut s, space, &made[1..]);
        if left_again {
            fetched_changes(&mut s, space, Seq(4), restored, &[(RIDE, id)], true).unwrap();
            assert!(s.is_evicted(space, "ride", id).unwrap(), "they are asked for again");
            fetched_changes(&mut s, space, Seq(4), &made, &[(RIDE, id)], true).unwrap();
        }
        // The log read once more: nothing counts twice.
        s.note_backend_epoch([4; 16]).unwrap();
        take_private(&mut s, space, &made);
        assert_eq!((title_of(&s, space, id), points(&s, space, id)), ("last".into(), 10), "{read_first} {left_again}");
        assert_eq!((likes(&s, space, id), likes(&s, space, other)), (Value::I64(1), Value::I64(1)));
    }
}

/// The same for this device's own change, which it pushes again itself.
#[test]
fn an_own_change_a_restore_lost_applies_to_a_record_that_came_back_without_it() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    let mut server = Server::default();
    let made = vec![server.change(SpaceId::new_v7(1), start, vec![ride(id, "ride", start)])];
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    s.note_backend_epoch([1; 16]).unwrap();
    take_private(&mut s, space, &made);
    s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
    let own = s.pending(space, 1).unwrap().remove(0);
    s.ack(own.change_id, Seq(2)).unwrap();
    wall.0.store(start + 95 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    assert!(s.is_evicted(space, "ride", id).unwrap());
    s.note_backend_epoch([2; 16]).unwrap();
    fetched_changes(&mut s, space, Seq(1), &made, &[(RIDE, id)], true).unwrap();
    take_private(&mut s, space, &made);
    s.ack(own.change_id, Seq(2)).unwrap();
    take_private(&mut s, space, &[(Seq(2), own)]);
    assert_eq!(likes(&s, space, id), Value::I64(1));
}

/// Once the restored log brings a change again, an answer must hold it as before, whether the record was away or here
/// meanwhile.
#[test]
fn a_change_the_restored_log_has_is_owed_again() {
    let start = 1_600_000_000_000;
    let space = SpaceId::new_v7(1);
    let id = RecordId::new_v7(start);
    let mut server = Server::default();
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![like(id)]),
    ];
    for here in [false, true] {
        let (mut s, wall, space) = evicted_then_restored(&made, start, id);
        if here {
            fetched_changes(&mut s, space, Seq(2), &made, &[(RIDE, id)], true).unwrap();
            s.note_backend_epoch([3; 16]).unwrap();
        }
        take_private(&mut s, space, &made);
        wall.0.store(start + 200 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap());
        fetched_changes(&mut s, space, Seq(2), &made[..1], &[(RIDE, id)], true).unwrap();
        assert!(s.is_evicted(space, "ride", id).unwrap(), "{here}");
        fetched_changes(&mut s, space, Seq(2), &made, &[(RIDE, id)], true).unwrap();
        assert_eq!(likes(&s, space, id), Value::I64(1), "{here}");
    }
}

/// A record that came back without a change takes it later whatever schema the device has by then.
#[test]
fn a_change_a_restore_lost_applies_after_a_schema_drops_load() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    for back_before in [true, false] {
        let app = App::new(if back_before { "lost-before" } else { "lost-after" }, SpaceMode::Private, start);
        let space = app.space;
        let mut server = Server::default();
        let made = vec![
            server.change(space, start, vec![ride(id, "ride", start)]),
            server.change(space, start + 1, vec![like(id)]),
        ];
        let back = |s: &mut Store| fetched_changes(s, space, Seq(1), &made[..1], &[(RIDE, id)], true).unwrap();
        {
            let mut s = app.open(SCHEMA);
            s.note_backend_epoch([1; 16]).unwrap();
            take_private(&mut s, space, &made);
            app.wall.0.store(start + 100 * DAY, Ordering::Relaxed);
            s.evict_old().unwrap();
            s.note_backend_epoch([2; 16]).unwrap();
            if back_before {
                back(&mut s);
            }
        }
        let mut s = app.open(&version(2, ""));
        if !back_before {
            back(&mut s);
        }
        assert_eq!(likes(&s, space, id), Value::Null);
        for _ in 0..2 {
            take_private(&mut s, space, &made);
            assert_eq!(likes(&s, space, id), Value::I64(1), "{back_before}");
            s.note_backend_epoch([s.backend_epoch().unwrap().unwrap()[0] + 1; 16]).unwrap();
        }
        assert_eq!(rows(&s, "_ts_owed WHERE lost <> 2"), 0, "nothing is asked for any more");
    }
}

/// A restored log brings a change again that no longer names its month: the server can't hand it back, so the device
/// keeps it for the evicted record, and keeps a held one whole.
#[test]
fn a_change_a_restored_log_brings_without_its_month_is_kept() {
    let start = 1_600_000_000_000;
    let space = SpaceId::new_v7(1);
    let id = RecordId::new_v7(start);
    let mut server = Server::default();
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![like(id)]),
        server.change(space, start + 2, vec![chunk(id, start, 5)]),
    ];
    // Which of them comes back so: the like, the track or the create.
    for n in 0..3 {
        let answer: Vec<_> = made.iter().enumerate().filter(|(i, _)| *i != n).map(|(_, c)| c.clone()).collect();
        for held in [false, true] {
            let (mut s, wall, space) = evicted_then_restored(&made, start, id);
            if held {
                fetched_changes(&mut s, space, Seq(3), &made, &[(RIDE, id)], true).unwrap();
            }
            let mut named = indexed(&s, &made);
            named[n].clear();
            apply_months(&mut s, space, &made, &[], &named).unwrap();
            wall.0.store(start + 200 * DAY, Ordering::Relaxed);
            s.evict_old().unwrap();
            assert_eq!(s.is_evicted(space, "ride", id).unwrap(), !held, "{n}: a held one stays whole");
            fetched_changes(&mut s, space, Seq(3), &answer, &[(RIDE, id)], true).unwrap();
            assert_eq!((title_of(&s, space, id), likes(&s, space, id)), ("ride".into(), Value::I64(1)), "{n} {held}");
            assert_eq!(points(&s, space, id), 5, "{n} {held}");
        }
    }
}

/// Of the changes an answer gives under one id, a record takes what the log applied: the one this device knows it by,
/// else the first.
#[test]
fn of_an_answers_changes_under_one_id_a_record_takes_the_one_the_log_applied() {
    let start = 1_600_000_000_000;
    let mut server = Server::default();
    let space = SpaceId::new_v7(1);
    let (id, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let mut made = vec![
        server.change(space, start, vec![ride(id, "ride", start), ride(other, "other", start)]),
        server.change(space, start + 2, vec![like(id), set_title(id, "first")]),
        server.change(space, start + 3, vec![like(id), set_title(id, "second")]),
        server.change(space, start + 4, vec![set_title(other, "first")]),
        server.change(space, start + 5, vec![set_title(id, "third")]),
    ];
    made[2].1.change_id = made[1].1.change_id;
    made[4].1.change_id = made[3].1.change_id;
    // All before the record went; or after; or the answer is ahead of the log.
    for (before, after) in [(5, 5), (1, 5), (1, 1)] {
        let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
        take_private(&mut s, space, &made[..before]);
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        take_private(&mut s, space, &made[before..after]);
        fetched_changes(&mut s, space, Seq(5), &made, &[(RIDE, id), (RIDE, other)], true).unwrap();
        assert!(!s.is_evicted(space, "ride", id).unwrap(), "{before} {after}");
        take_private(&mut s, space, &made[after..]);
        assert_eq!(
            (title_of(&s, space, id), likes(&s, space, id)),
            ("first".into(), Value::I64(1)),
            "{before} {after}"
        );
        assert_eq!(title_of(&s, space, other), "first");
    }
    // One the log didn't bring, at a lower seq than the one it did, doesn't take its place.
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    take_private(&mut s, space, &[made[0].clone(), made[2].clone()]);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let (_, unlogged) = server.change(space, start + 9, vec![set_title(id, "unlogged")]);
    let unlogged = (Seq(2), ChangeSet { change_id: made[2].1.change_id, ..unlogged });
    let answer = [made[0].clone(), unlogged, made[2].clone()];
    fetched_changes(&mut s, space, Seq(3), &answer, &[(RIDE, id)], true).unwrap();
    assert_eq!((title_of(&s, space, id), likes(&s, space, id)), ("second".into(), Value::I64(1)));
}

/// The log applies one change per id, so chunks a second one under it holds stay out of a record held here, as they do
/// on devices that never let it go.
#[test]
fn chunks_of_a_second_change_under_one_id_stay_out() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let mut made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![chunk(id, start, 5)]),
        server.change(space, start + 2, vec![chunk(id, start + 10_000, 3)]),
    ];
    made[2].1.change_id = made[1].1.change_id;
    take_private(&mut s, space, &made[..1]);
    take_private(&mut s, space, &made[1..]);
    assert_eq!(points(&s, space, id), 5);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    // Nor does one without its month, for the evicted record.
    apply_months(&mut s, space, &[(Seq(4), made[2].1.clone())], &[], &[]).unwrap();
    fetched_changes(&mut s, space, Seq(4), &made, &[(RIDE, id)], true).unwrap();
    assert_eq!(points(&s, space, id), 5);
}

/// A change kept for an evicted record stands for its id: an answer's other chunks under it, though they come first,
/// stay out.
#[test]
fn chunks_kept_for_an_evicted_record_stand_for_their_change() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let made = server.change(space, start, vec![ride(id, "ride", start)]);
    let (_, mut other) = server.change(space, start + 1, vec![chunk(id, start + 10_000, 3)]);
    let kept = server.change(space, start + 2, vec![chunk(id, start, 5)]);
    other.change_id = kept.1.change_id;
    take_private(&mut s, space, std::slice::from_ref(&made));
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    apply_months(&mut s, space, &[kept], &[], &[]).unwrap();
    fetched_changes(&mut s, space, Seq(3), &[made, (Seq(2), other)], &[(RIDE, id)], true).unwrap();
    assert_eq!(points(&s, space, id), 5);
}

/// What the server owes is kept only for a record that may be evicted or is, up to a bound; past it the record stays.
#[test]
fn what_the_server_owes_for_a_record_is_bounded() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let [busy, quiet, away, unnamed] = [0, 1, 2, 3].map(|n| RecordId::new_v7(start + n));
    let log = [busy, quiet, away, unnamed].map(|id| server.change(space, start, vec![ride(id, "ride", start)]));
    let mut many = |id, n: u64| -> Vec<_> { (0..n).map(|_| server.change(space, start + 1, vec![like(id)])).collect() };
    take_private(&mut s, space, &log);
    // One change names no month: nothing is owed for that record then, nor from then on.
    take_private(&mut s, space, &many(unnamed, 3));
    assert_eq!(rows(&s, "_ts_owed"), 3);
    apply_months(&mut s, space, &many(unnamed, 1), &[], &[]).unwrap();
    take_private(&mut s, space, &many(unnamed, 3));
    assert_eq!(rows(&s, "_ts_owed"), 0);

    take_private(&mut s, space, &many(quiet, 200));
    take_private(&mut s, space, &many(busy, 2000));
    assert_eq!(rows(&s, "_ts_owed"), 200, "none for the busy one");
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let gone = |s: &Store| [busy, quiet, away, unnamed].map(|id| s.is_evicted(space, "ride", id).unwrap());
    assert_eq!(gone(&s), [false, true, true, false]);

    // Past the bound while it is away: it is due, and stays once it is back.
    let mut whole = vec![log[2].clone()];
    whole.extend(many(away, 300));
    take_private(&mut s, space, &whole[1..257]);
    assert!(s.due_fetches(10).unwrap().is_empty());
    let past = indexed(&s, &whole[257..]);
    let tags = apply_months(&mut s, space, &whole[257..], &[], &past).unwrap();
    assert!(tags.records[&(space, RIDE)].contains(&away), "whoever fetches due records hears of it");
    assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, away)]);
    let as_of = whole.last().unwrap().0;
    fetched_changes(&mut s, space, as_of, &whole, &[(RIDE, away)], false).unwrap();
    assert_eq!(likes(&s, space, away), Value::I64(300));
    assert_eq!(rows(&s, "_ts_owed"), 200);
    s.evict_old().unwrap();
    assert_eq!(gone(&s), [false, true, false, false]);

    // A device that leaves the space keeps none.
    s.set_grants(AccountId::new_random(), &[]).unwrap();
    for table in ["_ts_owed", "_ts_bucketed", "_ts_stash", "_ts_evicted"] {
        assert_eq!(rows(&s, table), 0, "{table}");
    }
}

/// A record that comes back with a change the server can't hand back stays, and nothing is owed for it any more.
#[test]
fn nothing_is_owed_for_a_record_that_came_back_to_stay() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![like(id)]),
    ];
    take_private(&mut s, space, &made);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    apply_months(&mut s, space, &[server.change(space, start + 2, vec![like(id)])], &[], &[]).unwrap();
    assert_eq!((rows(&s, "_ts_owed"), rows(&s, "_ts_stash")), (1, 1));
    fetched_changes(&mut s, space, Seq(3), &made, &[(RIDE, id)], false).unwrap();
    assert_eq!(likes(&s, space, id), Value::I64(2));
    assert_eq!((rows(&s, "_ts_owed"), rows(&s, "_ts_stash")), (0, 0));
}

/// Past the bound each further change makes an evicted record due again, and an answer must hold all of them: another
/// change doesn't make up for one it misses.
#[test]
fn an_evicted_record_past_the_bound_comes_back_only_whole() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    take_private(&mut s, space, &log);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let away = |s: &Store| s.is_evicted(space, "ride", id).unwrap();
    let due = |s: &Store| !s.due_fetches(10).unwrap().is_empty();
    for n in 0..400 {
        let c = server.change(space, start + n, vec![like(id)]);
        let named = indexed(&s, std::slice::from_ref(&c));
        let tags = apply_months(&mut s, space, std::slice::from_ref(&c), &[], &named).unwrap();
        log.push(c);
        assert_eq!((due(&s), !tags.records.is_empty()), (n >= 256, n >= 256), "{n}");
        // Answers that miss the last one, whichever it is: not due again until another change comes.
        fetched_changes(&mut s, space, Seq(server.seq), &log[..log.len() - 1], &[(RIDE, id)], false).unwrap();
        assert!(away(&s) && !due(&s), "{n}");
    }
    let held = server.change(space, start, vec![like(id)]);
    let body = Quarantined { space, seq: held.0, change_id: held.1.change_id, reason: "key".into(), body: vec![] };
    apply_months(&mut s, space, &[], &[body], &[]).unwrap();
    let ahead = server.change(space, start, vec![like(id)]);
    for missing in [100, 300] {
        let mut answer = log.clone();
        answer.remove(missing);
        answer.extend([held.clone(), ahead.clone()]);
        fetched_changes(&mut s, space, Seq(server.seq), &answer, &[(RIDE, id)], false).unwrap();
        assert!(away(&s), "{missing}");
    }
    // The held one opens: it must be there too.
    take_private(&mut s, space, std::slice::from_ref(&held));
    fetched_changes(&mut s, space, Seq(server.seq), &log, &[(RIDE, id)], false).unwrap();
    assert!(away(&s));
    log.push(held);
    fetched_changes(&mut s, space, Seq(server.seq), &log, &[(RIDE, id)], false).unwrap();
    assert_eq!(likes(&s, space, id), Value::I64(401));
    s.evict_old().unwrap();
    assert!(!away(&s) && rows(&s, "_ts_owed") == 0, "it stays, and nothing is asked for any more");
}

/// Past the bound too, an answer must hold this device's own change as soon as the server took it; and a change a server
/// restore lost applies once it is pushed again to the record that came back without it.
#[test]
fn past_the_bound_own_changes_are_owed_and_what_a_restore_lost_applies() {
    let start = 1_600_000_000_000;
    let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
    s.note_backend_epoch([1; 16]).unwrap();
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    let mut log = vec![server.change(space, start, vec![ride(id, "ride", start)])];
    take_private(&mut s, space, &log);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    log.extend((0..300).map(|n| server.change(space, start + n, vec![like(id)])));
    take_private(&mut s, space, &log[1..]);
    s.write(space, |w| w.add("ride", id, "likes", 1)).unwrap();
    let own = s.pending(space, 1).unwrap().remove(0);
    s.ack(own.change_id, Seq(302)).unwrap();
    let away = |s: &Store| s.is_evicted(space, "ride", id).unwrap();
    fetched_changes(&mut s, space, Seq(302), &log, &[(RIDE, id)], false).unwrap();
    assert!(away(&s), "a server that leaves the acked one out of its answer");

    // The restored server lost its last like and the own one.
    s.note_backend_epoch([2; 16]).unwrap();
    take_private(&mut s, space, &log[..300]);
    fetched_changes(&mut s, space, Seq(300), &log[..299], &[(RIDE, id)], false).unwrap();
    assert!(away(&s), "its log brought the one left out");
    fetched_changes(&mut s, space, Seq(300), &log[..300], &[(RIDE, id)], false).unwrap();
    assert_eq!(likes(&s, space, id), Value::I64(299));
    let mut again = vec![log[300].clone(), (Seq(302), own)];
    take_private(&mut s, space, &again);
    assert_eq!(likes(&s, space, id), Value::I64(301));
    // Read once more, nothing counts twice.
    for c in &mut again {
        c.0 = Seq(c.0.0 + 2);
    }
    take_private(&mut s, space, &again);
    assert_eq!(likes(&s, space, id), Value::I64(301));
}

/// Chunks a server restore lost apply once pushed again to a record that was here when the server was restored, went
/// after and came back without them; also when it went once more before they came, whether they name its month or not.
#[test]
fn chunks_a_restore_lost_apply_to_a_record_that_went_after_it() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    for (left_again, named) in [(false, true), (true, true), (true, false)] {
        let (mut s, wall, space) = open_in(SCHEMA, start, SpaceMode::Private);
        let mut server = Server::default();
        let made = [
            server.change(space, start, vec![ride(id, "ride", start)]),
            server.change(space, start + 1, vec![chunk(id, start, 5)]),
        ];
        s.note_backend_epoch([1; 16]).unwrap();
        // Its applied id stays: the hourly prune ran with the first.
        take_private(&mut s, space, &made[..1]);
        take_private(&mut s, space, &made[1..]);
        s.note_backend_epoch([2; 16]).unwrap();
        take_private(&mut s, space, &made[..1]);
        wall.0.store(start + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        fetched_changes(&mut s, space, Seq(1), &made[..1], &[(RIDE, id)], !left_again).unwrap();
        assert_eq!((title_of(&s, space, id), points(&s, space, id)), ("ride".into(), 0));
        if left_again {
            s.evict_old().unwrap();
            assert!(s.is_evicted(space, "ride", id).unwrap());
        }
        let month = if named { indexed(&s, &made[1..]) } else { vec![] };
        apply_months(&mut s, space, &made[1..], &[], &month).unwrap();
        if left_again {
            let answer = if named { &made[..] } else { &made[..1] };
            fetched_changes(&mut s, space, Seq(2), answer, &[(RIDE, id)], true).unwrap();
        }
        assert_eq!(points(&s, space, id), 5, "{left_again} {named}");
    }
}

/// A server restore loses a delete, or a new date, and the record comes back without it and goes again: its marker
/// follows the change once the log brings it.
#[test]
fn a_change_a_restore_lost_moves_the_marker_of_a_record_that_went_again() {
    let start = 1_600_000_000_000;
    let id = RecordId::new_v7(start);
    for named in [true, false] {
        for trashed in [true, false] {
            let lost = if trashed { Op::Delete { coll: RIDE, rec: id } } else { set_started(id, start + DAY) };
            let mut server = Server::default();
            let space = SpaceId::new_v7(1);
            let made = vec![
                server.change(space, start, vec![ride(id, "ride", start)]),
                // The like keeps its applied id through the prune.
                server.change(space, start + 1, vec![lost, like(id)]),
            ];
            let (mut s, wall, space) = evicted_then_restored(&made, start, id);
            take_private(&mut s, space, &made[..1]);
            fetched_changes(&mut s, space, Seq(1), &made[..1], &[(RIDE, id)], false).unwrap();
            wall.0.store(start + 200 * DAY, Ordering::Relaxed);
            s.evict_old().unwrap();
            assert_eq!(s.evicted(space, "ride", 0).unwrap(), vec![(id, start as i64)]);
            let month = if named { indexed(&s, &made[1..]) } else { vec![] };
            let tags = apply_months(&mut s, space, &made[1..], &[], &month).unwrap();
            if trashed {
                assert!(s.evicted(space, "ride", 0).unwrap().is_empty(), "in Trash");
            } else {
                assert_eq!(s.evicted(space, "ride", 0).unwrap(), vec![(id, (start + DAY) as i64)]);
                assert_eq!(s.due_fetches(10).unwrap()[&space], vec![(RIDE, id)]);
                assert!(tags.records[&(space, RIDE)].contains(&id));
            }
        }
    }
}

/// A `Reset` of a field that isn't resettable is skipped wherever it comes: it doesn't date an evicted record either.
#[test]
fn a_reset_of_a_plain_field_doesnt_date_an_evicted_record() {
    let start = 1_600_000_000_000;
    let schema = SCHEMA
        .replace("started = { tag = 2, type = \"i64\" }", "started = { tag = 2, type = \"i64\", merge = \"max\" }");
    let (mut s, wall, space) = open_in(&schema, start, SpaceMode::Private);
    let mut server = Server::default();
    let id = RecordId::new_v7(start);
    take_private(&mut s, space, &[server.change(space, start, vec![ride(id, "ride", start)])]);
    wall.0.store(start + 100 * DAY, Ordering::Relaxed);
    s.evict_old().unwrap();
    let value = Value::I64((start + 99 * DAY) as i64);
    let (_, mut reset) = server.change(space, start + 1, vec![]);
    reset.ops = vec![Op::Reset { coll: RIDE, rec: id, tag: FieldTag(2), generation: 1, value }];
    take_private(&mut s, space, &[(Seq(2), reset)]);
    assert_eq!(s.evicted(space, "ride", 0).unwrap(), vec![(id, start as i64)]);
    assert!(s.due_fetches(10).unwrap().is_empty());
}

/// A change pushed again after a restore applies to the record that lacks it, and to no other: the others count it
/// already, though a counter remembers only its latest changes. Nor does one whose chunks alone are missing.
#[test]
fn a_change_pushed_again_applies_only_where_it_is_missing() {
    let start = 1_600_000_000_000;
    let space = SpaceId::new_v7(1);
    let (id, other) = (RecordId::new_v7(start), RecordId::new_v7(start + 1));
    let mut server = Server::default();
    let mut made = vec![
        server.change(space, start, vec![ride(id, "ride", start), ride(other, "other", start + 60 * DAY)]),
        server.change(space, start + 1, vec![like(id), like(other)]),
        server.change(space, start + 2, vec![like(id), chunk(id, start, 5)]),
    ];
    // More likes than a counter remembers the changes of.
    made.extend((0..100).map(|n| server.change(space, start + 3 + n, vec![like(id), like(other)])));
    let (mut s, _, space) = evicted_then_restored(&made, start, id);
    // The restored server lost the second.
    let mut left = made.clone();
    let lost = left.remove(1);
    for (n, c) in left.iter_mut().enumerate() {
        c.0 = Seq(n as u64 + 1);
    }
    take_private(&mut s, space, &left[..2]);
    fetched_changes(&mut s, space, Seq(102), &left, &[(RIDE, id)], true).unwrap();
    take_private(&mut s, space, &left[2..]);
    assert_eq!((likes(&s, space, id), likes(&s, space, other)), (Value::I64(101), Value::I64(101)));
    // It comes, and the change with the track once more.
    take_private(&mut s, space, &[(Seq(103), lost.1), (Seq(104), left[1].1.clone())]);
    assert_eq!((likes(&s, space, id), likes(&s, space, other)), (Value::I64(102), Value::I64(101)));
    assert_eq!(points(&s, space, id), 5);
    // Nor in the confirmed state, which a refused write shows again.
    for rec in [id, other] {
        let ((), own) = s.write(space, |w| w.set("ride", rec, "title", "refused")).unwrap();
        s.reject(own.unwrap(), "denied", "").unwrap();
    }
    assert_eq!((likes(&s, space, id), likes(&s, space, other)), (Value::I64(102), Value::I64(101)));
}

/// A record that came back without a change takes it as any other when its applied id is gone: it isn't missing after.
#[test]
fn a_change_applied_anew_is_missing_no_more() {
    let start = 1_600_000_000_000;
    let space = SpaceId::new_v7(1);
    let id = RecordId::new_v7(start);
    let mut server = Server::default();
    let made = vec![
        server.change(space, start, vec![ride(id, "ride", start)]),
        server.change(space, start + 1, vec![set_title(id, "edited")]),
    ];
    // Whether it names its month, and whether the record is one to keep whole by then.
    for (named, whole) in [(false, false), (true, true)] {
        let (mut s, wall, space) = evicted_then_restored(&made, start, id);
        take_private(&mut s, space, &made[..1]);
        fetched_changes(&mut s, space, Seq(1), &made[..1], &[(RIDE, id)], true).unwrap();
        assert_eq!(rows(&s, "_ts_owed WHERE lost = 2 AND change <> zeroblob(16)"), 1);
        // The restored log goes on past the seq it had, and the hourly prune takes its applied id.
        wall.0.store(start + 101 * DAY, Ordering::Relaxed);
        let next = [(Seq(2), server.change(space, start + 2, vec![like(id)]).1)];
        let month = if whole { vec![] } else { indexed(&s, &next) };
        apply_months(&mut s, space, &next, &[], &month).unwrap();
        assert_eq!(rows(&s, "_ts_applied"), 1, "only the like's stays");
        let again = [(Seq(3), made[1].1.clone())];
        let month = if named { indexed(&s, &again) } else { vec![] };
        apply_months(&mut s, space, &again, &[], &month).unwrap();
        assert_eq!(title_of(&s, space, id), "edited");
        assert_eq!(rows(&s, "_ts_owed WHERE change <> zeroblob(16)"), 0, "{named} {whole}");
    }
}
