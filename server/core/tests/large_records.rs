//! Reads of many large records answer a few MiB at a time: a page of the read API ends early with `next`, a fetch by id
//! says it left some out and never sends a record without its series, a search still ranks every match, Trash still
//! expires whole, and no reply is larger than the frame a device takes.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use teisync_client::{Incoming, Outgoing, SnapshotPos};
use teisync_foundation::{
    AccountId, Clock, CollectionId, DeviceId, ErrorKind, FieldTag, Points, RecordId, Seq, SeriesKey, SpaceId,
    SystemClock, TenantId, Value,
};
use teisync_merge::Op;
use teisync_proto::MAX_FRAME_BYTES;
use teisync_schema::Schema;
use teisync_server_core::{
    Config, FetchedRecords, Have, PAGE_ROOM, PageIn, ROLE_READER, ReadBy, Reader, RecordsQuery, SearchQuery,
    SeriesRange, Server, Session,
};
use teisync_storage::{Member, MemberState, NewSpace, PAGE_BYTES, RecordKey, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_wire::ServerCodec;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
retention_days = 1
fts = ["title"]
fields = { title = { tag = 1, type = "text" }, body = { tag = 2, type = "text" } }
[collections.track]
id = 2
kind = "append"
parent = "note"
[collections.wide]
id = 3
fields = { list = { tag = 1, type = "any" } }
[collections.setting]
id = 4
kind = "kv"
log = "latest"
"#;
const NOTE: CollectionId = CollectionId(1);
const TRACK: CollectionId = CollectionId(2);
const WIDE: CollectionId = CollectionId(3);
const SETTING: CollectionId = CollectionId(4);
/// A stream over the notes and the wide records, for a schema that adds rules to [`SCHEMA`].
const STREAMS: &str = r#"
[streams.titled]
collection = "note"
by = { title = "param:title" }
[streams.all_wide]
collection = "wide"
who = "anyone"
"#;
const BODY: usize = 900 << 10;

struct World {
    server: Server<SqliteStore>,
    path: std::path::PathBuf,
    tenant: TenantId,
    account: AccountId,
    space: SpaceId,
    /// In id order; each about 900 KiB.
    notes: Vec<RecordId>,
}

impl World {
    async fn empty(schema: &str, config: Config) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-large-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(schema).unwrap());
        let server = Server::new(Arc::new(store), Some(schema), Arc::new(SystemClock)).with_config(config);
        let (tenant, account, space) = (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1));
        let ns = NewSpace {
            account: None,
            capped: false,
            id: space,
            kind: "notes".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![Member { account, role: ROLE_READER, state: MemberState::Active }],
        };
        server.store().create_space(tenant, ns).await.unwrap();
        Self { server, path, tenant, account, space, notes: Vec::new() }
    }

    async fn of(notes: u64) -> Self {
        let mut w = Self::empty(SCHEMA, Config::default()).await;
        for n in 1..=notes {
            // The last note says it once more, so it ranks first.
            w.note(if n == notes { "river river" } else { "river" }, BODY).await;
        }
        w
    }

    async fn write(&self, op: Op) {
        self.server.write_as_server(self.tenant, self.space, vec![op]).await.unwrap();
    }

    /// A note after the others, with a body of `bytes`.
    async fn note(&mut self, title: &str, bytes: usize) -> RecordId {
        let rec = RecordId::new_v7(self.notes.len() as u64 + 1);
        let fields = vec![(FieldTag(1), Value::from(title)), (FieldTag(2), Value::from("x".repeat(bytes)))];
        self.write(Op::Create { coll: NOTE, rec, fields }).await;
        self.notes.push(rec);
        rec
    }

    /// Adds a chunk of about 300 KB to `note`'s track.
    async fn track(&self, note: RecordId) {
        // Steps no coding shortens.
        let mut x = 1_u64;
        let mut noise = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as i64
        };
        let values: Vec<i64> = (0..30_000_i64).flat_map(|i| [i, noise()]).collect();
        let points = Points::new(2, values).unwrap();
        let series = SeriesKey { coll: TRACK, parent: note };
        self.server.append_series(self.tenant, self.space, series, &points).await.unwrap();
    }

    /// `n` records of [`WIDE`], each a list that is 900 KiB stored and four times that in a frame.
    async fn wide(&self, n: u64) -> Vec<RecordId> {
        let recs: Vec<RecordId> = (1..=n).map(RecordId::new_v7).collect();
        for &rec in &recs {
            self.write(Op::Create { coll: WIDE, rec, fields: vec![(FieldTag(1), nulls())] }).await;
        }
        recs
    }

    async fn session(&self) -> Session {
        let hello = Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors: vec![], account: None };
        self.server.hello(self.tenant, self.account, &hello).await.unwrap().0
    }

    async fn publish(&self, coll: CollectionId, recs: &[RecordId]) {
        let keys: Vec<RecordKey> = recs.iter().map(|&rec| RecordKey { coll, rec }).collect();
        self.server.publish_window(self.tenant, "feed", "", self.space, &keys).await.unwrap();
    }

    /// Fetches `keys` as a device does: again for those not answered, until every one is. Each answer.
    async fn fetch(&self, keys: &[RecordId]) -> Vec<FetchedRecords> {
        let mut left: Vec<_> = keys.iter().map(|&n| (NOTE, n)).collect();
        let mut pages = Vec::new();
        while !left.is_empty() {
            let page =
                self.server.fetch_records(self.tenant, self.space, Reader::Account(self.account), &left).await.unwrap();
            let before = left.len();
            left.retain(|k| !page.removed.contains(k) && !page.records.iter().any(|r| (r.coll, r.id) == *k));
            assert!(left.len() < before, "each answer has something new");
            assert_eq!(page.more, !left.is_empty());
            pages.push(page);
        }
        pages
    }

    fn close(self) {
        drop(self.server);
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_records_come_a_few_mib_at_a_time() {
    let w = World::of(12).await;
    let reader = Reader::Account(w.account);
    let full = PAGE_BYTES as usize / BODY;
    assert!(full < w.notes.len());

    let read = |after| {
        w.server.read_records(
            w.tenant,
            w.space,
            reader,
            RecordsQuery { collection: "note", after, limit: 100, deleted: false },
        )
    };
    let first = read(None).await.unwrap();
    assert_eq!(first.records.iter().map(|r| r.record.id).collect::<Vec<_>>(), w.notes[..full]);
    assert_eq!(first.next, Some(w.notes[full - 1]));
    let rest = read(first.next).await.unwrap();
    assert_eq!(rest.records.iter().map(|r| r.record.id).collect::<Vec<_>>(), w.notes[full..]);
    assert_eq!(rest.next, None);

    // By id: what comes, what is gone, and that some are left; asking for those ends it.
    let gone = RecordId::from_bytes([0; 16]);
    let asked: Vec<_> = w.notes.iter().copied().chain([gone]).collect();
    let pages = w.fetch(&asked).await;
    let got: Vec<_> = pages.iter().map(|p| p.records.iter().map(|r| r.id).collect::<Vec<_>>()).collect();
    assert_eq!(got, [w.notes[..full].to_vec(), w.notes[full..].to_vec()]);
    assert_eq!(pages.iter().flat_map(|p| &p.removed).collect::<Vec<_>>(), [&(NOTE, gone)]);

    // A build of the index reads every record; every match is ranked, those past the first few MiB too.
    assert_eq!(w.server.build_search().await.unwrap().rows, w.notes.len() as u64);
    let query = SearchQuery { collection: "note", text: "river", limit: 2 };
    let hits = w.server.search_records(w.tenant, w.space, reader, query).await.unwrap().hits;
    assert_eq!(hits[0].record.record.id, w.notes[11]);
    assert_eq!((hits.len(), hits[1].record.record.id), (2, w.notes[0]));

    // Trash expires past the first few MiB of it.
    let ops = w.notes.iter().map(|&rec| Op::Delete { coll: NOTE, rec }).collect();
    w.server.write_as_server(w.tenant, w.space, ops).await.unwrap();
    let info = w.server.store().space(w.tenant, w.space).await.unwrap().unwrap();
    let later = SystemClock.now_ms() + 2 * 24 * 60 * 60 * 1000;
    assert_eq!(w.server.expire_trash(w.tenant, &info, later, 100).await.unwrap(), w.notes.len() as u64);
    w.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_window_past_a_frame_is_refused() {
    let w = World::of(19).await;
    let session = w.session().await;
    let subscribe = async |have: Vec<u64>| {
        w.server.subscribe(&session, 1, "feed", &BTreeMap::new(), &Have::new(have, &[])).await.unwrap()
    };
    // More than one read's worth, newest first: every record, in the window's order.
    let order: Vec<RecordId> = w.notes[..12].iter().rev().copied().collect();
    w.publish(NOTE, &order).await;
    let (reply, listed) = subscribe(vec![]).await;
    let Incoming::Window { ids, records, .. } = reply else { panic!("{reply:?}") };
    assert_eq!(ids.iter().map(|k| k.1).collect::<Vec<_>>(), order);
    assert_eq!(records.iter().map(|r| r.id).collect::<Vec<_>>(), order);
    assert_eq!(listed.listed.len(), 12);

    let order: Vec<RecordId> = w.notes.iter().rev().copied().collect();
    w.publish(NOTE, &order).await;
    let (reply, _) = subscribe(vec![]).await;
    assert!(matches!(reply, Incoming::StreamError { id: 1, kind: ErrorKind::TooLarge, .. }), "{reply:?}");
    // Records the device holds don't count: they aren't sent.
    let (reply, listed) = subscribe(listed.listed).await;
    let Incoming::Window { ids, records, .. } = reply else { panic!("{reply:?}") };
    assert_eq!((ids.len(), records.len(), listed.listed.len()), (19, 7, 19));
    w.close();
}

/// The chunks of `note`'s track in `page`.
fn chunks(page: &FetchedRecords, note: RecordId) -> usize {
    let of = |op: &&Op| op.series_chunk().is_some_and(|(k, _)| k.parent == note);
    page.series.iter().flat_map(|(_, set)| set.ops.iter().filter(of)).count()
}

/// A device takes whatever record an answer holds as back, so each comes with its series: one asked for that another's
/// redirect leads to, and one that wasn't asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetched_record_always_comes_with_its_series() {
    let mut w = World::empty(SCHEMA, Config::default()).await;
    let stands = w.note("stands", 10).await;
    for _ in 0..10 {
        w.note("large", BODY).await;
    }
    let duplicate = w.note("duplicate", 10).await;
    w.track(stands).await;
    w.write(Op::Redirect { coll: NOTE, rec: duplicate, to: stands }).await;

    let mut asked = vec![duplicate];
    asked.extend(&w.notes[1..11]);
    asked.push(stands);
    let mut whole = 0;
    for page in w.fetch(&asked).await {
        let came = page.records.iter().filter(|r| r.id == stands).count();
        assert_eq!(chunks(&page, stands), came, "the record and its track, or neither");
        whole += came;
    }
    assert_eq!(whole, 1);
    let page = w.fetch(&[duplicate]).await.remove(0);
    assert_eq!(page.records.iter().map(|r| r.id).collect::<Vec<_>>(), [duplicate, stands]);
    assert_eq!(chunks(&page, stands), 1);
    w.close();
}

/// A record's series counts before it is read: only the first record of an answer goes past the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_records_series_stays_within_an_answer() {
    let mut w = World::empty(SCHEMA, Config::default()).await;
    for _ in 0..3 {
        let note = w.note("ride", 10).await;
        for _ in 0..16 {
            w.track(note).await;
        }
    }
    let pages = w.fetch(&w.notes).await;
    assert_eq!(pages.iter().map(|p| p.records.len()).collect::<Vec<_>>(), [1, 1, 1]);
    assert!(pages.iter().zip(&w.notes).all(|(p, n)| chunks(p, *n) == 16));
    w.close();
}

/// Pages of the read API filled by rows it doesn't show: it stops once what it shows is a few MiB, and a duplicate
/// stays hidden however large the records that stand for its page's duplicates are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_read_api_counts_what_it_shows_and_hides_every_duplicate() {
    let mut w = World::empty(SCHEMA, Config::default()).await;
    // 12 rows a page: eight large notes and four in Trash; then two and two; then the rest.
    for n in 0..20 {
        let dead = (8..12).contains(&n) || (14..16).contains(&n);
        let rec = w.note("n", if dead { 10 } else { BODY }).await;
        if dead {
            w.write(Op::Delete { coll: NOTE, rec }).await;
        }
    }
    let read = |after, limit| {
        let query = RecordsQuery { collection: "note", after, limit, deleted: false };
        w.server.read_records(w.tenant, w.space, Reader::Backend, query)
    };
    let page = read(None, 12).await.unwrap();
    assert_eq!((page.records.len(), page.next), (10, Some(w.notes[15])));
    w.close();

    let mut w = World::empty(SCHEMA, Config::default()).await;
    for _ in 0..12 {
        w.note("stands", BODY).await;
    }
    for n in 0..12 {
        let rec = w.note("duplicate", 10).await;
        w.write(Op::Redirect { coll: NOTE, rec, to: w.notes[n] }).await;
    }
    let query = RecordsQuery { collection: "note", after: Some(w.notes[11]), limit: 12, deleted: false };
    let page = w.server.read_records(w.tenant, w.space, Reader::Backend, query).await.unwrap();
    assert_eq!((page.records.len(), page.next), (0, None));
    w.close();
}

/// A search answers its best hits as far as a few MiB go: a worse one never takes the place of a better one left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_searchs_hits_stop_at_a_few_mib() {
    // Read nine at a time, the first of these two with the second nine and the other after them, where it would fit.
    let mut w = World::of(18).await;
    let worse = "river and many more words than that";
    let small = [w.note(worse, 60 << 10).await, w.note(worse, 80 << 10).await];
    let query = SearchQuery { collection: "note", text: "river", limit: 1000 };
    let hits = w.server.search_records(w.tenant, w.space, Reader::Backend, query).await.unwrap().hits;
    let best: Vec<RecordId> = std::iter::once(w.notes[17]).chain(w.notes[..8].iter().copied()).collect();
    assert_eq!(hits.iter().map(|h| h.record.record.id).collect::<Vec<_>>(), best);
    assert!(small.iter().all(|s| !best.contains(s)));
    w.close();
}

/// A list that takes 900 KiB stored and four times that in a frame.
fn nulls() -> Value {
    Value::List(vec![Value::Null; BODY])
}

/// How many of them one frame takes.
const FIT: usize = 4;

/// Whether a device takes `reply`'s frame.
fn deliverable(reply: &Incoming) -> bool {
    ServerCodec::new().encode(reply.clone(), [0; 16]).unwrap().encoded_len() < MAX_FRAME_BYTES
}

/// Every reply fits the frame a device takes, however much larger its records are there than stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_reply_is_larger_than_a_frame() {
    // The largest pages a node may be set to send.
    let config = Config { pull_bytes: 8 << 20, ..Config::default() };
    let w = World::empty(&format!("{SCHEMA}{STREAMS}"), config).await;
    let recs = w.wide(6).await;
    for n in 0..6_u8 {
        w.write(Op::KvPut { coll: SETTING, key: vec![n], value: nulls(), expires_at: None }).await;
    }
    let session = w.session().await;

    // A window that fits comes; one that doesn't is refused, though its records are only 5 MiB stored.
    let none = Have::new(vec![], &[]);
    w.publish(WIDE, &recs[..4]).await;
    let (reply, _) = w.server.subscribe(&session, 1, "feed", &BTreeMap::new(), &none).await.unwrap();
    assert!(matches!(&reply, Incoming::Window { records, .. } if records.len() == 4) && deliverable(&reply));
    w.publish(WIDE, &recs).await;
    let (reply, _) = w.server.subscribe(&session, 1, "feed", &BTreeMap::new(), &none).await.unwrap();
    assert!(matches!(reply, Incoming::StreamError { kind: ErrorKind::TooLarge, .. }));

    // The log, page by page.
    let (mut after, mut seen) = (Seq::ZERO, 0);
    let mut pages = Vec::new();
    loop {
        let replies = w.server.pull(&session, w.space, after).await.unwrap();
        assert!(replies.iter().all(deliverable));
        let Some(Incoming::Changes { changes, .. }) = replies.first() else { panic!("no changes") };
        seen += changes.len();
        pages.push(changes.len());
        after = changes.last().unwrap().0;
        if replies.len() == 1 {
            break;
        }
    }
    assert_eq!(seen, 12);

    // A snapshot: the records, then the latest entries.
    let (mut at, mut records, mut entries, mut first) = (SnapshotPos::START, Vec::new(), 0, 0);
    loop {
        let reply = w.server.pull_snapshot(&session, w.space, after, at).await.unwrap().remove(0);
        assert!(deliverable(&reply));
        let Incoming::Snapshot { records: rows, kv, next, more, .. } = reply else { panic!("no snapshot") };
        records.extend(rows.into_iter().map(|r| r.id));
        entries += kv.len();
        if first == 0 {
            first = records.len();
        }
        at = next;
        if !more {
            break;
        }
    }
    assert_eq!((records, entries), (recs.clone(), 6));
    assert_eq!((pages[0], first), (FIT, FIT), "as many as fit");

    // A bucket.
    let answer = w.server.subscribe_rules(&session, 2, "all_wide", &BTreeMap::new(), &[], None).await.unwrap().unwrap();
    assert!(answer.msgs.iter().all(deliverable));
    let rows = |m: &Incoming| if let Incoming::Rows { records, .. } = m { records.len() } else { 0 };
    assert_eq!(answer.msgs.iter().map(rows).collect::<Vec<_>>(), [FIT, 2, 0]);
    w.close();
}

/// A stream added later is built from every record, past the first few MiB of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_streams_buckets_are_built_from_every_large_record() {
    let w = World::of(12).await;
    let schema = Arc::new(Schema::from_toml(&format!("{SCHEMA}{STREAMS}")).unwrap());
    let server = Server::new(Arc::new(SqliteStore::open(&w.path).await.unwrap()), Some(schema), Arc::new(SystemClock));
    assert_eq!(server.build_rules().await.unwrap().rows, 12);
    drop(server);
    w.close();
}

/// A track past an answer's 8 MiB comes in parts of about 1 MiB, the same however often it is read, chunks added since
/// left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_track_is_read_a_part_at_a_time() {
    let mut w = World::empty(SCHEMA, Config::default()).await;
    let (long, next) = (w.note("long", 10).await, w.note("next", 10).await);
    for _ in 0..35 {
        w.track(long).await;
    }
    let keys = [(NOTE, long), (NOTE, next)];
    let reader = Reader::Account(w.account);
    let (page, rest) = w.server.begin_fetch(w.tenant, w.space, reader, &keys).await.unwrap();
    assert_eq!((page.records.len(), page.series.len(), page.more), (1, 0, true));
    w.track(long).await;
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut rest = rest.clone().unwrap();
        let mut parts = Vec::new();
        while let Some(part) = w.server.rest_of_series(w.tenant, w.space, &mut rest).await.unwrap() {
            assert!(part.len() <= 4, "{} changes of about 270 KB in one part", part.len());
            parts.push(part);
        }
        seen.push(parts);
    }
    assert_eq!(seen[0].iter().map(Vec::len).sum::<usize>(), 35);
    assert!(seen[0].iter().flatten().all(|(seq, _)| *seq <= page.as_of));
    assert_eq!(seen[0], seen[1]);
    // All at once, it holds the same; a short one comes with its record.
    let whole = w.server.fetch_records(w.tenant, w.space, reader, &keys).await.unwrap();
    assert_eq!((whole.records.len(), whole.series.len()), (1, 36));
    let (page, rest) = w.server.begin_fetch(w.tenant, w.space, reader, &keys[1..]).await.unwrap();
    assert_eq!((page.records.len(), rest.is_none()), (1, true));
    w.close();
}

/// A series reads in the order of its chunks' numbers and ids, whatever order the log and the changes hold them in, and
/// the same a few points at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_series_reads_in_order_whatever_the_log_holds() {
    let mut w = World::empty(SCHEMA, Config::default()).await;
    let note = w.note("n", 10).await;
    let series = SeriesKey { coll: TRACK, parent: note };
    // Each change's chunk numbers.
    let changes: [&[u64]; 7] = [&[5, 1], &[7, 6, 2], &[4], &[3, 3, 9], &[1], &[8, 2], &[4, 5]];
    for (n, numbers) in changes.iter().enumerate() {
        let chunk = |(i, &seq): (usize, &u64)| {
            let key = i64::try_from(seq * 100).unwrap();
            let points = Points::new(2, vec![key, n as i64, key + 1, i as i64]).unwrap().encode();
            let series = Some(teisync_merge::SeriesChunk { parent: note, seq, points });
            Op::Append { coll: TRACK, rec: RecordId::new_v7(1), items: Vec::new(), series }
        };
        let ops = numbers.iter().enumerate().map(chunk).collect();
        w.server.write_as_server(w.tenant, w.space, ops).await.unwrap();
    }
    let read = async |range| w.server.read_series(w.tenant, w.space, series, range).await.unwrap();
    let whole = read(SeriesRange::default()).await;
    let order: Vec<_> = whole.parts.iter().map(|p| (p.seq, p.id)).collect();
    assert_eq!(order.len(), changes.iter().map(|c| c.len()).sum::<usize>());
    assert!(order.is_sorted() && !whole.more, "{order:?}");
    for limit in 1..=2 * order.len() + 1 {
        let part = read(SeriesRange { limit, ..SeriesRange::default() }).await;
        let points = |r: &teisync_server_core::SeriesRead| -> Vec<Vec<i64>> {
            r.parts.iter().flat_map(|p| p.points.rows().map(<[i64]>::to_vec).collect::<Vec<_>>()).collect()
        };
        let all = points(&whole);
        assert_eq!(points(&part), all[..limit.min(all.len())]);
        assert_eq!(part.more, limit < all.len());
    }
    let some = read(SeriesRange { from: Some(300), to: Some(501), limit: 3 }).await;
    assert_eq!((some.parts.iter().map(|p| p.seq).collect::<Vec<_>>(), some.more), (vec![3, 3], true));
    w.close();
}

/// A changed bucket is read a few pages at a time, as a subscription is: the answer says that more follow, and the next
/// one goes on from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_bucket_is_read_a_few_pages_at_a_time() {
    let w = World::empty(&format!("{SCHEMA}{STREAMS}"), Config { pull_rows: 1, ..Config::default() }).await;
    let recs: Vec<RecordId> = (1..=10).map(RecordId::new_v7).collect();
    for &rec in &recs {
        w.write(Op::Create { coll: WIDE, rec, fields: vec![] }).await;
    }
    let session = w.session().await;
    let none = BTreeMap::new();
    let first = w.server.subscribe_rules(&session, 1, "all_wide", &none, &[], None).await.unwrap().unwrap();
    let mut positions = first.positions;
    let only = Some((positions[0].0, positions[0].1));
    let mut answers = Vec::new();
    loop {
        let next = w.server.subscribe_rules(&session, 1, "all_wide", &none, &positions, only).await.unwrap().unwrap();
        positions = next.positions;
        let more = matches!(next.msgs.last(), Some(Incoming::Rows { more: true, .. }));
        answers.push((next.msgs.len(), more));
        if !more {
            break;
        }
    }
    assert_eq!(answers, [(4, true), (2, false)]);
    w.close();
}

/// What a pull reads fits what it holds, also where the log it asks for is gone and records come instead: 8 MiB of them
/// while there is room for that at once, so a small space takes a page or two; else what other pages a device pulls hold,
/// without waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pull_behind_the_log_reads_no_more_than_it_reserves() {
    const NOTES: &str = "version = 1\n[collections.note]\nid = 1\n\
                         fields = { title = { tag = 1, type = \"text\" }, body = { tag = 2, type = \"text\" } }\n";
    let mut w = World::empty(NOTES, Config::default()).await;
    for _ in 0..20 {
        w.note("n", BODY / 2).await;
    }
    w.server.store().prune(w.tenant, w.space, Seq(21)).await.unwrap();
    let session = w.session().await;
    let reads = w.server.reads();
    let by = |account| ReadBy::Account(w.tenant, account);
    // How many records each page has.
    let pages = async || {
        let mut ask = Outgoing::Pull { space: w.space, after: Seq::ZERO };
        let (mut got, mut sizes) = (Vec::new(), Vec::new());
        loop {
            let mut room = reads.reserve(by(w.account), w.server.room_for(&ask).unwrap()).await.unwrap();
            let page = w
                .server
                .handle_in(&session, ask, Some(PageIn { room: &mut room, snapshot: PAGE_BYTES }))
                .await
                .unwrap()
                .0;
            let [Incoming::Snapshot { upto, next, records, more, .. }] = &page[..] else { panic!("{page:?}") };
            let bytes: usize = records.iter().map(|r| postcard::to_stdvec(r).unwrap().len()).sum();
            assert!(3 * bytes as u64 <= room.bytes(), "{bytes} bytes read in {}", room.bytes());
            assert_eq!(reads.held(), room.bytes());
            sizes.push(records.len());
            got.extend(records.iter().map(|r| r.id));
            if !more {
                break;
            }
            ask = Outgoing::PullSnapshot { space: w.space, upto: *upto, after: *next };
        }
        assert_eq!(got, w.notes);
        sizes
    };
    assert_eq!(pages().await, [18, 2]);

    // Other accounts' large reads leave no room for such a page, but some for a small one.
    let mut others = Vec::new();
    while let Ok(room) = reads.reserve_within(by(AccountId::new_random()), PAGE_ROOM, Duration::ZERO).await {
        others.push(room);
    }
    let held = reads.held();
    let small = Outgoing::Pull { space: w.space, after: Seq::ZERO };
    let mut room = reads.reserve(by(w.account), w.server.room_for(&small).unwrap()).await.unwrap();
    let page =
        w.server.handle_in(&session, small, Some(PageIn { room: &mut room, snapshot: PAGE_BYTES })).await.unwrap().0;
    let [Incoming::Snapshot { records, more: true, .. }] = &page[..] else { panic!("{page:?}") };
    assert_eq!((records.len(), reads.held()), (2, held + w.server.pull_room()));
    w.close();
}
