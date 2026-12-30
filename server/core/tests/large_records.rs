//! Reads of many large records answer a few MiB at a time: a page of the read API ends early with `next`, a fetch by id
//! says it left some out, a search still ranks every match, Trash still expires whole, and a window no frame can carry
//! is refused.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use teisync_client::{Incoming, Outgoing};
use teisync_foundation::{
    AccountId, Clock, CollectionId, DeviceId, ErrorKind, FieldTag, RecordId, SpaceId, SystemClock, TenantId, Value,
};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{Have, ROLE_READER, Reader, RecordsQuery, SearchQuery, Server};
use teisync_storage::{Member, MemberState, NewSpace, PAGE_BYTES, RecordKey, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
retention_days = 1
fts = ["title"]
fields = { title = { tag = 1, type = "text" }, body = { tag = 2, type = "text" } }
"#;
const NOTE: CollectionId = CollectionId(1);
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
    async fn of(notes: u64) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-large-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let server = Server::new(Arc::new(store), Some(schema), Arc::new(SystemClock));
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
        let notes: Vec<RecordId> = (1..=notes).map(RecordId::new_v7).collect();
        for &rec in &notes {
            // The last note says it once more, so it ranks first.
            let title = if Some(&rec) == notes.last() { "river river" } else { "river" };
            let fields = vec![(FieldTag(1), Value::from(title)), (FieldTag(2), Value::from("x".repeat(BODY)))];
            server.write_as_server(tenant, space, vec![Op::Create { coll: NOTE, rec, fields }]).await.unwrap();
        }
        Self { server, path, tenant, account, space, notes }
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
    let gone = (NOTE, RecordId::from_bytes([0; 16]));
    let mut left: Vec<_> = w.notes.iter().map(|&n| (NOTE, n)).chain([gone]).collect();
    let (mut got, mut removed, mut rounds) = (Vec::new(), Vec::new(), 0);
    loop {
        let page = w.server.fetch_records(w.tenant, w.space, reader, &left).await.unwrap();
        assert!(page.records.len() <= full);
        removed.extend(page.removed.iter().copied());
        let came: Vec<_> = page.records.iter().map(|r| (r.coll, r.id)).chain(page.removed).collect();
        left.retain(|k| !came.contains(k));
        got.extend(page.records.into_iter().map(|r| r.id));
        rounds += 1;
        assert_eq!(page.more, !left.is_empty());
        if !page.more {
            break;
        }
    }
    got.sort_unstable();
    assert_eq!((got, removed, rounds), (w.notes.clone(), vec![gone], 2));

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
    let hello = Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors: vec![], account: None };
    let (session, _) = w.server.hello(w.tenant, w.account, &hello).await.unwrap();
    let publish = async |notes: &[RecordId]| {
        let keys: Vec<RecordKey> = notes.iter().map(|&rec| RecordKey { coll: NOTE, rec }).collect();
        w.server.publish_window(w.tenant, "feed", "", w.space, &keys).await.unwrap();
    };
    let subscribe = async |have: Vec<u64>| {
        w.server.subscribe(&session, 1, "feed", &BTreeMap::new(), &Have::new(have, &[])).await.unwrap()
    };
    // More than one read's worth, newest first: every record, in the window's order.
    let order: Vec<RecordId> = w.notes[..12].iter().rev().copied().collect();
    publish(&order).await;
    let (reply, listed) = subscribe(vec![]).await;
    let Incoming::Window { ids, records, .. } = reply else { panic!("{reply:?}") };
    assert_eq!(ids.iter().map(|k| k.1).collect::<Vec<_>>(), order);
    assert_eq!(records.iter().map(|r| r.id).collect::<Vec<_>>(), order);
    assert_eq!(listed.len(), 12);

    let order: Vec<RecordId> = w.notes.iter().rev().copied().collect();
    publish(&order).await;
    let (reply, _) = subscribe(vec![]).await;
    assert!(matches!(reply, Incoming::StreamError { id: 1, kind: ErrorKind::TooLarge, .. }), "{reply:?}");
    // Records the device holds don't count: they aren't sent.
    let (reply, listed) = subscribe(listed).await;
    let Incoming::Window { ids, records, .. } = reply else { panic!("{reply:?}") };
    assert_eq!((ids.len(), records.len(), listed.len()), (19, 7, 19));
    w.close();
}
