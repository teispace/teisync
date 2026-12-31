//! The read API: the backend reads every record; an account reads only what its access rules let through, a page at
//! a time, and the cursor stays right when records are left out; private spaces, non-members and collections that
//! live in the log are refused.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::Envelope;
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, FieldTag, Points, RecordId, SeriesKey, SpaceId, SystemClock, TenantId, Value,
};
use teisync_merge::{Op, Record};
use teisync_schema::Schema;
use teisync_server_core::{Access, MemberAccess, ROLE_READER, ROLE_WRITER, Reader, RecordsQuery, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceInfo, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, owner = { tag = 2, type = "text" } }
[collections.prefs]
id = 2
kind = "kv"
[collections.diary]
id = 3
privacy = "private"
fields = { body = { tag = 1, type = "text" } }
"#;
const NOTE: CollectionId = CollectionId(1);

/// Members read the space; a note is readable only by the account its `owner` field names (row-level rules).
struct OwnNotes;

impl Access for OwnNotes {
    fn can_read(&self, space: &SpaceInfo, member: Option<&Member>) -> bool {
        MemberAccess.can_read(space, member)
    }

    fn can_write(
        &self,
        space: &SpaceInfo,
        member: Option<&Member>,
        change: &Envelope,
    ) -> Result<(), (ErrorKind, String)> {
        MemberAccess.can_write(space, member, change)
    }

    fn can_read_record(&self, _space: &SpaceInfo, member: Option<&Member>, record: &Record) -> bool {
        let owner = record.get(FieldTag(2));
        member.is_some_and(|m| owner == Some(Value::from(m.account.to_string())))
    }
}

fn query(collection: &str, after: Option<RecordId>, limit: u32, deleted: bool) -> RecordsQuery<'_> {
    RecordsQuery { collection, after, limit, deleted }
}

fn ids(page: &teisync_server_core::RecordsPage) -> Vec<RecordId> {
    page.records.iter().map(|r| r.record.id).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accounts_read_what_their_rules_allow_and_the_backend_reads_all() {
    let path = std::env::temp_dir().join(format!("teisync-read-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server =
        Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock)).with_access(Arc::new(OwnNotes));
    let tenant = TenantId::new_random();
    let (alice, bob, stranger) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let space = SpaceId::new_v7(1);
    let members = vec![
        Member { account: alice, role: ROLE_WRITER, state: MemberState::Active },
        Member { account: bob, role: ROLE_READER, state: MemberState::Active },
    ];
    let ns = |id, mode| NewSpace {
        account: None,
        capped: false,
        id,
        kind: "notes".into(),
        mode,
        parent: None,
        created_ms: 1,
        members: members.clone(),
    };
    server.store().create_space(tenant, ns(space, SpaceMode::Readable)).await.unwrap();

    // Six notes, alternating owners; the last of alice's goes to Trash.
    let notes: Vec<RecordId> = (1..=6).map(RecordId::new_v7).collect();
    let ops = notes
        .iter()
        .enumerate()
        .map(|(i, &rec)| {
            let owner = if i % 2 == 0 { alice } else { bob };
            Op::Create {
                coll: NOTE,
                rec,
                fields: vec![(FieldTag(1), Value::from("a note")), (FieldTag(2), Value::from(owner.to_string()))],
            }
        })
        .collect();
    server.write_as_server(tenant, space, ops).await.unwrap();
    server.write_as_server(tenant, space, vec![Op::Delete { coll: NOTE, rec: notes[4] }]).await.unwrap();

    // The backend reads every live record, by name or by id, and Trash on request.
    let all = server.read_records(tenant, space, Reader::Backend, query("note", None, 100, false)).await.unwrap();
    assert_eq!(ids(&all), [notes[0], notes[1], notes[2], notes[3], notes[5]]);
    assert_eq!(all.next, None);
    let by_id = server.read_records(tenant, space, Reader::Backend, query("1", None, 100, true)).await.unwrap();
    assert_eq!(by_id.records.len(), 6);
    assert!(by_id.records[4].record.is_deleted());

    // The JSON names fields by the schema.
    let j = all.json(&schema);
    assert_eq!(j["collection"], "note");
    assert_eq!(j["records"][0]["id"], notes[0].to_string());
    assert_eq!(j["records"][0]["fields"]["body"], "a note");
    assert_eq!(j["records"][0]["fields"]["owner"], alice.to_string());
    assert_eq!(j["records"][0]["deleted"], false);

    // Alice reads only hers (one is in Trash), a page of one at a time; the cursor skips bob's notes correctly.
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page =
            server.read_records(tenant, space, Reader::Account(alice), query("note", after, 1, false)).await.unwrap();
        assert!(page.records.len() <= 1);
        seen.extend(ids(&page));
        match page.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(seen, [notes[0], notes[2]]);
    let hers =
        server.read_records(tenant, space, Reader::Account(alice), query("note", None, 100, true)).await.unwrap();
    assert_eq!(ids(&hers), [notes[0], notes[2], notes[4]]);
    let his = server.read_records(tenant, space, Reader::Account(bob), query("note", None, 100, false)).await.unwrap();
    assert_eq!(ids(&his), [notes[1], notes[3], notes[5]]);

    // Refusals.
    let refused = |reader, coll: &'static str, space| {
        let server = &server;
        async move { server.read_records(tenant, space, reader, query(coll, None, 10, false)).await.unwrap_err().kind() }
    };
    assert_eq!(refused(Reader::Account(stranger), "note", space).await, ErrorKind::Forbidden);
    assert_eq!(refused(Reader::Backend, "prefs", space).await, ErrorKind::Invalid);
    assert_eq!(refused(Reader::Backend, "diary", space).await, ErrorKind::Unsupported);
    assert_eq!(refused(Reader::Account(alice), "diary", space).await, ErrorKind::Unsupported);
    assert_eq!(refused(Reader::Backend, "nope", space).await, ErrorKind::NotFound);
    assert_eq!(refused(Reader::Backend, "note", SpaceId::new_v7(9)).await, ErrorKind::NotFound);
    let private = SpaceId::new_v7(2);
    server.store().create_space(tenant, ns(private, SpaceMode::Private)).await.unwrap();
    assert_eq!(refused(Reader::Backend, "note", private).await, ErrorKind::Unsupported);
    assert_eq!(refused(Reader::Account(alice), "note", private).await, ErrorKind::Unsupported);
    assert_eq!(refused(Reader::Account(stranger), "note", private).await, ErrorKind::Forbidden);
    let _ = std::fs::remove_file(&path);
}

/// Members read the space, and as each of the first `left` checks runs, a change comes in: after the read of the
/// space's head, before that of its records.
#[derive(Default)]
struct Busy {
    server: std::sync::OnceLock<Server<SqliteStore>>,
    like: std::sync::OnceLock<(TenantId, RecordId)>,
    left: std::sync::atomic::AtomicU32,
}

impl Access for Busy {
    fn can_read(&self, space: &SpaceInfo, member: Option<&Member>) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let left = self.left.load(Relaxed);
        if left > 0 {
            self.left.store(left - 1, Relaxed);
            let (server, &(tenant, rec)) = (self.server.get().unwrap(), self.like.get().unwrap());
            let like = Op::Add { coll: NOTE, rec, tag: FieldTag(2), delta: 1 };
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(server.write_as_server(tenant, space.id, vec![like]))
            })
            .unwrap();
        }
        MemberAccess.can_read(space, member)
    }

    fn can_write(
        &self,
        space: &SpaceInfo,
        member: Option<&Member>,
        change: &Envelope,
    ) -> Result<(), (ErrorKind, String)> {
        MemberAccess.can_write(space, member, change)
    }
}

/// A fetch by id says up to which change of the log its records hold: a change that comes in while it reads isn't in
/// a record past that, or a device would count it once more when its log brings it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetch_holds_the_log_up_to_its_seq_and_no_more() {
    let path = std::env::temp_dir().join(format!("teisync-read-{}.db", uuid::Uuid::new_v4()));
    let store = Arc::new(SqliteStore::open(&path).await.unwrap());
    store.migrate().await.unwrap();
    let schema = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
"#;
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    let busy = Arc::new(Busy::default());
    let plain = || Server::new(store.clone(), Some(schema.clone()), Arc::new(SystemClock));
    let server = plain().with_access(busy.clone());
    let (tenant, reader, space) = (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1));
    let new = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "notes".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account: reader, role: ROLE_READER, state: MemberState::Active }],
    };
    server.store().create_space(tenant, new).await.unwrap();
    let note = RecordId::new_v7(1);
    let create = Op::Create { coll: NOTE, rec: note, fields: vec![(FieldTag(1), Value::from("a note"))] };
    server.write_as_server(tenant, space, vec![create]).await.unwrap();
    assert!(busy.server.set(plain()).is_ok() && busy.like.set((tenant, note)).is_ok());

    for (came, reads) in [(0, 0), (1, 1), (3, 4)] {
        busy.left.store(came, std::sync::atomic::Ordering::Relaxed);
        let got = server.fetch_records(tenant, space, Reader::Account(reader), &[(NOTE, note)]).await.unwrap();
        // The create is seq 1, and each like after it one more.
        assert_eq!(got.as_of.0, 1 + reads, "{came} came in");
        let likes = got.records[0].get(FieldTag(2)).unwrap_or(Value::I64(0));
        assert_eq!(likes, Value::I64(i64::try_from(reads).unwrap()));
    }
    // The same of a record that one asked for redirects to: seqs 6 and 7, then the like.
    let old = RecordId::new_v7(2);
    let create = Op::Create { coll: NOTE, rec: old, fields: vec![(FieldTag(1), Value::from("a copy"))] };
    server.write_as_server(tenant, space, vec![create]).await.unwrap();
    server.write_as_server(tenant, space, vec![Op::Redirect { coll: NOTE, rec: old, to: note }]).await.unwrap();
    busy.left.store(1, std::sync::atomic::Ordering::Relaxed);
    let got = server.fetch_records(tenant, space, Reader::Account(reader), &[(NOTE, old)]).await.unwrap();
    assert_eq!((got.as_of.0, got.records.len()), (8, 2));
    assert_eq!(got.records[1].get(FieldTag(2)), Some(Value::I64(5)));
}

/// The same when the record's series are too long for the answer: a change that comes in while it is read has it read
/// again, and the series' parts hold the log up to the answer's seq.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetch_with_a_long_series_holds_the_log_up_to_its_seq() {
    const TRACK: CollectionId = CollectionId(2);
    let path = std::env::temp_dir().join(format!("teisync-read-{}.db", uuid::Uuid::new_v4()));
    let store = Arc::new(SqliteStore::open(&path).await.unwrap());
    store.migrate().await.unwrap();
    let schema = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
[collections.track]
id = 2
kind = "append"
parent = "note"
"#;
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    let busy = Arc::new(Busy::default());
    let plain = || Server::new(store.clone(), Some(schema.clone()), Arc::new(SystemClock));
    let server = plain().with_access(busy.clone());
    let (tenant, account, space) = (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1));
    let new = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "notes".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_READER, state: MemberState::Active }],
    };
    server.store().create_space(tenant, new).await.unwrap();
    let note = RecordId::new_v7(1);
    let create = Op::Create { coll: NOTE, rec: note, fields: vec![(FieldTag(1), Value::from("a note"))] };
    server.write_as_server(tenant, space, vec![create]).await.unwrap();
    // Steps no coding shortens: about 270 KB a chunk.
    let mut x = 1_u64;
    let mut noise = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as i64
    };
    let points = Points::new(2, (0..30_000).flat_map(|i| [i, noise()]).collect()).unwrap();
    let chunk = async || {
        server.append_series(tenant, space, SeriesKey { coll: TRACK, parent: note }, &points).await.unwrap();
    };
    for _ in 0..35 {
        chunk().await;
    }
    assert!(busy.server.set(plain()).is_ok() && busy.like.set((tenant, note)).is_ok());

    busy.left.store(1, std::sync::atomic::Ordering::Relaxed);
    let (page, rest) = server.begin_fetch(tenant, space, Reader::Account(account), &[(NOTE, note)]).await.unwrap();
    // The create, the chunks, and the like that came in.
    assert_eq!((page.as_of.0, page.records.len(), page.series.len()), (37, 1, 0));
    assert_eq!(page.records[0].get(FieldTag(2)), Some(Value::I64(1)));
    chunk().await;
    let (mut rest, mut seqs) = (rest.unwrap(), Vec::new());
    while let Some(part) = server.rest_of_series(tenant, space, &mut rest).await.unwrap() {
        seqs.extend(part.into_iter().map(|(seq, _)| seq.0));
    }
    seqs.sort_unstable();
    assert_eq!(seqs, (2..=36).collect::<Vec<_>>());
    let _ = std::fs::remove_file(&path);
}
