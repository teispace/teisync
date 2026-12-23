//! Server search (#185): a collection's `fts` fields in readable and server spaces, matched as written or by key
//! (Devanagari and romanised forms), through the read API's readers and checks; fields the server may not index
//! never match; commits keep the index in step; a schema change builds it again at startup.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::Envelope;
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, FieldTag, RecordId, SpaceId, SystemClock, TenantId, Value,
};
use teisync_merge::{Op, Record};
use teisync_schema::Schema;
use teisync_server_core::{Access, MemberAccess, ROLE_READER, ROLE_WRITER, Reader, SearchQuery, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceInfo, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fts = ["title", "tags", "secret", "admins", "private_memo"]
[collections.note.fields]
title = { tag = 1, type = "text" }
owner = { tag = 2, type = "text" }
tags = { tag = 3, type = "set<text>" }
secret = { tag = 4, type = "text", class = "c3" }
admins = { tag = 5, type = "text", visibility = "roles:[1]" }
body = { tag = 6, type = "text" }
private_memo = { tag = 7, type = "text", local = true }
[collections.diary]
id = 3
privacy = "private"
fts = ["body"]
fields = { body = { tag = 1, type = "text" } }
[collections.plain]
id = 4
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

fn server(store: &Arc<SqliteStore>, schema: &str) -> Server<SqliteStore> {
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    Server::new(store.clone(), Some(schema), Arc::new(SystemClock)).with_access(Arc::new(OwnNotes))
}

async fn find(server: &Server<SqliteStore>, t: TenantId, s: SpaceId, reader: Reader, text: &str) -> Vec<RecordId> {
    let q = SearchQuery { collection: "note", text, limit: 20 };
    let mut ids: Vec<RecordId> =
        server.search_records(t, s, reader, q).await.unwrap().hits.into_iter().map(|h| h.record.record.id).collect();
    ids.sort();
    ids
}

fn create(rec: RecordId, owner: AccountId, fields: &[(u32, Value)]) -> Op {
    let mut fields: Vec<(FieldTag, Value)> = fields.iter().map(|(t, v)| (FieldTag(*t), v.clone())).collect();
    fields.push((FieldTag(2), Value::from(owner.to_string())));
    Op::Create { coll: NOTE, rec, fields }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_finds_both_scripts_for_whoever_may_read_and_follows_writes() {
    let path = std::env::temp_dir().join(format!("teisync-search-{}.db", uuid::Uuid::new_v4()));
    let store = Arc::new(SqliteStore::open(&path).await.unwrap());
    store.migrate().await.unwrap();
    let server = server(&store, SCHEMA);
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

    let notes: Vec<RecordId> = (1..=4).map(RecordId::new_v7).collect();
    let tags = Value::List(vec!["lake".into(), "boating".into()]);
    let ops = vec![
        create(notes[0], alice, &[(1, "Trip to Kathmandu".into())]),
        create(notes[1], bob, &[(1, "काठमाडौं उपत्यका".into())]),
        create(notes[2], alice, &[(1, "Pokhara".into()), (3, tags)]),
        create(notes[3], bob, &[(1, "nothing here".into()), (4, "diagnosis".into()), (5, "salary".into())]),
    ];
    server.write_as_server(tenant, space, ops).await.unwrap();
    let all = |text: &'static str| {
        let server = &server;
        async move { find(server, tenant, space, Reader::Backend, text).await }
    };

    // Either script finds both; prefixes while typing; every word must match; sets are searched.
    assert_eq!(all("kathmandu").await, [notes[0], notes[1]]);
    assert_eq!(all("काठमाडौं").await, [notes[0], notes[1]]);
    assert_eq!(all("kath").await, [notes[0], notes[1]]);
    assert_eq!(all("trip kathmandu ").await, [notes[0]]);
    assert_eq!(all("boating").await, [notes[2]]);
    assert_eq!(all("  ").await, Vec::<RecordId>::new());
    // Never a field of class c3 or c4, or with its own visibility (a search would reveal it to those who can't
    // see it); `local` fields never reach the server.
    assert_eq!(all("diagnosis").await, Vec::<RecordId>::new());
    assert_eq!(all("salary").await, Vec::<RecordId>::new());

    // An account finds only what it may read.
    assert_eq!(find(&server, tenant, space, Reader::Account(alice), "kathmandu").await, [notes[0]]);
    assert_eq!(find(&server, tenant, space, Reader::Account(bob), "kathmandu").await, [notes[1]]);

    // The JSON names fields by the schema.
    let q = SearchQuery { collection: "note", text: "pokhara", limit: 5 };
    let page = server.search_records(tenant, space, Reader::Backend, q).await.unwrap();
    let schema = server.schema().unwrap();
    let j = page.json(schema);
    assert_eq!(
        (j["collection"].as_str(), j["hits"][0]["record"]["fields"]["title"].as_str()),
        (Some("note"), Some("Pokhara"))
    );
    assert!(j["hits"][0]["score"].is_number());

    // Commits keep it in step: an edit, a delete.
    server
        .write_as_server(
            tenant,
            space,
            vec![Op::Set { coll: NOTE, rec: notes[2], tag: FieldTag(1), value: "Langtang".into() }],
        )
        .await
        .unwrap();
    assert_eq!(all("langtang").await, [notes[2]]);
    assert_eq!(all("pokhara").await, Vec::<RecordId>::new());
    server.write_as_server(tenant, space, vec![Op::Delete { coll: NOTE, rec: notes[0] }]).await.unwrap();
    assert_eq!(all("kathmandu").await, [notes[1]]);

    // Refusals: as the read API, and a collection the server searches nothing of.
    let refused = |reader, coll: &'static str, space| {
        let server = &server;
        async move {
            let q = SearchQuery { collection: coll, text: "x", limit: 5 };
            server.search_records(tenant, space, reader, q).await.unwrap_err().kind()
        }
    };
    assert_eq!(refused(Reader::Account(stranger), "note", space).await, ErrorKind::Forbidden);
    assert_eq!(refused(Reader::Backend, "plain", space).await, ErrorKind::Invalid);
    assert_eq!(refused(Reader::Backend, "diary", space).await, ErrorKind::Unsupported);
    assert_eq!(refused(Reader::Backend, "nope", space).await, ErrorKind::NotFound);
    let private = SpaceId::new_v7(2);
    server.store().create_space(tenant, ns(private, SpaceMode::Private)).await.unwrap();
    assert_eq!(refused(Reader::Backend, "note", private).await, ErrorKind::Unsupported, "private spaces never");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_schema_change_builds_the_index_again_and_dropping_fts_drops_it() {
    let path = std::env::temp_dir().join(format!("teisync-search-{}.db", uuid::Uuid::new_v4()));
    let store = Arc::new(SqliteStore::open(&path).await.unwrap());
    store.migrate().await.unwrap();
    let v1 = server(&store, SCHEMA);
    assert_eq!(v1.build_search().await.unwrap().collections, 1, "a new collection is built (nothing stored yet)");
    assert_eq!(v1.build_search().await.unwrap().collections, 0, "then left alone");
    let tenant = TenantId::new_random();
    let space = SpaceId::new_v7(1);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "notes".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![],
    };
    v1.store().create_space(tenant, ns).await.unwrap();
    let rec = RecordId::new_v7(1);
    let owner = AccountId::new_random();
    v1.write_as_server(tenant, space, vec![create(rec, owner, &[(1, "Everest".into()), (6, "bring socks".into())])])
        .await
        .unwrap();
    assert_eq!(find(&v1, tenant, space, Reader::Backend, "socks").await, Vec::<RecordId>::new());

    // v2 searches `body` too: until the build, records written before aren't found by it.
    let v2_schema = SCHEMA
        .replace("version = 1", "version = 2")
        .replace(r#"fts = ["title", "tags", "secret", "admins", "private_memo"]"#, r#"fts = ["title", "body"]"#);
    let v2 = server(&store, &v2_schema);
    assert_eq!(find(&v2, tenant, space, Reader::Backend, "socks").await, Vec::<RecordId>::new());
    let built = v2.build_search().await.unwrap();
    assert_eq!((built.collections, built.rows, built.skipped), (1, 1, 0));
    assert_eq!(find(&v2, tenant, space, Reader::Backend, "socks").await, [rec]);
    assert_eq!(find(&v2, tenant, space, Reader::Backend, "everest").await, [rec]);

    // v3 drops `fts`: the rows go with the next build.
    let v3_schema = v2_schema.replace("version = 2", "version = 3").replace(r#"fts = ["title", "body"]"#, "");
    let v3 = server(&store, &v3_schema);
    assert_eq!(v3.build_search().await.unwrap().dropped, 1);
    assert_eq!(store.search_built().await.unwrap(), vec![]);
    let _ = std::fs::remove_file(&path);
}
