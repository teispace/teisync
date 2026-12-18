//! The read API: the backend reads every record; an account reads only what its access rules let through, a page at
//! a time, and the cursor stays right when records are left out; private spaces, non-members and collections that
//! live in the log are refused.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::Envelope;
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, FieldTag, RecordId, SpaceId, SystemClock, TenantId, Value,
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
