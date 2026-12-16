//! The account feed: a handshake lists only the spaces that changed since the device's cursor, pokes them, and says
//! which spaces the account left; without a cursor (or with one from elsewhere) it lists everything.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Incoming, Outgoing};
use teisync_foundation::{
    AccountId, CollectionId, DeviceId, FieldTag, RecordId, Seq, SpaceId, SpaceStatus, SystemClock, TenantId, Value,
};
use teisync_merge::Op;
use teisync_server_core::{Config, Server};
use teisync_storage::{KeyBatch, Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

struct Feed {
    welcomed: Vec<SpaceId>,
    poked: Vec<SpaceId>,
    cursor: Vec<u8>,
    complete: bool,
    left: Vec<SpaceId>,
}

async fn hello(server: &Server<SqliteStore>, t: TenantId, a: AccountId, cursor: Option<Vec<u8>>) -> Feed {
    let msg = Outgoing::Hello { device: DeviceId::new_random(), schema: 0, cursors: vec![], account: cursor };
    let (_, out) = server.hello(t, a, &msg).await.unwrap();
    let mut feed = Feed { welcomed: vec![], poked: vec![], cursor: vec![], complete: false, left: vec![] };
    let mut saw_feed = false;
    for m in out {
        assert!(!saw_feed, "the feed's message comes last: {m:?}");
        match m {
            Incoming::Welcome { spaces, .. } => feed.welcomed = spaces.iter().map(|g| g.space).collect(),
            Incoming::Poke { space, .. } => feed.poked.push(space),
            Incoming::AccountFeed { cursor, complete, left } => {
                (feed.cursor, feed.complete, feed.left) = (cursor, complete, left);
                saw_feed = true;
            }
            Incoming::Changes { .. } => panic!("the feed pokes; it never sends changes"),
            _ => {}
        }
    }
    assert!(saw_feed);
    feed.welcomed.sort();
    feed.poked.sort();
    feed
}

#[tokio::test]
async fn a_handshake_lists_only_what_changed_since_the_cursor() {
    let path = std::env::temp_dir().join(format!("teisync-feed-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let config = Config { require_device_keys: false, ..Config::default() };
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock)).with_config(config);
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let me = Member { account: a, role: 1, state: MemberState::Active };
    let mut ids = Vec::new();
    for _ in 0..4 {
        let id = SpaceId::new_v7(1);
        let ns = NewSpace {
            id,
            kind: "list".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![me],
        };
        server.store().create_space(t, ns).await.unwrap();
        ids.push(id);
    }
    ids.sort();
    let [written, archived, left, quiet] = [ids[0], ids[1], ids[2], ids[3]];

    // No cursor: everything, complete.
    let first = hello(&server, t, a, Some(vec![])).await;
    assert_eq!((first.welcomed.clone(), first.complete), (ids.clone(), true));
    assert_eq!(first.poked, ids);
    assert_eq!(first.cursor.len(), 41);

    // Nothing changed: the cursor's margin lists the spaces again for a few minutes, so move the cursor's clock
    // instead of waiting: a cursor from another server database or account gets the complete list.
    let mut foreign = first.cursor.clone();
    foreign[1] ^= 1;
    assert!(hello(&server, t, a, Some(foreign)).await.complete);
    assert!(hello(&server, t, AccountId::new_random(), Some(first.cursor.clone())).await.complete);

    // A cursor from the future (as if the margin had passed) lists only what changes after it.
    let ahead = shift(&first.cursor, 5 * 60_000 + 1);
    let none = hello(&server, t, a, Some(ahead.clone())).await;
    assert_eq!((none.welcomed, none.poked, none.complete, none.left), (vec![], vec![], false, vec![]));

    let ops = vec![Op::Create {
        coll: CollectionId(1),
        rec: RecordId::new_v7(1),
        fields: vec![(FieldTag(1), Value::from("x"))],
    }];
    server.write_as_server(t, written, ops).await.unwrap();
    server.store().set_space_status(t, archived, SpaceStatus::Archived).await.unwrap();
    let gone = Member { state: MemberState::Left, ..me };
    server.store().key_append(t, left, KeyBatch { members: vec![gone], ..KeyBatch::default() }).await.unwrap();

    let next = hello(&server, t, a, Some(ahead)).await;
    assert_eq!(next.welcomed, vec![written, archived], "{quiet} is not listed");
    assert_eq!(next.poked, vec![written, archived]);
    assert_eq!((next.complete, next.left), (false, vec![left]));
    assert_eq!(server.store().space(t, written).await.unwrap().unwrap().seq, Seq(1));
}

/// The cursor with its time moved by `ms`.
fn shift(cursor: &[u8], ms: i64) -> Vec<u8> {
    let (head, time) = cursor.split_at(cursor.len() - 8);
    let t = i64::from_be_bytes(time.try_into().unwrap()) + ms;
    [head, &t.to_be_bytes()].concat()
}
