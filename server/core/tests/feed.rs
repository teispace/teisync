//! The account feed (design §6.3): a handshake lists only the spaces that moved since the device's cursor, with
//! their heads and no changes, and says which spaces the account left; without a cursor (or with one from
//! elsewhere, or too old) it lists every space. Archived spaces sleep.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Incoming, Outgoing, WelcomeFeed};
use teisync_foundation::{
    AccountId, CollectionId, DeviceId, FieldTag, RecordId, Seq, SpaceId, SpaceStatus, SystemClock, TenantId, Value,
    spaces_digest,
};
use teisync_merge::Op;
use teisync_server_core::{Config, FEED_MARGIN_MS, FEED_MAX_AGE_MS, Server, Session};
use teisync_storage::{KeyBatch, Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

struct Answer {
    session: Session,
    listed: Vec<SpaceId>,
    heads: Vec<(Seq, Seq)>,
    feed: WelcomeFeed,
}

async fn hello(server: &Server<SqliteStore>, t: TenantId, a: AccountId, cursor: Vec<u8>) -> Answer {
    let empty = cursor.is_empty();
    let msg = Outgoing::Hello { device: DeviceId::new_random(), schema: 0, cursors: vec![], account: Some(cursor) };
    let (session, out) = server.hello(t, a, &msg).await.unwrap();
    let mut answer = None;
    for m in out {
        match m {
            Incoming::Welcome { spaces, feed: Some(feed), .. } => {
                let listed = spaces.iter().map(|g| g.space).collect();
                answer = Some((listed, feed.heads.clone(), *feed));
            }
            // Only a device without a cursor gets its changes with the list (it said where it is in each space).
            Incoming::Changes { .. } | Incoming::Poke { .. } if empty => {}
            Incoming::Changes { .. } | Incoming::Poke { .. } => panic!("the feed sends heads, never changes: {m:?}"),
            Incoming::KeyPoke { .. } => {}
            other => panic!("{other:?}"),
        }
    }
    let (listed, heads, feed) = answer.unwrap();
    Answer { session, listed, heads, feed }
}

/// The cursor with its time moved by `ms`.
fn shift(cursor: &[u8], ms: i64) -> Vec<u8> {
    let (head, time) = cursor.split_at(cursor.len() - 8);
    let t = i64::from_be_bytes(time.try_into().unwrap()) + ms;
    [head, &t.to_be_bytes()].concat()
}

#[tokio::test]
async fn a_handshake_lists_only_what_moved_since_the_cursor() {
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
            account: None,
            capped: false,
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

    // No cursor: everything, with heads, and a cursor.
    let first = hello(&server, t, a, vec![]).await;
    let mut listed = first.listed.clone();
    listed.sort();
    assert_eq!((listed, first.feed.partial, first.feed.digest), (ids.clone(), false, None));
    assert_eq!(first.heads, vec![(Seq::ZERO, Seq::ZERO); 4]);
    assert_eq!(first.feed.cursor.len(), 41);
    assert_eq!(first.session.asleep, Some(vec![]));

    // A cursor from another server database or account gets the whole list.
    let mut foreign = first.feed.cursor.clone();
    foreign[1] ^= 1;
    assert!(!hello(&server, t, a, foreign).await.feed.partial);
    assert!(!hello(&server, t, AccountId::new_random(), first.feed.cursor.clone()).await.feed.partial);
    // So does one older than a week.
    let old = shift(&first.feed.cursor, -FEED_MAX_AGE_MS - 1);
    assert!(!hello(&server, t, a, old).await.feed.partial);

    // Within the margin the spaces are listed again; past it (as if minutes had passed), nothing moved.
    assert_eq!(hello(&server, t, a, first.feed.cursor.clone()).await.listed.len(), 4);
    let ahead = shift(&first.feed.cursor, FEED_MARGIN_MS + 1);
    let none = hello(&server, t, a, ahead.clone()).await;
    assert_eq!((none.listed, none.feed.partial, none.feed.left), (vec![], true, vec![]));
    assert_eq!(none.feed.digest, Some(spaces_digest(ids.clone())));

    let ops = vec![Op::Create {
        coll: CollectionId(1),
        rec: RecordId::new_v7(1),
        fields: vec![(FieldTag(1), Value::from("x"))],
    }];
    server.write_as_server(t, written, ops).await.unwrap();
    server.store().set_space_status(t, archived, SpaceStatus::Archived).await.unwrap();
    let gone = Member { state: MemberState::Left, ..me };
    server.store().key_append(t, left, KeyBatch { members: vec![gone], ..KeyBatch::default() }).await.unwrap();

    let next = hello(&server, t, a, ahead.clone()).await;
    let mut listed = next.listed.clone();
    listed.sort();
    assert_eq!(listed, vec![written, archived], "{quiet} is not listed");
    assert_eq!((next.feed.partial, next.feed.left.clone()), (true, vec![left]));
    assert_eq!(next.feed.digest, Some(spaces_digest([written, archived, quiet])));
    let head = |s| next.heads[next.listed.iter().position(|l| *l == s).unwrap()];
    assert_eq!(head(written), (Seq(1), Seq::ZERO));
    // Archived spaces sleep: the connection doesn't follow them.
    assert_eq!(next.session.asleep, Some(vec![archived]));

    // An open session hears of what moved since its last cursor, and of nothing when nothing did.
    let later = server.feed_since(&next.session, &ahead).await.unwrap().unwrap();
    assert!(matches!(&later[0], Incoming::Welcome { spaces, .. } if spaces.len() == 2));
    let future = shift(&next.feed.cursor, FEED_MARGIN_MS + 1);
    assert_eq!(server.feed_since(&next.session, &future).await.unwrap(), None);

    // A device that doesn't ask for the feed is answered as before: changes, no feed.
    let legacy = Outgoing::Hello { device: DeviceId::new_random(), schema: 0, cursors: vec![], account: None };
    let (_, out) = server.hello(t, a, &legacy).await.unwrap();
    assert!(matches!(&out[0], Incoming::Welcome { feed: None, .. }));
    assert!(out.iter().any(|m| matches!(m, Incoming::Changes { space, .. } if *space == written)));
    let _ = std::fs::remove_file(&path);
}
