//! The account feed on a device (design §6.3): a partial list merges into the grants held, the spaces left go, a
//! full list replaces them; listed heads and the cursor survive a restart, and a list that doesn't match the
//! server's digest forgets the cursor.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use teisync_foundation::{AccountId, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus, SystemClock, spaces_digest};
use teisync_schema::Schema;
use teisync_store::{FeedList, Store};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn id(n: u8) -> SpaceId {
    SpaceId::from_bytes([n; 16])
}

fn grant(n: u8, status: SpaceStatus) -> SpaceGrant {
    SpaceGrant { space: id(n), kind: "list".into(), mode: SpaceMode::Readable, status, role: 1, parent: None }
}

fn spaces(s: &Store) -> Vec<(SpaceId, SpaceStatus)> {
    s.grants().unwrap().into_iter().map(|g| (g.space, g.status)).collect()
}

fn list<'a>(grants: &'a [SpaceGrant], heads: &'a [(Seq, Seq)], cursor: &'a [u8]) -> FeedList<'a> {
    FeedList { grants, heads, partial: false, left: &[], digest: None, kept: &[], cursor }
}

#[test]
fn feed_welcomes_merge_grants_and_keep_the_cursor() {
    let path = std::env::temp_dir().join(format!("teisync-feed-{}-{}.db", std::process::id(), SpaceId::new_v7(1)));
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut s = Store::open(&path, schema.clone(), Arc::new(SystemClock)).unwrap();
    let a = AccountId::new_random();
    assert_eq!(s.account_cursor().unwrap(), None);

    // The first handshake lists everything.
    let all = [grant(1, SpaceStatus::Active), grant(2, SpaceStatus::Active), grant(3, SpaceStatus::Active)];
    let heads = [(Seq(5), Seq(0)), (Seq(0), Seq(2)), (Seq(1), Seq(0))];
    let done = s.apply_feed(a, &list(&all, &heads, b"c1")).unwrap();
    assert!(done.matches);
    assert_eq!((done.dropped, done.grants.len()), (vec![], 3));
    assert_eq!(s.account_cursor().unwrap(), Some(b"c1".to_vec()));
    let noted = vec![(id(1), Seq(5), Seq(0)), (id(2), Seq(0), Seq(2)), (id(3), Seq(1), Seq(0))];
    assert_eq!(s.noted_heads().unwrap(), noted);

    // Then only what moved: space 2 archived, space 4 joined, space 3 left; space 1 stays as it was.
    let moved = [grant(2, SpaceStatus::Archived), grant(4, SpaceStatus::Active)];
    let whole = spaces_digest([id(1), id(2), id(4)]);
    let partial = FeedList {
        partial: true,
        left: &[id(3)],
        digest: Some(whole),
        ..list(&moved, &[(Seq(0), Seq(3)), (Seq(9), Seq(0))], b"c2")
    };
    let done = s.apply_feed(a, &partial).unwrap();
    assert!(done.matches);
    let want = vec![(id(1), SpaceStatus::Active), (id(2), SpaceStatus::Archived), (id(4), SpaceStatus::Active)];
    assert_eq!(spaces(&s), want);
    assert_eq!(done.grants.len(), 3);
    let noted = vec![(id(1), Seq(5), Seq(0)), (id(2), Seq(0), Seq(3)), (id(4), Seq(9), Seq(0))];
    assert_eq!(s.noted_heads().unwrap(), noted, "space 3's heads go with it");

    // A partial list that doesn't add up to the server's whole list: merged, but the cursor is forgotten.
    let wrong = FeedList { partial: true, digest: Some([0; 16]), ..list(&[], &[], b"c3") };
    assert!(!s.apply_feed(a, &wrong).unwrap().matches);
    assert_eq!(s.account_cursor().unwrap(), None);

    // A full list drops what it doesn't name.
    let one = [grant(1, SpaceStatus::Active)];
    s.apply_feed(a, &list(&one, &[(Seq(5), Seq(0))], b"c4")).unwrap();
    assert_eq!(spaces(&s), vec![(id(1), SpaceStatus::Active)]);
    assert_eq!(s.noted_heads().unwrap(), vec![(id(1), Seq(5), Seq(0))], "the others' heads go with them");
    // A list without the feed drops heads too.
    s.set_grants(a, &[]).unwrap();
    assert_eq!(s.noted_heads().unwrap(), vec![]);
    s.apply_feed(a, &list(&one, &[(Seq(5), Seq(0))], b"c4")).unwrap();

    // Heads and the cursor survive a restart; a cursor can be forgotten.
    drop(s);
    let mut s = Store::open(&path, schema, Arc::new(SystemClock)).unwrap();
    assert_eq!(s.account_cursor().unwrap(), Some(b"c4".to_vec()));
    assert_eq!(s.noted_heads().unwrap()[0], (id(1), Seq(5), Seq(0)));
    s.forget_account_cursor().unwrap();
    assert_eq!(s.account_cursor().unwrap(), None);
    drop(s);
    let _ = std::fs::remove_file(&path);
}
