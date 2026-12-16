//! The account feed on a device (design §6.3): handshakes that list only what changed merge into the grants, and a
//! complete list or the spaces the account left say what goes; poked heads survive a restart.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use teisync_foundation::{AccountId, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus, SystemClock};
use teisync_schema::Schema;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn grant(n: u8, status: SpaceStatus) -> SpaceGrant {
    SpaceGrant {
        space: SpaceId::from_bytes([n; 16]),
        kind: "list".into(),
        mode: SpaceMode::Readable,
        status,
        role: 1,
        parent: None,
    }
}

fn spaces(s: &Store) -> Vec<(SpaceId, SpaceStatus)> {
    s.grants().unwrap().into_iter().map(|g| (g.space, g.status)).collect()
}

#[test]
fn feed_handshakes_merge_grants_and_keep_the_cursor() {
    let path = std::env::temp_dir().join(format!("teisync-feed-{}-{}.db", std::process::id(), SpaceId::new_v7(1)));
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut s = Store::open(&path, schema.clone(), Arc::new(SystemClock)).unwrap();
    let a = AccountId::new_random();
    let id = |n: u8| SpaceId::from_bytes([n; 16]);
    assert_eq!(s.account_cursor().unwrap(), None);

    // The first handshake lists everything.
    let all = [grant(1, SpaceStatus::Active), grant(2, SpaceStatus::Active), grant(3, SpaceStatus::Active)];
    s.set_grants(a, &all).unwrap();
    s.apply_account_feed(b"c1", true, &[id(1), id(2), id(3)], &[]).unwrap();
    assert_eq!(s.account_cursor().unwrap(), Some(b"c1".to_vec()));

    // Then only what changed: space 2 archived, space 4 joined, space 3 left; space 1 stays as it was.
    s.merge_grants(a, &[grant(2, SpaceStatus::Archived), grant(4, SpaceStatus::Active)]).unwrap();
    s.apply_account_feed(b"c2", false, &[id(2), id(4)], &[id(3)]).unwrap();
    let want = vec![(id(1), SpaceStatus::Active), (id(2), SpaceStatus::Archived), (id(4), SpaceStatus::Active)];
    assert_eq!(spaces(&s), want);

    // A complete list (an expired cursor) drops what it doesn't name.
    s.merge_grants(a, &[grant(1, SpaceStatus::Active)]).unwrap();
    s.apply_account_feed(b"c3", true, &[id(1)], &[]).unwrap();
    assert_eq!(spaces(&s), vec![(id(1), SpaceStatus::Active)]);

    // A poke's head is kept until the device applied up to it, across a restart.
    s.note_head(id(1), Seq(5)).unwrap();
    s.note_head(id(1), Seq(3)).unwrap();
    s.note_head(id(2), Seq(0)).unwrap();
    drop(s);
    let s = Store::open(&path, schema, Arc::new(SystemClock)).unwrap();
    assert_eq!(s.behind().unwrap(), vec![id(1)]);
    assert_eq!(s.account_cursor().unwrap(), Some(b"c3".to_vec()));
    drop(s);
    let _ = std::fs::remove_file(&path);
}
