//! Quotas on private spaces from `[limits]` (design §8.3): how many an account holds, and how many bytes of changes
//! each stores. A create past the count is refused with `quota`; a push past the size waits on the device, nothing
//! lost, while the account's other spaces sync on.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, Options, TENANT, http};
use teisync::keys::AccountKeys;
use teisync::{Client, Config, ErrorKind, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const LIMITS: &str = r"
[limits]
max_change_bytes = 4096
max_private_spaces_per_account = 2
max_private_space_bytes = 8192
";

/// Text that doesn't compress, so each note costs about its length.
fn noise(seed: u64, len: usize) -> String {
    let mut x = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            char::from(b'!' + u8::try_from((x >> 33) % 94).unwrap())
        })
        .collect()
}

/// Bytes the server counts for a space. Reads every page: tests share one database on Postgres and MySQL, so the
/// tenant can hold more spaces than one page.
async fn space_bytes(addr: &str, space: SpaceId) -> u64 {
    let id = space.to_string();
    let mut after = String::new();
    loop {
        let path = format!("/v1/admin/spaces?tenant={TENANT}&limit=1000{after}");
        let (status, body) = http(addr, "GET", &path, ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        if let Some(s) = v["spaces"].as_array().unwrap().iter().find(|s| s["id"] == id.as_str()) {
            return s["bytes"].as_u64().unwrap();
        }
        after = format!("&after={}", v["next"].as_str().unwrap());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_spaces_are_counted_and_sized() {
    let server = common::start_with(SCHEMA, &Options { extra: LIMITS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema)
            .path(server.dir.join("owner.db"))
            .token(common::token(&common::subject("quota")))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    // Two private spaces per account; the third is refused with `quota`.
    let full = c.create_private_space("notes").await.unwrap();
    let other = c.create_private_space("notes").await.unwrap();
    let e = c.create_private_space("notes").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Quota, "{e}");
    for s in [full, other] {
        assert!(common::eventually(|| c.has_key(s).unwrap()).await, "the space's key");
    }

    // About 1.5 KiB a note against 8 KiB: the first notes go up, then the space is full and the rest wait.
    for i in 0..8 {
        c.write(full, |w| w.create("note", [("body", noise(i, 1500).into())])).unwrap();
    }
    let stored = async {
        loop {
            let pending = c.read(|s| s.pending(full, 100)).unwrap().len();
            let bytes = space_bytes(&addr, full).await;
            if (1..8).contains(&pending) && bytes > 4096 {
                return (pending, bytes);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let (pending, bytes) = tokio::time::timeout(Duration::from_secs(15), stored).await.expect("the space fills up");
    assert!(bytes <= 8192, "the space stores {bytes} bytes");
    assert!(pending >= 2, "{pending} notes wait");
    assert!(c.read(teisync::Store::couldnt_sync).unwrap().is_empty(), "waiting, not refused for good");

    // The account's other space has its own room.
    c.write(other, |w| w.create("note", [("body", noise(99, 1500).into())])).unwrap();
    assert!(common::eventually(|| c.read(|s| s.pending(other, 10)).unwrap().is_empty()).await);
    assert!(space_bytes(&addr, other).await > 0);

    // Still waiting, still within the quota.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(c.read(|s| s.pending(full, 100)).unwrap().len() >= 2, "the notes still wait");
    assert!(space_bytes(&addr, full).await <= 8192);
    drop(c);
}
