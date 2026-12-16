//! A space's export over HTTP (#174): an admin of a readable space downloads it as `teisync-export` JSON, with the
//! records its device wrote and the series rebuilt from the log; others and private spaces are refused.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, http_full, token};
use teisync::{Client, Config, Export, Points, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 2
kind = "append"
parent = "ride"
"#;

async fn create(addr: &str, mode: &str, subject: &str) -> SpaceId {
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"rides","mode":"{mode}","members":[{{"subject":"{subject}","role":1}}]}}"#
    );
    let (status, body) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_exports_a_readable_space() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let rider = common::subject("export");
    let space = create(&addr, "readable", &rider).await;

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(Config::new(schema).token(token(&rider)), WsTransport::new(format!("ws://{addr}/v1/sync")))
        .unwrap();
    c.start();
    let mut status = c.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    let (ride, _) = c.write(space, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    let track = Points::new(2, (0..100).flat_map(|t| [t * 1000, t]).collect()).unwrap();
    c.append_series(space, "track", ride, &track).unwrap();
    let left = c.flush(Duration::from_secs(10)).await.unwrap();
    assert!(left.is_empty(), "{left:?}");

    let path = format!("/v1/spaces/{space}/export");
    let auth = format!("Bearer {}", token(&rider));
    let (status, head, body) = http_full(&addr, "GET", &path, &[("Authorization", &auth)], "").await;
    assert_eq!(status, 200, "{body}");
    assert!(head.to_ascii_lowercase().contains("content-disposition: attachment"), "{head}");
    let export = Export::from_json(body.as_bytes()).unwrap();
    assert_eq!(export.space, space);
    assert_eq!(export.collections["ride"].records[0].fields["name"], Value::from("Hills"));
    assert_eq!(export.collections["track"].series[0].chunks, vec![track.into_values()]);
    // The device's own export says the same.
    let mine = c.read(|s| s.export_space(space)).unwrap();
    assert_eq!(mine.collections, export.collections);

    // Refused: no token, a stranger, a private space, no such space.
    assert_eq!(http(&addr, "GET", &path, "nope", "").await.0, 401);
    assert_eq!(http(&addr, "GET", &path, &token(&common::subject("stranger")), "").await.0, 403);
    let sealed = create(&addr, "private", &rider).await;
    assert_eq!(http(&addr, "GET", &format!("/v1/spaces/{sealed}/export"), &token(&rider), "").await.0, 403);
    let none = format!("/v1/spaces/{}/export", SpaceId::new_v7(1));
    assert_eq!(http(&addr, "GET", &none, &token(&rider), "").await.0, 404);
    c.stop();
}
