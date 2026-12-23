//! The read API through the real binary (design §8.1): members read a readable space's records with their own token,
//! a page at a time; the app's backend reads every record, or on behalf of an account with that account's checks,
//! and each of its reads is audited without values or subjects. Private spaces, non-members, spaces that sync by
//! rules and collections that live in the log are refused.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{ADMIN, TENANT, http, token};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64" } }
[collections.prefs]
id = 2
kind = "kv"
[spaces.team]
sync = "rules"
"#;

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

async fn create(addr: &str, kind: &str, mode: &str, members: &[(&str, u16)]) -> String {
    let members: Vec<_> = members.iter().map(|(s, r)| serde_json::json!({ "subject": s, "role": r })).collect();
    let body = serde_json::json!({ "tenant": TENANT, "kind": kind, "mode": mode, "members": members }).to_string();
    let (status, body) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    json(&body)["id"].as_str().unwrap().to_owned()
}

async fn write(addr: &str, space: &str, ops: serde_json::Value) {
    let body = serde_json::json!({ "tenant": TENANT, "ops": ops }).to_string();
    let (status, body) = http(addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
}

fn ids(page: &serde_json::Value) -> Vec<String> {
    page["records"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_owned()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_and_the_backend_read_records() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (alice, bob, stranger) =
        (common::subject("reader-a"), common::subject("reader-b"), common::subject("reader-s"));
    let space = create(&addr, "notes", "readable", &[(&alice, 2), (&bob, 3)]).await;

    let notes: Vec<String> = (1..=3).map(|i| format!("0193a1b2-0000-7000-8000-00000000000{i}")).collect();
    let ops: Vec<_> = notes
        .iter()
        .enumerate()
        .map(|(i, id)| {
            serde_json::json!({"op": "create", "collection": "note", "id": id, "fields": {"body": format!("note {i}"), "stars": i}})
        })
        .collect();
    write(&addr, &space, serde_json::Value::Array(ops)).await;
    write(&addr, &space, serde_json::json!([{"op": "delete", "collection": "note", "id": notes[2]}])).await;

    // A member reads the live records with its own token, fields by name.
    let read = |who: String, query: String| {
        let addr = addr.clone();
        let space = space.clone();
        async move { http(&addr, "GET", &format!("/v1/spaces/{space}/records/note{query}"), &token(&who), "").await }
    };
    let (status, body) = read(bob.clone(), String::new()).await;
    assert_eq!(status, 200, "{body}");
    let page = json(&body);
    assert_eq!(ids(&page), notes[..2]);
    assert_eq!(page["collection"], "note");
    assert_eq!(page["records"][1]["fields"], serde_json::json!({ "body": "note 1", "stars": 1 }));
    assert!(page["next"].is_null());

    // A page at a time, and Trash on request.
    let (_, body) = read(alice.clone(), "?limit=1".into()).await;
    let first = json(&body);
    assert_eq!(ids(&first), notes[..1]);
    let next = first["next"].as_str().unwrap().to_owned();
    let (_, body) = read(alice.clone(), format!("?limit=1&after={next}")).await;
    assert_eq!(ids(&json(&body)), notes[1..2]);
    let (_, body) = read(alice.clone(), "?deleted=true".into()).await;
    let all = json(&body);
    assert_eq!(ids(&all), notes);
    assert_eq!(all["records"][2]["deleted"], true);

    // Refusals for members.
    assert_eq!(read(stranger.clone(), String::new()).await.0, 403);
    assert_eq!(read(alice.clone(), "?after=nope".into()).await.0, 400);
    assert_eq!(read(alice.clone(), "?colour=red".into()).await.0, 400);
    let (status, _) = http(&addr, "GET", &format!("/v1/spaces/{space}/records/note"), "not-a-token", "").await;
    assert_eq!(status, 401);
    let get = |path: String, who: String| {
        let addr = addr.clone();
        async move { http(&addr, "GET", &path, &token(&who), "").await.0 }
    };
    assert_eq!(get(format!("/v1/spaces/{space}/records/nope"), alice.clone()).await, 404);
    assert_eq!(get(format!("/v1/spaces/{space}/records/prefs"), alice.clone()).await, 400);
    let private = create(&addr, "notes", "private", &[(&alice, 1)]).await;
    assert_eq!(get(format!("/v1/spaces/{private}/records/note"), alice.clone()).await, 409);
    let team = create(&addr, "team", "readable", &[(&alice, 1)]).await;
    assert_eq!(get(format!("/v1/spaces/{team}/records/note"), alice.clone()).await, 403);

    // The backend reads every record, and on behalf of an account with that account's checks.
    let admin = |path: String, auth: &'static str| {
        let addr = addr.clone();
        async move { http(&addr, "GET", &path, auth, "").await }
    };
    let base = format!("/v1/admin/spaces/{space}/records/note?tenant={TENANT}");
    assert_eq!(admin(base.clone(), "not-the-admin-token").await.0, 401);
    let (status, body) = admin(format!("{base}&deleted=true"), ADMIN).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(ids(&json(&body)), notes);
    let (status, body) = admin(format!("{base}&subject={bob}"), ADMIN).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(ids(&json(&body)), notes[..2]);
    assert_eq!(admin(format!("{base}&subject={stranger}"), ADMIN).await.0, 403);
    assert_eq!(admin(format!("/v1/admin/spaces/{private}/records/note?tenant={TENANT}"), ADMIN).await.0, 409);
    assert_eq!(admin(format!("/v1/admin/spaces/{team}/records/note?tenant={TENANT}"), ADMIN).await.0, 200);
    assert_eq!(
        admin(format!("/v1/admin/spaces/{team}/records/note?tenant={TENANT}&subject={alice}"), ADMIN).await.0,
        403
    );
    assert_eq!(admin(format!("{base}&issuer=https://auth.test"), ADMIN).await.0, 400);

    // Each backend read is audited: the collection, the count and the account, never values or subjects.
    let (mut entries, mut after) = (Vec::new(), String::new());
    loop {
        let (status, body) = admin(format!("/v1/admin/audit?tenant={TENANT}&limit=1000{after}"), ADMIN).await;
        assert_eq!(status, 200, "{body}");
        let page = json(&body);
        entries.extend(page["entries"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => break,
        }
    }
    let reads: Vec<serde_json::Value> =
        entries.into_iter().filter(|e| e["action"] == "records.read" && e["target"] == space.as_str()).collect();
    assert_eq!(reads.len(), 2, "{reads:?}");
    assert_eq!(
        reads[0]["detail"],
        serde_json::json!({ "collection": "note", "records": 3, "deleted": true, "on_behalf_of": null })
    );
    assert_eq!(reads[1]["detail"]["records"], 2);
    assert!(reads[1]["detail"]["on_behalf_of"].is_string());
    let text = serde_json::to_string(&reads).unwrap();
    assert!(!text.contains(&bob) && !text.contains("note 1"), "{text}");
}
