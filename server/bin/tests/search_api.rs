//! Server search through the real binary (#185): members search a readable space's `fts` fields with their own
//! token, in Devanagari or romanised; the app's backend searches every record or on behalf of an account, audited
//! without the search text or values. Private spaces and collections the server searches nothing of are refused.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{ADMIN, TENANT, http, token};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fts = ["title"]
fields = { title = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64" } }
[collections.plain]
id = 2
fields = { body = { tag = 1, type = "text" } }
"#;

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

/// `text` for a query string.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect()
}

async fn create(addr: &str, mode: &str, members: &[(&str, u16)]) -> String {
    let members: Vec<_> = members.iter().map(|(s, r)| serde_json::json!({ "subject": s, "role": r })).collect();
    let body = serde_json::json!({ "tenant": TENANT, "kind": "notes", "mode": mode, "members": members }).to_string();
    let (status, body) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    json(&body)["id"].as_str().unwrap().to_owned()
}

fn ids(page: &serde_json::Value) -> Vec<String> {
    let mut ids: Vec<String> =
        page["hits"].as_array().unwrap().iter().map(|h| h["record"]["id"].as_str().unwrap().to_owned()).collect();
    ids.sort();
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_and_the_backend_search_in_either_script() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (alice, stranger) = (common::subject("search-a"), common::subject("search-s"));
    let space = create(&addr, "readable", &[(&alice, 2)]).await;
    let notes: Vec<String> = (1..=3).map(|i| format!("0193a1b2-0000-7000-8000-00000000000{i}")).collect();
    let titles = ["Trip to Kathmandu", "काठमाडौं उपत्यका", "नमस्ते Pokhara"];
    let ops: Vec<_> = notes
        .iter()
        .zip(titles)
        .map(|(id, title)| serde_json::json!({"op": "create", "collection": "note", "id": id, "fields": {"title": title}}))
        .collect();
    let body = serde_json::json!({ "tenant": TENANT, "ops": ops }).to_string();
    let (status, body) = http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");

    // A member searches with its own token, in either script.
    let search = |who: String, coll: &'static str, q: &str| {
        let (addr, space, q) = (addr.clone(), space.clone(), encoded(q));
        async move { http(&addr, "GET", &format!("/v1/spaces/{space}/search/{coll}?q={q}"), &token(&who), "").await }
    };
    let (status, body) = search(alice.clone(), "note", "kathmandu").await;
    assert_eq!(status, 200, "{body}");
    let page = json(&body);
    assert_eq!(ids(&page), notes[..2]);
    assert_eq!(page["collection"], "note");
    assert!(page["hits"][0]["score"].is_number());
    let (_, body) = search(alice.clone(), "note", "काठमाडौं").await;
    assert_eq!(ids(&json(&body)), notes[..2]);
    let (_, body) = search(alice.clone(), "note", "namaste pokh").await;
    assert_eq!(ids(&json(&body)), notes[2..]);
    let (_, body) = search(alice.clone(), "note", "everest").await;
    assert_eq!(ids(&json(&body)), Vec::<String>::new());

    // Refusals.
    assert_eq!(search(stranger.clone(), "note", "kathmandu").await.0, 403);
    assert_eq!(search(alice.clone(), "plain", "x").await.0, 400);
    assert_eq!(search(alice.clone(), "nope", "x").await.0, 404);
    let get = |path: String| {
        let (addr, alice) = (addr.clone(), alice.clone());
        async move { http(&addr, "GET", &path, &token(&alice), "").await.0 }
    };
    assert_eq!(get(format!("/v1/spaces/{space}/search/note")).await, 400, "q is required");
    let private = create(&addr, "private", &[(&alice, 1)]).await;
    assert_eq!(get(format!("/v1/spaces/{private}/search/note?q=x")).await, 409, "private spaces stay on devices");

    // The backend searches every record, and on behalf of an account; each search is audited without its text.
    let admin = |query: String| {
        let (addr, space) = (addr.clone(), space.clone());
        async move {
            let path = format!("/v1/admin/spaces/{space}/search/note?tenant={TENANT}{query}");
            http(&addr, "GET", &path, ADMIN, "").await
        }
    };
    let (status, body) = admin(format!("&q={}", encoded("kath"))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(ids(&json(&body)), notes[..2]);
    let (status, body) = admin(format!("&q=pokhara&subject={alice}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(ids(&json(&body)), notes[2..]);
    assert_eq!(admin(format!("&q=pokhara&subject={stranger}")).await.0, 403);
    let (status, body) = http(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let searches: Vec<serde_json::Value> = json(&body)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "records.search" && e["target"] == space.as_str())
        .cloned()
        .collect();
    assert_eq!(searches.len(), 2, "{searches:?}");
    assert_eq!(searches[0]["detail"], serde_json::json!({ "collection": "note", "records": 2, "on_behalf_of": null }));
    let text = serde_json::to_string(&searches).unwrap();
    assert!(!text.contains("kath") && !text.contains("pokhara") && !text.contains(&alice), "{text}");
}
