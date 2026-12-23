//! The admin API end to end: list spaces and members a page at a time, export a space as JSON lines, empty Trash,
//! delete a space with its files while a device is connected, and read the audit log of all of it.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, http_full, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

async fn create(addr: &str, members: &str) -> SpaceId {
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{members}]}}"#);
    let (status, body) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    json(&body)["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story, in the order an operator would go
async fn list_export_purge_delete_and_audit() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    // On MySQL and Postgres the suites share one database and tenant, so this test names its own accounts and
    // looks only for its own spaces and audit entries.
    let (one, two) = (common::subject("admin"), common::subject("admin"));
    let space = create(&addr, &format!(r#"{{"subject":"{one}","role":1}},{{"subject":"{two}","role":2}}"#)).await;
    let other = create(&addr, &format!(r#"{{"subject":"{one}","role":1}}"#)).await;

    // The admin token is required.
    assert_eq!(http(&addr, "GET", &format!("/v1/admin/spaces?tenant={TENANT}"), "nope", "").await.0, 401);

    // Spaces, a page at a time, in id order.
    let listed = all_spaces(&addr).await;
    let ids: Vec<String> = listed.iter().map(listed_id).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "in order, each once: {ids:?}");
    let ours = listed.iter().find(|s| listed_id(s) == space.to_string()).unwrap();
    assert_eq!(
        (ours["mode"].as_str(), ours["kind"].as_str(), ours["head"].as_u64()),
        (Some("readable"), Some("notes"), Some(0))
    );
    assert!(ids.contains(&other.to_string()));
    let path = format!("/v1/admin/spaces?tenant={TENANT}&after={}", ids[ids.len() - 1]);
    let page = json(&http(&addr, "GET", &path, ADMIN, "").await.1);
    assert_eq!((page["spaces"].as_array().unwrap().len(), &page["next"]), (0, &serde_json::Value::Null));

    // Members, a page at a time.
    let path = format!("/v1/admin/spaces/{space}/members?tenant={TENANT}&limit=1");
    let page = json(&http(&addr, "GET", &path, ADMIN, "").await.1);
    assert_eq!(page["members"].as_array().unwrap().len(), 1);
    let after = page["next"].as_str().unwrap();
    let path = format!("/v1/admin/spaces/{space}/members?tenant={TENANT}&after={after}");
    let page = json(&http(&addr, "GET", &path, ADMIN, "").await.1);
    assert_eq!(page["members"].as_array().unwrap().len(), 1);
    assert_eq!(page["members"][0]["state"], "active");

    // A device writes three notes and deletes one (a tombstone in Trash).
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let ws = format!("ws://{addr}/v1/sync");
    let c = Client::open(Config::new(schema).token(token(&one)), WsTransport::new(ws)).unwrap();
    c.start();
    let mut status = c.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    let mut notes = Vec::new();
    for i in 0..3 {
        notes.push(c.write(space, |w| w.create("note", [("body", format!("note {i}").into())])).unwrap().0);
    }
    c.write(space, |w| w.delete("note", notes[0])).unwrap();
    assert!(common::eventually(|| c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await);

    // A file in the space.
    let user = format!("Bearer {}", token(&one));
    let auth = [("Authorization", user.as_str())];
    let blob = "0123456789abcdef0123456789abcdef";
    let batch =
        format!(r#"{{"operation":"upload","space":"{space}","blob":"{blob}","objects":[{{"kind":"d","size":5}}]}}"#);
    let (status, _, body) = http_full(&addr, "POST", "/v1/files/batch", &auth, &batch).await;
    assert_eq!(status, 200, "{body}");
    let url = json(&body)["objects"][0]["action"]["url"].as_str().unwrap().to_owned();
    let put_path = url.split_once(&addr).unwrap().1.to_owned();
    assert_eq!(http_full(&addr, "PUT", &put_path, &[], "hello").await.0, 200);
    let commit = format!(r#"{{"space":"{space}","blob":"{blob}","size":5,"objects":[{{"kind":"d"}}]}}"#);
    assert_eq!(http_full(&addr, "POST", "/v1/files/commit", &auth, &commit).await.0, 204);
    let objects = server.dir.join("objects");
    let files_on_disk = || walk(&objects);
    assert_eq!(files_on_disk().len(), 1);

    // Export: the space, its members, every change, every record, then the end line with the counts.
    let path = format!("/v1/admin/spaces/{space}/export?tenant={TENANT}");
    let (status, head, body) =
        http_full(&addr, "GET", &path, &[("Authorization", &format!("Bearer {ADMIN}"))], "").await;
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("application/x-ndjson"), "{head}");
    let body = unchunk(&head, &body);
    let lines: Vec<serde_json::Value> = body.lines().map(json).collect();
    let kinds: Vec<&str> = lines.iter().map(|l| l["type"].as_str().unwrap()).collect();
    assert_eq!(kinds.first(), Some(&"space"));
    assert_eq!(kinds.iter().filter(|k| **k == "member").count(), 2);
    assert_eq!(kinds.iter().filter(|k| **k == "change").count(), 4);
    assert_eq!(kinds.iter().filter(|k| **k == "record").count(), 3);
    let end = lines.last().unwrap();
    assert_eq!(
        (end["type"].as_str(), end["members"].as_u64(), end["changes"].as_u64()),
        (Some("end"), Some(2), Some(4))
    );
    let tomb = lines.iter().find(|l| l["type"] == "record" && l["id"] == notes[0].to_string()).unwrap();
    assert_eq!(tomb["deleted"], true);

    // Trash: the tombstone is newer than a day, so it stays.
    let purge = format!(r#"{{"tenant":"{TENANT}","older_than_days":1}}"#);
    let (status, body) = http(&addr, "POST", "/v1/admin/trash/purge", ADMIN, &purge).await;
    assert_eq!((status, json(&body)["purged"].as_u64()), (200, Some(0)), "{body}");
    let purge = format!(r#"{{"tenant":"{TENANT}","older_than_days":0}}"#);
    assert_eq!(http(&addr, "POST", "/v1/admin/trash/purge", ADMIN, &purge).await.0, 400);

    // Delete the space while the device is connected: it leaves the space, its file goes, the id is free.
    let path = format!("/v1/admin/spaces/{space}?tenant={TENANT}");
    let headers = [("Authorization", &*format!("Bearer {ADMIN}")), ("x-request-id", "ops-delete-1")];
    let (status, _, body) = http_full(&addr, "DELETE", &path, &headers, "").await;
    assert_eq!(status, 200, "{body}");
    let done = json(&body);
    assert_eq!(
        (done["members"].as_u64(), done["files"].as_u64(), done["objects"].as_u64()),
        (Some(2), Some(1), Some(1))
    );
    assert!(files_on_disk().is_empty(), "{:?}", files_on_disk());
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 404);
    assert_eq!(http(&addr, "GET", &format!("/v1/admin/spaces/{space}/export?tenant={TENANT}"), ADMIN, "").await.0, 404);
    let left: Vec<String> = all_spaces(&addr).await.iter().map(listed_id).collect();
    assert!(!left.contains(&space.to_string()) && left.contains(&other.to_string()));
    // The device stays connected and keeps syncing its other space.
    assert_eq!(status_now(&c), SyncStatus::Live);
    c.write(other, |w| w.create("note", [("body", "still here".into())])).unwrap();
    assert!(common::eventually(|| c.read(|s| s.pending(other, 10)).unwrap().is_empty()).await);

    // The audit log has every change and the export, in order, with request ids.
    let all = all_audit(&addr).await;
    // The database may be shared with other runs and test files: keep this test's entries, from its first space on
    // (a tenant-wide purge of an earlier run names only the tenant).
    let ours = [space.to_string(), other.to_string(), TENANT.to_owned()];
    let first = all
        .iter()
        .position(|e| e["target"].as_str().is_some_and(|t| t == space.to_string() || t == other.to_string()))
        .unwrap();
    let entries: Vec<serde_json::Value> = all[first..]
        .iter()
        .filter(|e| e["target"].as_str().is_some_and(|t| ours.iter().any(|o| o == t)))
        .cloned()
        .collect();
    let actions: Vec<&str> = entries.iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions, ["space.create", "space.create", "space.export", "trash.purge", "space.delete"]);
    assert!(entries.iter().all(|e| e["request_id"].as_str().is_some_and(|r| !r.is_empty())));
    let delete = entries.last().unwrap();
    assert_eq!(
        (delete["target"].as_str(), delete["request_id"].as_str()),
        (Some(&*space.to_string()), Some("ops-delete-1"))
    );
    assert_eq!(delete["detail"]["files"], 1);
    assert!(!serde_json::Value::Array(all).to_string().contains("note "), "values never reach the audit log");
}

/// Every audit entry of the test tenant, oldest first, following `next`.
async fn all_audit(addr: &str) -> Vec<serde_json::Value> {
    let (mut out, mut after) = (Vec::new(), String::new());
    loop {
        let path = format!("/v1/admin/audit?tenant={TENANT}{after}");
        let (status, body) = http(addr, "GET", &path, ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let page = json(&body);
        out.extend(page["entries"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => return out,
        }
    }
}

/// Every space in the test tenant, following `next` a page of two at a time.
async fn all_spaces(addr: &str) -> Vec<serde_json::Value> {
    let (mut out, mut after) = (Vec::new(), String::new());
    loop {
        let path = format!("/v1/admin/spaces?tenant={TENANT}&limit=2{after}");
        let (status, body) = http(addr, "GET", &path, ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let page = json(&body);
        out.extend(page["spaces"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => return out,
        }
    }
}

fn listed_id(space: &serde_json::Value) -> String {
    space["id"].as_str().unwrap().to_owned()
}

fn status_now(c: &Client) -> SyncStatus {
    *c.status().borrow()
}

/// Every file under `dir`, apart from the deletion ledger's (`ledger/`, the server's own).
fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        if d == dir.join("ledger") {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            if e.file_type().unwrap().is_dir() { todo.push(e.path()) } else { out.push(e.path()) }
        }
    }
    out
}

/// The body of a chunked HTTP/1.1 response (streamed responses are chunked).
fn unchunk(head: &str, body: &str) -> String {
    if !head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        return body.to_owned();
    }
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap();
        if n == 0 {
            break;
        }
        out.push_str(&after[..n]);
        rest = &after[n + 2..];
    }
    out
}

/// The app's backend sets an account's own file quota from its plan, reads it with the bytes used, and clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_file_quota() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let account = uuid::Uuid::new_v4();
    let path = format!("/v1/admin/accounts/{account}/quota");
    let get = format!("{path}?tenant={TENANT}");
    let set = |n: &str| format!(r#"{{"tenant":"{TENANT}","file_bytes":{n}}}"#);
    assert_eq!(http(&addr, "PUT", &path, "nope", &set("1")).await.0, 401);
    assert_eq!(http(&addr, "PUT", "/v1/admin/accounts/nope/quota", ADMIN, &set("1")).await.0, 400);
    assert_eq!(http(&addr, "PUT", &path, ADMIN, &set("5368709120")).await.0, 204);
    let (status, body) = http(&addr, "GET", &get, ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!((v["own_quota"].as_u64(), v["file_bytes"].as_u64()), (Some(5_368_709_120), Some(0)));
    assert_eq!(http(&addr, "PUT", &path, ADMIN, &set("null")).await.0, 204);
    assert_eq!(json(&http(&addr, "GET", &get, ADMIN, "").await.1)["own_quota"], serde_json::Value::Null);
}
