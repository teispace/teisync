//! The browser reader for share links (#173). The server serves the page at the link's own URL, under a strict
//! content security policy. The page's script opens a link the SDK made, with WebCrypto alone and no account,
//! asking for the PIN when the link has one. The script's part runs under Node when it is installed.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::AccountKeys;
use teisync::{Client, Config, Schema, ShareContent, ShareOptions, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// Runs the reader's code under Node on `url`, trying `pins` in turn; `None` without Node.
fn node_read(url: &str, pins: &[&str]) -> Option<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let reader = root.join("gateway/src/reader/reader.js");
    let script = root.join("bin/tests/reader/read.js");
    let out = std::process::Command::new("node").arg(script).arg(reader).arg(url).args(pins).output().ok()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Some(serde_json::from_slice(&out.stdout).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reader_page_opens_a_link_in_the_browser() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let name = common::subject("share-reader");
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
            .path(server.dir.join("sharer.db"))
            .token(common::token(&name))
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
    let space = c.create_private_space("ride").await.unwrap();
    let content = ShareContent {
        content_type: "text/plain".into(),
        title: "Crash alert".into(),
        body: "rider down near km 12".as_bytes().to_vec(),
    };
    let opts = |pin: Option<&str>| ShareOptions {
        ttl: Duration::from_secs(3600),
        max_opens: None,
        pin: pin.map(Into::into),
        live: None,
        files: vec![],
    };
    let plain = c.create_share(space, &content, &opts(None)).await.unwrap();
    let pinned = c.create_share(space, &content, &opts(Some("4821"))).await.unwrap();

    // The link's own URL serves the page, which runs only its own script and style.
    let path = plain.url.split_once('#').unwrap().0.trim_start_matches(&format!("http://{addr}")).to_owned();
    let (code, head, page) = common::http_full(&addr, "GET", &path, &[], "").await;
    assert_eq!(code, 200);
    assert!(page.contains("<script src=\"../reader.js\"></script>"), "{page}");
    let head = head.to_ascii_lowercase();
    for want in [
        "content-type: text/html",
        "content-security-policy: default-src 'none'; script-src 'self'",
        "frame-ancestors 'none'",
        "referrer-policy: no-referrer",
        "x-frame-options: deny",
    ] {
        assert!(head.contains(want), "{want} missing: {head}");
    }
    let (code, head, js) = common::http_full(&addr, "GET", "/s/reader.js", &[], "").await;
    assert_eq!(code, 200);
    assert!(head.to_ascii_lowercase().contains("content-type: text/javascript"), "{head}");
    assert!(js.contains("crypto.subtle") && !js.contains("innerHTML"), "WebCrypto only, never HTML from the link");
    assert_eq!(common::http_full(&addr, "GET", "/s/reader.css", &[], "").await.0, 200);

    // The page's script opens the links: with no account, and with the PIN when there is one.
    let Some(got) = node_read(&plain.url, &[]) else {
        eprintln!("node not found: the reader's script was not run");
        return;
    };
    assert_eq!(got["ok"], true, "{got}");
    assert_eq!((got["type"].as_str(), got["title"].as_str()), (Some("text/plain"), Some("Crash alert")));
    assert_eq!(got["body"], "rider down near km 12");
    let got = node_read(&pinned.url, &["0000", "4821"]).unwrap();
    assert_eq!(
        (got["ok"].as_bool(), got["asked"].as_u64()),
        (Some(true), Some(2)),
        "a wrong PIN, then the right one: {got}"
    );
    assert_eq!(got["body"], "rider down near km 12");

    // A link whose path names another id, or that lost its secret, is refused before anything is asked.
    let (base, secret) = pinned.url.split_once('#').unwrap();
    let swapped = format!("{}#{secret}", plain.url.split_once('#').unwrap().0);
    assert!(node_read(&swapped, &[]).unwrap()["error"].as_str().unwrap().contains("changed"));
    assert_eq!(node_read(base, &[]).unwrap()["ok"], false);
    // A revoked link says so.
    c.revoke_share(space, plain.id).await.unwrap();
    let got = node_read(&plain.url, &[]).unwrap();
    assert!(got["error"].as_str().unwrap().contains("revoked"), "{got}");
    drop(server);
}
