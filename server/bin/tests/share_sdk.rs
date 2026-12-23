//! Share links from the SDK through the real binary (#173). The admin of a private space makes a link, and
//! someone with no account opens it with `read_share`, as the browser reader does. The PIN, the opens and a revoke
//! hold. Nothing the server stores or answers holds the secret or the content.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::AccountKeys;
use teisync::{Client, Config, ErrorKind, Schema, ShareContent, ShareOptions, SyncStatus, WsTransport, read_share};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

/// A POST with no body; the raw response bytes.
async fn post_bytes(addr: &str, path: &str) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&out[..out.len().min(200)]));
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_shares_and_anyone_with_the_link_reads() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let name = common::subject("share-sdk");
    let c = Client::open(
        Config::new(schema)
            .path(server.dir.join("sharer.db"))
            .token(common::token(&name))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    live(&c).await;
    let space = c.create_private_space("ride").await.unwrap();

    let secret_words = "rider down near km 12, blood type O+";
    let content = ShareContent {
        content_type: "text/plain".into(),
        title: "Crash alert".into(),
        body: secret_words.as_bytes().to_vec(),
    };
    let day = Duration::from_secs(24 * 3600);
    let opts = |max_opens, pin: Option<&str>| ShareOptions {
        ttl: day,
        max_opens,
        pin: pin.map(str::to_owned),
        live: None,
        files: vec![],
    };

    // Refused on the device before anything is sent.
    let short = ShareOptions { ttl: Duration::from_secs(1), ..opts(None, None) };
    assert_eq!(c.create_share(space, &content, &short).await.unwrap_err().kind(), ErrorKind::Invalid);
    assert_eq!(c.create_share(space, &content, &opts(None, Some("12"))).await.unwrap_err().kind(), ErrorKind::Invalid);

    // Two opens, then gone. The URL names the tenant and id, and the secret is only in the fragment.
    let made = c.create_share(space, &content, &opts(Some(2), None)).await.unwrap();
    let (path, fragment) = made.url.split_once('#').unwrap();
    assert!(path.starts_with(&format!("http://{addr}/s/{}/", common::TENANT)), "{path}");
    assert_eq!(fragment.len(), 43, "32 bytes of base64url");
    assert!(!format!("{made:?}").contains(fragment), "never printed");
    assert_eq!(read_share(&made.url, None).await.unwrap(), content);
    assert_eq!(read_share(&made.url, None).await.unwrap(), content);
    assert_eq!(read_share(&made.url, None).await.unwrap_err().kind(), ErrorKind::NotFound);

    // A link whose secret was changed in transit is refused before it is sent; a wrong secret can't open it.
    let other = c.create_share(space, &content, &opts(None, None)).await.unwrap();
    let swapped = format!("{}#{}", other.url.split_once('#').unwrap().0, fragment);
    assert_eq!(read_share(&swapped, None).await.unwrap_err().kind(), ErrorKind::Invalid);

    // What the server answers and stores is sealed: the listing and the public status carry no secret or content.
    let (_, listing) =
        common::http(&addr, "GET", &format!("/v1/spaces/{space}/shares"), &common::token(&name), "").await;
    let other_secret = other.url.split_once('#').unwrap().1;
    assert!(!listing.contains(other_secret) && !listing.contains("blood type"), "{listing}");
    let open_path = other.url.split_once('#').unwrap().0.replace(&format!("http://{addr}/s/"), "/v1/shares/");
    let raw = post_bytes(&addr, &format!("{open_path}/open")).await;
    let has = |needle: &[u8]| raw.windows(needle.len()).any(|w| w == needle);
    assert!(!has(b"blood type") && !has(b"Crash alert") && !has(other_secret.as_bytes()), "the body is sealed");
    assert_eq!(read_share(&other.url, None).await.unwrap(), content, "and still opens with the link");

    // A PIN: needed, a wrong one refused, the right one opens.
    let pinned = c.create_share(space, &content, &opts(None, Some("4821"))).await.unwrap();
    assert_eq!(read_share(&pinned.url, None).await.unwrap_err().kind(), ErrorKind::Unauthorized);
    assert_eq!(read_share(&pinned.url, Some("0000")).await.unwrap_err().kind(), ErrorKind::Forbidden);
    assert_eq!(read_share(&pinned.url, Some("4821")).await.unwrap(), content);

    // Listed for the admin; a revoke stops the next open.
    let listed = c.shares(space).await.unwrap();
    assert_eq!(listed.len(), 3);
    let p = listed.iter().find(|l| l.id == pinned.id).unwrap();
    assert!(p.pin && !p.locked && p.opens == 1 && p.max_opens.is_none());
    c.revoke_share(space, pinned.id).await.unwrap();
    assert_eq!(read_share(&pinned.url, Some("4821")).await.unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(c.shares(space).await.unwrap().len(), 2);
    drop(server);
}
