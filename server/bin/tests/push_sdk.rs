//! Push notifications from the SDK through the real binary (#180), against stand-ins for APNs and FCM. Bo's phone
//! registers its push targets, updates one and removes one; Ann's device notifies her private space, sealing the
//! payload before it leaves the device; Bo opens what APNs and FCM carried, with his client and, as a notification
//! extension would, with a notice bundle and no client at all. In a readable space the payload goes as given.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::routing::post;
use common::{ADMIN, TENANT, http, subject, token};
use serde_json::{Value as Json, json};
use teisync::keys::{AccountKeys, ROLE_WRITER, SealPurpose};
use teisync::{
    Client, Config, ErrorKind, Notice, NoticeBundle, NotifyClass, NotifyTo, PushKind, PushPlatform, PushTarget, Schema,
    SpaceId, SyncStatus, Value, WsTransport, open_push,
};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const TOPIC: &str = "com.example.ride";

fn fixture(name: &str) -> String {
    format!("{}/tests/push/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// What the stand-ins were sent: `(service, device token, body)`.
type Seen = Arc<Mutex<Vec<(&'static str, String, Json)>>>;

async fn apns(State(seen): State<Seen>, Path(token): Path<String>, body: String) -> &'static str {
    seen.lock().unwrap().push(("apns", token, serde_json::from_str(&body).unwrap()));
    ""
}

async fn oauth() -> String {
    json!({ "access_token": "an-access-token", "expires_in": 3600, "token_type": "Bearer" }).to_string()
}

async fn fcm(State(seen): State<Seen>, body: String) -> &'static str {
    let msg: Json = serde_json::from_str(&body).unwrap();
    let token = msg["message"]["token"].as_str().unwrap().to_owned();
    seen.lock().unwrap().push(("fcm", token, msg));
    r#"{"name":"projects/p1/messages/1"}"#
}

async fn services() -> (Seen, String) {
    let seen: Seen = Arc::default();
    let app = axum::Router::new()
        .route("/3/device/{token}", post(apns))
        .route("/token", post(oauth))
        .route("/v1/projects/p1/messages:send", post(fcm))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (seen, url)
}

/// Waits for a push to `token` through `service` and returns what it carried.
async fn pushed(seen: &Seen, service: &str, token: &str, n: usize) -> Json {
    let got = || seen.lock().unwrap().iter().filter(|(s, t, _)| *s == service && t == token).count();
    assert!(common::eventually(|| got() >= n).await, "no push {n} to {token} through {service}");
    seen.lock().unwrap().iter().filter(|(s, t, _)| *s == service && t == token).nth(n - 1).unwrap().2.clone()
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    assert!(common::eventually(&mut f).await, "timed out: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: targets, a sealed notification, opening it three ways, refusals
async fn a_device_registers_targets_notifies_and_opens_the_push() {
    let (seen, url) = services().await;
    let creds = json!({
        "type": "service_account",
        "project_id": "p1",
        "client_email": "sender@p1.iam.gserviceaccount.com",
        "private_key": std::fs::read_to_string(fixture("fcm-test.key.pem")).unwrap(),
        "token_uri": format!("{url}/token"),
    });
    let creds_file = std::env::temp_dir().join(format!("teisync-fcm-{}.json", uuid::Uuid::new_v4().simple()));
    std::fs::write(&creds_file, creds.to_string()).unwrap();
    let extra = format!(
        "[notify]\npoll_ms = 50\n\
         [notify.apns]\nteam_id = \"TEAM123456\"\nkey_id = \"KEY1234567\"\nkey_file = \"{}\"\nurl = \"{url}\"\n\
         sandbox_url = \"{url}\"\n\
         [notify.fcm]\ncredentials_file = \"{}\"\nurl = \"{url}\"\n\
         [limits.notify]\naccount = {{ per_sec = 100, burst = 100 }}\n",
        fixture("apns-test.p8"),
        creds_file.display()
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let (ann, bo) = (subject("ann"), subject("bo"));
    let tenant: teisync::TenantId = TENANT.parse().unwrap();
    let bo_account = teisync_auth::account_id(tenant, "https://auth.test", &bo);
    let ann_keys = Arc::new(AccountKeys::generate().unwrap());
    let open = |who: &str, keys: Arc<AccountKeys>| {
        Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{who}.db")))
                .token(token(who))
                .account(keys)
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap()
    };
    let a = open(&ann, ann_keys.clone());
    let b = open(&bo, Arc::new(AccountKeys::generate().unwrap()));
    for c in [&a, &b] {
        c.start();
        live(c).await;
    }
    let ride = a.create_private_space("ride").await.unwrap();
    until("ann holds the ride's key", || a.has_key(ride).unwrap()).await;
    let mut added = Err(teisync::Error::NotConfigured("not yet"));
    for _ in 0..100 {
        added = a.add_account(ride, bo_account, ROLE_WRITER).await;
        if added.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        } else {
            break;
        }
    }
    added.unwrap();
    until("bo holds the ride's key", || b.has_key(ride).unwrap()).await;

    // Bo's phone registers its APNs token and an FCM one, replaces the FCM token, and lists them without tokens.
    let apns_target = PushTarget::new(PushPlatform::ApnsSandbox, "a1b2c3").topic(TOPIC);
    b.set_push_target("apns", &apns_target).await.unwrap();
    b.set_push_target("fcm", &PushTarget::new(PushPlatform::Fcm, "old-token")).await.unwrap();
    b.set_push_target("fcm", &PushTarget::new(PushPlatform::Fcm, "bo-phone")).await.unwrap();
    let la = PushTarget::new(PushPlatform::Apns, "d4e5").topic(format!("{TOPIC}.push-type.liveactivity"));
    b.set_push_target("live-1", &la.kind(PushKind::LiveActivity)).await.unwrap();
    let mut listed = b.push_targets().await.unwrap();
    listed.sort_by(|x, y| x.id.cmp(&y.id));
    let ids: Vec<_> = listed.iter().map(|t| (t.id.as_str(), t.platform, t.kind)).collect();
    assert_eq!(
        ids,
        [
            ("apns", PushPlatform::ApnsSandbox, PushKind::Device),
            ("fcm", PushPlatform::Fcm, PushKind::Device),
            ("live-1", PushPlatform::Apns, PushKind::LiveActivity),
        ]
    );
    assert_eq!(listed[0].topic.as_deref(), Some(TOPIC));
    assert!(listed.iter().all(|t| t.updated_ms > 0));
    assert!(b.remove_push_target("live-1").await.unwrap());
    assert!(!b.remove_push_target("live-1").await.unwrap(), "already gone");
    assert_eq!(b.push_targets().await.unwrap().len(), 2);
    assert_eq!(a.push_targets().await.unwrap(), [], "per device");

    // Ann's device notifies the ride; the payload is sealed before it leaves.
    let words = "rider down near km 12";
    let alert = Notice {
        to: NotifyTo::Members,
        class: NotifyClass::Critical,
        collapse_key: Some("sos".into()),
        payload: words.as_bytes().to_vec(),
        label: "test/v1/alert".into(),
        context: b"sos".to_vec(),
        disclosed: [("title".to_owned(), Value::from("Ride"))].into(),
        ..Notice::default()
    };
    let sent = a.notify(ride, &alert).await.unwrap();
    assert_eq!(sent.recipients, 1);

    // APNs and FCM each carry it to Bo's phone, still sealed.
    let apns_body = pushed(&seen, "apns", "a1b2c3", 1).await;
    assert_eq!(
        (apns_body["aps"]["alert"]["title"].as_str(), apns_body["aps"]["mutable-content"].as_u64()),
        (Some("Ride"), Some(1))
    );
    let fcm_msg = pushed(&seen, "fcm", "bo-phone", 1).await;
    assert!(seen.lock().unwrap().iter().all(|(_, t, _)| t != "old-token"), "replaced");
    let fcm_data = fcm_msg["message"]["data"].clone();
    for p in [&apns_body, &fcm_data] {
        assert!(!p.to_string().contains("rider down"), "sealed on the device");
    }

    // Bo's client opens either; so does a notification extension holding only a bundle.
    let purpose = SealPurpose::new("test/v1/alert");
    let apns_bytes = serde_json::to_vec(&apns_body).unwrap();
    let fcm_bytes = serde_json::to_vec(&fcm_data).unwrap();
    for push in [&apns_bytes, &fcm_bytes] {
        let n = b.open_push(push, &purpose, b"sos").unwrap();
        assert_eq!((n.payload.as_slice(), n.sender), (words.as_bytes(), Some(ann_keys.identity_public())));
        assert_eq!((n.space, n.notice.as_str(), n.class), (ride, sent.id.as_str(), NotifyClass::Critical));
        assert_eq!(n.collapse_key.as_deref(), Some("sos"));
    }
    let from_fcm = b.open_push(&fcm_bytes, &purpose, b"sos").unwrap();
    assert_eq!(from_fcm.disclosed.get("title"), Some(&Value::from("Ride")));
    assert_eq!(b.open_push(&apns_bytes, &purpose, b"other").unwrap_err().kind(), ErrorKind::Corrupt);

    let exported = b.notice_bundle(&[ride], 2).unwrap().to_bytes();
    let bundle = NoticeBundle::from_bytes(&exported).unwrap();
    assert_eq!(bundle.spaces(), [ride]);
    for push in [&apns_bytes, &fcm_bytes] {
        let n = open_push(&bundle, push, &purpose, b"sos").unwrap();
        assert_eq!((n.payload.as_slice(), n.sender), (words.as_bytes(), Some(ann_keys.identity_public())));
    }
    let e = open_push(&NoticeBundle::default(), &apns_bytes, &purpose, b"sos").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound, "a space the bundle doesn't cover");

    // In a readable space the server reads everything anyway: the payload goes as given.
    let members = json!([{ "subject": ann, "role": 1 }, { "subject": bo, "role": 1 }]);
    let body = json!({ "tenant": TENANT, "kind": "club", "mode": "readable", "members": members });
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let club: SpaceId = serde_json::from_str::<Json>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    until("both devices know the club", || {
        [&a, &b].iter().all(|c| c.spaces().unwrap().iter().any(|g| g.space == club))
    })
    .await;
    let plain = Notice { payload: b"ride at six".to_vec(), ..Notice::default() };
    assert_eq!(a.notify(club, &plain).await.unwrap().recipients, 1);
    let fcm_msg = pushed(&seen, "fcm", "bo-phone", 2).await;
    let push = serde_json::to_vec(&fcm_msg["message"]["data"]).unwrap();
    let n = b.open_push(&push, &purpose, b"").unwrap();
    assert_eq!((n.space, n.payload.as_slice(), n.sender), (club, b"ride at six".as_slice(), None));
    let both = NoticeBundle::from_bytes(&b.notice_bundle(&[ride, club], 1).unwrap().to_bytes()).unwrap();
    assert_eq!(open_push(&both, &push, &purpose, b"").unwrap().payload, b"ride at six");

    // Refused: a bad target id before anything is sent, a recipient outside the space, a space the device doesn't
    // know, a bundle of too many epochs.
    let e = b.set_push_target("../x", &PushTarget::new(PushPlatform::Fcm, "t")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Invalid);
    let e = b.set_push_target("web", &PushTarget::new(PushPlatform::WebPush, "not json")).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Invalid, "{e}");
    let stranger = teisync_auth::account_id(tenant, "https://auth.test", &subject("dee"));
    let e = a.notify(ride, &Notice { to: NotifyTo::Accounts(vec![stranger]), ..alert.clone() }).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e}");
    let unknown = SpaceId::new_v7(now_ms());
    assert_eq!(a.notify(unknown, &alert).await.unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(b.notice_bundle(&[unknown], 1).unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(b.notice_bundle(&[ride], 17).unwrap_err().kind(), ErrorKind::Invalid);

    // Without the server's URL there is nothing to call.
    let offline =
        Client::open(Config::new(schema.clone()).token(token(&ann)), WsTransport::new("ws://127.0.0.1:9")).unwrap();
    assert_eq!(offline.push_targets().await.unwrap_err().kind(), ErrorKind::Invalid);
    assert_eq!(offline.notify(ride, &alert).await.unwrap_err().kind(), ErrorKind::Invalid);
    let _ = std::fs::remove_file(creds_file);
    drop(server);
}
