//! The devices of the production rehearsal (#154, `.github/workflows/rehearsal.yml`): two SDK clients against a
//! server the runbook (docs/operations.md) brought up with `deploy/compose.prod.yml`, everything through Caddy.
//!
//! `TEISYNC_REHEARSAL=<phase>` runs one phase; without it the test does nothing. The phases:
//!
//! - `deploy`: Ann and Bo sign in with tokens of the configured issuer, share a private ride, sync both ways, see
//!   each other's live location on an ephemeral channel, get a push through the stand-in for FCM, and open a share
//!   link (its page, its snapshot and its live location) as someone without an account would.
//! - `seed`, `kept`, `lost`, `offline`, `after-restore`: the restore rehearsal around `deploy/pitr.sh`. The devices
//!   write a batch before the base backup (`seed`), one before the restore point (`kept`), one after it (`lost`),
//!   and one while the server is down for the restore (`offline`); `after-restore` reopens them, records what
//!   they do and checks it (#184). The devices' databases stay in `TEISYNC_REHEARSAL_DIR` between phases.
//!
//! What each phase saw goes to `TEISYNC_REHEARSAL_REPORT` (Markdown, for the job summary).
//!
//! The SDK's own TLS trusts the public web PKI only (`crates/sdk/src/tls.rs`), and Caddy here has no public name,
//! so its certificate comes from Caddy's internal CA (`TEISYNC_REHEARSAL_CA`). The devices reach Caddy anyway:
//! sync through [`Wss`], a transport that trusts that root, and the SDK's HTTP calls (keys, pushes, shares) through
//! [`bridge`], which takes them as an HTTP proxy (`HTTP_PROXY`) and sends each one on to Caddy over TLS.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value as Json, json};
use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{
    BoxFuture, Client, Config, ErrorKind, Link, LiveEvent, Notice, NotifyClass, NotifyTo, PushPlatform, PushTarget,
    RecordId, Schema, ShareContent, ShareOptions, SpaceId, SyncStatus, Transport, Value, follow_share, read_share,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

/// The tenant of `deploy/teisync.example.toml`, which the rehearsal keeps.
const TENANT: &str = "0193a1b2-0000-7000-8000-000000000001";
/// The server's main listener, published on the machine's loopback for the app's backend (the admin API).
const LOOPBACK: &str = "http://127.0.0.1:8080";
/// `.github/rehearsal/schema.toml`, the app's schema the runbook installed.
const SCHEMA: &str = include_str!("../../../.github/rehearsal/schema.toml");
/// How long a write may take to reach the other device while both are live.
const LIVE: Duration = Duration::from_secs(15);

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is set by .github/workflows/rehearsal.yml"))
}

/// The admin token, from the `.env` the runbook made (never from the job's environment, which its log shows).
fn admin_token() -> String {
    let dotenv = std::fs::read_to_string(env("TEISYNC_REHEARSAL_ENV_FILE")).unwrap();
    dotenv.lines().find_map(|l| l.strip_prefix("TEISYNC_ADMIN_TOKEN=")).unwrap().to_owned()
}

fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rehearsal() {
    let Ok(phase) = std::env::var("TEISYNC_REHEARSAL") else { return };
    let r = Rehearsal::new();
    let _bridge = bridge(r.tls.clone()).await;
    match phase.as_str() {
        "deploy" => r.deploy().await,
        "seed" => r.seed().await,
        "kept" => r.batch("kept", true).await,
        "lost" => r.batch("lost", true).await,
        "offline" => r.batch("offline", false).await,
        "after-restore" => r.after_restore().await,
        other => panic!("no phase {other}"),
    }
}

/// What every phase shares: the deployment's name and trust, the issuer's key, the devices' directory, the report.
struct Rehearsal {
    domain: String,
    tls: Arc<rustls::ClientConfig>,
    issuer: String,
    key: jsonwebtoken::EncodingKey,
    admin: String,
    fakes: String,
    dir: PathBuf,
    report: PathBuf,
    schema: Arc<Schema>,
    /// Through Caddy, trusting its root.
    https: reqwest::Client,
    /// Plain HTTP to the loopback port: the admin API, as the app's backend calls it.
    plain: reqwest::Client,
}

impl Rehearsal {
    fn new() -> Self {
        let pem = std::fs::read(env("TEISYNC_REHEARSAL_CA")).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&pem) {
            roots.add(cert.unwrap()).unwrap();
        }
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let https = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls).clone())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let plain = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(30)).build().unwrap();
        let key =
            jsonwebtoken::EncodingKey::from_ec_pem(&std::fs::read(env("TEISYNC_REHEARSAL_KEY")).unwrap()).unwrap();
        let dir = PathBuf::from(env("TEISYNC_REHEARSAL_DIR"));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            domain: env("TEISYNC_REHEARSAL_DOMAIN"),
            tls,
            issuer: env("TEISYNC_REHEARSAL_ISSUER"),
            key,
            admin: admin_token(),
            fakes: env("TEISYNC_REHEARSAL_FAKES"),
            dir,
            report: PathBuf::from(env("TEISYNC_REHEARSAL_REPORT")),
            schema: Arc::new(Schema::from_toml(SCHEMA).unwrap()),
            https,
            plain,
        }
    }

    /// An access token as the app's backend would issue it: ES256, `at+jwt`, the tenant in `tid`.
    fn token(&self, sub: &str) -> String {
        let now = now_ms() / 1000;
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.typ = Some("at+jwt".into());
        let claims =
            json!({ "iss": self.issuer, "sub": sub, "aud": "teisync", "tid": TENANT, "iat": now, "exp": now + 3600 });
        jsonwebtoken::encode(&header, &claims, &self.key).unwrap()
    }

    fn account(&self, sub: &str) -> teisync::AccountId {
        teisync_auth::account_id(TENANT.parse().unwrap(), &self.issuer, sub)
    }

    /// A device of `sub` with its database at `<dir>/<name>.db`: sync over `wss://` through Caddy, HTTP through the
    /// bridge to Caddy.
    fn device(&self, name: &str, sub: &str, keys: Option<Arc<AccountKeys>>) -> Client {
        let mut config = Config::new(self.schema.clone())
            .path(self.dir.join(format!("{name}.db")))
            .token(self.token(sub))
            .server(format!("http://{}", self.domain));
        if let Some(keys) = keys {
            config = config.account(keys);
        }
        let c =
            Client::open(config, Wss { url: format!("wss://{}/v1/sync", self.domain), tls: self.tls.clone() }).unwrap();
        c.start();
        c
    }

    fn note(&self, line: &str) {
        eprintln!("{line}");
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.report).unwrap();
        std::io::Write::write_all(&mut f, format!("{line}\n").as_bytes()).unwrap();
    }

    async fn admin(&self, method: reqwest::Method, path: &str, body: Option<Json>) -> (u16, Json) {
        let mut req = self.plain.request(method, format!("{LOOPBACK}{path}")).bearer_auth(&self.admin);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res = req.send().await.unwrap();
        let status = res.status().as_u16();
        (status, res.json().await.unwrap_or(Json::Null))
    }

    /// The deployment from a phone's side.
    async fn deploy(&self) {
        let mut out = String::from("### The deployment, from two devices\n\n| Step | Result | Time |\n|---|---|---|\n");
        let mut step = |what: &str, result: &str, since: Instant| {
            let _ = writeln!(out, "| {what} | {result} | {:.1} s |", since.elapsed().as_secs_f64());
        };

        // Caddy serves the public routes over TLS and keeps the admin API off them; the backend reaches it on the
        // loopback port.
        let t = Instant::now();
        let base = format!("https://{}", self.domain);
        let ready = self.https.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(ready.status(), 200);
        let admin = self.https.get(format!("{base}/v1/admin/tenants")).bearer_auth(&self.admin).send().await.unwrap();
        assert_eq!(admin.status(), 404, "the admin API is not public");
        let (status, tenants) = self.admin(reqwest::Method::GET, "/v1/admin/tenants", None).await;
        assert_eq!(status, 200, "{tenants}");
        step("`/readyz` through Caddy; `/v1/admin` 404 there, 200 on the loopback port", "ok", t);

        // Two people sign in and go live through Caddy.
        let t = Instant::now();
        let (ann, bo) =
            (format!("ann-{}", uuid::Uuid::new_v4().simple()), format!("bo-{}", uuid::Uuid::new_v4().simple()));
        let a = self.device("deploy-ann", &ann, Some(Arc::new(AccountKeys::generate().unwrap())));
        let b = self.device("deploy-bo", &bo, Some(Arc::new(AccountKeys::generate().unwrap())));
        live(&a, "Ann").await;
        live(&b, "Bo").await;
        step("Two devices sign in (ES256 access tokens) and go live over `wss://`", "ok", t);

        // Ann starts a ride (a private space) and adds Bo; both hold its key.
        let t = Instant::now();
        let ride = a.create_private_space("ride").await.unwrap();
        until("Ann holds the ride's key", || a.has_key(ride).unwrap()).await;
        let mut added = Err(teisync::Error::NotConfigured("not yet"));
        for _ in 0..100 {
            added = a.add_account(ride, self.account(&bo), ROLE_WRITER).await;
            if added.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotFound) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            } else {
                break;
            }
        }
        added.unwrap();
        until("Bo holds the ride's key", || b.has_key(ride).unwrap()).await;
        step("A private ride: Ann creates it and adds Bo, both hold its key", "ok", t);

        // Writes reach the other device live, both ways.
        let t = Instant::now();
        let (from_ann, _) = a.write(ride, |w| w.create("note", [("body", "meet at the north gate".into())])).unwrap();
        assert!(sees(&b, ride, from_ann, "meet at the north gate").await, "Bo sees Ann's note");
        let (from_bo, _) = b.write(ride, |w| w.create("note", [("body", "on my way".into())])).unwrap();
        assert!(sees(&a, ride, from_bo, "on my way").await, "Ann sees Bo's note");
        step("A note each way, live", "ok", t);

        // Live location on the ride's ephemeral channel.
        let t = Instant::now();
        let mut heard = b.ephemeral();
        let mut got = None;
        for i in 0..20 {
            a.send(ride, "location", position(27.70 + f64::from(i) / 1000.0), 0);
            if let Ok(Ok(e)) = tokio::time::timeout(Duration::from_millis(500), heard.recv()).await {
                got = Some(e);
                break;
            }
        }
        let got = got.expect("Bo hears Ann's location");
        assert_eq!((got.space, got.channel.as_str()), (ride, "location"));
        assert!(got.value.is_some());
        step("Ann's live location reaches Bo on the `location` channel", "ok", t);

        // A push: Bo's phone registers an FCM token; Ann notifies the ride; the stand-in for FCM gets it, sealed.
        let t = Instant::now();
        let fcm_token = format!("bo-phone-{}", uuid::Uuid::new_v4().simple());
        b.set_push_target("fcm", &PushTarget::new(PushPlatform::Fcm, &fcm_token)).await.unwrap();
        let notice = Notice {
            to: NotifyTo::Members,
            class: NotifyClass::TimeSensitive,
            payload: b"Ann is 2 km away".to_vec(),
            label: "rehearsal/v1/arrival".into(),
            context: b"arrival".to_vec(),
            ..Notice::default()
        };
        let sent = a.notify(ride, &notice).await.unwrap();
        assert_eq!(sent.recipients, 1);
        let mut message = None;
        for _ in 0..150 {
            let seen: Json = self.plain.get(format!("{}/seen", self.fakes)).send().await.unwrap().json().await.unwrap();
            message = seen.as_array().unwrap().iter().find(|m| m["message"]["token"] == fcm_token.as_str()).cloned();
            if message.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let message = message.expect("the stand-in for FCM got the push");
        assert!(!message.to_string().contains("2 km away"), "sealed on the device: {message}");
        step("A push from Ann to Bo's FCM token reaches the stand-in for FCM, sealed", "ok", t);

        // A share link with Ann's live location, opened without an account: the page through Caddy, the snapshot
        // and the live stream (server-sent events) through Caddy too.
        let t = Instant::now();
        let content = ShareContent {
            content_type: "text/plain".into(),
            title: "Ann's ride".into(),
            body: b"Kathmandu to Pokhara".to_vec(),
        };
        let options =
            ShareOptions { ttl: Duration::from_secs(3600), max_opens: None, pin: None, live: Some("location".into()) };
        let link = a.create_share(ride, &content, &options).await.unwrap();
        let (path, _secret) = link.url.split_once('#').unwrap();
        let page_path = path.strip_prefix(&format!("http://{}", self.domain)).unwrap();
        assert!(page_path.starts_with(&format!("/s/{TENANT}/")), "{}", link.url);
        let page = self.https.get(format!("{base}{page_path}")).send().await.unwrap();
        assert_eq!(page.status(), 200);
        assert!(page.headers()["content-type"].to_str().unwrap().starts_with("text/html"));
        assert_eq!(read_share(&link.url, None).await.unwrap(), content);
        let (opened, mut follow) = follow_share(&link.url, None).await.unwrap();
        assert_eq!(opened, content);
        let mut followed = None;
        for i in 0..20 {
            a.send(ride, "location", position(27.80 + f64::from(i) / 1000.0), 0);
            if let Ok(Ok(Some(LiveEvent::Message(m)))) =
                tokio::time::timeout(Duration::from_millis(500), follow.next()).await
            {
                followed = Some(m);
                break;
            }
        }
        followed.expect("the link's holder follows Ann's location");
        step("A share link: its page, its snapshot and Ann's live location, opened without an account", "ok", t);

        a.stop();
        b.stop();
        self.note(&out);
    }

    /// The restore rehearsal's first phase: a readable space made by the backend, both devices in it, a batch each.
    async fn seed(&self) {
        let sub = |who: &str| format!("{who}-{}", uuid::Uuid::new_v4().simple());
        let (ann, bo, cara) = (sub("ann"), sub("bo"), sub("cara"));
        let members: Vec<Json> = [&ann, &bo, &cara].map(|s| json!({ "subject": s, "role": 2 })).into();
        let (status, made) = self
            .admin(
                reqwest::Method::POST,
                "/v1/admin/spaces",
                Some(json!({ "tenant": TENANT, "kind": "ride", "mode": "readable", "members": members })),
            )
            .await;
        assert_eq!(status, 201, "{made}");
        let state = json!({ "space": made["id"], "ann": ann, "bo": bo, "cara": cara, "batches": {} });
        std::fs::write(self.dir.join("state.json"), state.to_string()).unwrap();
        self.batch("seed", true).await;
    }

    fn state(&self) -> (Json, SpaceId) {
        let state: Json = serde_json::from_slice(&std::fs::read(self.dir.join("state.json")).unwrap()).unwrap();
        let space = state["space"].as_str().unwrap().parse().unwrap();
        (state, space)
    }

    fn save(&self, state: &Json) {
        std::fs::write(self.dir.join("state.json"), state.to_string()).unwrap();
    }

    /// Ann's and Bo's devices write 5 notes each into the space. `online`: they go live first and the phase waits
    /// until the server holds them all and Cara's device, which only reads, has them too (so its position is past
    /// them); otherwise (the server is down) the notes wait in the outboxes.
    async fn batch(&self, name: &str, online: bool) {
        let (mut state, space) = self.state();
        let a = self.device("ann", state["ann"].as_str().unwrap(), None);
        let b = self.device("bo", state["bo"].as_str().unwrap(), None);
        let c = self.device("cara", state["cara"].as_str().unwrap(), None);
        if online {
            live(&a, "Ann").await;
            live(&b, "Bo").await;
            live(&c, "Cara").await;
        }
        let mut ids = Vec::new();
        for (who, c) in [("ann", &a), ("bo", &b)] {
            for i in 0..5 {
                let (id, _) =
                    c.write(space, |w| w.create("note", [("body", format!("{name} {who} {i}").into())])).unwrap();
                ids.push(id.to_string());
            }
        }
        if online {
            let t = Instant::now();
            loop {
                let held = self.server_records(space).await;
                if ids.iter().all(|id| held.contains_key(id)) {
                    break;
                }
                assert!(t.elapsed() < Duration::from_secs(60), "the server took the {name} batch");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            until("Cara's device has the batch", || {
                ids.iter()
                    .all(|id| c.read(|s| s.get(space, "note", id.parse::<RecordId>().unwrap())).unwrap().is_some())
            })
            .await;
            if name == "lost" {
                self.delete_after_target(&mut state, space, &a).await;
            }
        } else {
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(!matches!(*a.status().borrow(), SyncStatus::Live), "the server is down");
        }
        a.stop();
        b.stop();
        c.stop();
        state["batches"][name] = json!(ids);
        self.save(&state);
        let at = if online { "the server holds them" } else { "the server is down: they wait on the devices" };
        self.note(&format!("- `{name}`: 10 notes written ({at})"));
    }

    /// After the restore point (#184): Ann's device deletes one `seed` note and the backend another, through the admin
    /// API. A restore to before them must not bring either back: the device pushes its delete again, and the server
    /// applies the backend's again from the deletion ledger in the file store.
    async fn delete_after_target(&self, state: &mut Json, space: SpaceId, ann: &Client) {
        let seed: Vec<String> =
            state["batches"]["seed"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect();
        let (by_device, by_backend) = (seed[0].clone(), seed[1].clone());
        ann.write(space, |w| w.delete("note", by_device.parse().unwrap())).unwrap();
        let ops = json!({ "tenant": TENANT, "ops": [{ "op": "delete", "collection": "note", "id": by_backend }] });
        let (status, said) =
            self.admin(reqwest::Method::POST, &format!("/v1/admin/spaces/{space}/changes"), Some(ops)).await;
        assert_eq!(status, 201, "{said}");
        let t = Instant::now();
        loop {
            let held = self.server_records(space).await;
            if [&by_device, &by_backend].iter().all(|id| held.get(*id) == Some(&true)) {
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(60), "the server took both deletes");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // The ledger's worker writes within a few seconds.
        tokio::time::sleep(Duration::from_secs(5)).await;
        state["deleted"] = json!([by_device, by_backend]);
        self.note("- After the target: Ann's device deletes a `seed` note, and the backend another (admin API).");
    }

    /// The records the server holds in `space`, by id (with `deleted` when gone).
    async fn server_records(&self, space: SpaceId) -> BTreeMap<String, bool> {
        let mut out = BTreeMap::new();
        let mut after = String::new();
        loop {
            let (status, page) = self
                .admin(
                    reqwest::Method::GET,
                    &format!("/v1/admin/spaces/{space}/records/note?tenant={TENANT}&limit=1000&deleted=true{after}"),
                    None,
                )
                .await;
            assert_eq!(status, 200, "{page}");
            for r in page["records"].as_array().unwrap() {
                out.insert(r["id"].as_str().unwrap().to_owned(), r["deleted"].as_bool().unwrap_or(false));
            }
            match page["next"].as_str() {
                Some(next) => after = format!("&after={next}"),
                None => return out,
            }
        }
    }

    /// After the restore: what the server kept, what the devices hold, what they push again, and whether writes made
    /// after the restore reach the server and the other device, live and after being offline. Each finding goes to
    /// the report as it is made; then the phase fails on any that falls short of what a restore must give (#184):
    /// everything up to its target, devices that reconnect, the writes after the target pushed again, and every
    /// write after the restore reaching every device.
    async fn after_restore(&self) {
        let (mut state, space) = self.state();
        let batch = |name: &str| -> Vec<String> {
            state["batches"][name].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect()
        };
        let (seed, kept, lost, offline) = (batch("seed"), batch("kept"), batch("lost"), batch("offline"));
        let count =
            |held: &BTreeMap<String, bool>, ids: &[String]| ids.iter().filter(|id| held.contains_key(*id)).count();
        self.note("\n### After the restore\n");

        let restored = self.server_records(space).await;
        let before = [&seed, &kept, &lost, &offline].map(|ids| count(&restored, ids));
        self.note(&format!(
            "- The server after the restore, before any device connects: `seed` {}/10, `kept` {}/10, `lost` {}/10, \
             `offline` {}/10.",
            before[0], before[1], before[2], before[3]
        ));
        assert_eq!(before[..2], [10, 10], "the restore kept everything up to its target");

        let t = Instant::now();
        let a = self.device("ann", state["ann"].as_str().unwrap(), None);
        let b = self.device("bo", state["bo"].as_str().unwrap(), None);
        live(&a, "Ann").await;
        live(&b, "Bo").await;
        self.note(&format!("- Both devices reconnect and go live {:.1} s after opening.", t.elapsed().as_secs_f64()));

        let local = |c: &Client, ids: &[String]| {
            ids.iter()
                .filter(|id| c.read(|s| s.get(space, "note", id.parse::<RecordId>().unwrap())).unwrap().is_some())
                .count()
        };
        let all: Vec<String> = [&seed, &kept, &lost, &offline].into_iter().flatten().cloned().collect();
        let (ha, hb) = (local(&a, &all), local(&b, &all));
        self.note(&format!("- Ann's device holds {ha}/40 of the notes, Bo's {hb}/40."));

        // The outboxes: notes written while the server was down go up on reconnect. What the server accepted and
        // then lost to the restore is no longer in an outbox.
        let start = Instant::now();
        let (l2, o2) = loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let later = self.server_records(space).await;
            let (l2, o2) = (count(&later, &lost), count(&later, &offline));
            if (l2, o2) == (10, 10) || start.elapsed() > Duration::from_secs(30) {
                break (l2, o2);
            }
        };
        let again = match l2 {
            10 => "pushed again",
            0 => "not pushed again",
            _ => "partly pushed again",
        };
        self.note(&format!(
            "- Within {:.0} s the server holds `offline` {o2}/10 (written while it was down, in the outboxes) and \
             `lost` {l2}/10 (accepted before the restore, after its target: {again}).",
            start.elapsed().as_secs_f64()
        ));

        // Nothing deleted after the target comes back: the device's delete is pushed again, the backend's applied
        // again from the deletion ledger.
        let deleted: Vec<String> =
            state["deleted"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_owned)).collect();
        let now = self.server_records(space).await;
        let stay = deleted.iter().filter(|id| now.get(*id) == Some(&true)).count();
        self.note(&format!(
            "- The notes deleted after the target (by Ann's device, by the backend): {stay}/{} stay deleted.",
            deleted.len()
        ));

        // Cara's device wrote nothing after the target, but had pulled up to the end of the lost batch: does it push,
        // and does it see what is written after the restore?
        let c = self.device("cara", state["cara"].as_str().unwrap(), None);
        live(&c, "Cara").await;
        let (cara_note, _) = c.write(space, |w| w.create("note", [("body", "from Cara".into())])).unwrap();
        let (cara_taken, _) = self.server_takes(space, &[cara_note]).await;
        let ann_sees_cara = sees(&a, space, cara_note, "from Cara").await;
        let rec = uuid::Uuid::now_v7().to_string();
        let ops = json!({ "tenant": TENANT, "ops": [{ "op": "create", "collection": "note", "id": rec,
            "fields": { "body": "from the backend" } }] });
        let (status, said) =
            self.admin(reqwest::Method::POST, &format!("/v1/admin/spaces/{space}/changes"), Some(ops)).await;
        assert_eq!(status, 201, "{said}");
        let backend: RecordId = rec.parse().unwrap();
        let cara_sees_backend = sees(&c, space, backend, "from the backend").await;
        let ann_sees_backend = sees(&a, space, backend, "from the backend").await;
        self.note(&format!(
            "- Cara's device (it wrote nothing after the target, and had pulled past it) writes a note: the server \
             takes it: {}; Ann sees it: {}. The backend writes one through the admin API: Cara sees it: {}; Ann sees \
             it: {}.",
            yes(cara_taken == 1),
            yes(ann_sees_cara),
            yes(cara_sees_backend),
            yes(ann_sees_backend)
        ));

        // A write after the restore, while both are live.
        let (note, _) = a.write(space, |w| w.create("note", [("body", "after the restore, live".into())])).unwrap();
        let (taken, took) = self.server_takes(space, &[note]).await;
        let live_seen = sees(&b, space, note, "after the restore, live").await;
        self.note(&format!(
            "- A note Ann writes after the restore: the server takes it: {}{}; Bo sees it live: {}.",
            yes(taken == 1),
            if taken == 1 { format!(" ({:.1} s)", took.as_secs_f64()) } else { String::new() },
            yes(live_seen)
        ));

        // Writes while Bo is offline: Bo comes back and pulls from where its cursor was.
        b.stop();
        drop(b);
        let mut away = Vec::new();
        for i in 0..3 {
            let (id, _) =
                a.write(space, |w| w.create("note", [("body", format!("while Bo is away {i}").into())])).unwrap();
            away.push(id);
        }
        let (taken_away, _) = self.server_takes(space, &away).await;
        let b = self.device("bo", state["bo"].as_str().unwrap(), None);
        live(&b, "Bo").await;
        let mut caught_up = 0;
        for (i, id) in away.iter().enumerate() {
            if sees(&b, space, *id, &format!("while Bo is away {i}")).await {
                caught_up += 1;
            }
        }
        self.note(&format!(
            "- Ann writes 3 notes while Bo is offline: the server takes {taken_away}/3; Bo reconnects and has \
             {caught_up}/3 within {} s.",
            LIVE.as_secs()
        ));

        // What the sync inspector says about each device (its checks that aren't ok).
        for who in ["ann", "bo", "cara"] {
            self.inspect(who, state[who].as_str().unwrap()).await;
        }
        a.stop();
        b.stop();
        c.stop();
        state["observed"] = json!({ "lost": l2, "offline": o2, "cara_taken": cara_taken, "ann_sees_cara": ann_sees_cara,
            "cara_sees_backend": cara_sees_backend, "ann_sees_backend": ann_sees_backend,
            "live_taken": taken, "live_seen": live_seen,
            "away_taken": taken_away, "caught_up": caught_up });
        self.save(&state);

        // What a restore must give, with #184: checked once the report has the numbers.
        assert_eq!((l2, o2), (10, 10), "the writes after the target were pushed again, and the offline ones went up");
        assert_eq!((stay, deleted.len()), (2, 2), "nothing deleted after the target comes back");
        assert!(cara_taken == 1 && ann_sees_cara, "a device that read past the target pushes, and is seen");
        assert!(cara_sees_backend && ann_sees_backend, "the backend's write after the restore reaches every device");
        assert!(taken == 1 && live_seen, "a write after the restore reaches the other device live");
        assert_eq!((taken_away, caught_up), (3, 3), "a device that was away catches up");
    }

    /// How many of `ids` the server holds within 30 s, and when the last arrived.
    async fn server_takes(&self, space: SpaceId, ids: &[RecordId]) -> (usize, Duration) {
        let t = Instant::now();
        loop {
            let held = self.server_records(space).await;
            let n = ids.iter().filter(|id| held.contains_key(&id.to_string())).count();
            if n == ids.len() || t.elapsed() > Duration::from_secs(30) {
                return (n, t.elapsed());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The sync inspector's checks for `sub`'s devices that aren't `ok`, into the report.
    async fn inspect(&self, who: &str, sub: &str) {
        let (status, found) =
            self.admin(reqwest::Method::GET, &format!("/v1/admin/inspect?tenant={TENANT}&subject={sub}"), None).await;
        if status != 200 {
            self.note(&format!("- The inspector on {who}: {status} {found}"));
            return;
        }
        for d in found["devices"].as_array().into_iter().flatten() {
            let checks: Vec<String> = d["checks"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|c| c["status"] != "ok")
                .map(|c| {
                    let detail = c["detail"].to_string();
                    let detail: String = detail.chars().take(240).collect();
                    format!("{} {} ({}): {detail}", c["step"], c["status"], c["cause"])
                })
                .collect();
            let all_ok = if checks.is_empty() { "every check ok".to_owned() } else { checks.join("; ") };
            self.note(&format!("- The inspector on {who}'s device {}: {all_ok}", d["device"]));
        }
    }
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "**no**" }
}

fn position(lat: f64) -> Value {
    Value::Map([("lat".to_owned(), Value::F64(lat)), ("lon".to_owned(), Value::F64(85.32))].into())
}

async fn live(c: &Client, who: &str) {
    tokio::time::timeout(Duration::from_secs(60), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap_or_else(|_| panic!("{who}'s device went live"))
        .unwrap();
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Whether `c` holds `note` with `body` within [`LIVE`].
async fn sees(c: &Client, space: SpaceId, note: RecordId, body: &str) -> bool {
    let want = Value::from(body);
    let end = Instant::now() + LIVE;
    loop {
        if c.read(|s| s.get(space, "note", note)).unwrap().is_some_and(|r| r.get("body") == want) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The sync WebSocket over TLS trusting the given roots: the SDK's [`teisync::WsTransport`] with another root store.
#[derive(Clone)]
struct Wss {
    url: String,
    tls: Arc<rustls::ClientConfig>,
}

impl Transport for Wss {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async move {
            let mut req = self.url.as_str().into_client_request().map_err(std::io::Error::other)?;
            req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
            let connector = tokio_tungstenite::Connector::Rustls(self.tls.clone());
            let (socket, _) = tokio_tungstenite::connect_async_tls_with_config(req, None, true, Some(connector))
                .await
                .map_err(std::io::Error::other)?;
            let (mut sink, mut stream) = socket.split();
            let (link, mut far) = Link::pair(64);
            tokio::spawn(async move {
                let read = async {
                    while let Some(Ok(msg)) = stream.next().await {
                        match msg {
                            Message::Binary(b) => {
                                if far.tx.send(b.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                };
                let write = async {
                    while let Some(bytes) = far.rx.recv().await {
                        if sink.send(Message::Binary(bytes.into())).await.is_err() {
                            return;
                        }
                    }
                    let _ = sink.close().await;
                };
                tokio::select! {
                    () = read => {}
                    () = write => {}
                }
            });
            Ok(link)
        })
    }
}

/// An HTTP proxy on `HTTP_PROXY`'s address that sends each request it gets for `http://<host>/…` to
/// `https://<host>/…`, trusting `tls`, and streams the answer back: the SDK's HTTP calls reach Caddy over TLS.
async fn bridge(tls: Arc<rustls::ClientConfig>) -> tokio::task::JoinHandle<()> {
    use axum::body::Body;
    use axum::http::{Request, Response};

    let proxy = env("HTTP_PROXY");
    let addr = proxy.trim_start_matches("http://").trim_end_matches('/').to_owned();
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured((*tls).clone())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let hop = |name: &str| {
        matches!(
            name,
            "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding" | "te" | "upgrade" | "host"
        )
    };
    let app = axum::Router::new().fallback(move |req: Request<Body>| {
        let client = client.clone();
        async move {
            let host = req.uri().authority().map(ToString::to_string).unwrap_or_default();
            let path = req.uri().path_and_query().map_or("/", |p| p.as_str()).to_owned();
            let mut out = client.request(req.method().clone(), format!("https://{host}{path}"));
            for (k, v) in req.headers() {
                if !hop(k.as_str()) {
                    out = out.header(k, v);
                }
            }
            let body = axum::body::to_bytes(req.into_body(), 64 << 20).await.unwrap();
            match out.body(body).send().await {
                Ok(res) => {
                    let mut back = Response::builder().status(res.status());
                    for (k, v) in res.headers() {
                        if !hop(k.as_str()) {
                            back = back.header(k, v);
                        }
                    }
                    back.body(Body::from_stream(res.bytes_stream())).unwrap()
                }
                Err(e) => Response::builder().status(502).body(Body::from(e.to_string())).unwrap(),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() })
}
