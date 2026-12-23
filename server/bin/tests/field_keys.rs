//! Server-side field encryption through the real binary (design §5.1): sealed in the database, plain for readers, and
//! gone for good once a subject's key is destroyed, also from a database restored from before. Runs on SQLite, whose
//! file is the backup.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{ADMIN, Options, Running, TENANT, http, start_with, subject, token};
use serde_json::{Value, json};

const SCHEMA: &str = r#"
version = 1
[collections.profile]
id = 1
subject = "person"
[collections.profile.fields]
person = { tag = 1, type = "uuid", merge = "immutable" }
nick = { tag = 2, type = "text", class = "c2" }
birth = { tag = 3, type = "text", class = "c3", server_encrypt = "subject_key" }
note = { tag = 4, type = "text", server_encrypt = "space_key" }
"#;
const MASTER: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

struct Temp(std::path::PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn server(dir: &Temp, db: &str) -> Running {
    let url = format!("sqlite:{}", dir.0.join(db).display());
    let keys = format!("[field_keys]\nstore = \"local\"\ndir = \"{}\"\n", dir.0.join("keys").display());
    let env = [("TEISYNC_DATABASE_URL", url.as_str()), ("TEISYNC_FIELD_MASTER_KEY", MASTER)];
    start_with(SCHEMA, &Options { extra: &keys, rust_log: "trace", logs: true, env: &env, ..Options::default() }).await
}

/// The configuration of a server run by hand in `dir`, over `data.db`.
fn configure(dir: &Temp, field_keys: &str) -> std::path::PathBuf {
    std::fs::write(dir.0.join("schema.toml"), SCHEMA).unwrap();
    let config = format!(
        "listen = \"127.0.0.1:0\"\nschema = \"{0}/schema.toml\"\n[storage]\nurl = \"sqlite:{0}/data.db\"\n{field_keys}\n\
         [[tenants]]\nid = \"{TENANT}\"\nissuer = \"https://auth.test\"\naudiences = [\"teisync\"]\n\
         hs256_dev_secret = \"{1}\"\n",
        dir.0.display(),
        common::SECRET
    );
    let path = dir.0.join("teisync.toml");
    std::fs::write(&path, config).unwrap();
    path
}

fn run(args: &[&std::ffi::OsStr]) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"));
    command.args(args).env("TEISYNC_ALLOW_DEV_SECRETS", "1").env_remove("TEISYNC_DATABASE_URL").output().unwrap()
}

fn local(dir: &Temp, at: &str, key: &str) -> String {
    format!("[field_keys]\nstore = \"local\"\ndir = \"{}/{at}\"\nmaster_key = \"{key}\"", dir.0.display())
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.path().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

async fn admin(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    http(addr, method, path, ADMIN, body).await
}

async fn write(addr: &str, space: &str, ops: Value) -> (u16, String) {
    let body = json!({ "tenant": TENANT, "ops": ops }).to_string();
    admin(addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), &body).await
}

/// The fields of each profile, as `who` reads them.
async fn profiles(addr: &str, space: &str, who: &str) -> Vec<Value> {
    let (status, body) = http(addr, "GET", &format!("/v1/spaces/{space}/records/profile"), &token(who), "").await;
    assert_eq!(status, 200, "{body}");
    parsed(&body)["records"].as_array().unwrap().iter().map(|r| r["fields"].clone()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destroying_a_persons_key_reaches_a_restored_backup() {
    let dir = Temp(std::env::temp_dir().join(format!("teisync-field-keys-{}", uuid::Uuid::new_v4())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let running = server(&dir, "data.db").await;
    let addr = running.addr.clone();

    let (sita, ram) = (subject("sita"), subject("ram"));
    let members = json!([{ "subject": sita, "role": 1 }, { "subject": ram, "role": 2 }]);
    let body = json!({ "tenant": TENANT, "kind": "family", "mode": "readable", "members": members }).to_string();
    let (status, body) = admin(&addr, "POST", "/v1/admin/spaces", &body).await;
    assert_eq!(status, 201, "{body}");
    let space = parsed(&body)["id"].as_str().unwrap().to_owned();
    let (_, body) = admin(&addr, "GET", &format!("/v1/admin/spaces/{space}/members?tenant={TENANT}"), "").await;
    let listed = parsed(&body);
    let account = |role: u64| {
        let all = listed["members"].as_array().unwrap();
        all.iter().find(|m| m["role"] == role).unwrap()["account"].as_str().unwrap().to_owned()
    };
    let (ram_id, aama_id) = (account(2), uuid::Uuid::new_v4().to_string());

    let ids: Vec<String> = (1..=2).map(|i| format!("0193a1b2-0000-7000-8000-00000000000{i}")).collect();
    let profile = |id: &str, who: &str, nick: &str, birth: &str| {
        json!({ "op": "create", "collection": "profile", "id": id,
                "fields": { "person": who, "nick": nick, "birth": birth, "note": "SPACE-NOTE" } })
    };
    let ops = json!([profile(&ids[0], &ram_id, "Ram", "BORN-1988"), profile(&ids[1], &aama_id, "Aama", "BORN-1951")]);
    let (status, body) = write(&addr, &space, ops).await;
    assert_eq!(status, 201, "{body}");
    let got = profiles(&addr, &space, &sita).await;
    assert_eq!(
        (&got[0]["birth"], &got[1]["birth"], &got[1]["note"]),
        (&"BORN-1988".into(), &"BORN-1951".into(), &"SPACE-NOTE".into())
    );

    // The backup.
    let mut disk = Vec::new();
    for suffix in ["", "-wal"] {
        let bytes = std::fs::read(dir.0.join(format!("data.db{suffix}"))).unwrap_or_default();
        std::fs::write(dir.0.join(format!("backup.db{suffix}")), &bytes).unwrap();
        std::fs::write(dir.0.join(format!("again.db{suffix}")), &bytes).unwrap();
        disk.extend(bytes);
    }
    let holds = |needle: &str| disk.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(holds("Aama") && !holds("BORN-") && !holds("SPACE-NOTE"), "only the plain field is in the backup");

    copy_dir(&dir.0.join("keys"), &dir.0.join("keys-copy"));

    // A relative with no account, by the id the app gave her; then an account, erased by its backend.
    let key = format!("/v1/admin/subjects/{aama_id}/key?tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &key, "not the admin token at all, sorry 1234", "").await.0, 401);
    assert_eq!(admin(&addr, "PUT", &key, "").await.0, 404, "nothing destroyed yet");
    assert_eq!(admin(&addr, "DELETE", &key, "").await.0, 204);
    assert_eq!(admin(&addr, "DELETE", &key, "").await.0, 204, "again is fine");
    let (status, body) = admin(&addr, "DELETE", &format!("/v1/admin/accounts/{ram}?tenant={TENANT}"), "").await;
    assert_eq!(status, 204, "{body}");
    let birth = |all: &[Value]| all.iter().map(|f| f["birth"].clone()).collect::<Vec<_>>();
    let got = profiles(&addr, &space, &sita).await;
    assert_eq!(birth(&got), vec![Value::Null, Value::Null]);
    assert_eq!((&got[1]["nick"], &got[1]["note"]), (&"Aama".into(), &"SPACE-NOTE".into()));

    let restored = server(&dir, "backup.db").await;
    let got = profiles(&restored.addr, &space, &sita).await;
    assert_eq!(birth(&got), vec![Value::Null, Value::Null], "the backup holds no way to open them");
    assert_eq!(got[0]["note"], "SPACE-NOTE", "the space's key is still there");
    let set = json!([{ "op": "set", "collection": "profile", "id": ids[1], "field": "birth", "value": "BORN-1951" }]);
    let (status, body) = write(&restored.addr, &space, set.clone()).await;
    assert!(status == 400 && body.contains("destroyed"), "{status} {body}");

    // The app says the person may be stored again.
    assert_eq!(admin(&restored.addr, "PUT", &key, "").await.0, 204);
    let (status, body) = write(&restored.addr, &space, set).await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(birth(&profiles(&restored.addr, &space, &sita).await), vec![Value::Null, "BORN-1951".into()]);

    let (_, body) = admin(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}"), "").await;
    assert!(body.contains("subject.shred") && body.contains(&aama_id), "{body}");
    let audit = parsed(&body);
    let erased = audit["entries"].as_array().unwrap().iter().find(|e| e["target"] == ram_id.as_str()).unwrap();
    assert_eq!((&erased["action"], &erased["detail"]["cause"]), (&"subject.shred".into(), &"account.erase".into()));
    for logs in [running.stop_and_logs().await, restored.stop_and_logs().await] {
        assert!(logs.contains("field keys on"));
        for secret in ["BORN-", "SPACE-NOTE", MASTER] {
            assert!(!logs.contains(secret), "{secret} is in the logs");
        }
    }

    // The key directory is lost and comes back from its own, older copy.
    std::fs::remove_dir_all(dir.0.join("keys")).unwrap();
    std::fs::rename(dir.0.join("keys-copy"), dir.0.join("keys")).unwrap();
    let config = configure(&dir, &local(&dir, "keys", MASTER));
    let out = run(&["destroy-field-keys".as_ref(), config.as_ref()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), r#"{"destroyed":2}"#);
    let again = server(&dir, "again.db").await;
    assert_eq!(profiles(&again.addr, &space, &sita).await[0]["birth"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_the_keys_does_not_start() {
    let dir = std::env::temp_dir().join(format!("teisync-no-keys-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir = Temp(dir);
    drop(server(&dir, "data.db").await);

    let refused = |field_keys: &str| {
        let out = run(&[configure(&dir, field_keys).as_ref()]);
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert!(refused("").contains("no keys for encrypted fields"));
    assert!(refused(&local(&dir, "keys", "c2hvcnQ=")).contains("32 bytes of base64"));
    assert!(refused(&local(&dir, "keys", &MASTER.replace('B', "C"))).contains("doesn't open with this master key"));
    assert!(refused(&local(&dir, "elsewhere", MASTER)).contains("isn't a key directory"), "another directory");
}
