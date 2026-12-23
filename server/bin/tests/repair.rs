//! `teisync-server repair-members`: memberships the admin API added by subject for a `subject_is_account` issuer
//! before it named accounts the way tokens do are re-mapped to the right account, once, and only where the wrong
//! id can be traced to exactly one known account.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{ADMIN, SECRET, http};
use teisync_auth::account_id;
use teisync_foundation::{AccountId, DeviceId, SpaceId, TenantId};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;
const ISSUER: &str = "https://accounts.test";

/// What the admin API used to store for `subject` (an account id written as text).
fn wrong(tenant: TenantId, subject: &str) -> AccountId {
    account_id(tenant, ISSUER, subject)
}

fn member(account: AccountId, role: u16, state: MemberState) -> Member {
    Member { account, role, state }
}

/// The broken state, written straight to the server's database: what an older server left behind, with each space
/// counting toward its only active admin, as the account limits migration leaves it.
async fn seed<S: SyncStore>(store: &S, t: TenantId, spaces: &[(SpaceId, Vec<Member>)], identity: AccountId) {
    for (id, members) in spaces {
        let admins: Vec<AccountId> =
            members.iter().filter(|m| m.role == 1 && m.state == MemberState::Active).map(|m| m.account).collect();
        let space = NewSpace {
            account: if let [only] = admins[..] { Some(only) } else { None },
            capped: false,
            id: *id,
            kind: "team".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: members.clone(),
        };
        store.create_space(t, space).await.unwrap();
    }
    let registered = store.device_register(t, identity, [9; 32], DeviceId::new_random(), [8; 32], vec![], 1, vec![]);
    assert_eq!(registered.await.unwrap(), teisync_storage::DeviceRegistration::Registered);
}

async fn membership<S: SyncStore>(store: &S, t: TenantId, s: SpaceId, a: AccountId) -> Option<(u16, MemberState)> {
    store.membership(t, s, a).await.unwrap().map(|m| (m.role, m.state))
}

/// Runs the command against the server's configuration; returns its JSON lines.
fn repair(server: &common::Running, dry_run: bool) -> Vec<serde_json::Value> {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"));
    cmd.arg("repair-members");
    if dry_run {
        cmd.arg("--dry-run");
    }
    let out = cmd
        .arg(server.dir.join("teisync.toml"))
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one story: dry run, repair, repeat
async fn repair_members_remaps_subjects_of_account_issuers_once() {
    // A tenant whose issuer's subjects are account ids, next to the usual one (which the command leaves alone).
    let t = TenantId::new_random();
    let extra = format!(
        r#"
[[tenants]]
id = "{t}"
issuer = "{ISSUER}"
audiences = ["teisync"]
hs256_dev_secret = "{SECRET}"
subject_is_account = true
"#
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..common::Options::default() }).await;

    // Ana is known by a membership the fixed admin API wrote; Ben by his identity (a registered device key);
    // nobody knows Cy. Ben's subject was written in capitals.
    let (ana, ben, cy) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let body =
        format!(r#"{{"tenant":"{t}","kind":"team","mode":"readable","members":[{{"subject":"{ana}","role":3}}]}}"#);
    let (status, body) = http(&server.addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let (team, kept, gone) = (SpaceId::new_v7(1), SpaceId::new_v7(2), SpaceId::new_v7(3));
    let (w_ana, w_ben, w_cy) =
        (wrong(t, &ana.to_string()), wrong(t, &ben.to_string().to_uppercase()), wrong(t, &cy.to_string()));
    let spaces = [
        // Ana as a writer, Ben invited as a reader, Cy whom nothing traces.
        (
            team,
            vec![
                member(w_ana, 2, MemberState::Active),
                member(w_ben, 3, MemberState::Invited),
                member(w_cy, 2, MemberState::Active),
            ],
        ),
        // Ana under both ids: her right membership is kept as it is.
        (kept, vec![member(w_ana, 1, MemberState::Active), member(ana, 3, MemberState::Active)]),
        // Already removed: nothing to do.
        (gone, vec![member(w_ana, 2, MemberState::Removed)]),
    ];
    let url = std::env::var("TEISYNC_DATABASE_URL").ok();
    match url.as_deref() {
        Some(u) if u.starts_with("mysql://") => {
            let store = teisync_storage_mysql::MyStore::connect(u, 2).unwrap();
            seed(&store, t, &spaces, ben).await;
        }
        Some(u) if u.starts_with("postgres") => {
            let store = teisync_storage_postgres::PgStore::connect(u, 2).unwrap();
            seed(&store, t, &spaces, ben).await;
        }
        _ => {
            let store = teisync_storage_sqlite::SqliteStore::open(server.dir.join("data.db")).await.unwrap();
            seed(&store, t, &spaces, ben).await;
        }
    }

    // A dry run says what it would do and does nothing.
    let lines = repair(&server, true);
    let (changes, summary) = lines.split_at(lines.len() - 1);
    let mut planned: Vec<_> = changes
        .iter()
        .map(|l| {
            assert_eq!(l["tenant"], t.to_string());
            assert_eq!(l["applied"], false);
            (
                l["space"].as_str().unwrap().to_owned(),
                l["from"].as_str().unwrap().to_owned(),
                l["to"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    planned.sort();
    let mut want = vec![
        (team.to_string(), w_ana.to_string(), ana.to_string()),
        (team.to_string(), w_ben.to_string(), ben.to_string()),
        (kept.to_string(), w_ana.to_string(), ana.to_string()),
    ];
    want.sort();
    assert_eq!(planned, want);
    let summary = &summary[0];
    assert_eq!((summary["dry_run"].as_bool(), summary["remapped"].as_u64()), (Some(true), Some(3)));
    assert_eq!((summary["spaces"].as_u64(), summary["unmatched"].as_u64()), (Some(4), Some(3)), "{summary}");
    // Ana's right id (twice) and Cy's wrong one have no identity and trace to no known account.
    assert_eq!((summary["members"].as_u64(), summary["suspect"].as_u64()), (Some(6), Some(6)), "{summary}");

    let billed = async |s: SpaceId| match url.as_deref() {
        Some(u) if u.starts_with("mysql://") => {
            teisync_storage_mysql::MyStore::connect(u, 1).unwrap().space(t, s).await.unwrap().unwrap().account
        }
        Some(u) if u.starts_with("postgres") => {
            teisync_storage_postgres::PgStore::connect(u, 1).unwrap().space(t, s).await.unwrap().unwrap().account
        }
        _ => {
            let store = teisync_storage_sqlite::SqliteStore::open(server.dir.join("data.db")).await.unwrap();
            store.space(t, s).await.unwrap().unwrap().account
        }
    };
    let read = async |s: SpaceId, a: AccountId| match url.as_deref() {
        Some(u) if u.starts_with("mysql://") => {
            membership(&teisync_storage_mysql::MyStore::connect(u, 1).unwrap(), t, s, a).await
        }
        Some(u) if u.starts_with("postgres") => {
            membership(&teisync_storage_postgres::PgStore::connect(u, 1).unwrap(), t, s, a).await
        }
        _ => {
            let store = teisync_storage_sqlite::SqliteStore::open(server.dir.join("data.db")).await.unwrap();
            membership(&store, t, s, a).await
        }
    };
    assert_eq!(read(team, w_ana).await, Some((2, MemberState::Active)), "a dry run writes nothing");
    assert_eq!(read(team, ana).await, None);
    assert_eq!(billed(kept).await, Some(w_ana));

    // The repair: right accounts in, wrong ids removed, Cy left alone, Ana's own membership kept.
    let lines = repair(&server, false);
    assert!(lines[..lines.len() - 1].iter().all(|l| l["applied"] == true));
    assert_eq!(lines.last().unwrap()["remapped"], 3);
    assert_eq!(read(team, ana).await, Some((2, MemberState::Active)));
    assert_eq!(read(team, w_ana).await, Some((2, MemberState::Removed)));
    assert_eq!(read(team, ben).await, Some((3, MemberState::Invited)));
    assert_eq!(read(team, w_ben).await, Some((3, MemberState::Removed)));
    assert_eq!(read(team, w_cy).await, Some((2, MemberState::Active)));
    assert_eq!(read(kept, ana).await, Some((3, MemberState::Active)), "her own membership wins");
    assert_eq!(read(kept, w_ana).await, Some((1, MemberState::Removed)));
    assert_eq!(read(gone, ana).await, None);
    assert_eq!(billed(kept).await, Some(ana), "the space Ana's wrong id held counts toward her now");
    assert_eq!(billed(team).await, None);

    // The admin API lists the result, and the audit log has one entry per repair.
    let path = format!("/v1/admin/spaces/{team}/members?tenant={t}");
    let listed: serde_json::Value = serde_json::from_str(&http(&server.addr, "GET", &path, ADMIN, "").await.1).unwrap();
    let active: Vec<&str> = listed["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["state"] == "active")
        .map(|m| m["account"].as_str().unwrap())
        .collect();
    assert_eq!(active.len(), 2);
    assert!(active.contains(&ana.to_string().as_str()) && active.contains(&w_cy.to_string().as_str()));
    let audit: serde_json::Value = serde_json::from_str(
        &http(&server.addr, "GET", &format!("/v1/admin/audit?tenant={t}&limit=100"), ADMIN, "").await.1,
    )
    .unwrap();
    let repairs = audit["entries"].as_array().unwrap().iter().filter(|e| e["action"] == "members.repair").count();
    assert_eq!(repairs, 3, "{audit}");

    // Idempotent: a second run finds nothing to do.
    let again = repair(&server, false);
    assert_eq!(again.len(), 1);
    assert_eq!((again[0]["remapped"].as_u64(), again[0]["unmatched"].as_u64()), (Some(0), Some(4)));
}
