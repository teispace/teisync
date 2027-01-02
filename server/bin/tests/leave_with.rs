//! Leaving a space with one's own records, through the real binary (#156): the records a member created move to
//! another space with their values as merged, others' records stay, and a private space is left once the server
//! has every move.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
"#;

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..750 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn note(c: &Client, space: SpaceId, id: RecordId) -> Option<(bool, Value, Value)> {
    c.read(|s| s.get(space, "note", id)).unwrap().map(|r| (r.deleted, r.get("body"), r.get("likes")))
}

fn live_notes(c: &Client, space: SpaceId) -> Vec<RecordId> {
    let mut ids: Vec<RecordId> = c.read(|s| s.list(space, "note", false)).unwrap().iter().map(|r| r.id).collect();
    ids.sort();
    ids
}

async fn readable(addr: &str, members: &[&str]) -> SpaceId {
    let members: Vec<_> = members.iter().map(|s| serde_json::json!({ "subject": s, "role": ROLE_WRITER })).collect();
    let body = serde_json::json!({ "tenant": common::TENANT, "kind": "notes", "mode": "readable", "members": members });
    let (status, out) = common::http(addr, "POST", "/v1/admin/spaces", common::ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: a readable space, then a private one
async fn a_member_leaves_with_the_records_it_created() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["alice", "bob"].map(common::subject);
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &names[i]);
    let keys: Vec<Arc<AccountKeys>> = names.iter().map(|_| Arc::new(AccountKeys::generate().unwrap())).collect();
    let open = |i: usize| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{}.db", names[i])))
                .token(common::token(&names[i]))
                .account(keys[i].clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let team = readable(&addr, &[&names[0], &names[1]]).await;
    let mine = readable(&addr, &[&names[0]]).await;
    let (a, b) = (open(0), open(1));
    for c in [&a, &b] {
        live(c).await;
    }

    // Alice writes three notes in the team space; Bob writes one and likes one of hers.
    let hers: Vec<RecordId> = (0..3)
        .map(|i| {
            a.write(team, |w| w.create("note", [("body", format!("alice {i}").into()), ("likes", 1.into())])).unwrap().0
        })
        .collect();
    let (his, _) = b.write(team, |w| w.create("note", [("body", "bob".into())])).unwrap();
    eventually("bob has her notes", || hers.iter().all(|n| note(&b, team, *n).is_some())).await;
    b.write(team, |w| w.add("note", hers[0], "likes", 2)).unwrap();
    eventually("alice has his note and like", || {
        note(&a, team, his).is_some() && note(&a, team, hers[0]).is_some_and(|n| n.2 == Value::I64(3))
    })
    .await;

    // She leaves with hers: they move to her own space, his stays. A readable space's membership is the backend's.
    let out = a.leave_with(team, mine, Duration::from_secs(10)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.left), (3, 0, false));
    assert_eq!(live_notes(&a, mine), {
        let mut h = hers.clone();
        h.sort();
        h
    });
    assert_eq!(note(&a, mine, hers[0]), Some((false, Value::from("alice 0"), Value::I64(3))), "his like came along");
    eventually("bob's team space keeps only his note", || live_notes(&b, team) == vec![his]).await;
    assert_eq!(note(&b, mine, hers[0]), None, "bob isn't in her space");
    let read =
        common::http(&addr, "GET", &format!("/v1/spaces/{mine}/records/note"), &common::token(&names[0]), "").await;
    let page: serde_json::Value = serde_json::from_str(&read.1).unwrap();
    assert_eq!(page["records"].as_array().unwrap().len(), 3);
    assert!(page["records"].as_array().unwrap().iter().all(|r| r["created_by"] == account(0).to_string().as_str()));
    let again = a.leave_with(team, mine, Duration::from_secs(1)).await.unwrap();
    assert_eq!((again.moved, again.pending), (0, 0), "nothing moves twice");

    // A private group: she leaves it with hers into a private space of her own, and is out once the moves landed.
    let group = a.create_private_space("notes").await.unwrap();
    let own = a.create_private_space("notes").await.unwrap();
    eventually("alice holds both keys", || a.has_key(group).unwrap() && a.has_key(own).unwrap()).await;
    for _ in 0..100 {
        match a.add_account(group, account(1), ROLE_WRITER).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => {
                r.unwrap();
                break;
            }
        }
    }
    eventually("bob holds the group's key", || b.has_key(group).unwrap()).await;
    // Bob becomes an admin so the group keeps one when she goes.
    a.set_account_role(group, account(1), teisync::keys::ROLE_ADMIN).await.unwrap();
    let (sealed, _) = a.write(group, |w| w.create("note", [("body", "her secret".into())])).unwrap();
    let (kept, _) = b.write(group, |w| w.create("note", [("body", "his secret".into())])).unwrap();
    eventually("both see both", || note(&a, group, kept).is_some() && note(&b, group, sealed).is_some()).await;
    let out = a.leave_with(group, own, Duration::from_secs(10)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (1, 0, 0, true));
    assert_eq!(note(&a, own, sealed).map(|n| n.1), Some(Value::from("her secret")));
    eventually("bob sees her note moved out and her gone", || {
        note(&b, group, sealed).is_some_and(|n| n.0) && b.members(group).unwrap().len() == 1
    })
    .await;
    assert_eq!(note(&b, group, kept).map(|n| n.1), Some(Value::from("his secret")));

    // A move the server refuses (she only reads the target) stops before the source lets go, and she stays.
    let other = a.create_private_space("notes").await.unwrap();
    eventually("alice holds its key", || a.has_key(other).unwrap()).await;
    let reads = {
        let members = serde_json::json!([{ "subject": names[0], "role": teisync::keys::ROLE_READER }]);
        let body =
            serde_json::json!({ "tenant": common::TENANT, "kind": "notes", "mode": "readable", "members": members });
        let (status, out) = common::http(&addr, "POST", "/v1/admin/spaces", common::ADMIN, &body.to_string()).await;
        assert_eq!(status, 201, "{out}");
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse::<SpaceId>().unwrap()
    };
    eventually("alice is granted it", || a.spaces().unwrap().iter().any(|g| g.space == reads)).await;
    let (stays, _) = a.write(other, |w| w.create("note", [("body", "stays".into())])).unwrap();
    let out = a.leave_with(other, reads, Duration::from_secs(10)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (0, 0, 1, false));
    assert!(a.has_key(other).unwrap(), "she is still in it");
    assert_eq!(note(&a, other, stays).map(|n| n.0), Some(false), "and so is her note: the copies came first");
}

const LINKED: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, next = { tag = 2, type = "ref<note>", strict = true }, more = { tag = 3, type = "text" } }
"#;

/// A server, a live client of one account, and two readable spaces that account writes.
async fn one_member() -> (common::Running, Client, SpaceId, SpaceId) {
    let server = common::start(LINKED).await;
    let name = common::subject("alice");
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(LINKED).unwrap()))
            .path(server.dir.join("alice.db"))
            .token(common::token(&name))
            .server(format!("http://{}", server.addr)),
        WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
    )
    .unwrap();
    c.start();
    let (team, mine) = (readable(&server.addr, &[&name]).await, readable(&server.addr, &[&name]).await);
    live(&c).await;
    eventually("both spaces are known", || {
        let known = c.spaces().unwrap();
        [team, mine].iter().all(|s| known.iter().any(|g| g.space == *s))
    })
    .await;
    (server, c, team, mine)
}

fn at(id: RecordId) -> Value {
    Value::Uuid(*id.as_bytes())
}

/// Strict refs between records that move in different changes: every one is still there afterwards, whichever way it
/// points, in a circle of more records than one of the changes holds too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_refs_across_the_changes_of_a_move_survive() {
    let (_server, a, team, mine) = one_member().await;
    // A chain of 450 (each points at the one made after it), then a circle of 250.
    let ids: Vec<RecordId> = (0..700).map(RecordId::new_v7).collect();
    let next = |i: usize| match i {
        449 => None,
        699 => Some(ids[450]),
        _ => Some(ids[i + 1]),
    };
    a.write(team, |w| {
        ids.iter()
            .enumerate()
            .try_for_each(|(i, id)| w.create_with_id("note", *id, [("next", next(i).map_or(Value::Null, at))]))
    })
    .unwrap();
    let out = a.leave_with(team, mine, Duration::from_secs(30)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (700, 0, 0, false));
    for (i, id) in ids.iter().enumerate() {
        let row = a.read(|s| s.get(mine, "note", *id)).unwrap().unwrap();
        assert_eq!((row.deleted, row.get("next")), (false, next(i).map_or(Value::Null, at)), "note {i}");
    }
    assert_eq!(live_notes(&a, team), vec![]);
}

/// A record too large for one change keeps the member there, with every record; once the person made it smaller, the
/// same call finishes, though the earlier refusal is still listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_goes_on_after_a_refused_record_is_made_smaller() {
    let (_server, a, team, mine) = one_member().await;
    let half = || Value::from("x".repeat(600 << 10));
    let (big, _) = a.write(team, |w| w.create("note", [("body", half())])).unwrap();
    a.write(team, |w| w.set("note", big, "more", half())).unwrap();
    let (small, _) = a.write(team, |w| w.create("note", [("body", "small".into())])).unwrap();
    for refused in [1, 2] {
        let out = a.leave_with(team, mine, Duration::from_secs(30)).await.unwrap();
        assert_eq!((out.moved, out.pending, out.refused, out.left), (0, 0, refused, false));
        assert_eq!(live_notes(&a, team).len(), 2, "both are still in the team space");
        assert_eq!(live_notes(&a, mine), [small]);
    }
    assert!(a.read(teisync::Store::couldnt_sync).unwrap().iter().all(|(_, code, _)| code == "too_large"));

    a.write(team, |w| w.set("note", big, "more", "less")).unwrap();
    let out = a.leave_with(team, mine, Duration::from_secs(30)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (2, 0, 0, false));
    assert_eq!((live_notes(&a, team).len(), live_notes(&a, mine).len()), (0, 2));
}

/// Two clients, Alice and Bob, both admins of a private group with a note of hers in it, and a private space of her
/// own.
async fn a_group_to_leave() -> (common::Running, Client, Client, SpaceId, SpaceId, RecordId) {
    let (server, a, b, group, own, n, _) = a_group_to_leave_through(false).await;
    (server, a, b, group, own, n)
}

/// What stands between Alice's HTTP calls and the server does with them.
const PASS: u64 = 0;
/// The server gets the request, and its answer never comes: the connection breaks.
const LOSE: u64 = u64::MAX;
/// The server gets the request, and nothing comes back while the connection stays.
const HANG: u64 = u64::MAX - 1;
/// No connection is made any more, and those there are end: [`GONE`] once that is so.
const LEAVE: u64 = u64::MAX - 2;
const GONE: u64 = u64::MAX - 3;

async fn until(mode: &AtomicU64, is: impl Fn(u64) -> bool) {
    while !is(mode.load(Ordering::SeqCst)) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Passes connections on to `addr`, with the answers as the number returned says: the constants above, or so many
/// milliseconds late.
async fn proxy(addr: String) -> (String, Arc<AtomicU64>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mode = Arc::new(AtomicU64::new(PASS));
    let mut listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let (modes, here) = (mode.clone(), at.clone());
    tokio::spawn(async move {
        let mut open = tokio::task::JoinSet::new();
        loop {
            let (client, _) = tokio::select! {
                c = listener.accept() => c.unwrap(),
                () = until(&modes, |m| m == LEAVE) => {
                    drop(listener);
                    open.shutdown().await;
                    modes.store(GONE, Ordering::SeqCst);
                    until(&modes, |m| m != GONE).await;
                    listener = tokio::net::TcpListener::bind(&here).await.unwrap();
                    continue;
                }
            };
            let (mode, addr) = (modes.clone(), addr.clone());
            open.spawn(async move {
                let server = tokio::net::TcpStream::connect(addr).await.unwrap();
                let ((mut from_client, mut to_client), (mut from_server, mut to_server)) =
                    (client.into_split(), server.into_split());
                let up = async {
                    let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
                    std::future::pending::<()>().await;
                };
                let down = async {
                    let mut buf = vec![0; 65536];
                    while let Ok(n) = from_server.read(&mut buf).await {
                        match mode.load(Ordering::SeqCst) {
                            _ if n == 0 => break,
                            PASS => {}
                            LOSE => break,
                            HANG => std::future::pending().await,
                            ms => tokio::time::sleep(Duration::from_millis(ms)).await,
                        }
                        if to_client.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::select! {
                    () = up => {}
                    () = down => {}
                }
            });
        }
    });
    (at, mode)
}

/// [`a_group_to_leave`], Alice's HTTP calls through a [`proxy`] if asked for.
async fn a_group_to_leave_through(
    proxied: bool,
) -> (common::Running, Client, Client, SpaceId, SpaceId, RecordId, Arc<AtomicU64>) {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let (via, mode) = proxy(addr.clone()).await;
    let open = |name: &str, http: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{name}.db")))
                .token(common::token(name))
                .account(Arc::new(AccountKeys::generate().unwrap()))
                .server(format!("http://{http}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let names = ["alice", "bob"].map(common::subject);
    let (a, b) = (open(&names[0], if proxied { &via } else { &addr }), open(&names[1], &addr));
    for c in [&a, &b] {
        live(c).await;
    }
    let group = a.create_private_space("notes").await.unwrap();
    let own = a.create_private_space("notes").await.unwrap();
    eventually("alice holds both keys", || a.has_key(group).unwrap() && a.has_key(own).unwrap()).await;
    eventually("alice's device lists the group", || a.spaces().unwrap().iter().any(|g| g.space == group)).await;
    let bob = teisync_auth::account_id(tenant, "https://auth.test", &names[1]);
    for _ in 0..100 {
        match a.add_account(group, bob, ROLE_WRITER).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => {
                r.unwrap();
                break;
            }
        }
    }
    eventually("bob holds the group's key", || b.has_key(group).unwrap()).await;
    a.set_account_role(group, bob, teisync::keys::ROLE_ADMIN).await.unwrap();
    let (n, _) = a.write(group, |w| w.create("note", [("body", "first".into())])).unwrap();
    eventually("bob sees it", || note(&b, group, n).is_some()).await;
    (server, a, b, group, own, n, mode)
}

/// What the app writes in the space while its records move comes along before the person is out: an edit of a record
/// already copied, and a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_made_while_leaving_come_along() {
    let (_server, a, _b, group, own, n) = a_group_to_leave().await;
    let (out, late) = tokio::join!(a.leave_with(group, own, Duration::from_secs(20)), async {
        while note(&a, own, n).is_none() {
            tokio::task::yield_now().await;
        }
        a.write(group, |w| w.set("note", n, "body", "typed while leaving")).unwrap();
        a.write(group, |w| w.create("note", [("body", "new while leaving".into())])).unwrap().0
    });
    let out = out.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (2, 0, 0, true));
    let body = |id| note(&a, own, id).map(|(deleted, body, _)| (deleted, body));
    assert_eq!(body(n), Some((false, "typed while leaving".into())));
    assert_eq!(body(late), Some((false, "new while leaving".into())));
}

/// An app that never stops writing keeps the person in the space, and the call says that there is more to do. Once it
/// stops, the next call takes everything along: no write that succeeded is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_never_stops_writing_is_not_left_behind() {
    let (_server, a, _b, group, own, n) = a_group_to_leave().await;
    let stop = std::sync::atomic::AtomicBool::new(false);
    let write = |i: usize| a.write(group, |w| w.set("note", n, "body", format!("edit {i}")));
    let (out, last) = tokio::join!(
        async {
            let out = a.leave_with(group, own, Duration::from_secs(120)).await;
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            out.unwrap()
        },
        async {
            // As soon as an edit is copied there is the next one: no round finds the copy up to date.
            let mut i = 0;
            let mut copied = Value::from("first");
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if note(&a, own, n).is_some_and(|n| n.1 == copied) {
                    i += 1;
                    write(i).unwrap();
                    copied = format!("edit {i}").into();
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            i
        }
    );
    // An edit may come right after the note got its tombstone: it is to bring over as well.
    assert_eq!((out.pending, out.refused, out.left), (1, 0, false), "the note or its last edit is still to move");
    let moved = out.moved;
    assert!(last >= 5, "{last} edits");
    assert!(a.spaces().unwrap().iter().any(|g| g.space == group), "she is still in it");
    let out = a.leave_with(group, own, Duration::from_secs(20)).await.unwrap();
    assert_eq!((moved + out.moved, out.pending, out.refused, out.left), (1, 0, 0, true));
    assert_eq!(note(&a, own, n).map(|n| n.1), Some(format!("edit {last}").into()));
}

/// Between the check that nothing is left and the end of the leave, writes in the space are refused rather than taken
/// and lost: every write that succeeded is in the person's own space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_that_succeeds_while_leaving_is_never_lost() {
    let (_server, a, _b, group, own, n) = a_group_to_leave().await;
    let done = std::sync::atomic::AtomicBool::new(false);
    let (out, taken) = tokio::join!(
        async {
            let out = a.leave_with(group, own, Duration::from_secs(120)).await;
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            out.unwrap()
        },
        async {
            let mut taken = vec![n];
            // One at once, and up to ten more, each a little later after the last one left.
            for i in 0..=10_u64 {
                while i > 0 && !done.load(std::sync::atomic::Ordering::Relaxed) && !live_notes(&a, group).is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                tokio::time::sleep(Duration::from_millis(i.saturating_sub(1) * 9)).await;
                let gone = || !a.spaces().unwrap().iter().any(|g| g.space == group);
                if done.load(std::sync::atomic::Ordering::Relaxed) || gone() {
                    break;
                }
                match a.write(group, |w| w.create("note", [("body", format!("note {i}").into())])) {
                    Ok((id, _)) => taken.push(id),
                    Err(e) => {
                        assert!(e.to_string().contains("is leaving the space"), "{e}");
                        break;
                    }
                }
            }
            taken
        }
    );
    assert!(out.left, "{out:?}");
    assert!(taken.len() > 1, "some came while it was leaving");
    assert_eq!(live_notes(&a, own), {
        let mut taken = taken;
        taken.sort();
        taken
    });
}

/// Off line the call writes nothing, since the copies could win over what the account's other devices did meanwhile. It
/// says what is left to move, and goes on once connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_waits_until_the_device_is_connected() {
    let (_server, a, _b, group, own, n) = a_group_to_leave().await;
    a.stop();
    eventually("alice's device stopped", || *a.status().borrow() == teisync::SyncStatus::Stopped).await;
    let out = a.leave_with(group, own, Duration::from_millis(300)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (0, 1, 0, false));
    assert_eq!((live_notes(&a, group), live_notes(&a, own)), (vec![n], vec![]));
    a.start();
    let out = a.leave_with(group, own, Duration::from_secs(60)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (1, 0, 0, true));
    assert_eq!(live_notes(&a, own), vec![n]);
}

fn listed(c: &Client, space: SpaceId) -> bool {
    c.spaces().unwrap().iter().any(|g| g.space == space)
}

fn write_note(c: &Client, space: SpaceId) -> Result<RecordId, teisync::Error> {
    Ok(c.write(space, |w| w.create("note", [("body", "typed".into())]))?.0)
}

/// Likes given to the copy in her own space while the call still goes on stay, though an edit in the group has it copy
/// the note again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn likes_on_the_copy_stay_while_leaving() {
    let (_server, a, _b, group, own, n) = a_group_to_leave().await;
    a.write(group, |w| w.add("note", n, "likes", 3)).unwrap();
    let (out, ()) = tokio::join!(a.leave_with(group, own, Duration::from_secs(20)), async {
        while note(&a, own, n).is_none() {
            tokio::task::yield_now().await;
        }
        a.write(own, |w| w.add("note", n, "likes", 5)).unwrap();
        a.write(group, |w| w.add("note", n, "likes", 1)).unwrap();
    });
    assert!(out.unwrap().left);
    assert_eq!(note(&a, own, n), Some((false, "first".into(), 9.into())));
}

/// Two parts of the released app's import that point at each other, still unsent when the app was updated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_imports_circle_across_two_changes_syncs() {
    let (_server, a, _team, to) = one_member().await;
    a.stop();
    eventually("stopped", || *a.status().borrow() == SyncStatus::Stopped).await;
    let ids: Vec<RecordId> = (0..200).map(RecordId::new_v7).collect();
    let next = |i| match i {
        50 => at(ids[150]),
        150 => at(ids[50]),
        _ => Value::Null,
    };
    for part in [0..100, 100..200] {
        a.write(to, |w| {
            w.mutation("space.import", 1, Value::Null);
            part.clone().try_for_each(|i| w.create_with_id("note", ids[i], [("next", next(i))]))
        })
        .unwrap();
    }
    a.start();
    eventually("the server has both", || a.read(|s| s.pending(to, 1)).unwrap().is_empty()).await;
    assert_eq!(a.read(teisync::Store::couldnt_sync).unwrap(), vec![]);
    for i in [50, 150] {
        assert_eq!(a.read(|s| s.get(to, "note", ids[i])).unwrap().unwrap().get("next"), next(i));
    }
}

/// The server took the leave and its answer was lost: the space stays closed, and calling again says that she is out,
/// before this device has dropped the space and after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_whose_answer_was_lost_is_found_out() {
    let (_server, a, b, group, own, n, mode) = a_group_to_leave_through(true).await;
    mode.store(LOSE, Ordering::SeqCst);
    let lost = a.leave_with(group, own, Duration::from_secs(20)).await;
    assert_eq!(lost.unwrap_err().kind(), teisync::ErrorKind::Retry);
    if listed(&a, group) {
        let refused = write_note(&a, group).unwrap_err();
        assert!(refused.to_string().contains("is leaving the space") || !listed(&a, group), "{refused}");
    }
    mode.store(PASS, Ordering::SeqCst);
    for _ in 0..3 {
        let out = a.leave_with(group, own, Duration::from_secs(20)).await.unwrap();
        assert_eq!((out.moved, out.pending, out.refused, out.left), (0, 0, 0, true));
        eventually("she is out", || !listed(&a, group)).await;
    }
    assert_eq!(live_notes(&a, own), vec![n]);
    eventually("bob is alone", || b.members(group).unwrap().len() == 1).await;
}

/// A server that takes the leave and never answers doesn't hold the call past its time, and one that was cancelled
/// leaves the space closed too: until the server's next list says that she is out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_without_an_answer_ends_in_time() {
    for cancelled in [false, true] {
        let (_server, a, _b, group, own, n, mode) = a_group_to_leave_through(true).await;
        mode.store(HANG, Ordering::SeqCst);
        let started = tokio::time::Instant::now();
        let call = a.leave_with(group, own, Duration::from_secs(if cancelled { 60 } else { 4 }));
        if cancelled {
            let closed = || a.read(|s| Ok(s.leaving(group))).unwrap().is_some();
            tokio::select! {
                out = call => panic!("{out:?}"),
                () = eventually("the server is asked", closed) => {}
            }
        } else {
            let out = call.await.unwrap();
            assert_eq!((out.moved, out.left), (1, out.pending == 0), "{out:?}");
        }
        assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
        // No write is taken and lost.
        let mut taken = vec![];
        while listed(&a, group) {
            taken.extend(write_note(&a, group));
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert!(started.elapsed() < Duration::from_secs(20), "the server's list never came");
            if a.read(|s| Ok(s.leaving(group))).unwrap().is_none() {
                break; // Cancelled before the request was out: she stays.
            }
        }
        mode.store(PASS, Ordering::SeqCst);
        let out = a.leave_with(group, own, Duration::from_secs(20)).await.unwrap();
        assert_eq!((out.pending, out.refused, out.left), (0, 0, true));
        taken.push(n);
        taken.sort();
        assert_eq!(live_notes(&a, own), taken);
        assert_eq!(a.read(teisync::Store::couldnt_sync).unwrap(), vec![]);
    }
}

/// No connection to the server can be made, so the leave was never sent: the space takes writes again at once, and the
/// next call brings them along.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_that_never_went_out_opens_the_space_at_once() {
    let (_server, a, _b, group, own, n, mode) = a_group_to_leave_through(true).await;
    mode.store(LEAVE, Ordering::SeqCst);
    until(&mode, |m| m == GONE).await;
    let err = a.leave_with(group, own, Duration::from_secs(20)).await.unwrap_err();
    assert_eq!(err.kind(), teisync::ErrorKind::Retry, "{err}");
    assert_eq!(a.read(|s| Ok(s.leaving(group))).unwrap(), None);
    let late = write_note(&a, group).unwrap();
    assert!(listed(&a, group));
    mode.store(PASS, Ordering::SeqCst);
    let out = a.leave_with(group, own, Duration::from_secs(20)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (1, 0, 0, true));
    let mut both = vec![n, late];
    both.sort();
    assert_eq!(live_notes(&a, own), both);
}

/// The server refuses the leave: the space takes writes again at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_leave_opens_the_space_again() {
    let (_server, a, b, group, own, _) = a_group_to_leave().await;
    b.leave(group).await.unwrap();
    eventually("she is alone", || a.members(group).unwrap().len() == 1).await;
    let alone = a.leave_with(group, own, Duration::from_secs(20)).await.unwrap_err();
    assert!(alone.to_string().contains("last member"), "{alone}");
    write_note(&a, group).unwrap();
}

/// Two calls at once: one leaves, the other waits for it. Neither opens the space while the server is asked, so no
/// write is taken there that ends up refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_calls_at_once_leave_once() {
    for gap in [0, 10, 30, 60, 100] {
        let (_server, a, _b, group, own, n, mode) = a_group_to_leave_through(true).await;
        mode.store(200, Ordering::SeqCst);
        let call = |after| {
            let a = &a;
            async move {
                tokio::time::sleep(Duration::from_millis(after)).await;
                let out = a.leave_with(group, own, Duration::from_secs(20)).await;
                (out, if listed(a, group) { write_note(a, group).ok() } else { None })
            }
        };
        let (first, second) = tokio::join!(call(0), call(gap));
        for (out, wrote) in [&first, &second] {
            let out = out.as_ref().unwrap();
            assert_eq!((out.pending, out.refused, out.left), (0, 0, true), "{gap} ms apart");
            assert_eq!(*wrote, None, "{gap} ms apart");
        }
        eventually("she is out", || !listed(&a, group)).await;
        assert_eq!(a.read(teisync::Store::couldnt_sync).unwrap(), vec![]);
        assert_eq!(live_notes(&a, own), vec![n]);
    }
}
