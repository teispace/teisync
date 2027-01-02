//! Starting a private space's key log, against a server that fails or whose box key of the account moves meanwhile.

use teisync_foundation::SpaceStatus;

use super::*;

/// What [`start_server`] has: the account's box and devices, and the requests it got.
#[derive(Default)]
struct Started {
    kept: Option<AccountBox>,
    devices: Vec<DeviceCert>,
    lines: Vec<String>,
}

/// A server that has what is in its state, and takes an account box and every new space and its first key events.
/// `answer` may answer a request instead, by its first line: a status line, or nothing at all.
async fn start_server(
    keys: &mut Keys,
    kept: Option<AccountBox>,
    mut answer: impl FnMut(&mut Started, &str) -> Option<Option<&'static str>> + Send + 'static,
) -> Arc<Mutex<Started>> {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    keys.url = format!("http://{}", listener.local_addr().unwrap());
    registered(keys).await;
    let state = Arc::new(Mutex::new(Started { kept, ..Started::default() }));
    let served = state.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let (line, body) = request(&mut s).await;
            let reply = {
                let mut st = served.lock().unwrap();
                st.lines.push(line.clone());
                let (status, out) = match answer(&mut st, &line) {
                    Some(None) => continue,
                    Some(Some(status)) => (status, json!({})),
                    None if line.starts_with("GET /v1/account/box") => match &st.kept {
                        Some(ab) => ("200 OK", json!({ "box": hex(&ab.to_bytes().unwrap()) })),
                        None => ("404 Not Found", json!({})),
                    },
                    None if line.starts_with("PUT /v1/account/box") => {
                        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                        let bytes = unhex(body["box"].as_str().unwrap()).unwrap();
                        st.kept = Some(AccountBox::from_bytes(&bytes).unwrap());
                        ("200 OK", json!({}))
                    }
                    None if line.starts_with("GET /v1/devices") => {
                        let listed = |c: &DeviceCert| {
                            let device = c.verify().unwrap().0;
                            json!({ "device": device.to_string(), "cert": hex(&c.to_bytes().unwrap()) })
                        };
                        ("200 OK", json!({ "devices": st.devices.iter().map(listed).collect::<Vec<_>>() }))
                    }
                    None if line.contains("/keys ") => {
                        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                        let seqs: Vec<usize> = (1..=body["events"].as_array().unwrap().len()).collect();
                        ("200 OK", json!({ "seqs": seqs }))
                    }
                    None => ("200 OK", json!({})),
                };
                let out = out.to_string();
                format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{out}", out.len())
            };
            s.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    state
}

/// Another device of `keys`' account, and a move of the account's box key it makes for both.
fn other_device(keys: &Keys) -> impl FnMut() -> AccountBox + Send + use<> {
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let root = AccountKeys::from_root(keys.ring.account().root().clone());
    let other = StoreKeyring::open(&mut store, Arc::new(root)).unwrap();
    let (device, cert) = (keys.ring.device_id(), keys.ring.cert(1));
    let to = cert.verify().unwrap().1;
    let to = [(device, Recipient { boxk: to.boxk, pq: to.pq })];
    move || other.rotate_box(&mut store, &to).unwrap()
}

/// The server lists `space` as private, with this account as its admin.
fn listed(keys: &Keys, space: SpaceId) {
    let grant = SpaceGrant {
        space,
        kind: "notes".into(),
        mode: SpaceMode::Private,
        status: SpaceStatus::Active,
        role: u32::from(ROLE_ADMIN),
        parent: None,
    };
    keys.store.lock().unwrap().set_grants(AccountId::new_random(), &[grant]).unwrap();
}

/// The account moved to another box key while a new space was on its way: its log starts with the newest one. When
/// that goes on, the start is left to the background task.
#[tokio::test]
async fn a_space_starts_while_another_device_moves_the_accounts_box_key() {
    for status in ["403 Forbidden", "409 Conflict"] {
        for moves in [1, 9] {
            let (keys, _) = offline_keys();
            let mut keys = Arc::into_inner(keys).unwrap();
            let (mut rotate, mut left) = (other_device(&keys), moves);
            let state = start_server(&mut keys, None, move |st, line| {
                (line.contains("/keys ") && left > 0).then(|| {
                    left -= 1;
                    st.kept = Some(rotate());
                    Some(status)
                })
            })
            .await;
            let space = SpaceId::new_v7(1);
            keys.create_space(space, "notes").await.unwrap();
            if moves == 1 {
                let boxk = state.lock().unwrap().kept.as_ref().unwrap().boxk();
                let log = keys.ring.log(space).unwrap();
                assert_eq!(log.member(&keys.ring.account().identity_public()).unwrap().boxk, boxk);
                assert_eq!(keys.ring.pending_starts(), []);
            } else {
                assert_eq!(keys.ring.pending_starts(), [(space, false)], "{status}");
                assert!(keys.ring.is_private(space) && keys.ring.current(space).is_none());
            }
        }
    }
    // Refused for another reason: once, and the app hears which.
    let (keys, _) = offline_keys();
    let mut keys = Arc::into_inner(keys).unwrap();
    let state = start_server(&mut keys, None, |_, line| line.contains("/keys ").then_some(Some("403 Forbidden"))).await;
    let refused = keys.create_space(SpaceId::new_v7(1), "notes").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Forbidden);
    assert_eq!(state.lock().unwrap().lines.iter().filter(|l| l.contains("/keys ")).count(), 1);
}

/// A start that failed once the space was there, or may have been, is finished by the background task. The app gets the
/// space when it is there for sure.
#[tokio::test]
async fn a_failed_start_is_finished_by_the_background_task() {
    // What fails, how many times; whether the app gets the space, and whether its start is kept.
    for (failing, answer, times, made, kept) in [
        ("/keys ", Some("503 Service Unavailable"), 1, true, true),
        ("/keys ", Some("429 Too Many Requests"), 1, true, true),
        ("/keys ", None, 1, true, true),
        ("POST /v1/spaces ", None, 1, true, false),
        ("POST /v1/spaces ", Some("502 Bad Gateway"), 1, true, false),
        ("POST /v1/spaces ", None, 2, false, true),
        ("POST /v1/spaces ", Some("502 Bad Gateway"), 2, false, true),
        ("POST /v1/spaces ", Some("403 Forbidden"), 1, false, false),
    ] {
        let what = format!("{failing}{answer:?} {times}");
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        let mut left = times;
        start_server(&mut keys, None, move |_, line| {
            (line.contains(failing) && left > 0).then(|| {
                left -= 1;
                answer
            })
        })
        .await;
        let space = SpaceId::new_v7(1);
        assert_eq!(keys.create_space(space, "notes").await.is_ok(), made, "{what}");
        assert_eq!(!keys.ring.pending_starts().is_empty(), kept, "{what}");
        assert_eq!(keys.ring.is_private(space), made || kept, "{what}");
        listed(&keys, space);
        keys.resume_starts().await.unwrap();
        assert_eq!(keys.ring.log(space).is_some(), made || kept, "{what}");
    }
    // One the app's backend made, started by the app.
    let (keys, _) = offline_keys();
    let mut keys = Arc::into_inner(keys).unwrap();
    let mut first = true;
    start_server(&mut keys, None, move |_, line| {
        (line.contains("/account/box") && std::mem::take(&mut first)).then_some(Some("503 Service Unavailable"))
    })
    .await;
    let space = SpaceId::new_v7(1);
    keys.start_space(space).await.unwrap_err();
    listed(&keys, space);
    keys.resume_starts().await.unwrap();
    assert!(keys.ring.log(space).is_some());
}

/// A space the app created or started stays private when the server lists it as readable before its log started.
#[tokio::test]
async fn a_space_with_a_pending_start_stays_private_when_listed_as_readable() {
    for created in [true, false] {
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        start_server(&mut keys, None, |_, line| line.contains("/keys ").then_some(Some("503 Service Unavailable")))
            .await;
        let space = SpaceId::new_v7(1);
        if created {
            keys.create_space(space, "notes").await.unwrap();
        } else {
            keys.start_space(space).await.unwrap_err();
        }
        let (kind, mode) = ("notes".into(), SpaceMode::Readable);
        let grant = SpaceGrant { space, kind, mode, status: SpaceStatus::Active, role: 1, parent: None };
        keys.ring.granted(&mut keys.store.lock().unwrap(), &[grant]).unwrap();
        assert!(keys.ring.is_private(space), "created: {created}");
    }
}

/// The server refused the space for good after it left a first request unanswered: nothing is left to start.
#[tokio::test]
async fn a_space_the_server_refused_leaves_no_start() {
    for (answer, kept) in [("403 Forbidden", false), ("429 Too Many Requests", true)] {
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        let mut asked = false;
        start_server(&mut keys, None, move |_, line| {
            line.starts_with("POST /v1/spaces ").then(|| std::mem::replace(&mut asked, true).then_some(answer))
        })
        .await;
        let space = SpaceId::new_v7(1);
        keys.create_space(space, "notes").await.unwrap_err();
        assert_eq!(!keys.ring.pending_starts().is_empty(), kept, "{answer}");
        assert_eq!(keys.ring.is_private(space), kept, "{answer}");
    }
}

/// Another account's log for a new space, with a key for this account, comes on the sync connection before the server
/// answers the create: the device takes none of it, whatever the server answers then.
#[tokio::test]
async fn a_new_space_takes_no_other_accounts_log_while_it_is_created() {
    let (unavailable, lost) = (Some("503 Service Unavailable"), None);
    for (create, start) in [(None, unavailable), (None, lost), (Some(lost), unavailable), (Some(unavailable), lost)] {
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        let (other, _) = offline_keys();
        let space = SpaceId::new_v7(1);
        let mut log = other.ring.create_events(space, 1).unwrap();
        for (seq, e) in (1..).zip(&log) {
            other.ring.receive(&mut other.store.lock().unwrap(), space, Seq(seq), e).unwrap();
        }
        log.extend(other.ring.add_events(space, &keys.ring.card().unwrap(), 2).unwrap());
        let (ring, store, mut asked) = (keys.ring.clone(), keys.store.clone(), false);
        start_server(&mut keys, None, move |_, line| {
            if line.contains("/keys ") {
                return Some(start);
            }
            if !line.starts_with("POST /v1/spaces ") || std::mem::replace(&mut asked, true) {
                return None;
            }
            for (seq, e) in (1..).zip(&log) {
                ring.receive(&mut store.lock().unwrap(), space, Seq(seq), e).unwrap();
            }
            create
        })
        .await;
        keys.create_space(space, "notes").await.unwrap();
        assert!(keys.ring.is_private(space) && keys.ring.log(space).is_none(), "{create:?} {start:?}");
        assert!(!keys.ring.holds_any_key(space), "{create:?} {start:?}");
        assert_eq!(keys.ring.pending_starts(), [(space, false)], "{create:?} {start:?}");
    }
}

/// The app ended between keeping the start of a new space and asking for the space: nothing is posted for it, as the
/// server lists no such space.
#[tokio::test]
async fn a_start_of_a_space_that_isnt_listed_posts_nothing() {
    let (keys, _) = offline_keys();
    let mut keys = Arc::into_inner(keys).unwrap();
    let state = start_server(&mut keys, None, |_, _| None).await;
    keys.keep_start(SpaceId::new_v7(1), true).unwrap();
    keys.resume_starts().await.unwrap();
    assert_eq!(state.lock().unwrap().lines, Vec::<String>::new());
}

/// A space the app starts is private here before the server is asked for anything.
#[tokio::test]
async fn a_space_the_app_starts_is_private_before_the_server_answers() {
    let (keys, _) = offline_keys();
    let mut keys = Arc::into_inner(keys).unwrap();
    start_server(&mut keys, None, |_, _| Some(Some("503 Service Unavailable"))).await;
    *keys.registered.lock().await = false;
    let space = SpaceId::new_v7(1);
    keys.start_space(space).await.unwrap_err();
    assert!(keys.ring.is_private(space) && keys.ring.start_pending(space));
}

/// A server that doesn't answer ends the pass: the next start isn't tried on it, and an app's create isn't held up.
#[tokio::test]
async fn a_server_that_doesnt_answer_ends_the_pass_over_pending_starts() {
    let (keys, _) = offline_keys();
    let mut keys = Arc::into_inner(keys).unwrap();
    let state = start_server(&mut keys, None, |_, line| line.contains("/keys ").then_some(None)).await;
    let mut grants = Vec::new();
    for n in 1..=5 {
        let (space, kind) = (SpaceId::new_v7(n), "notes".into());
        keys.keep_start(space, true).unwrap();
        let (mode, status) = (SpaceMode::Private, SpaceStatus::Active);
        grants.push(SpaceGrant { space, kind, mode, status, role: u32::from(ROLE_ADMIN), parent: None });
    }
    keys.store.lock().unwrap().set_grants(AccountId::new_random(), &grants).unwrap();
    assert!(matches!(keys.resume_starts().await, Err(Error::Network(_))));
    assert_eq!(state.lock().unwrap().lines.iter().filter(|l| l.contains("/keys ")).count(), 1);
}

/// Two devices moved the account's box key at once and the server kept the other's: this device has nothing to give, and
/// its background task goes on. It goes on too when the server refuses the box.
#[tokio::test]
async fn the_background_task_goes_on_when_the_server_has_another_box_key() {
    for other_key in [true, false] {
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        let (new, _) = offline_keys_of(Arc::new(AccountKeys::from_root(keys.ring.account().root().clone())));
        let kept = other_device(&keys)();
        if other_key {
            keys.ring.rotate_box(&mut keys.store.lock().unwrap(), &[]).unwrap();
        } else {
            keys.ring.add_box(&mut keys.store.lock().unwrap(), &kept).unwrap();
        }
        let refuse = |_: &mut Started, line: &str| line.starts_with("PUT ").then_some(Some("409 Conflict"));
        let state = start_server(&mut keys, Some(kept), refuse).await;
        state.lock().unwrap().devices = [&keys, &*new].map(|k| k.ring.cert(1)).into();
        let space = SpaceId::new_v7(1);
        keys.keep_start(space, false).unwrap();
        listed(&keys, space);
        keys.ring.want_top_up();
        let passed = keys.announce().await;
        let puts = state.lock().unwrap().lines.iter().filter(|l| l.starts_with("PUT ")).count();
        assert_eq!((passed.is_ok(), puts), if other_key { (true, 0) } else { (false, 1) });
        assert!(keys.ring.log(space).is_some(), "the pending start is finished");
    }
}

/// The background task leaves a start alone that was finished while it waited, and tries one again that the server was
/// too busy for.
#[tokio::test]
async fn a_start_is_posted_until_the_server_has_it_and_no_more() {
    let (keys, _) = offline_keys();
    let mut keys = Arc::into_inner(keys).unwrap();
    let mut busy = false;
    let state = start_server(&mut keys, None, move |_, line| {
        (line.contains("/keys ") && std::mem::replace(&mut busy, true)).then(|| {
            busy = false;
            Some("429 Too Many Requests")
        })
    })
    .await;
    let posts = || state.lock().unwrap().lines.iter().filter(|l| l.contains("/keys ")).count();
    let space = SpaceId::new_v7(1);
    keys.keep_start(space, false).unwrap();
    listed(&keys, space);
    let one = keys.rekeying.lock().await;
    let finished = async {
        keys.post_start(space).await.unwrap();
        drop(one);
    };
    let (resumed, ()) = tokio::join!(biased; keys.resume_starts(), finished);
    resumed.unwrap();
    assert_eq!(posts(), 1);

    let space = SpaceId::new_v7(2);
    keys.keep_start(space, false).unwrap();
    listed(&keys, space);
    keys.resume_starts().await.unwrap_err();
    assert!(keys.ring.log(space).is_none());
    keys.resume_starts().await.unwrap();
    assert!(keys.ring.log(space).is_some());
    assert_eq!(posts(), 3);
}

/// Nothing was created while the account's newest box key isn't here, and the error says what the app can do.
#[tokio::test]
async fn without_the_accounts_newest_key_nothing_is_created() {
    let (keys, _) = offline_keys();
    let mut keys = Arc::into_inner(keys).unwrap();
    let (elsewhere, _) = offline_keys_of(Arc::new(AccountKeys::from_root(keys.ring.account().root().clone())));
    let kept = elsewhere.ring.rotate_box(&mut elsewhere.store.lock().unwrap(), &[]).unwrap();
    let state = start_server(&mut keys, Some(kept), |_, _| None).await;
    let e = keys.create_space(SpaceId::new_v7(1), "notes").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Retry);
    assert_eq!(e.to_string(), "the account's newest key isn't ready on this device yet: try again later");
    assert_eq!(e.retry_after(), Some(Duration::from_secs(5)));
    assert!(!state.lock().unwrap().lines.iter().any(|l| l.contains("/v1/spaces")));
    assert_eq!(keys.ring.pending_starts(), []);
}

/// Creating a space publishes no box of the account. While the background task has one to publish, the app can try again;
/// when the server doesn't have the key this device holds, nothing is created and the app hears what the server would say.
#[tokio::test]
async fn creating_a_space_publishes_no_box() {
    for pending in [true, false] {
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        {
            let mut store = keys.store.lock().unwrap();
            keys.ring.rotate_box(&mut store, &[]).unwrap();
            keys.ring.set_box_pending(&mut store, pending).unwrap();
        }
        let state = start_server(&mut keys, None, |_, _| None).await;
        let (made, opened) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let e = keys.create_space(made, "notes").await.unwrap_err();
        assert_eq!(e.kind(), if pending { ErrorKind::Retry } else { ErrorKind::Forbidden }, "{e}");
        assert_eq!(keys.ring.pending_starts(), []);
        // One that is on the server already waits: for the next pass, or for the next connection.
        keys.keep_start(opened, false).unwrap();
        listed(&keys, opened);
        assert_eq!(keys.resume_starts().await.is_err(), pending);
        assert_eq!(keys.start_refused.lock().unwrap().contains(&opened), !pending);
        assert_eq!(keys.ring.pending_starts(), [(opened, false)]);
        let state = state.lock().unwrap();
        assert!(state.kept.is_none() && state.lines.iter().all(|l| l.starts_with("GET ")), "{:?}", state.lines);
    }
}

/// A new device gets the account's box key when the connection is back or the list has it, and only while connected. After
/// a server restore that waits until the keyring asks (the app's next start, say), and so do new spaces.
#[tokio::test]
async fn after_a_restore_new_devices_and_spaces_wait_for_the_next_start() {
    for restored in [false, true] {
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        let (new, _) = offline_keys_of(Arc::new(AccountKeys::from_root(keys.ring.account().root().clone())));
        let kept = other_device(&keys)();
        keys.ring.add_box(&mut keys.store.lock().unwrap(), &kept).unwrap();
        let before: HashSet<_> = kept.devices().collect();
        let state = start_server(&mut keys, Some(kept), |_, _| None).await;
        state.lock().unwrap().devices = [&keys, &*new].map(|k| k.ring.cert(1)).into();
        let grants = || state.lock().unwrap().kept.as_ref().unwrap().devices().collect::<HashSet<_>>();
        let both: HashSet<_> = [&keys, &*new].map(|k| k.ring.device_id()).into();
        keys.ring.take_top_up();

        keys.look_for_new.store(true, Ordering::Relaxed);
        keys.announce().await.unwrap();
        assert_eq!(grants(), before, "not connected");

        if restored {
            keys.ring.restore(&mut keys.store.lock().unwrap()).unwrap();
        }
        keys.live.store(true, Ordering::Relaxed);
        keys.announce().await.unwrap();
        assert_eq!(grants() == both, !restored);
        let created = keys.create_space(SpaceId::new_v7(1), "notes").await;
        assert_eq!(created.map_err(|e| e.kind()), if restored { Err(ErrorKind::Forbidden) } else { Ok(()) });

        keys.ring.want_top_up();
        keys.announce().await.unwrap();
        assert_eq!(grants(), both);
    }
}
