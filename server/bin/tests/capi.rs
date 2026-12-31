//! The C ABI against the real binary, the way the Swift and Kotlin SDKs drive it: windows, files and private spaces,
//! every one through `tsync_v1_call` with `teisync.client.v1` messages.
//!
//! This test is a C host, so it calls `extern "C"` functions: the one place outside the FFI crates where `unsafe`
//! is allowed, as in `crates/capi/tests/abi.rs`. It lives here because it needs the real binary (files store,
//! keys and admin API).
#![allow(unsafe_code, clippy::unwrap_used, clippy::panic, clippy::undocumented_unsafe_blocks)]

mod common;

use std::ffi::c_void;
use std::sync::mpsc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use prost::Message;
use teisync_capi::{
    TsyncBytes, TsyncHandle, TsyncStatus, tsync_v1_call, tsync_v1_close, tsync_v1_free_bytes, tsync_v1_open,
    tsync_v1_stream_credit, tsync_v1_stream_open,
};
use teisync_client_proto::pb::{
    self, ErrorCode, Method, add_member_request, derive_id_request, invite_request, remove_member_request,
    set_role_request,
};
use teisync_foundation::{SpaceId, Value};

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { body = { tag = 1, type = "text" } }
[collections.note]
id = 2
fields = { body = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" } }
[channels.location]
max_bytes = 64
per_second = 5
ttl_ms = 60000
"#;
const P1: &str = "0193a1b2-0000-7000-8000-0000000000a1";
const P2: &str = "0193a1b2-0000-7000-8000-0000000000a2";

type Event = (TsyncStatus, Vec<u8>);

unsafe extern "C" fn on_event(ctx: *mut c_void, status: TsyncStatus, data: *const u8, len: usize) {
    let bytes = if len == 0 { Vec::new() } else { unsafe { std::slice::from_raw_parts(data, len) }.to_vec() };
    let _ = unsafe { &*ctx.cast::<mpsc::Sender<Event>>() }.send((status, bytes));
}

/// The callback of a unary call, which fires once: it frees the context, once `send` has returned. The waiting test
/// can't, as it hears of the answer while `send` still uses the channel.
unsafe extern "C" fn on_answer(ctx: *mut c_void, status: TsyncStatus, data: *const u8, len: usize) {
    unsafe { on_event(ctx, status, data, len) };
    drop(unsafe { Box::from_raw(ctx.cast::<mpsc::Sender<Event>>()) });
}

/// An engine behind the C ABI, closed on drop, and its device id.
struct Engine(*mut TsyncHandle, Vec<u8>);

impl Engine {
    fn open(req: &pb::OpenRequest) -> Self {
        let bytes = req.encode_to_vec();
        let mut handle = std::ptr::null_mut();
        let mut reply = TsyncBytes { data: std::ptr::null_mut(), len: 0, cap: 0 };
        let status = unsafe { tsync_v1_open(bytes.as_ptr(), bytes.len(), &raw mut handle, &raw mut reply) };
        assert_eq!(status, TsyncStatus::Ok);
        let opened = pb::OpenReply::decode(unsafe { std::slice::from_raw_parts(reply.data, reply.len) }).unwrap();
        unsafe { tsync_v1_free_bytes(&raw mut reply) };
        Self(handle, opened.device_id)
    }

    fn call<R: Message + Default>(&self, method: Method, req: &impl Message) -> Result<R, pb::Error> {
        let (tx, rx) = mpsc::channel::<Event>();
        let ctx = Box::into_raw(Box::new(tx));
        let bytes = req.encode_to_vec();
        let id =
            unsafe { tsync_v1_call(self.0, method as u32, bytes.as_ptr(), bytes.len(), Some(on_answer), ctx.cast()) };
        assert_ne!(id, 0);
        let (status, out) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        match status {
            TsyncStatus::Ok => Ok(R::decode(out.as_slice()).unwrap()),
            TsyncStatus::Error => Err(pb::Error::decode(out.as_slice()).unwrap()),
            s => panic!("{method:?} ended with {s:?}"),
        }
    }

    /// Starts a call without waiting for it (for two calls that wait on each other); its outcome arrives on the
    /// receiver.
    fn begin(&self, method: Method, req: &impl Message) -> mpsc::Receiver<Event> {
        let (tx, rx) = mpsc::channel::<Event>();
        let ctx = Box::into_raw(Box::new(tx));
        let bytes = req.encode_to_vec();
        let id =
            unsafe { tsync_v1_call(self.0, method as u32, bytes.as_ptr(), bytes.len(), Some(on_answer), ctx.cast()) };
        assert_ne!(id, 0);
        rx
    }

    fn ok<R: Message + Default>(&self, method: Method, req: &impl Message) -> R {
        self.call(method, req).unwrap_or_else(|e| panic!("{method:?}: {e:?}"))
    }

    /// Opens a stream with `credit` items granted; its events arrive on the receiver. The context is leaked (the
    /// test ends soon after).
    fn stream(&self, method: Method, credit: u32) -> mpsc::Receiver<Event> {
        let (tx, rx) = mpsc::channel::<Event>();
        let ctx = Box::into_raw(Box::new(tx));
        let id =
            unsafe { tsync_v1_stream_open(self.0, method as u32, std::ptr::null(), 0, Some(on_event), ctx.cast()) };
        assert_ne!(id, 0);
        unsafe { tsync_v1_stream_credit(self.0, id, credit) };
        rx
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { tsync_v1_close(self.0) };
    }
}

/// Polls `f` for up to 10 s.
fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out: {what}");
}

fn text(v: Option<&teisync_client_proto::ValueMsg>) -> Value {
    v.cloned().map_or(Value::Null, |v| Value::try_from(v).unwrap())
}

fn space_of(out: &str) -> SpaceId {
    serde_json::from_str::<serde_json::Value>(out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[test]
#[allow(clippy::too_many_lines)] // one story: a feed, a file, private spaces, presence, recovery
fn the_c_abi_reaches_windows_files_private_spaces_presence_invitations_and_recovery() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = rt.block_on(common::start(SCHEMA));
    let addr = server.addr.clone();
    let admin =
        |method: &'static str, path: String, body: String| rt.block_on(http(&addr, method, &path, ADMIN, &body));

    // The backend: a feed in a server space, and a readable space for Alice and Bob.
    let (status, out) = admin(
        "POST",
        "/v1/admin/spaces".into(),
        format!(r#"{{"tenant":"{TENANT}","kind":"feed","mode":"server","members":[]}}"#),
    );
    assert_eq!(status, 201, "{out}");
    let feed = space_of(&out);
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"post","id":"{P1}","fields":{{"body":"first post"}}}},
           {{"op":"create","collection":"post","id":"{P2}","fields":{{"body":"second post"}}}}]}}"#
    );
    assert_eq!(admin("POST", format!("/v1/admin/spaces/{feed}/changes"), ops).0, 201);
    let window = format!(
        r#"{{"tenant":"{TENANT}","space":"{feed}","ids":[{{"collection":"post","id":"{P2}"}},{{"collection":"post","id":"{P1}"}}]}}"#
    );
    assert_eq!(admin("PUT", "/v1/admin/windows/feed".into(), window).0, 200);
    let (status, out) = admin(
        "POST",
        "/v1/admin/spaces".into(),
        format!(
            r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"alice","role":1}},{{"subject":"bob","role":2}}]}}"#
        ),
    );
    assert_eq!(status, 201, "{out}");
    let shared = space_of(&out).as_bytes().to_vec();

    // Two devices, opened with everything the Rust SDK's Config takes.
    let open = |who: &str, root: u8| {
        Engine::open(&pb::OpenRequest {
            schema: SCHEMA.into(),
            path: server.dir.join(format!("{who}.db")).display().to_string(),
            token: token(who),
            build: "capi-e2e/1".into(),
            server_url: format!("ws://{addr}/v1/sync"),
            api_url: format!("http://{addr}"),
            files: Some(pb::FilesConfig {
                url: String::new(),
                dir: server.dir.join(format!("{who}-files")).display().to_string(),
            }),
            account_root: vec![root; 32],
            ..Default::default()
        })
    };
    let (alice, bob) = (open("alice", 0xa1), open("bob", 0xb0));
    for e in [&alice, &bob] {
        let _: pb::StartReply = e.ok(Method::Start, &pb::StartRequest {});
    }

    // Windows: subscribe, read the feed in order, refresh, unsubscribe.
    let id = alice
        .ok::<pb::SubscribeReply>(
            Method::Subscribe,
            &pb::SubscribeRequest { stream: "feed".into(), ..Default::default() },
        )
        .id;
    let bodies = |e: &Engine| -> Vec<Value> {
        let w = e.ok::<pb::WindowReply>(Method::Window, &pb::WindowRequest { id }).window;
        w.map(|w| w.rows.iter().map(|r| text(r.fields.get("body"))).collect()).unwrap_or_default()
    };
    eventually("the feed arrives in order", || {
        bodies(&alice) == [Value::from("second post"), Value::from("first post")]
    });
    let w = alice.ok::<pb::WindowReply>(Method::Window, &pb::WindowRequest { id }).window.unwrap();
    assert_eq!(w.space, feed.as_bytes());
    assert!(w.list_version > 0 && w.updated_ms > 0 && w.error.is_none());
    let _: pb::RefreshReply = alice.ok(Method::Refresh, &pb::RefreshRequest { id });
    let _: pb::UnsubscribeReply = alice.ok(Method::Unsubscribe, &pb::UnsubscribeRequest { id });
    assert_eq!(alice.ok::<pb::WindowReply>(Method::Window, &pb::WindowRequest { id }).window, None);

    // Files: Alice attaches a sealed photo, the upload finishes in the background, Bob downloads and opens it.
    let photo: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let attach = pb::AttachRequest {
        space: shared.clone(),
        data: photo.clone(),
        mode: pb::FileMode::Sealed.into(),
        media_type: "image/jpeg".into(),
        name: Some("photo.jpg".into()),
        ..Default::default()
    };
    let value = alice.ok::<pb::AttachReply>(Method::Attach, &attach).value.unwrap();
    let create = pb::write_op::Op::Create(pb::write_op::Create {
        collection: "note".into(),
        id: vec![],
        fields: [("body".to_owned(), Value::from("with a photo").into()), ("photo".to_owned(), value.clone())].into(),
    });
    let req = pb::WriteRequest { space: shared.clone(), ops: vec![pb::WriteOp { op: Some(create) }], mutation: None };
    let note = alice.ok::<pb::WriteReply>(Method::Write, &req).created.remove(0);
    eventually("the photo is uploaded", || {
        let state = alice
            .ok::<pb::UploadStateReply>(Method::UploadState, &pb::UploadStateRequest { value: Some(value.clone()) });
        state.state.is_some_and(|s| s.phase() == pb::UploadPhase::Done)
    });
    let get = pb::GetRequest { space: shared.clone(), collection: "note".into(), id: note };
    eventually("bob gets the note", || bob.ok::<pb::GetReply>(Method::Get, &get).row.is_some());
    let row = bob.ok::<pb::GetReply>(Method::Get, &get).row.unwrap();
    let fetched =
        bob.ok::<pb::FetchReply>(Method::Fetch, &pb::FetchRequest { value: row.fields.get("photo").cloned() });
    assert_eq!(fetched.data, photo, "bob downloaded and opened the sealed photo");
    let dest = server.dir.join("bob-photo.jpg");
    let to_path = pb::FetchToPathRequest { value: row.fields.get("photo").cloned(), path: dest.display().to_string() };
    let _: pb::FetchToPathReply = bob.ok(Method::FetchToPath, &to_path);
    assert_eq!(std::fs::read(&dest).unwrap(), photo, "and wrote it to disk");

    // Private spaces: Alice creates one, adds Bob by his derived account id, then removes him by identity.
    let account_of = |subject: &str| {
        let kind = derive_id_request::Kind::Account(derive_id_request::AccountOf {
            tenant: TENANT.parse::<teisync_foundation::TenantId>().unwrap().as_bytes().to_vec(),
            issuer: "https://auth.test".into(),
            subject: subject.into(),
        });
        alice.ok::<pb::DeriveIdReply>(Method::DeriveId, &pb::DeriveIdRequest { kind: Some(kind) }).id
    };
    let (alice_account, bob_account) = (account_of("alice"), account_of("bob"));
    // Authorship (design §14.1, G1): Bob's device names the account that created Alice's note, and wrote it last.
    eventually("bob names the note's author", || {
        let row = bob.ok::<pb::GetReply>(Method::Get, &get).row.unwrap();
        row.created_by == alice_account && row.updated_by == alice_account
    });
    let space = alice
        .ok::<pb::CreatePrivateSpaceReply>(
            Method::CreatePrivateSpace,
            &pb::CreatePrivateSpaceRequest { kind: "notes".into() },
        )
        .space;
    let has_key =
        |e: &Engine| e.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: space.clone() }).has_key;
    eventually("alice holds the key", || has_key(&alice));
    let add = pb::AddMemberRequest {
        space: space.clone(),
        who: Some(add_member_request::Who::Account(bob_account.clone())),
        role: pb::Role::Writer.into(),
    };
    // Bob's card reaches the server once his device registers.
    eventually("bob is added", || match alice.call::<pb::AddMemberReply>(Method::AddMember, &add) {
        Ok(_) => true,
        Err(e) if e.code() == ErrorCode::NotFound => false,
        Err(e) => panic!("add: {e:?}"),
    });
    let members =
        |e: &Engine| e.ok::<pb::MembersReply>(Method::Members, &pb::MembersRequest { space: space.clone() }).members;
    // Her device shows a change of hers once it has applied it: a moment later when another event reached the log first.
    eventually("alice sees them both", || {
        let roles: Vec<_> = members(&alice).iter().map(pb::Member::role).collect();
        roles.len() == 2 && roles.contains(&pb::Role::Admin) && roles.contains(&pb::Role::Writer)
    });
    eventually("bob gets the key", || has_key(&bob));

    // A payload sealed for the space's members opens for Bob with the same purpose and context, and names Alice.
    let purpose = Some(pb::SealPurpose { label: "test/v1/alert".into(), sign_label: String::new() });
    let seal = |e: &Engine, context: &[u8], plaintext: &[u8]| {
        let req = pb::SealForSpaceRequest {
            space: space.clone(),
            purpose: purpose.clone(),
            context: context.to_vec(),
            plaintext: plaintext.to_vec(),
        };
        e.ok::<pb::SealForSpaceReply>(Method::SealForSpace, &req)
    };
    let open = |e: &Engine, context: &[u8], sealed: &[u8]| {
        let req = pb::OpenSealedRequest {
            space: space.clone(),
            purpose: purpose.clone(),
            context: context.to_vec(),
            sealed: sealed.to_vec(),
        };
        e.call::<pb::OpenSealedReply>(Method::OpenSealed, &req)
    };
    // When another event reached the log just before her add, she seals nothing until her own events are applied here.
    eventually("alice has the key again", || has_key(&alice));
    let sealed = seal(&alice, b"r1", b"flat tyre");
    assert_eq!((sealed.epoch, sealed.sealed.len()), (0, 9 + 124));
    let opened = open(&bob, b"r1", &sealed.sealed).unwrap();
    let alice_identity = alice.ok::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest::default());
    assert_eq!((opened.plaintext.as_slice(), &opened.sender), (&b"flat tyre"[..], &alice_identity.identity));
    assert_eq!(open(&bob, b"r2", &sealed.sealed).unwrap_err().code(), ErrorCode::Corrupt, "another context");

    // Cards: Bob reads Alice's from the server and it matches the one her device makes.
    let own = alice.ok::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest::default());
    let looked_up =
        bob.ok::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest { account: alice_account.clone() });
    assert_eq!(looked_up, own);

    let bob_card =
        alice.ok::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest { account: bob_account.clone() });
    // Roles: Alice makes Bob an admin by his account id, then a writer again by his identity.
    let set_role = |who, role: pb::Role| pb::SetRoleRequest { space: space.clone(), who: Some(who), role: role.into() };
    let to_admin = set_role(set_role_request::Who::Account(bob_account.clone()), pb::Role::Admin);
    let _: pb::SetRoleReply = alice.ok(Method::SetRole, &to_admin);
    eventually("bob is an admin", || members(&alice).iter().all(|m| m.role() == pb::Role::Admin));
    let back = set_role(set_role_request::Who::Identity(bob_card.identity.clone()), pb::Role::Writer);
    let _: pb::SetRoleReply = alice.ok(Method::SetRole, &back);
    let remove = pb::RemoveMemberRequest {
        space: space.clone(),
        who: Some(remove_member_request::Who::Identity(bob_card.identity)),
    };
    let _: pb::RemoveMemberReply = alice.ok(Method::RemoveMember, &remove);
    eventually("bob is gone", || members(&alice).len() == 1);
    // Sealed under the new epoch once the removal's events are applied here (until then nothing is sealed with the
    // old one): Bob holds no key for it.
    let seal_req = pb::SealForSpaceRequest {
        space: space.clone(),
        purpose: purpose.clone(),
        context: b"r3".to_vec(),
        plaintext: b"regroup".to_vec(),
    };
    let mut sealed = pb::SealForSpaceReply::default();
    eventually("alice seals under the new epoch", || match alice.call(Method::SealForSpace, &seal_req) {
        Ok(r) => {
            sealed = r;
            true
        }
        Err(e) if e.code() == ErrorCode::NotFound => false,
        Err(e) => panic!("seal: {e:?}"),
    });
    assert_eq!(sealed.epoch, 1);
    assert_eq!(open(&bob, b"r3", &sealed.sealed).unwrap_err().code(), ErrorCode::NotFound);
    // The last member can't leave; she deletes the space instead, and the server erases it.
    let leave = pb::LeaveRequest { space: space.clone() };
    assert!(alice.call::<pb::LeaveReply>(Method::Leave, &leave).is_err());
    let delete = pb::DeletePrivateSpaceRequest { space: space.clone() };
    // Her log may be a step behind until the removal's own events have synced back: the engine catches up itself.
    let _: pb::DeletePrivateSpaceReply = alice.ok(Method::DeletePrivateSpace, &delete);
    assert!(alice.call::<pb::DeletePrivateSpaceReply>(Method::DeletePrivateSpace, &delete).is_err(), "gone");

    // Grants and the account, as the handshake told them.
    let spaces = alice.ok::<pb::SpacesReply>(Method::Spaces, &pb::SpacesRequest {}).spaces;
    let grant = spaces.iter().find(|g| g.space == shared).expect("alice is granted the shared space");
    assert_eq!(
        (grant.kind.as_str(), grant.mode(), grant.status(), grant.role),
        ("notes", pb::SpaceMode::Readable, pb::SpaceStatus::Active, 1)
    );
    assert_eq!(grant.parent.len(), 0);
    assert_eq!(alice.ok::<pb::AccountReply>(Method::Account, &pb::AccountRequest {}).account, alice_account);

    // Ephemeral: Alice shares where she is; Bob hears it on his stream and sees her present.
    let heard = bob.stream(Method::Ephemeral, 100);
    let send = pb::SendRequest {
        space: shared.clone(),
        channel: "location".into(),
        value: Some(Value::from("27.70,85.32").into()),
        ttl_ms: 0,
        at_ms: 0,
    };
    let _: pb::SendReply = alice.ok(Method::Send, &send);
    let (status, bytes) = heard.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(status, TsyncStatus::Item);
    let item = pb::EphemeralItem::decode(bytes.as_slice()).unwrap();
    let message = item.message.unwrap();
    assert!(!item.lagged);
    assert_eq!((message.space.as_slice(), message.channel.as_str()), (shared.as_slice(), "location"));
    assert_eq!(message.account, alice_account);
    assert_eq!(text(message.value.as_ref()), Value::from("27.70,85.32"));
    assert!(message.expires_at_ms > 0);
    let presence = pb::PresenceRequest { space: shared.clone(), channel: "location".into() };
    let present = bob.ok::<pb::PresenceReply>(Method::Presence, &presence).messages;
    assert_eq!(present, vec![message]);
    // Bob opens the map: Alice, who shares there, hears that one device watches.
    let (ch, space) = ("location".to_owned(), shared.clone());
    let _: pb::WatchReply = bob.ok(Method::Watch, &pb::WatchRequest { space: space.clone(), channel: ch.clone() });
    eventually("alice hears bob watches", || {
        let r = pb::WatchersRequest { space: space.clone(), channel: ch.clone() };
        alice.ok::<pb::WatchersReply>(Method::Watchers, &r).watchers == Some(1)
    });
    let _: pb::UnwatchReply =
        bob.ok(Method::Unwatch, &pb::UnwatchRequest { space: space.clone(), channel: ch.clone() });
    eventually("and that he stopped", || {
        let r = pb::WatchersRequest { space: space.clone(), channel: ch.clone() };
        alice.ok::<pb::WatchersReply>(Method::Watchers, &r).watchers == Some(0)
    });
    // Over HTTP from the background the server stamps the sending device, so it needs a token bound to one.
    let batch = pb::SendEphemeralHttpRequest { messages: vec![send.clone()] };
    let unbound = alice.call::<pb::SendEphemeralHttpReply>(Method::SendEphemeralHttp, &batch).unwrap_err();
    assert_eq!(unbound.code(), ErrorCode::Forbidden, "{}", unbound.message);

    // Invitations: Alice invites Bob to a new private space; he accepts and gets its key. A second one he declines.
    let invite_to = |kind: &str| {
        let space = alice
            .ok::<pb::CreatePrivateSpaceReply>(
                Method::CreatePrivateSpace,
                &pb::CreatePrivateSpaceRequest { kind: kind.into() },
            )
            .space;
        eventually("alice holds the new key", || {
            alice.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: space.clone() }).has_key
        });
        let invite = pb::InviteRequest {
            space: space.clone(),
            who: Some(invite_request::Who::Account(bob_account.clone())),
            role: pb::Role::Writer.into(),
            history: true,
        };
        let _: pb::InviteReply = alice.ok(Method::Invite, &invite);
        space
    };
    let invitations = || bob.ok::<pb::InvitationsReply>(Method::Invitations, &pb::InvitationsRequest {}).invitations;
    let trip = invite_to("trip");
    eventually("bob is invited", || invitations().iter().any(|i| i.space == trip));
    let invitation = invitations().into_iter().find(|i| i.space == trip).unwrap();
    assert_eq!((invitation.role(), invitation.by.as_slice()), (pb::Role::Writer, own.identity.as_slice()));
    let _: pb::AcceptReply = bob.ok(Method::Accept, &pb::AcceptRequest { space: trip.clone() });
    eventually("bob gets the trip's key", || {
        bob.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: trip.clone() }).has_key
    });
    // Bob leaves the trip: Alice's device starts the next epoch on its own.
    let _: pb::LeaveReply = bob.ok(Method::Leave, &pb::LeaveRequest { space: trip.clone() });
    let trip_members =
        || alice.ok::<pb::MembersReply>(Method::Members, &pb::MembersRequest { space: trip.clone() }).members;
    eventually("alice sees bob leave", || trip_members().len() == 1);
    eventually("alice's device moved the trip on", || {
        alice.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: trip.clone() }).has_key
    });
    let party = invite_to("party");
    eventually("bob is invited again", || invitations().iter().any(|i| i.space == party));
    let _: pb::DeclineReply = bob.ok(Method::Decline, &pb::DeclineRequest { space: party.clone() });
    eventually("the declined invitation goes", || invitations().iter().all(|i| i.space != party));
    // Invite codes: Alice makes one for the trip; Bob redeems it, her device invites him, he accepts. She revokes
    // a second one.
    let request =
        pb::CreateInviteRequest { space: trip.clone(), role: pb::Role::Reader.into(), history: false, ttl_ms: 600_000 };
    let made = alice.ok::<pb::CreateInviteReply>(Method::CreateInvite, &request);
    assert_eq!((made.code.len(), made.id.len()), (19, 16));
    let open_ones = alice.ok::<pb::InvitesReply>(Method::Invites, &pb::InvitesRequest { space: trip.clone() }).invites;
    assert_eq!((open_ones.len(), open_ones[0].id.as_slice(), open_ones[0].claimed), (1, made.id.as_slice(), false));
    let redeemed = bob.ok::<pb::RedeemInviteReply>(Method::RedeemInvite, &pb::RedeemInviteRequest { code: made.code });
    assert_eq!(
        (redeemed.space.as_slice(), redeemed.role(), redeemed.history),
        (trip.as_slice(), pb::Role::Reader, false)
    );
    eventually("bob is invited by code", || invitations().iter().any(|i| i.space == trip));
    // The invitation starts a new epoch, which may not have synced yet: the engine catches up and accepts.
    let _: pb::AcceptReply = bob.ok(Method::Accept, &pb::AcceptRequest { space: trip.clone() });
    eventually("bob is back in the trip", || trip_members().len() == 2);
    let second = alice.ok::<pb::CreateInviteReply>(Method::CreateInvite, &request);
    let revoke = pb::RevokeInviteRequest { space: trip.clone(), id: second.id };
    let _: pb::RevokeInviteReply = alice.ok(Method::RevokeInvite, &revoke);
    let late = pb::RedeemInviteRequest { code: second.code };
    assert!(bob.call::<pb::RedeemInviteReply>(Method::RedeemInvite, &late).is_err(), "revoked");
    // Share links (#173): Alice shares a snapshot of the trip; Bob's engine opens the URL as the browser reader
    // would (no account needed), with its PIN; Alice lists it, revokes it, and it opens no more.
    let share = pb::CreateShareRequest {
        space: trip.clone(),
        content_type: "text/plain".into(),
        title: "Trip".into(),
        body: b"meet at the pass at 9".to_vec(),
        ttl_ms: 3_600_000,
        max_opens: 3,
        pin: "2468".into(),
        live_channel: String::new(),
    };
    let shared = alice.ok::<pb::CreateShareReply>(Method::CreateShare, &share);
    assert_eq!(shared.id.len(), 16);
    assert!(shared.url.contains("/s/") && shared.url.contains('#'), "{}", shared.url);
    assert!(bob.call::<pb::CreateShareReply>(Method::CreateShare, &share).is_err(), "only admins share");
    let read = pb::ReadShareRequest { url: shared.url.clone(), pin: "2468".into() };
    let got = bob.ok::<pb::ReadShareReply>(Method::ReadShare, &read);
    assert_eq!(
        (got.content_type.as_str(), got.title.as_str(), got.body.as_slice()),
        ("text/plain", "Trip", &b"meet at the pass at 9"[..])
    );
    let no_pin = pb::ReadShareRequest { url: shared.url.clone(), pin: String::new() };
    assert_eq!(bob.call::<pb::ReadShareReply>(Method::ReadShare, &no_pin).unwrap_err().code(), ErrorCode::Unauthorized);
    let listed = alice.ok::<pb::SharesReply>(Method::Shares, &pb::SharesRequest { space: trip.clone() }).shares;
    assert_eq!((listed.len(), listed[0].opens, listed[0].max_opens, listed[0].pin), (1, 1, 3, true));
    let _: pb::RevokeShareReply =
        alice.ok(Method::RevokeShare, &pb::RevokeShareRequest { space: trip.clone(), id: shared.id });
    assert_eq!(bob.call::<pb::ReadShareReply>(Method::ReadShare, &read).unwrap_err().code(), ErrorCode::NotFound);
    // A live part: Alice's engine seals for it from now on, another engine can be handed the link to seal too, and
    // a revoke stops Alice's.
    let undeclared = pb::CreateShareRequest { live_channel: "nowhere".into(), ..share.clone() };
    assert_eq!(
        alice.call::<pb::CreateShareReply>(Method::CreateShare, &undeclared).unwrap_err().code(),
        ErrorCode::Invalid
    );
    let live = alice.ok::<pb::CreateShareReply>(
        Method::CreateShare,
        &pb::CreateShareRequest { live_channel: "location".into(), ..share.clone() },
    );
    let mine = alice.ok::<pb::LiveSharesReply>(Method::LiveShares, &pb::LiveSharesRequest {}).shares;
    assert_eq!((mine.len(), mine[0].id.as_slice(), mine[0].channel.as_str()), (1, live.id.as_slice(), "location"));
    let add = pb::AddLiveShareRequest { space: trip.clone(), url: live.url.clone(), channel: "location".into() };
    let added = bob.ok::<pb::AddLiveShareReply>(Method::AddLiveShare, &add).share.unwrap();
    assert_eq!(
        (added.id, added.space.as_slice(), added.expires_ms),
        (live.id.clone(), trip.as_slice(), live.expires_ms as u64)
    );
    let stop = pb::DropLiveShareRequest { id: live.id.clone() };
    assert!(bob.ok::<pb::DropLiveShareReply>(Method::DropLiveShare, &stop).dropped);
    assert!(!bob.ok::<pb::DropLiveShareReply>(Method::DropLiveShare, &stop).dropped);
    let _: pb::RevokeShareReply =
        alice.ok(Method::RevokeShare, &pb::RevokeShareRequest { space: trip.clone(), id: live.id.clone() });
    assert_eq!(alice.ok::<pb::LiveSharesReply>(Method::LiveShares, &pb::LiveSharesRequest {}).shares, vec![]);
    assert_eq!(bob.call::<pb::AddLiveShareReply>(Method::AddLiveShare, &add).unwrap_err().code(), ErrorCode::NotFound);

    // Recovery: Alice saves a code; a device signed in as Alice gets her root key back with it, and only with it.
    let code = alice.ok::<pb::RecoveryCodeReply>(Method::NewRecoveryCode, &pb::NewRecoveryCodeRequest {}).code;
    let _: pb::SaveRecoveryReply = alice.ok(Method::SaveRecovery, &pb::SaveRecoveryRequest { code: code.clone() });
    let recover = pb::RecoverRequest { code: code.to_lowercase(), token: token("alice"), url: String::new() };
    assert_eq!(bob.ok::<pb::RecoverReply>(Method::Recover, &recover).account_root, vec![0xa1; 32]);
    let other = alice.ok::<pb::RecoveryCodeReply>(Method::NewRecoveryCode, &pb::NewRecoveryCodeRequest {}).code;
    assert!(
        bob.call::<pb::RecoverReply>(Method::Recover, &pb::RecoverRequest { code: other, ..recover.clone() }).is_err()
    );
    let unsaved = pb::RecoverRequest { token: token("bob"), ..recover };
    assert_eq!(bob.call::<pb::RecoverReply>(Method::Recover, &unsaved).unwrap_err().code(), ErrorCode::NotFound);
    // A new phone asks whether the account has keys before it holds one: Alice's has, a fresh account's hasn't.
    let has = |who: &str| {
        bob.ok::<pb::AccountHasKeysReply>(
            Method::AccountHasKeys,
            &pb::AccountHasKeysRequest { token: token(who), url: String::new() },
        )
        .keys
    };
    assert!(has("alice"), "alice's devices registered her card");
    assert!(!has("nobody-yet"), "an account no device registered has no keys");

    // Leaving with her own records (#156): Alice's note moves from the shared space to a private space of hers; a
    // readable space's membership is the backend's, so she stays a member.
    let hers = alice
        .ok::<pb::CreatePrivateSpaceReply>(
            Method::CreatePrivateSpace,
            &pb::CreatePrivateSpaceRequest { kind: "notes".into() },
        )
        .space;
    eventually("alice holds her new key", || {
        alice.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: hers.clone() }).has_key
    });
    let leave_with = pb::LeaveWithRequest { from: get.space.clone(), to: hers.clone(), timeout_ms: 10_000 };
    let out = alice.ok::<pb::LeaveWithReply>(Method::LeaveWith, &leave_with);
    assert_eq!((out.moved, out.pending, out.left), (1, 0, false));
    let moved = pb::GetRequest { space: hers.clone(), collection: "note".into(), id: get.id.clone() };
    assert_eq!(
        text(alice.ok::<pb::GetReply>(Method::Get, &moved).row.unwrap().fields.get("body")),
        Value::from("with a photo")
    );
    eventually("bob sees it moved out", || bob.ok::<pb::GetReply>(Method::Get, &get).row.is_some_and(|r| r.deleted));
    let same = pb::LeaveWithRequest { from: get.space.clone(), to: get.space.clone(), timeout_ms: 0 };
    assert_eq!(alice.call::<pb::LeaveWithReply>(Method::LeaveWith, &same).unwrap_err().code(), ErrorCode::Invalid);

    // Everything synced: the outbox drains and nothing was refused or quarantined.
    eventually("alice's outbox drains", || {
        alice.ok::<pb::PendingReply>(Method::Pending, &pb::PendingRequest::default()).changes.is_empty()
    });
    assert_eq!(alice.ok::<pb::CouldntSyncReply>(Method::CouldntSync, &pb::CouldntSyncRequest {}).changes.len(), 0);
    assert_eq!(bob.ok::<pb::QuarantinedReply>(Method::Quarantined, &pb::QuarantinedRequest {}).changes.len(), 0);

    drop((alice, bob));
    drop(server);
}

/// Moving to a new phone through the C ABI (#126): the old device links the new one, then hands the account over
/// (`METHOD_HAND_OVER`) and is removed; the engine forgets the approval once it is used.
#[test]
fn the_c_abi_hands_the_account_to_a_new_phone() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = rt.block_on(common::start(SCHEMA));
    let addr = server.addr.clone();
    let open = |name: &str, root: Option<Vec<u8>>| {
        Engine::open(&pb::OpenRequest {
            schema: SCHEMA.into(),
            path: server.dir.join(format!("{name}.db")).display().to_string(),
            token: token("dave"),
            server_url: format!("ws://{addr}/v1/sync"),
            api_url: format!("http://{addr}"),
            account_root: root.unwrap_or_default(),
            ..Default::default()
        })
    };
    let old = open("dave-old", Some(vec![0xd1; 32]));
    let _: pb::StartReply = old.ok(Method::Start, &pb::StartRequest {});
    let ask = open("dave-asking", None);
    let req = pb::LinkRequestRequest { token: token("dave"), url: String::new() };
    let mut asked = None;
    eventually("the account's card is published", || {
        match ask.call::<pb::LinkRequestReply>(Method::LinkRequest, &req) {
            Ok(reply) => {
                asked = Some(reply);
                true
            }
            Err(e) if e.code() == ErrorCode::NotFound => false,
            Err(e) => panic!("LinkRequest: {e:?}"),
        }
    });
    let asked = asked.unwrap();
    let shown = ask.begin(Method::LinkCode, &pb::LinkCodeRequest { id: asked.id.clone() });
    let begun = old.ok::<pb::LinkBeginReply>(Method::LinkBegin, &pb::LinkBeginRequest { request: asked.payload });
    assert_eq!(shown.recv_timeout(Duration::from_secs(30)).unwrap().0, TsyncStatus::Ok);
    let finished = ask.begin(Method::LinkFinish, &pb::LinkFinishRequest { id: asked.id });
    // A link only begun hands nothing over.
    let begun_only = pb::HandOverRequest { id: begun.id.clone(), wait_ms: 0 };
    let refused = old.call::<pb::HandOverReply>(Method::HandOver, &begun_only);
    assert_eq!(refused.unwrap_err().code(), ErrorCode::Invalid);
    let _: pb::LinkApproveReply = old.ok(Method::LinkApprove, &pb::LinkApproveRequest { id: begun.id.clone() });
    let (status, out) = finished.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(status, TsyncStatus::Ok);
    let root = pb::LinkFinishReply::decode(out.as_slice()).unwrap().account_root;

    // Only a link this engine approved hands over.
    let unknown = pb::HandOverRequest { id: "00".repeat(16), wait_ms: 0 };
    assert_eq!(old.call::<pb::HandOverReply>(Method::HandOver, &unknown).unwrap_err().code(), ErrorCode::NotFound);

    // The new phone signs in with the keys; the old one hands over and is removed.
    let new = open("dave-new", Some(root));
    let _: pb::StartReply = new.ok(Method::Start, &pb::StartRequest {});
    let hand_over = pb::HandOverRequest { id: begun.id, wait_ms: 10_000 };
    let out = old.ok::<pb::HandOverReply>(Method::HandOver, &hand_over);
    assert_eq!(out.device, new.1, "the new phone");
    assert!(out.rekeyed, "nothing sealed yet: no keys to move");
    let devices = new.ok::<pb::DevicesReply>(Method::Devices, &pb::DevicesRequest {}).devices;
    assert!(devices.iter().any(|d| d.device == old.1 && d.revoked_ms.is_some()), "the old phone is removed");
    assert!(devices.iter().any(|d| d.device == new.1 && d.revoked_ms.is_none()));
    let again = old.call::<pb::HandOverReply>(Method::HandOver, &hand_over);
    assert_eq!(again.unwrap_err().code(), ErrorCode::NotFound, "the engine forgot the approval");
    drop((old, ask, new));
    drop(server);
}

#[test]
fn the_c_abi_links_a_new_device_and_revokes_one() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = rt.block_on(common::start(SCHEMA));
    let addr = server.addr.clone();
    let open = |name: &str, root: Option<u8>| {
        Engine::open(&pb::OpenRequest {
            schema: SCHEMA.into(),
            path: server.dir.join(format!("{name}.db")).display().to_string(),
            token: token("carol"),
            server_url: format!("ws://{addr}/v1/sync"),
            api_url: format!("http://{addr}"),
            account_root: root.map(|r| vec![r; 32]).unwrap_or_default(),
            ..Default::default()
        })
    };
    let (c1, c2) = (open("carol-1", Some(0xc1)), open("carol-2", Some(0xc1)));
    for e in [&c1, &c2] {
        let _: pb::StartReply = e.ok(Method::Start, &pb::StartRequest {});
    }
    eventually("both devices registered", || {
        c1.ok::<pb::DevicesReply>(Method::Devices, &pb::DevicesRequest {}).devices.len() == 2
    });

    // A new device, with no keys yet, asks; the trusted one answers from the QR payload; both show the same code.
    let new = open("carol-new", None);
    let req = pb::LinkRequestRequest { token: token("carol"), url: String::new() };
    // The trusted devices publish the account's card just after they register, so ask again until it's there.
    let mut asked = None;
    eventually("the account's card is published", || {
        match new.call::<pb::LinkRequestReply>(Method::LinkRequest, &req) {
            Ok(reply) => {
                asked = Some(reply);
                true
            }
            Err(e) if e.code() == ErrorCode::NotFound => false,
            Err(e) => panic!("LinkRequest: {e:?}"),
        }
    });
    let asked = asked.unwrap();
    assert!(asked.payload.starts_with("teisync-link:2:") && asked.expires_ms > 0);
    let listed = c1.ok::<pb::LinkRequestsReply>(Method::LinkRequests, &pb::LinkRequestsRequest {}).links;
    assert_eq!(listed.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(), vec![asked.id.as_str()]);
    let shown = new.begin(Method::LinkCode, &pb::LinkCodeRequest { id: asked.id.clone() });
    let begun =
        c1.ok::<pb::LinkBeginReply>(Method::LinkBegin, &pb::LinkBeginRequest { request: asked.payload.clone() });
    let (status, out) = shown.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(status, TsyncStatus::Ok);
    assert_eq!(pb::LinkCodeReply::decode(out.as_slice()).unwrap().code, begun.code, "the codes match");
    let finished = new.begin(Method::LinkFinish, &pb::LinkFinishRequest { id: asked.id.clone() });
    let _: pb::LinkApproveReply = c1.ok(Method::LinkApprove, &pb::LinkApproveRequest { id: begun.id });
    let (status, out) = finished.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(status, TsyncStatus::Ok);
    assert_eq!(pb::LinkFinishReply::decode(out.as_slice()).unwrap().account_root, vec![0xc1; 32]);
    let gone = new.call::<pb::LinkCodeReply>(Method::LinkCode, &pb::LinkCodeRequest { id: asked.id });
    assert_eq!(gone.unwrap_err().code(), ErrorCode::NotFound, "the engine forgot the finished request");

    // Another request is turned down, one more is cancelled.
    let denied = new.ok::<pb::LinkRequestReply>(Method::LinkRequest, &req);
    let _: pb::LinkDenyReply = c1.ok(Method::LinkDeny, &pb::LinkDenyRequest { id: denied.id.clone() });
    let code = new.call::<pb::LinkCodeReply>(Method::LinkCode, &pb::LinkCodeRequest { id: denied.id });
    assert_eq!(code.unwrap_err().code(), ErrorCode::NotFound);
    let cancelled = new.ok::<pb::LinkRequestReply>(Method::LinkRequest, &req);
    let _: pb::LinkCancelReply = new.ok(Method::LinkCancel, &pb::LinkCancelRequest { id: cancelled.id });
    assert_eq!(c1.ok::<pb::LinkRequestsReply>(Method::LinkRequests, &pb::LinkRequestsRequest {}).links, vec![]);

    // The second device is lost: the first revokes it, and the server lists it as revoked. Not itself, though.
    let own = c1.call::<pb::RevokeDeviceReply>(Method::RevokeDevice, &pb::RevokeDeviceRequest { device: c1.1.clone() });
    assert!(own.is_err());
    let bad = c1.call::<pb::RevokeDeviceReply>(Method::RevokeDevice, &pb::RevokeDeviceRequest { device: vec![1] });
    assert_eq!(bad.unwrap_err().code(), ErrorCode::Invalid);
    let _: pb::RevokeDeviceReply = c1.ok(Method::RevokeDevice, &pb::RevokeDeviceRequest { device: c2.1.clone() });
    let devices = c1.ok::<pb::DevicesReply>(Method::Devices, &pb::DevicesRequest {}).devices;
    let revoked: Vec<_> = devices.iter().filter(|d| d.revoked_ms.is_some()).map(|d| d.device.clone()).collect();
    assert_eq!(revoked, vec![c2.1.clone()]);
    assert!(devices.iter().all(|d| d.created_ms > 0));

    // The removed device hears it at once and stops, keeping its data until the app wipes it (design §8b, #182).
    let status = c2.stream(Method::Status, 1_000);
    loop {
        let (s, item) = status.recv_timeout(Duration::from_secs(10)).expect("the device hears it was removed");
        assert_eq!(s, TsyncStatus::Item);
        if pb::StatusItem::decode(item.as_slice()).unwrap().status() == pb::SyncStatus::Revoked {
            break;
        }
    }
    let path = server.dir.join("carol-2.db");
    assert!(path.exists(), "nothing is erased on the server's word");
    // The app wipes it through the C ABI: the database files go, and the engine is spent.
    let _: pb::WipeReply = c2.ok(Method::Wipe, &pb::WipeRequest::default());
    assert!(!path.exists(), "the database file is gone");
    let after = c2.call::<pb::DevicesReply>(Method::Devices, &pb::DevicesRequest {});
    assert_eq!(after.unwrap_err().code(), ErrorCode::Invalid, "a wiped engine takes no more calls");
    // The device that removed it goes on.
    let listed = c1.ok::<pb::DevicesReply>(Method::Devices, &pb::DevicesRequest {}).devices;
    assert!(listed.iter().any(|d| d.device == c2.1 && d.revoked_ms.is_some()));
}

#[test]
fn the_c_abi_gets_an_account_back_from_two_recovery_contacts() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = rt.block_on(common::start(SCHEMA));
    let addr = server.addr.clone();
    let open = |name: &str, who: &str, root: Option<u8>| {
        Engine::open(&pb::OpenRequest {
            schema: SCHEMA.into(),
            path: server.dir.join(format!("{name}.db")).display().to_string(),
            token: token(who),
            server_url: format!("ws://{addr}/v1/sync"),
            api_url: format!("http://{addr}"),
            account_root: root.map(|r| vec![r; 32]).unwrap_or_default(),
            ..Default::default()
        })
    };
    let owner = open("dora", "dora", Some(0xd0));
    let (erin, finn) = (open("erin", "erin", Some(0xe0)), open("finn", "finn", Some(0xf0)));
    for e in [&owner, &erin, &finn] {
        let _: pb::StartReply = e.ok(Method::Start, &pb::StartRequest {});
    }
    let own_card = |e: &Engine| {
        let mut card = Vec::new();
        eventually("a card registered", || {
            match e.call::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest::default()) {
                Ok(c) => card = c.card,
                Err(_) => return false,
            }
            true
        });
        card
    };
    // A contact must be an account the server knows: its identity is pinned when its first device registers, which
    // the engine does in the background after it starts. Its card is on the device before that.
    for who in ["erin", "finn"] {
        eventually("the contact's device registered", || {
            let (status, body) = rt.block_on(http(&addr, "GET", "/v1/devices", &token(who), ""));
            status == 200
                && serde_json::from_str::<serde_json::Value>(&body)
                    .is_ok_and(|v| v["devices"].as_array().is_some_and(|d| !d.is_empty()))
        });
    }
    let cards = vec![own_card(&erin), own_card(&finn)];
    let _: pb::SaveRecoveryContactsReply =
        owner.ok(Method::SaveRecoveryContacts, &pb::SaveRecoveryContactsRequest { cards: cards.clone(), threshold: 2 });
    let saved = owner.ok::<pb::RecoveryContactsReply>(Method::RecoveryContacts, &pb::RecoveryContactsRequest {});
    assert!(saved.present);
    assert_eq!((saved.threshold, saved.contacts.len()), (2, 2));

    // Every device is lost: a new one, with no keys, asks Erin and Finn in turn.
    let new = open("dora-new", "dora", None);
    let start = pb::ContactRecoveryStartRequest { token: token("dora"), url: String::new() };
    let started = new.ok::<pb::ContactRecoveryStartReply>(Method::ContactRecoveryStart, &start);
    assert_eq!(started.threshold, 2);
    assert_eq!(started.contacts, saved.contacts);
    for (contact, identity) in [&erin, &finn].into_iter().zip(&started.contacts) {
        let ask = pb::ContactRecoveryAskRequest { session: started.session.clone(), contact: identity.clone() };
        let id = new.ok::<pb::ContactRecoveryAskReply>(Method::ContactRecoveryAsk, &ask).id;
        let mut asks = Vec::new();
        eventually("the contact sees the ask", || {
            asks = contact.ok::<pb::RecoveryAsksReply>(Method::RecoveryAsks, &pb::RecoveryAsksRequest {}).asks;
            !asks.is_empty()
        });
        assert_eq!(asks[0].id, id);
        let code_req = pb::ContactRecoveryCodeRequest { session: started.session.clone(), id: id.clone() };
        let shown = new.begin(Method::ContactRecoveryCode, &code_req);
        let begun = contact
            .ok::<pb::RecoveryAskBeginReply>(Method::RecoveryAskBegin, &pb::RecoveryAskBeginRequest { id: id.clone() });
        let (status, out) = shown.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(status, TsyncStatus::Ok);
        assert_eq!(pb::ContactRecoveryCodeReply::decode(out.as_slice()).unwrap().code, begun.code, "the codes match");
        let collect = pb::ContactRecoveryCollectRequest { session: started.session.clone(), id };
        let collected = new.begin(Method::ContactRecoveryCollect, &collect);
        let _: pb::RecoveryAskApproveReply =
            contact.ok(Method::RecoveryAskApprove, &pb::RecoveryAskApproveRequest { id: begun.id });
        let (status, _) = collected.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(status, TsyncStatus::Ok);
    }
    let finish = pb::ContactRecoveryFinishRequest { session: started.session.clone() };
    let keys = new.ok::<pb::RecoverReply>(Method::ContactRecoveryFinish, &finish);
    assert_eq!(keys.account_root, vec![0xd0; 32]);
    let again = new.call::<pb::RecoverReply>(Method::ContactRecoveryFinish, &finish);
    assert_eq!(again.unwrap_err().code(), ErrorCode::NotFound, "the engine forgot the finished recovery");

    let gone = owner
        .ok::<pb::DeleteRecoveryContactsReply>(Method::DeleteRecoveryContacts, &pb::DeleteRecoveryContactsRequest {});
    assert!(gone.existed);
    let none = owner.ok::<pb::RecoveryContactsReply>(Method::RecoveryContacts, &pb::RecoveryContactsRequest {});
    assert!(!none.present);
}

const FRANKED: &str = r#"
version = 1
[collections.message]
id = 1
[collections.message.fields]
body       = { tag = 1, type = "text" }
opening    = { tag = 2, type = "bytes" }
commitment = { tag = 3, type = "bytes", franking = true }
"#;
const FRANKING_SECRET: &str = "a franking secret of at least 32 bytes, shared";

#[test]
fn the_c_abi_franks_a_message_and_reads_its_tag() {
    use teisync_crypto::franking::{tag, verify_report};

    let rt = tokio::runtime::Runtime::new().unwrap();
    let extra = "[franking]\nspace_kinds = [\"chat\"]\n";
    let env = [("TEISYNC_FRANKING_SECRET", FRANKING_SECRET)];
    let server = rt.block_on(common::start_with(FRANKED, &common::Options { extra, env: &env, ..Default::default() }));
    let addr = server.addr.clone();
    let open = |who: &str, root: u8| {
        Engine::open(&pb::OpenRequest {
            schema: FRANKED.into(),
            path: server.dir.join(format!("{who}.db")).display().to_string(),
            token: token(who),
            server_url: format!("ws://{addr}/v1/sync"),
            api_url: format!("http://{addr}"),
            account_root: vec![root; 32],
            ..Default::default()
        })
    };
    let (ana, ben) = (open("ana", 0xa2), open("ben", 0xb2));
    for e in [&ana, &ben] {
        let _: pb::StartReply = e.ok(Method::Start, &pb::StartRequest {});
    }
    let tenant: teisync_foundation::TenantId = TENANT.parse().unwrap();
    let account = |who: &str| teisync_auth::account_id(tenant, "https://auth.test", who);

    // Ana makes a chat and adds Ben (his card reaches the server once his device registers).
    let chat = ana
        .ok::<pb::CreatePrivateSpaceReply>(
            Method::CreatePrivateSpace,
            &pb::CreatePrivateSpaceRequest { kind: "chat".into() },
        )
        .space;
    let has_key =
        |e: &Engine| e.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: chat.clone() }).has_key;
    eventually("ana holds the key", || has_key(&ana));
    let add = pb::AddMemberRequest {
        space: chat.clone(),
        who: Some(add_member_request::Who::Account(account("ben").as_bytes().to_vec())),
        role: pb::Role::Writer.into(),
    };
    eventually("ben is added", || match ana.call::<pb::AddMemberReply>(Method::AddMember, &add) {
        Ok(_) => true,
        Err(e) if e.code() == ErrorCode::NotFound => false,
        Err(e) => panic!("add: {e:?}"),
    });
    eventually("ben gets the key", || has_key(&ben));

    // Ana sends a franked message: a fresh opening key inside the record, the commitment in the franking field.
    let text = "meet me at the pass at six";
    let opening =
        ana.ok::<pb::FrankingOpeningKeyReply>(Method::FrankingOpeningKey, &pb::FrankingOpeningKeyRequest {}).key;
    let commit = pb::FrankingCommitmentRequest { opening_key: opening.clone(), plaintext: text.as_bytes().to_vec() };
    let commitment = ana.ok::<pb::FrankingCommitmentReply>(Method::FrankingCommitment, &commit).commitment;
    let create = pb::write_op::Op::Create(pb::write_op::Create {
        collection: "message".into(),
        id: vec![],
        fields: [
            ("body".to_owned(), Value::from(text).into()),
            ("opening".to_owned(), Value::Bytes(opening.clone()).into()),
            ("commitment".to_owned(), Value::Bytes(commitment.clone()).into()),
        ]
        .into(),
    });
    let write = pb::WriteRequest { space: chat.clone(), ops: vec![pb::WriteOp { op: Some(create) }], mutation: None };
    let msg = ana.ok::<pb::WriteReply>(Method::Write, &write).created.remove(0);

    // Ben receives it with the server's tag, and the operator's check of his report holds for Ana.
    let franking = pb::FrankingRequest { space: chat.clone(), record: msg.clone() };
    eventually("ben has the tag", || ben.ok::<pb::FrankingReply>(Method::Franking, &franking).franking.is_some());
    let f = ben.ok::<pb::FrankingReply>(Method::Franking, &franking).franking.unwrap();
    assert_eq!(f.commitment, commitment);
    let (space, record) =
        (SpaceId::from_bytes(chat.clone().try_into().unwrap()), teisync::RecordId::from_bytes(msg.try_into().unwrap()));
    let (c, t): ([u8; 32], [u8; 32]) = (f.commitment.try_into().unwrap(), f.tag.try_into().unwrap());
    let secret = FRANKING_SECRET.as_bytes();
    assert_eq!(t, tag(secret, &c, space, account("ana"), record), "the server stamped it");
    let k: [u8; 32] = opening.try_into().unwrap();
    assert!(verify_report(secret, text.as_bytes(), &k, &c, space, account("ana"), record, &t));
    assert!(!verify_report(secret, text.as_bytes(), &k, &c, space, account("ben"), record, &t), "nobody else");
}

#[test]
fn the_c_abi_schedules_cancels_and_lists_notifications() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    // Nothing here fires, so the relay is never called.
    let extra = "[notify]\n[notify.relay]\nurl = \"http://127.0.0.1:9/push\"\nsecret = \"a-relay-secret-for-tests\"\n";
    let server = rt.block_on(common::start_with(SCHEMA, &common::Options { extra, ..Default::default() }));
    let addr = server.addr.clone();
    let who = common::subject("cleo");
    let cleo = Engine::open(&pb::OpenRequest {
        schema: SCHEMA.into(),
        path: server.dir.join("cleo.db").display().to_string(),
        token: token(&who),
        server_url: format!("ws://{addr}/v1/sync"),
        api_url: format!("http://{addr}"),
        account_root: vec![0xc1; 32],
        ..Default::default()
    });
    let _: pb::StartReply = cleo.ok(Method::Start, &pb::StartRequest {});
    let ride = cleo
        .ok::<pb::CreatePrivateSpaceReply>(
            Method::CreatePrivateSpace,
            &pb::CreatePrivateSpaceRequest { kind: "ride".into() },
        )
        .space;
    eventually("cleo holds the ride's key", || {
        cleo.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: ride.clone() }).has_key
    });

    // A dead-man's switch: the payload is sealed in the engine, the disclosed fields go as they are.
    let arm = pb::ScheduleNotifyRequest {
        name: "ride".into(),
        space: ride.clone(),
        notify_class: pb::NotifyClass::Critical.into(),
        collapse_key: "ride".into(),
        payload: b"rider down near km 12".to_vec(),
        purpose: Some(pb::SealPurpose { label: "test/v1/alert".into(), sign_label: String::new() }),
        context: b"ride".to_vec(),
        disclosed: [("kind".to_owned(), Value::from("ride_silent").into())].into(),
        silence_ms: 600_000,
        ..Default::default()
    };
    let due = cleo.ok::<pb::ScheduleNotifyReply>(Method::ScheduleNotify, &arm).due_ms;
    assert!(due > 0);
    let listed = cleo.ok::<pb::ScheduledReply>(Method::Scheduled, &pb::ScheduledRequest {}).scheduled;
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].name.as_str(), &listed[0].space, listed[0].silence_ms), ("ride", &ride, 600_000));
    let extend = pb::ExtendScheduledRequest { name: "ride".into(), fire_at_ms: 0 };
    assert!(cleo.ok::<pb::ExtendScheduledReply>(Method::ExtendScheduled, &extend).due_ms >= due);
    let later = due + 3_600_000;
    let moved = pb::ExtendScheduledRequest { name: "ride".into(), fire_at_ms: later };
    assert_eq!(cleo.ok::<pb::ExtendScheduledReply>(Method::ExtendScheduled, &moved).due_ms, later);
    let cancel = pb::CancelScheduledRequest { name: "ride".into() };
    assert!(cleo.ok::<pb::CancelScheduledReply>(Method::CancelScheduled, &cancel).cancelled);
    assert!(!cleo.ok::<pb::CancelScheduledReply>(Method::CancelScheduled, &cancel).cancelled, "already gone");
    let gone = cleo.call::<pb::ExtendScheduledReply>(Method::ExtendScheduled, &extend).unwrap_err();
    assert_eq!(gone.code(), ErrorCode::NotFound);
    assert_eq!(cleo.ok::<pb::ScheduledReply>(Method::Scheduled, &pb::ScheduledRequest {}).scheduled.len(), 0);

    // One her location on a channel keeps quiet (#292): listed with the channel; an undeclared one is refused.
    let on_location = pb::ScheduleNotifyRequest { extend_on: "location".into(), ..arm.clone() };
    assert!(cleo.ok::<pb::ScheduleNotifyReply>(Method::ScheduleNotify, &on_location).due_ms > 0);
    let listed = cleo.ok::<pb::ScheduledReply>(Method::Scheduled, &pb::ScheduledRequest {}).scheduled;
    assert_eq!((listed[0].silence_ms, listed[0].extend_on.as_str()), (600_000, "location"));
    assert!(cleo.ok::<pb::CancelScheduledReply>(Method::CancelScheduled, &cancel).cancelled);
    let on_typing = pb::ScheduleNotifyRequest { extend_on: "typing".into(), ..arm.clone() };
    let e = cleo.call::<pb::ScheduleNotifyReply>(Method::ScheduleNotify, &on_typing).unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound, "{e:?}");

    // Refused: neither or both times, a channel with a set time, a bad name, a payload with no seal purpose, a space
    // this engine doesn't know.
    let neither = pb::ScheduleNotifyRequest { silence_ms: 0, ..arm.clone() };
    let both = pb::ScheduleNotifyRequest { fire_at_ms: 1, ..arm.clone() };
    let at_on = pb::ScheduleNotifyRequest { silence_ms: 0, fire_at_ms: due + 60_000, ..on_location.clone() };
    let bad_name = pb::ScheduleNotifyRequest { name: "a/b".into(), ..arm.clone() };
    let no_purpose = pb::ScheduleNotifyRequest { purpose: None, ..arm.clone() };
    for req in [&neither, &both, &at_on, &bad_name, &no_purpose] {
        let e = cleo.call::<pb::ScheduleNotifyReply>(Method::ScheduleNotify, req).unwrap_err();
        assert_eq!(e.code(), ErrorCode::Invalid, "{e:?}");
    }
    let elsewhere = pb::ScheduleNotifyRequest { space: SpaceId::new_v7(1).as_bytes().to_vec(), ..arm.clone() };
    let e = cleo.call::<pb::ScheduleNotifyReply>(Method::ScheduleNotify, &elsewhere).unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    drop(cleo);
    drop(server);
}

#[test]
#[allow(clippy::too_many_lines)] // one story: targets, a notification, a push opened two ways
fn the_c_abi_registers_push_targets_notifies_and_opens_a_push_without_the_database() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let extra = "[notify]\n[notify.relay]\nurl = \"http://127.0.0.1:9/push\"\nsecret = \"a-relay-secret-for-tests\"\n";
    let server = rt.block_on(common::start_with(SCHEMA, &common::Options { extra, ..Default::default() }));
    let addr = server.addr.clone();
    let who = common::subject("dara");
    let dara = Engine::open(&pb::OpenRequest {
        schema: SCHEMA.into(),
        path: server.dir.join("dara.db").display().to_string(),
        token: token(&who),
        server_url: format!("ws://{addr}/v1/sync"),
        api_url: format!("http://{addr}"),
        account_root: vec![0xd1; 32],
        ..Default::default()
    });
    let _: pb::StartReply = dara.ok(Method::Start, &pb::StartRequest {});
    let ride = dara
        .ok::<pb::CreatePrivateSpaceReply>(
            Method::CreatePrivateSpace,
            &pb::CreatePrivateSpaceRequest { kind: "ride".into() },
        )
        .space;
    eventually("dara holds the ride's key", || {
        dara.ok::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: ride.clone() }).has_key
    });

    // Push targets: set, replaced, listed without tokens, removed.
    let apns = pb::SetPushTargetRequest {
        id: "apns".into(),
        platform: pb::PushPlatform::ApnsSandbox.into(),
        token: "a1b2".into(),
        topic: "com.example.ride".into(),
        kind: pb::PushKind::Unspecified.into(),
    };
    let _: pb::SetPushTargetReply = dara.ok(Method::SetPushTarget, &apns);
    let fcm = pb::SetPushTargetRequest {
        id: "fcm".into(),
        platform: pb::PushPlatform::Fcm.into(),
        token: "dara-phone".into(),
        ..Default::default()
    };
    let _: pb::SetPushTargetReply = dara.ok(Method::SetPushTarget, &fcm);
    let _: pb::SetPushTargetReply = dara.ok(Method::SetPushTarget, &fcm);
    let mut listed = dara.ok::<pb::PushTargetsReply>(Method::PushTargets, &pb::PushTargetsRequest {}).targets;
    listed.sort_by(|x, y| x.id.cmp(&y.id));
    assert_eq!(listed.len(), 2);
    assert_eq!(
        (listed[0].platform(), listed[0].kind(), listed[0].topic.as_str()),
        (pb::PushPlatform::ApnsSandbox, pb::PushKind::Device, "com.example.ride")
    );
    assert_eq!((listed[1].id.as_str(), listed[1].platform()), ("fcm", pb::PushPlatform::Fcm));
    let remove = pb::RemovePushTargetRequest { id: "fcm".into() };
    assert!(dara.ok::<pb::RemovePushTargetReply>(Method::RemovePushTarget, &remove).removed);
    assert!(!dara.ok::<pb::RemovePushTargetReply>(Method::RemovePushTarget, &remove).removed);
    let no_platform = pb::SetPushTargetRequest { platform: pb::PushPlatform::Unspecified.into(), ..fcm.clone() };
    let e = dara.call::<pb::SetPushTargetReply>(Method::SetPushTarget, &no_platform).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Invalid);

    // Notifying a space where she is alone: sealed and accepted, nobody to push to.
    let purpose = Some(pb::SealPurpose { label: "test/v1/alert".into(), sign_label: String::new() });
    let notify = pb::NotifyRequest {
        space: ride.clone(),
        notify_class: pb::NotifyClass::Critical.into(),
        payload: b"rider down".to_vec(),
        purpose: purpose.clone(),
        context: b"sos".to_vec(),
        ..Default::default()
    };
    assert_eq!(dara.ok::<pb::NotifyReply>(Method::Notify, &notify).recipients, 0);
    let elsewhere = pb::NotifyRequest { space: SpaceId::new_v7(1).as_bytes().to_vec(), ..notify.clone() };
    assert_eq!(dara.call::<pb::NotifyReply>(Method::Notify, &elsewhere).unwrap_err().code(), ErrorCode::NotFound);

    // A push as APNs would carry it, opened by her engine and by a throwaway in-memory one with only a bundle.
    let seal = pb::SealForSpaceRequest {
        space: ride.clone(),
        purpose: purpose.clone(),
        context: b"sos".to_vec(),
        plaintext: b"rider down".to_vec(),
    };
    let sealed = dara.ok::<pb::SealForSpaceReply>(Method::SealForSpace, &seal).sealed;
    let space = SpaceId::from_bytes(ride.as_slice().try_into().unwrap());
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &sealed);
    let push = serde_json::json!({ "aps": { "alert": { "body": "New alert" }, "mutable-content": 1 }, "teisync": {
        "id": "n1:d:apns", "notice": "n1", "space": space.to_string(), "class": "critical", "sealed": b64,
        "created_ms": 1 } });
    let open = pb::OpenPushRequest {
        bundle: Vec::new(),
        push: serde_json::to_vec(&push).unwrap(),
        purpose: purpose.clone(),
        context: b"sos".to_vec(),
    };
    let own = dara.ok::<pb::OpenPushReply>(Method::OpenPush, &open);
    assert_eq!(
        (own.payload.as_slice(), own.space.as_slice(), own.notify_class()),
        (b"rider down".as_slice(), ride.as_slice(), pb::NotifyClass::Critical)
    );
    assert_eq!((own.sender.len(), own.id.as_str()), (32, "n1:d:apns"));
    let bundle = dara
        .ok::<pb::NoticeBundleReply>(
            Method::NoticeBundle,
            &pb::NoticeBundleRequest { spaces: vec![ride.clone()], max_epochs: 0 },
        )
        .bundle;
    let extension = Engine::open(&pb::OpenRequest { schema: "version = 1".into(), ..Default::default() });
    let opened = extension.ok::<pb::OpenPushReply>(Method::OpenPush, &pb::OpenPushRequest { bundle, ..open.clone() });
    assert_eq!((opened.payload.as_slice(), opened.sender), (b"rider down".as_slice(), own.sender));
    let e = extension.call::<pb::OpenPushReply>(Method::OpenPush, &open).unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound, "no bundle, and a space it doesn't know: {e:?}");
    let junk = pb::OpenPushRequest { bundle: b"TSNB".to_vec(), ..open.clone() };
    assert_eq!(extension.call::<pb::OpenPushReply>(Method::OpenPush, &junk).unwrap_err().code(), ErrorCode::Invalid);
    drop(extension);
    drop(dara);
    drop(server);
}
