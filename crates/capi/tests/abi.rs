//! Drives the C ABI through its own `extern "C"` functions, the way a language SDK does: open, write, read,
//! streams with credit, cancellation, errors, and two engines syncing through the real gateway over WebSockets.
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used, clippy::undocumented_unsafe_blocks)]

use std::ffi::{CStr, c_void};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use prost::Message;
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_capi::{
    TSYNC_ABI_VERSION, TsyncBytes, TsyncHandle, TsyncStatus, tsync_v1_abi_version, tsync_v1_call, tsync_v1_cancel,
    tsync_v1_close, tsync_v1_free_bytes, tsync_v1_open, tsync_v1_stream_credit, tsync_v1_stream_open, tsync_v1_version,
};
use teisync_client_proto::pb::{self, ErrorCode, Method, write_op};
use teisync_foundation::{Clock, SpaceId, SystemClock, TenantId, Value};
use teisync_gateway::{Gateway, router};
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" }, best = { tag = 3, type = "i64", merge = "max", resettable = true }, votes = { tag = 4, type = "map<i64>", merge = "map<counter>" }, reacts = { tag = 5, type = "map<set<text>>", merge = "map<set>" } }
fts = ["body"]
history_days = 90
[collections.prefs]
id = 2
kind = "kv"
[collections.ride]
id = 3
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 4
kind = "append"
parent = "ride"
"#;
const WAIT: Duration = Duration::from_secs(10);

type Event = (TsyncStatus, Vec<u8>);

/// The callback every test uses: copies the bytes and sends them to the test thread.
unsafe extern "C" fn on_event(ctx: *mut c_void, status: TsyncStatus, data: *const u8, len: usize) {
    let bytes = if len == 0 { Vec::new() } else { unsafe { std::slice::from_raw_parts(data, len) }.to_vec() };
    // Its own handle on the channel: the test may free `ctx`, and the channel with it, once it has the last event,
    // while `send` is still at work here.
    let tx = unsafe { &*ctx.cast::<Sender<Event>>() }.clone();
    let _ = tx.send((status, bytes));
}

/// A callback context that lives until dropped.
struct Ctx {
    ptr: *mut Sender<Event>,
    rx: Receiver<Event>,
}

impl Ctx {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self { ptr: Box::into_raw(Box::new(tx)), rx }
    }

    fn raw(&self) -> *mut c_void {
        self.ptr.cast()
    }

    fn next(&self) -> Event {
        self.rx.recv_timeout(WAIT).expect("a callback")
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        drop(unsafe { Box::from_raw(self.ptr) });
    }
}

/// An open engine, closed on drop.
struct Engine(*mut TsyncHandle);

impl Engine {
    fn open(req: &pb::OpenRequest) -> Result<(Self, pb::OpenReply), pb::Error> {
        let bytes = req.encode_to_vec();
        let mut handle = std::ptr::null_mut();
        let mut reply = TsyncBytes { data: std::ptr::null_mut(), len: 0, cap: 0 };
        let status = unsafe { tsync_v1_open(bytes.as_ptr(), bytes.len(), &raw mut handle, &raw mut reply) };
        let out = if reply.len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(reply.data, reply.len) } };
        let result = match status {
            TsyncStatus::Ok => Ok((Self(handle), pb::OpenReply::decode(out).unwrap())),
            TsyncStatus::Error => {
                assert!(handle.is_null());
                Err(pb::Error::decode(out).unwrap())
            }
            s => panic!("open returned {s:?}"),
        };
        unsafe { tsync_v1_free_bytes(&raw mut reply) };
        unsafe { tsync_v1_free_bytes(&raw mut reply) }; // a second free is a no-op
        result
    }

    fn local() -> Self {
        Self::open(&pb::OpenRequest { schema: SCHEMA.into(), ..Default::default() }).unwrap().0
    }

    /// A unary call, waited for.
    fn call<R: Message + Default>(&self, method: Method, req: &impl Message) -> Result<R, pb::Error> {
        let ctx = Ctx::new();
        let bytes = req.encode_to_vec();
        let id =
            unsafe { tsync_v1_call(self.0, method as u32, bytes.as_ptr(), bytes.len(), Some(on_event), ctx.raw()) };
        assert_ne!(id, 0);
        let (status, out) = ctx.next();
        assert!(ctx.rx.recv_timeout(Duration::from_millis(50)).is_err(), "a call completes exactly once");
        match status {
            TsyncStatus::Ok => Ok(R::decode(out.as_slice()).unwrap()),
            TsyncStatus::Error => Err(pb::Error::decode(out.as_slice()).unwrap()),
            s => panic!("call ended with {s:?}"),
        }
    }

    fn stream(&self, method: Method, ctx: &Ctx) -> u64 {
        let id = unsafe { tsync_v1_stream_open(self.0, method as u32, std::ptr::null(), 0, Some(on_event), ctx.raw()) };
        assert_ne!(id, 0);
        id
    }

    fn credit(&self, stream: u64, n: u32) {
        unsafe { tsync_v1_stream_credit(self.0, stream, n) };
    }

    fn create(&self, space: SpaceId, body: &str) -> Vec<u8> {
        let op = write_op::Op::Create(write_op::Create {
            collection: "note".into(),
            id: vec![],
            fields: [("body".to_owned(), Value::from(body).into())].into(),
        });
        let req = pb::WriteRequest {
            space: space.as_bytes().to_vec(),
            ops: vec![pb::WriteOp { op: Some(op) }],
            mutation: None,
        };
        let reply: pb::WriteReply = self.call(Method::Write, &req).unwrap();
        assert_eq!(reply.change_id.len(), 16);
        reply.created.into_iter().next().unwrap()
    }

    fn get(&self, space: SpaceId, id: &[u8]) -> Option<pb::Row> {
        let req = pb::GetRequest { space: space.as_bytes().to_vec(), collection: "note".into(), id: id.to_vec() };
        self.call::<pb::GetReply>(Method::Get, &req).unwrap().row
    }

    fn wait_for_status(&self, want: pb::SyncStatus) {
        let ctx = Ctx::new();
        let s = self.stream(Method::Status, &ctx);
        loop {
            self.credit(s, 1);
            let (status, bytes) = ctx.next();
            assert_eq!(status, TsyncStatus::Item);
            if pb::StatusItem::decode(bytes.as_slice()).unwrap().status() == want {
                break;
            }
        }
        unsafe { tsync_v1_cancel(self.0, s) };
        assert_eq!(ctx.next().0, TsyncStatus::Cancelled);
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { tsync_v1_close(self.0) };
    }
}

fn text(row: &pb::Row, field: &str) -> Value {
    Value::try_from(row.fields.get(field).cloned().unwrap()).unwrap()
}

#[test]
fn versions() {
    assert_eq!(tsync_v1_abi_version(), TSYNC_ABI_VERSION);
    let v = unsafe { CStr::from_ptr(tsync_v1_version()) };
    assert_eq!(v.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn write_then_read_locally() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let id = e.create(space, "hi");
    let row = e.get(space, &id).expect("the note");
    assert_eq!(text(&row, "body"), Value::from("hi"));
    assert!(!row.deleted);

    // More ops in one write: counter, kv, delete.
    let w = |op| pb::WriteOp { op: Some(op) };
    let req = pb::WriteRequest {
        space: space.as_bytes().to_vec(),
        ops: vec![
            w(write_op::Op::Add(write_op::Add {
                collection: "note".into(),
                id: id.clone(),
                field: "likes".into(),
                delta: 3,
            })),
            w(write_op::Op::KvPut(write_op::KvPut {
                collection: "prefs".into(),
                key: b"theme".to_vec(),
                value: Some(Value::from("dark").into()),
                expires_at_ms: None,
            })),
        ],
        mutation: None,
    };
    let _: pb::WriteReply = e.call(Method::Write, &req).unwrap();
    assert_eq!(text(&e.get(space, &id).unwrap(), "likes"), Value::I64(3));
    let kv: pb::KvGetReply = e
        .call(
            Method::KvGet,
            &pb::KvGetRequest { space: space.as_bytes().to_vec(), collection: "prefs".into(), key: b"theme".to_vec() },
        )
        .unwrap();
    assert_eq!(Value::try_from(kv.value.unwrap()).unwrap(), Value::from("dark"));

    let list: pb::ListReply = e
        .call(
            Method::List,
            &pb::ListRequest { space: space.as_bytes().to_vec(), collection: "note".into(), trash: false },
        )
        .unwrap();
    assert_eq!(list.rows.len(), 1);

    let q: pb::QueryReply = e
        .call(
            Method::Query,
            &pb::QueryRequest {
                sql: "SELECT body FROM c_note WHERE likes = ?1".into(),
                args: vec![Value::I64(3).into()],
            },
        )
        .unwrap();
    assert_eq!(q.rows.len(), 1);
    assert_eq!(Value::try_from(q.rows[0].values[0].clone()).unwrap(), Value::from("hi"));

    // Full-text search, in the space and everywhere, with and without an excerpt.
    let search = |space: Vec<u8>, text: &str, snippet| {
        e.call::<pb::SearchReply>(
            Method::Search,
            &pb::SearchRequest { space, collection: "note".into(), text: text.into(), limit: 0, snippet },
        )
    };
    let found = search(space.as_bytes().to_vec(), "h", None).unwrap();
    assert_eq!(found.hits.len(), 1);
    assert_eq!((found.hits[0].id.clone(), found.hits[0].space.clone()), (id.clone(), space.as_bytes().to_vec()));
    assert_eq!(found.hits[0].snippet, None);
    let marks = pb::SearchSnippet { open: "<".into(), close: ">".into(), ellipsis: String::new(), tokens: 0 };
    let found = search(Vec::new(), "hi ", Some(marks)).unwrap();
    assert_eq!(found.hits[0].snippet.as_deref(), Some("<hi>"));
    assert_eq!(search(Vec::new(), "nothing", None).unwrap().hits, vec![]);
    let no_fts = e.call::<pb::SearchReply>(
        Method::Search,
        &pb::SearchRequest { collection: "ride".into(), text: "x".into(), ..Default::default() },
    );
    assert_eq!(no_fts.unwrap_err().code(), ErrorCode::Invalid);

    // Waking a space that sleeps (an archived one) asks for it to be pulled; a malformed id is refused.
    let _: pb::WakeSpaceReply =
        e.call(Method::WakeSpace, &pb::WakeSpaceRequest { space: space.as_bytes().to_vec() }).unwrap();
    let bad = e.call::<pb::WakeSpaceReply>(Method::WakeSpace, &pb::WakeSpaceRequest { space: vec![1, 2, 3] });
    assert_eq!(bad.unwrap_err().code(), ErrorCode::Invalid);

    let del = pb::WriteRequest {
        space: space.as_bytes().to_vec(),
        ops: vec![w(write_op::Op::Delete(write_op::RecordRef { collection: "note".into(), id: id.clone() }))],
        mutation: None,
    };
    let _: pb::WriteReply = e.call(Method::Write, &del).unwrap();
    assert!(e.get(space, &id).unwrap().deleted);
}

/// A resettable `max` (design §4.2): `reset` beats the larger value before it, and sets after it merge as `max`.
#[test]
fn reset_starts_a_max_over() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let id = e.create(space, "hi");
    let field = |op: fn(write_op::Set) -> write_op::Op, name: &str, v: i64| pb::WriteRequest {
        space: space.as_bytes().to_vec(),
        ops: vec![pb::WriteOp {
            op: Some(op(write_op::Set {
                collection: "note".into(),
                id: id.clone(),
                field: name.into(),
                value: Some(Value::I64(v).into()),
            })),
        }],
        mutation: None,
    };
    let best = |e: &Engine| text(&e.get(space, &id).unwrap(), "best");
    for (op, v, want) in [
        (write_op::Op::Set as fn(_) -> _, 90, 90),
        (write_op::Op::Reset, 5, 5),
        (write_op::Op::Set, 3, 5),
        (write_op::Op::Set, 7, 7),
    ] {
        let _: pb::WriteReply = e.call(Method::Write, &field(op, "best", v)).unwrap();
        assert_eq!(best(&e), Value::I64(want));
    }
    let wrong = e.call::<pb::WriteReply>(Method::Write, &field(write_op::Op::Reset, "likes", 1));
    assert_eq!(wrong.unwrap_err().code(), ErrorCode::Invalid);
}

/// `map<counter>` and `map<set>` (design §4.2): `map_add`, `map_set_add` and `map_set_remove` write one key; a plain
/// `add` doesn't fit a `map<counter>`.
#[test]
fn counter_and_set_maps_take_their_ops() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let id = e.create(space, "hi");
    let write = |op: write_op::Op| -> Result<pb::WriteReply, _> {
        e.call(
            Method::Write,
            &pb::WriteRequest {
                space: space.as_bytes().to_vec(),
                ops: vec![pb::WriteOp { op: Some(op) }],
                mutation: None,
            },
        )
    };
    let add = |key: &str, delta| {
        write_op::Op::MapAdd(write_op::MapAdd {
            collection: "note".into(),
            id: id.clone(),
            field: "votes".into(),
            key: key.into(),
            delta,
        })
    };
    let elem = |key: &str, v: &str| write_op::MapSetElem {
        collection: "note".into(),
        id: id.clone(),
        field: "reacts".into(),
        key: key.into(),
        elem: Some(Value::from(v).into()),
    };
    write(add("yes", 2)).unwrap();
    write(add("yes", 1)).unwrap();
    write(write_op::Op::MapSetAdd(elem("up", "ana"))).unwrap();
    write(write_op::Op::MapSetAdd(elem("up", "bo"))).unwrap();
    write(write_op::Op::MapSetRemove(elem("up", "ana"))).unwrap();
    let row = e.get(space, &id).unwrap();
    assert_eq!(text(&row, "votes"), Value::Map([("yes".to_owned(), Value::I64(3))].into()));
    assert_eq!(text(&row, "reacts"), Value::Map([("up".to_owned(), Value::List(vec!["bo".into()]))].into()));
    let plain =
        write_op::Op::Add(write_op::Add { collection: "note".into(), id: id.clone(), field: "votes".into(), delta: 1 });
    assert_eq!(write(plain).unwrap_err().code(), ErrorCode::Invalid);
}

/// Lost `first_wins` claims (design §4.2): none offline (no claim is decided before the server orders it); dismissing
/// takes 16-byte change ids.
#[test]
fn lost_claims_locally() {
    let e = Engine::local();
    let lost: pb::LostClaimsReply = e.call(Method::LostClaims, &pb::LostClaimsRequest {}).unwrap();
    assert_eq!(lost.claims, vec![]);
    let ok = pb::DismissLostClaimsRequest { changes: vec![vec![1; 16]] };
    let _: pb::DismissLostClaimsReply = e.call(Method::DismissLostClaims, &ok).unwrap();
    let bad = pb::DismissLostClaimsRequest { changes: vec![vec![1, 2, 3]] };
    assert_eq!(
        e.call::<pb::DismissLostClaimsReply>(Method::DismissLostClaims, &bad).unwrap_err().code(),
        ErrorCode::Invalid
    );
}

#[test]
fn history_undo_and_trash_locally() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let id = e.create(space, "hi");
    let w = |op| pb::WriteOp { op: Some(op) };
    let write = |op| pb::WriteRequest { space: space.as_bytes().to_vec(), ops: vec![w(op)], mutation: None };
    let add = write_op::Add { collection: "note".into(), id: id.clone(), field: "likes".into(), delta: 3 };
    let _: pb::WriteReply = e.call(Method::Write, &write(write_op::Op::Add(add))).unwrap();
    let del = write(write_op::Op::Delete(write_op::RecordRef { collection: "note".into(), id: id.clone() }));
    let deleted: pb::WriteReply = e.call(Method::Write, &del).unwrap();
    assert!(e.get(space, &id).unwrap().deleted);

    // History, Trash and undo (#172): the delete is the newest change, the record is in Trash, and undoing the
    // delete brings it back as a new change.
    let history = |e: &Engine| {
        e.call::<pb::HistoryReply>(
            Method::History,
            &pb::HistoryRequest { space: space.as_bytes().to_vec(), collection: "note".into(), id: id.clone() },
        )
        .unwrap()
        .entries
    };
    let h = history(&e);
    assert_eq!(h.len(), 3, "create, the add, the delete");
    assert_eq!((h[0].change_id.clone(), h[0].deleted), (deleted.change_id.clone(), Some(true)));
    assert_eq!(h[1].fields[0].field, "likes");
    assert_eq!((h[1].fields[0].before.clone(), h[1].fields[0].after.clone()), (None, Some(Value::I64(3).into())));
    assert!(h[2].created && h[2].device.len() == 16 && h[2].hlc > 0);
    let trash: pb::TrashReply = e.call(Method::Trash, &pb::TrashRequest { space: space.as_bytes().to_vec() }).unwrap();
    assert_eq!(trash.items.len(), 1);
    assert_eq!(
        (trash.items[0].collection.as_str(), trash.items[0].row.as_ref().unwrap().id.clone()),
        ("note", id.clone())
    );
    assert_eq!(trash.items[0].expires_ms, None, "no retention_days");
    let undone: pb::UndoReply =
        e.call(Method::Undo, &pb::UndoRequest { change_id: deleted.change_id.clone() }).unwrap();
    assert!(undone.undone && undone.change_id.len() == 16 && undone.skipped.is_empty());
    assert_eq!(undone.space, space.as_bytes().to_vec());
    assert!(!e.get(space, &id).unwrap().deleted);
    assert_eq!(history(&e)[0].change_id, undone.change_id);
    let unknown = e.call::<pb::UndoReply>(Method::Undo, &pb::UndoRequest { change_id: vec![7; 16] });
    assert_eq!(unknown.unwrap_err().code(), ErrorCode::NotFound);
    let short = e.call::<pb::UndoReply>(Method::Undo, &pb::UndoRequest { change_id: vec![7; 3] });
    assert_eq!(short.unwrap_err().code(), ErrorCode::Invalid);
}

#[test]
fn errors_come_back_as_codes() {
    let e = Engine::local();
    let bad = e.call::<pb::GetReply>(
        Method::Get,
        &pb::GetRequest { space: vec![1, 2], collection: "note".into(), id: vec![0; 16] },
    );
    assert_eq!(bad.unwrap_err().code(), ErrorCode::Invalid);
    let missing = e.call::<pb::ListReply>(
        Method::List,
        &pb::ListRequest { space: vec![0; 16], collection: "nope".into(), trash: false },
    );
    assert_eq!(missing.unwrap_err().code(), ErrorCode::NotFound);
    let writes =
        e.call::<pb::QueryReply>(Method::Query, &pb::QueryRequest { sql: "DELETE FROM c_note".into(), args: vec![] });
    assert_eq!(writes.unwrap_err().code(), ErrorCode::Invalid);

    let ctx = Ctx::new();
    let id = unsafe { tsync_v1_call(e.0, 999, std::ptr::null(), 0, Some(on_event), ctx.raw()) };
    assert_ne!(id, 0);
    let (status, bytes) = ctx.next();
    assert_eq!(status, TsyncStatus::Error);
    assert_eq!(pb::Error::decode(bytes.as_slice()).unwrap().code(), ErrorCode::Unsupported);

    // Calls that can't start return 0 and never call back.
    assert_eq!(unsafe { tsync_v1_call(std::ptr::null(), 6, std::ptr::null(), 0, Some(on_event), ctx.raw()) }, 0);
    assert_eq!(unsafe { tsync_v1_call(e.0, 6, std::ptr::null(), 3, Some(on_event), ctx.raw()) }, 0);
    assert_eq!(unsafe { tsync_v1_call(e.0, 6, std::ptr::null(), 0, None, ctx.raw()) }, 0);
    assert!(ctx.rx.recv_timeout(Duration::from_millis(50)).is_err());

    let bad_schema = Engine::open(&pb::OpenRequest { schema: "not = [valid".into(), ..Default::default() });
    assert_eq!(bad_schema.err().unwrap().code(), ErrorCode::Invalid);
    unsafe { tsync_v1_close(std::ptr::null_mut()) };
    unsafe { tsync_v1_free_bytes(std::ptr::null_mut()) };
}

#[test]
fn changes_stream_with_credit_and_cancel() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let ctx = Ctx::new();
    let s = e.stream(Method::Changes, &ctx);

    // No credit, no items.
    let id = e.create(space, "one");
    assert!(ctx.rx.recv_timeout(Duration::from_millis(100)).is_err(), "no item before credit");
    e.credit(s, 1);
    let (status, bytes) = ctx.next();
    assert_eq!(status, TsyncStatus::Item);
    let item = pb::ChangesItem::decode(bytes.as_slice()).unwrap();
    assert_eq!(item.records[0].collection, "note");
    assert_eq!(item.records[0].space, space.as_bytes());
    assert_eq!(item.records[0].ids, vec![id]);

    e.credit(s, 5);
    e.create(space, "two");
    assert_eq!(ctx.next().0, TsyncStatus::Item);

    unsafe { tsync_v1_cancel(e.0, s) };
    assert_eq!(ctx.next().0, TsyncStatus::Cancelled);
    e.create(space, "three");
    assert!(ctx.rx.recv_timeout(Duration::from_millis(100)).is_err(), "nothing after the last callback");

    // A stream still open at close ends with CANCELLED.
    let ctx2 = Ctx::new();
    let _ = e.stream(Method::Status, &ctx2);
    drop(e);
    assert_eq!(ctx2.next().0, TsyncStatus::Cancelled);
}

#[test]
fn status_stream_reports_stopped_then_offline() {
    let e = Engine::local();
    let ctx = Ctx::new();
    let s = e.stream(Method::Status, &ctx);
    e.credit(s, 1);
    let (status, bytes) = ctx.next();
    assert_eq!(status, TsyncStatus::Item);
    assert_eq!(pb::StatusItem::decode(bytes.as_slice()).unwrap().status(), pb::SyncStatus::Stopped);
    let _: pb::StartReply = e.call(Method::Start, &pb::StartRequest {}).unwrap();
    e.credit(s, 1);
    let next = pb::StatusItem::decode(ctx.next().1.as_slice()).unwrap().status();
    assert_ne!(next, pb::SyncStatus::Stopped);
    assert_ne!(next, pb::SyncStatus::Live, "no server configured");
    drop(e); // before `ctx`: closing fires the stream's last callback
    assert_eq!(ctx.next().0, TsyncStatus::Cancelled);
}

#[test]
fn calls_queued_at_close_end_cancelled_not_internal() {
    // More slow calls than the engine has blocking threads, so some are still queued when it closes.
    const CALLS: usize = 24;
    let e = Engine::local();
    let slow = pb::QueryRequest {
        sql: "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 2000000) SELECT count(*) FROM c"
            .into(),
        args: vec![],
    }
    .encode_to_vec();
    let ctx = Ctx::new();
    for _ in 0..CALLS {
        let id =
            unsafe { tsync_v1_call(e.0, Method::Query as u32, slow.as_ptr(), slow.len(), Some(on_event), ctx.raw()) };
        assert_ne!(id, 0);
    }
    drop(e);
    let mut cancelled = 0;
    for _ in 0..CALLS {
        match ctx.next() {
            (TsyncStatus::Ok, _) => {}
            (TsyncStatus::Cancelled, bytes) => {
                assert_eq!(bytes, Vec::<u8>::new());
                cancelled += 1;
            }
            (TsyncStatus::Error, bytes) => {
                let e = pb::Error::decode(bytes.as_slice()).unwrap();
                panic!("a call cut short by close must end CANCELLED, not {:?}: {}", e.code(), e.message);
            }
            (s, _) => panic!("a call ended with {s:?}"),
        }
    }
    assert!(cancelled > 0, "close cancels the calls still queued");
    assert!(ctx.rx.recv_timeout(Duration::from_millis(50)).is_err(), "each call completes exactly once");
}

#[test]
fn pinned_records_are_listed_until_unpinned() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let id = e.create(space, "keep me");
    let s = space.as_bytes().to_vec();
    let pin = pb::PinRequest { space: s.clone(), collection: "note".into(), id: id.clone() };
    let _: pb::PinReply = e.call(Method::Pin, &pin).unwrap();
    let pinned = e.call::<pb::PinnedReply>(Method::Pinned, &pb::PinnedRequest { space: s.clone() }).unwrap();
    assert_eq!(pinned.records, vec![pb::PinnedRecord { collection: "note".into(), id: id.clone() }]);
    let unpin = pb::UnpinRequest { space: s.clone(), collection: "note".into(), id: id.clone() };
    let _: pb::UnpinReply = e.call(Method::Unpin, &unpin).unwrap();
    let pinned = e.call::<pb::PinnedReply>(Method::Pinned, &pb::PinnedRequest { space: s.clone() }).unwrap();
    assert_eq!(pinned.records, vec![]);
    let kv = pb::PinRequest { space: s.clone(), collection: "prefs".into(), id: vec![7; 16] };
    assert_eq!(e.call::<pb::PinReply>(Method::Pin, &kv).unwrap_err().code(), ErrorCode::Invalid);

    // Opening a record this device holds reads it here, without a server; nothing was let go of for its age.
    let open = pb::GetRequest { space: s.clone(), collection: "note".into(), id: id.clone() };
    let row = e.call::<pb::GetReply>(Method::OpenRecord, &open).unwrap().row.unwrap();
    assert_eq!(row.id, id);
    let evicted = pb::EvictedRequest { space: s, collection: "note".into(), limit: 0 };
    assert_eq!(e.call::<pb::EvictedReply>(Method::Evicted, &evicted).unwrap().records, vec![]);
}

#[test]
fn windows_kv_entries_and_intents_locally() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);

    // A subscription is kept on the device before any server answers; the same stream and params give the same id.
    let params: std::collections::BTreeMap<_, _> = [("post".to_owned(), Value::from("p1").into())].into();
    let sub = pb::SubscribeRequest { stream: "comments".into(), params: params.clone(), ..Default::default() };
    let id = e.call::<pb::SubscribeReply>(Method::Subscribe, &sub).unwrap().id;
    assert_eq!(e.call::<pb::SubscribeReply>(Method::Subscribe, &sub).unwrap().id, id);
    // A page of the same stream is a subscription of its own, its limit and cursor among its parameters.
    let page = pb::SubscribeRequest { limit: 20, cursor: vec![0, 0, 0, 0, 0, 0, 0, 20], ..sub.clone() };
    let paged = e.call::<pb::SubscribeReply>(Method::Subscribe, &page).unwrap().id;
    assert_ne!(paged, id);
    let w = e.call::<pb::WindowReply>(Method::Window, &pb::WindowRequest { id: paged }).unwrap().window.unwrap();
    assert_eq!(w.params.get("@limit"), Some(&Value::I64(20).into()));
    assert_eq!(w.params.get("@cursor"), Some(&Value::Bytes(vec![0, 0, 0, 0, 0, 0, 0, 20]).into()));
    assert!(w.next_cursor.is_empty(), "no page after it before the server answers");
    let _: pb::UnsubscribeReply = e.call(Method::Unsubscribe, &pb::UnsubscribeRequest { id: paged }).unwrap();
    let w = e.call::<pb::WindowReply>(Method::Window, &pb::WindowRequest { id }).unwrap().window.unwrap();
    assert_eq!((w.id, w.stream.as_str(), w.params, w.list_version), (id, "comments", params, 0));
    assert!(w.space.is_empty() && w.rows.is_empty() && w.error.is_none());
    let _: pb::RefreshReply = e.call(Method::Refresh, &pb::RefreshRequest { id }).unwrap();
    let _: pb::UnsubscribeReply = e.call(Method::Unsubscribe, &pb::UnsubscribeRequest { id }).unwrap();
    assert_eq!(e.call::<pb::WindowReply>(Method::Window, &pb::WindowRequest { id }).unwrap().window, None);

    // Every kv entry, in key order, and a write that names its intent.
    let put = |key: &[u8], v: &str| pb::WriteOp {
        op: Some(write_op::Op::KvPut(write_op::KvPut {
            collection: "prefs".into(),
            key: key.to_vec(),
            value: Some(Value::from(v).into()),
            expires_at_ms: None,
        })),
    };
    let req = pb::WriteRequest {
        space: space.as_bytes().to_vec(),
        ops: vec![put(b"z", "last"), put(b"a", "first")],
        mutation: Some(pb::MutationCall {
            name: "prefs.reset".into(),
            version: 2,
            args: Some(Value::from("all").into()),
        }),
    };
    assert_eq!(e.call::<pb::WriteReply>(Method::Write, &req).unwrap().change_id.len(), 16);
    let entries: pb::KvEntriesReply = e
        .call(Method::KvEntries, &pb::KvEntriesRequest { space: space.as_bytes().to_vec(), collection: "prefs".into() })
        .unwrap();
    let keys: Vec<_> = entries.entries.iter().map(|k| k.key.as_slice()).collect();
    assert_eq!(keys, [b"a".as_slice(), b"z"]);
    assert_eq!(Value::try_from(entries.entries[0].value.clone().unwrap()).unwrap(), Value::from("first"));
}

#[test]
fn derived_ids_match_the_engines() {
    use teisync_client_proto::pb::derive_id_request::{AccountOf, DirectSpaceOf, Kind, PersonalSpaceOf, RecordOf};
    use teisync_foundation::{AccountId, CollectionId, RecordId};
    let e = Engine::local();
    let derive = |kind| e.call::<pb::DeriveIdReply>(Method::DeriveId, &pb::DeriveIdRequest { kind: Some(kind) });
    let tenant = TenantId::new_random();
    let account = AccountId::derived(tenant, "https://auth.test", "user-1");
    let got = derive(Kind::Account(AccountOf {
        tenant: tenant.as_bytes().to_vec(),
        issuer: "https://auth.test".into(),
        subject: "user-1".into(),
    }));
    assert_eq!(got.unwrap().id, account.as_bytes());
    let got = derive(Kind::PersonalSpace(PersonalSpaceOf {
        tenant: tenant.as_bytes().to_vec(),
        account: account.as_bytes().to_vec(),
    }));
    assert_eq!(got.unwrap().id, SpaceId::personal(tenant, account).as_bytes());
    let other = AccountId::derived(tenant, "https://auth.test", "user-2");
    let direct = |a: AccountId, b: AccountId| {
        derive(Kind::DirectSpace(DirectSpaceOf {
            tenant: tenant.as_bytes().to_vec(),
            kind: "dm".into(),
            a: a.as_bytes().to_vec(),
            b: b.as_bytes().to_vec(),
        }))
        .unwrap()
        .id
    };
    assert_eq!(direct(account, other), SpaceId::direct(tenant, "dm", account, other).as_bytes());
    assert_eq!(direct(other, account), direct(account, other));
    let space = SpaceId::new_v7(1);
    let got = derive(Kind::Record(RecordOf {
        space: space.as_bytes().to_vec(),
        collection: "note".into(),
        key: b"settings".to_vec(),
    }));
    assert_eq!(got.unwrap().id, RecordId::derived(space, CollectionId(1), b"settings").as_bytes());
    // Ensure makes that record once: its id comes back each time, and a second ensure leaves it as it is.
    let ensure = |body: &str| {
        let op = write_op::Op::Ensure(write_op::Ensure {
            collection: "note".into(),
            key: b"settings".to_vec(),
            fields: [("body".to_owned(), Value::from(body).into())].into(),
        });
        let req = pb::WriteRequest {
            space: space.as_bytes().to_vec(),
            ops: vec![pb::WriteOp { op: Some(op) }],
            mutation: None,
        };
        e.call::<pb::WriteReply>(Method::Write, &req).unwrap()
    };
    let first = ensure("first");
    assert_eq!(first.created, [RecordId::derived(space, CollectionId(1), b"settings").as_bytes().to_vec()]);
    assert_eq!(first.change_id.len(), 16);
    let again = ensure("second");
    assert_eq!((again.created, again.change_id), (first.created.clone(), vec![]), "nothing written");
    let row = e.get(space, &first.created[0]).unwrap();
    assert_eq!(Value::try_from(row.fields["body"].clone()).unwrap(), Value::from("first"));

    let missing =
        derive(Kind::Record(RecordOf { space: space.as_bytes().to_vec(), collection: "nope".into(), key: vec![] }));
    assert_eq!(missing.unwrap_err().code(), ErrorCode::NotFound);
    let short = derive(Kind::PersonalSpace(PersonalSpaceOf { tenant: vec![1; 3], account: vec![0; 16] }));
    assert_eq!(short.unwrap_err().code(), ErrorCode::Invalid);
    let none = e.call::<pb::DeriveIdReply>(Method::DeriveId, &pb::DeriveIdRequest { kind: None });
    assert_eq!(none.unwrap_err().code(), ErrorCode::Invalid);
}

/// Redirects (design §4.3): a duplicate points at the record with the smaller id; reads resolve it.
#[test]
fn redirects_resolve_to_the_smaller_id() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let (a, b) = (e.create(space, "first"), e.create(space, "second"));
    let (small, big) = if a < b { (a, b) } else { (b, a) };
    let redirect = |id: &[u8], to: &[u8]| {
        let op =
            write_op::Op::Redirect(write_op::Redirect { collection: "note".into(), id: id.to_vec(), to: to.to_vec() });
        let req = pb::WriteRequest {
            space: space.as_bytes().to_vec(),
            ops: vec![pb::WriteOp { op: Some(op) }],
            mutation: None,
        };
        e.call::<pb::WriteReply>(Method::Write, &req)
    };
    assert_eq!(redirect(&small, &big).unwrap_err().code(), ErrorCode::Invalid, "only to a smaller id");
    assert_eq!(redirect(&big, &small).unwrap().change_id.len(), 16);
    let resolve = |id: &[u8]| {
        let req = pb::ResolveRequest { space: space.as_bytes().to_vec(), collection: "note".into(), id: id.to_vec() };
        e.call::<pb::ResolveReply>(Method::Resolve, &req).unwrap().id
    };
    assert_eq!((resolve(&big), resolve(&small)), (small.clone(), small.clone()));
    let row = e.get(space, &big).unwrap();
    assert_eq!((row.id, row.redirected_from), (small.clone(), big));
    assert_eq!(e.get(space, &small).unwrap().redirected_from, Vec::<u8>::new());
}

#[test]
fn files_and_private_spaces_say_when_they_are_not_configured() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1).as_bytes().to_vec();
    let attach = pb::AttachRequest { space: space.clone(), data: b"hi".to_vec(), ..Default::default() };
    assert_eq!(e.call::<pb::AttachReply>(Method::Attach, &attach).unwrap_err().code(), ErrorCode::Invalid);
    // Not a file: nothing uploaded from here.
    let state = pb::UploadStateRequest { value: Some(Value::from("text").into()) };
    assert_eq!(e.call::<pb::UploadStateReply>(Method::UploadState, &state).unwrap().state, None);
    let card = e.call::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest::default());
    assert_eq!(card.unwrap_err().code(), ErrorCode::Invalid);
    let create = e.call::<pb::CreatePrivateSpaceReply>(
        Method::CreatePrivateSpace,
        &pb::CreatePrivateSpaceRequest { kind: "notes".into() },
    );
    assert_eq!(create.unwrap_err().code(), ErrorCode::Invalid);

    // With an account but no server: the card and the keyring work, the network methods say what is missing.
    let req = pb::OpenRequest { schema: SCHEMA.into(), account_root: vec![9; 32], ..Default::default() };
    let e = Engine::open(&req).unwrap().0;
    let card = e.call::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest::default()).unwrap();
    assert_eq!(card.identity.len(), 32);
    assert_ne!(card.card, Vec::<u8>::new());
    let has = e.call::<pb::HasKeyReply>(Method::HasKey, &pb::HasKeyRequest { space: space.clone() }).unwrap();
    assert!(!has.has_key);
    let members = e.call::<pb::MembersReply>(Method::Members, &pb::MembersRequest { space: space.clone() }).unwrap();
    assert_eq!(members.members, Vec::new());
    // A space never opened private here; opening one needs the server, which starts its key log.
    let state =
        e.call::<pb::PrivateStateReply>(Method::PrivateState, &pb::PrivateStateRequest { space: space.clone() });
    assert_eq!(state.unwrap().state(), pb::PrivateState::NotOpened);
    let open = pb::OpenPrivateSpaceRequest { space: space.clone() };
    assert_eq!(
        e.call::<pb::OpenPrivateSpaceReply>(Method::OpenPrivateSpace, &open).unwrap_err().code(),
        ErrorCode::Invalid
    );
    // Sealing for a space needs its key; opening needs a sealed payload and the key of the epoch it names.
    let purpose = Some(pb::SealPurpose { label: "test/v1/alert".into(), sign_label: String::new() });
    let seal = pb::SealForSpaceRequest {
        space: space.clone(),
        purpose: purpose.clone(),
        context: b"r1".to_vec(),
        plaintext: b"x".to_vec(),
    };
    assert_eq!(e.call::<pb::SealForSpaceReply>(Method::SealForSpace, &seal).unwrap_err().code(), ErrorCode::NotFound);
    let open = |sealed: Vec<u8>| {
        let req = pb::OpenSealedRequest { space: space.clone(), purpose: purpose.clone(), context: vec![], sealed };
        e.call::<pb::OpenSealedReply>(Method::OpenSealed, &req).unwrap_err().code()
    };
    assert_eq!(open(vec![1; 10]), ErrorCode::Invalid, "too short to be sealed");
    assert_eq!(open(vec![0; 200]), ErrorCode::NotFound, "no key for its epoch");
    let add = pb::AddMemberRequest {
        space: space.clone(),
        who: Some(pb::add_member_request::Who::Card(card.card)),
        role: pb::Role::Writer.into(),
    };
    assert_eq!(e.call::<pb::AddMemberReply>(Method::AddMember, &add).unwrap_err().code(), ErrorCode::Invalid);
    let no_role = pb::AddMemberRequest { role: 0, ..add };
    assert_eq!(e.call::<pb::AddMemberReply>(Method::AddMember, &no_role).unwrap_err().code(), ErrorCode::Invalid);

    // Bad open options are refused at open.
    let bad = |req: pb::OpenRequest| Engine::open(&req).err().unwrap().code();
    assert_eq!(
        bad(pb::OpenRequest { schema: SCHEMA.into(), account_root: vec![1; 31], ..Default::default() }),
        ErrorCode::Invalid
    );
    let files = Some(pb::FilesConfig { url: String::new(), dir: "/tmp/x".into() });
    assert_eq!(bad(pb::OpenRequest { schema: SCHEMA.into(), files, ..Default::default() }), ErrorCode::Invalid);
}

#[test]
fn auto_mls_is_an_open_option() {
    // Absent, on or off, with an account (whose keyring takes the policy) or without: every open succeeds.
    for auto_mls in [None, Some(true), Some(false)] {
        for account_root in [vec![], vec![9; 32]] {
            let req = pb::OpenRequest { schema: SCHEMA.into(), account_root, auto_mls, ..Default::default() };
            let (e, _) = Engine::open(&req).unwrap();
            let spaces = e.call::<pb::SpacesReply>(Method::Spaces, &pb::SpacesRequest {}).unwrap();
            assert_eq!(spaces.spaces.len(), 0);
        }
    }
}

#[test]
fn a_store_key_needs_a_codec_and_32_bytes() {
    let path = std::env::temp_dir().join(format!("teisync-capi-key-{}.db", uuid::Uuid::new_v4()));
    let open = |key: Vec<u8>| {
        let req = pb::OpenRequest {
            schema: SCHEMA.into(),
            path: path.to_string_lossy().into_owned(),
            store_key: key,
            ..Default::default()
        };
        Engine::open(&req)
    };
    let short = open(vec![0x6d; 16]).err().unwrap();
    assert_eq!(short.code(), ErrorCode::Invalid);
    let mut errors = vec![short];
    if teisync_sqlite_sys::CIPHER {
        // The engine as the Swift and Kotlin packages ship it (SQLite3 Multiple Ciphers): the store is encrypted
        // from its first page, reopens with its key, and refuses another.
        let space = SpaceId::new_v7(1);
        let (e, first) = open(vec![0x6d; 32]).unwrap();
        let id = e.create(space, "kept");
        drop(e);
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3\0"));
        let (e, again) = open(vec![0x6d; 32]).unwrap();
        assert_eq!(again.device_id, first.device_id);
        assert_eq!(text(&e.get(space, &id).unwrap(), "body"), Value::from("kept"));
        drop(e);
        let wrong = open(vec![0x6e; 32]).err().unwrap();
        assert_eq!(wrong.code(), ErrorCode::Invalid, "{}", wrong.message);
        errors.push(wrong);
    } else {
        // Plain bundled SQLite has no codec: the open fails closed instead of writing in the clear.
        let no_codec = open(vec![0x6d; 32]).err().unwrap();
        assert_eq!(no_codec.code(), ErrorCode::Unsupported, "{}", no_codec.message);
        errors.push(no_codec);
    }
    for e in &errors {
        let message = e.message.to_lowercase();
        assert!(!message.contains("6d6d") && !message.contains("6e6e"), "{}", e.message);
    }
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn streams_open_at_close_always_end_cancelled() {
    // Closing drops the stream's source too; the stream must still end CANCELLED, never END.
    for _ in 0..50 {
        let e = Engine::local();
        let ctx = Ctx::new();
        let s = e.stream(Method::Status, &ctx);
        e.credit(s, 2);
        assert_eq!(ctx.next().0, TsyncStatus::Item);
        drop(e);
        assert_eq!(ctx.next().0, TsyncStatus::Cancelled);
    }
}

#[test]
fn support_access_methods_need_a_server() {
    // Methods 320 to 323 (#191): without OpenRequest.api_url there is nowhere to ask, and a bad id is refused first.
    let e = Engine::local();
    let list = e.call::<pb::SupportRequestsReply>(Method::SupportRequests, &pb::SupportRequestsRequest {});
    assert_eq!(list.unwrap_err().code(), ErrorCode::Invalid);
    let id = "00112233445566778899aabbccddeeff".to_owned();
    let approve = pb::ApproveSupportRequest { id: id.clone() };
    assert_eq!(
        e.call::<pb::ApproveSupportReply>(Method::ApproveSupport, &approve).unwrap_err().code(),
        ErrorCode::Invalid
    );
    let deny = pb::DenySupportRequest { id: id.clone() };
    assert_eq!(e.call::<pb::DenySupportReply>(Method::DenySupport, &deny).unwrap_err().code(), ErrorCode::Invalid);
    let revoke = pb::RevokeSupportRequest { id };
    assert_eq!(
        e.call::<pb::RevokeSupportReply>(Method::RevokeSupport, &revoke).unwrap_err().code(),
        ErrorCode::Invalid
    );
    assert_eq!(Method::SupportRequests as u32, 320);
    assert_eq!(Method::RevokeSupport as u32, 323);
}

#[test]
fn ephemeral_messages_over_http_need_a_server_and_watching_counts_calls() {
    let e = Engine::local();
    let send = pb::SendRequest {
        space: SpaceId::new_v7(1).as_bytes().to_vec(),
        channel: "location".into(),
        value: Some(Value::from("27.7,85.3").into()),
        ttl_ms: 0,
        at_ms: 0,
    };
    // Without OpenRequest.api_url there is nowhere to post; a malformed message fails the batch before anything
    // is sent.
    let batch = pb::SendEphemeralHttpRequest { messages: vec![send.clone()] };
    let http = e.call::<pb::SendEphemeralHttpReply>(Method::SendEphemeralHttp, &batch).unwrap_err();
    assert_eq!(http.code(), ErrorCode::Invalid, "{}", http.message);
    let bad = pb::SendRequest { space: vec![1; 3], ..send.clone() };
    let batch = pb::SendEphemeralHttpRequest { messages: vec![bad] };
    let http = e.call::<pb::SendEphemeralHttpReply>(Method::SendEphemeralHttp, &batch).unwrap_err();
    assert_eq!(http.code(), ErrorCode::Invalid);

    // Watching works offline (told to the server when connected); no count before the server says one.
    let (space, channel) = (send.space, send.channel);
    let watchers = || {
        let r = pb::WatchersRequest { space: space.clone(), channel: channel.clone() };
        e.call::<pb::WatchersReply>(Method::Watchers, &r).unwrap().watchers
    };
    assert_eq!(watchers(), None);
    let watch = pb::WatchRequest { space: space.clone(), channel: channel.clone() };
    let _: pb::WatchReply = e.call(Method::Watch, &watch).unwrap();
    let _: pb::WatchReply = e.call(Method::Watch, &watch).unwrap();
    let unwatch = pb::UnwatchRequest { space: space.clone(), channel: channel.clone() };
    for _ in 0..3 {
        let _: pb::UnwatchReply = e.call(Method::Unwatch, &unwatch).unwrap();
    }
    assert_eq!(watchers(), None);
    let bad = pb::WatchRequest { space: vec![1; 3], channel: channel.clone() };
    assert_eq!(e.call::<pb::WatchReply>(Method::Watch, &bad).unwrap_err().code(), ErrorCode::Invalid);
}

#[test]
fn contact_recovery_needs_a_url_and_a_known_session() {
    let e = Engine::open(&pb::OpenRequest { schema: SCHEMA.into(), ..Default::default() }).unwrap().0;
    let start = pb::ContactRecoveryStartRequest { token: "t".into(), url: String::new() };
    let err = e.call::<pb::ContactRecoveryStartReply>(Method::ContactRecoveryStart, &start).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid, "contact recovery needs a url");
    let finish = pb::ContactRecoveryFinishRequest { session: "nope".into() };
    let err = e.call::<pb::RecoverReply>(Method::ContactRecoveryFinish, &finish).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    let approve = pb::RecoveryAskApproveRequest { id: "nope".into() };
    let err = e.call::<pb::RecoveryAskApproveReply>(Method::RecoveryAskApprove, &approve).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
}

#[test]
fn ephemeral_grants_and_recovery_codes_locally() {
    let e = Engine::open(&pb::OpenRequest { schema: SCHEMA.into(), window_ttl_ms: Some(1_000), ..Default::default() })
        .unwrap()
        .0;
    let space = SpaceId::new_v7(1).as_bytes().to_vec();

    // Never connected: no grants, no account, nobody present. A send while offline is dropped, not an error.
    assert_eq!(e.call::<pb::SpacesReply>(Method::Spaces, &pb::SpacesRequest {}).unwrap().spaces.len(), 0);
    assert_eq!(e.call::<pb::AccountReply>(Method::Account, &pb::AccountRequest {}).unwrap().account.len(), 0);
    let send = pb::SendRequest {
        space: space.clone(),
        channel: "location".into(),
        value: Some(Value::from("27.7,85.3").into()),
        ttl_ms: 0,
        at_ms: 0,
    };
    let _: pb::SendReply = e.call(Method::Send, &send).unwrap();
    let bad = pb::SendRequest { space: vec![1; 3], ..send };
    assert_eq!(e.call::<pb::SendReply>(Method::Send, &bad).unwrap_err().code(), ErrorCode::Invalid);
    let presence = pb::PresenceRequest { space: space.clone(), channel: "location".into() };
    assert_eq!(e.call::<pb::PresenceReply>(Method::Presence, &presence).unwrap().messages.len(), 0);
    // The ephemeral stream is a stream, not a call; it delivers nothing while offline and ends CANCELLED at close.
    let err = e.call::<pb::EphemeralItem>(Method::Ephemeral, &pb::EphemeralRequest {}).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
    let heard = Ctx::new();
    let s = e.stream(Method::Ephemeral, &heard);
    e.credit(s, 10);
    assert!(heard.rx.recv_timeout(Duration::from_millis(100)).is_err());

    // Recovery codes: a new one reads back the same however it is typed; garbage is INVALID.
    let code = e.call::<pb::RecoveryCodeReply>(Method::NewRecoveryCode, &pb::NewRecoveryCodeRequest {}).unwrap().code;
    assert_eq!(code.len(), 26 + 6, "{code}");
    let typed = code.replace('-', " ").to_lowercase();
    let parsed =
        e.call::<pb::RecoveryCodeReply>(Method::ParseRecoveryCode, &pb::ParseRecoveryCodeRequest { text: typed });
    assert_eq!(parsed.unwrap().code, code);
    let garbage = pb::ParseRecoveryCodeRequest { text: "not a code".into() };
    let err = e.call::<pb::RecoveryCodeReply>(Method::ParseRecoveryCode, &garbage).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);

    // Saving needs an account and a server; recovering needs a url.
    let save = pb::SaveRecoveryRequest { code: code.clone() };
    assert_eq!(e.call::<pb::SaveRecoveryReply>(Method::SaveRecovery, &save).unwrap_err().code(), ErrorCode::Invalid);
    let recover = pb::RecoverRequest { code: code.clone(), token: "t".into(), url: String::new() };
    assert_eq!(e.call::<pb::RecoverReply>(Method::Recover, &recover).unwrap_err().code(), ErrorCode::Invalid);
    let wrong = pb::RecoverRequest { code: "x".into(), ..recover };
    assert_eq!(e.call::<pb::RecoverReply>(Method::Recover, &wrong).unwrap_err().code(), ErrorCode::Invalid);
    // Passkeys: the PRF input is fixed, a ref is the same for the same id; saving needs an account, recovering a
    // url and a 32-byte PRF output.
    let input = e.call::<pb::PasskeyPrfInputReply>(Method::PasskeyPrfInput, &pb::PasskeyPrfInputRequest {}).unwrap();
    assert_eq!(input.input.len(), 32);
    let r = |id: &[u8]| {
        e.call::<pb::PasskeyRefReply>(Method::PasskeyRef, &pb::PasskeyRefRequest { credential_id: id.to_vec() })
            .unwrap()
            .r#ref
    };
    assert_eq!(r(b"cred"), r(b"cred"));
    assert_ne!(r(b"cred"), r(b"other"));
    assert_eq!(r(b"cred").len(), 32);
    let save = pb::SavePasskeyWrapRequest { credential_id: b"cred".to_vec(), prf: vec![1; 32] };
    let err = e.call::<pb::SavePasskeyWrapReply>(Method::SavePasskeyWrap, &save).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
    let short = pb::RecoverWithPasskeyRequest {
        credential_id: b"cred".to_vec(),
        prf: vec![1; 31],
        token: "t".into(),
        url: "http://127.0.0.1:9".into(),
    };
    let err = e.call::<pb::RecoverReply>(Method::RecoverWithPasskey, &short).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid, "a PRF output is 32 bytes");
    let no_url = pb::RecoverWithPasskeyRequest { prf: vec![1; 32], url: String::new(), ..short };
    let err = e.call::<pb::RecoverReply>(Method::RecoverWithPasskey, &no_url).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
    // Locking everything needs an account (and 16-byte device ids); without one, no identity changes to list.
    let rotate = pb::RotateAccountRequest { keep: vec![vec![1; 16]] };
    assert_eq!(e.call::<pb::RecoverReply>(Method::RotateAccount, &rotate).unwrap_err().code(), ErrorCode::Invalid);
    let bad = pb::RotateAccountRequest { keep: vec![vec![1; 15]] };
    assert_eq!(e.call::<pb::RecoverReply>(Method::RotateAccount, &bad).unwrap_err().code(), ErrorCode::Invalid);
    let adopt = pb::AdoptAccountChangeRequest {};
    let err = e.call::<pb::AdoptAccountChangeReply>(Method::AdoptAccountChange, &adopt).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
    let reset = pb::ResetAccountRequest { token: "t".into(), url: String::new() };
    let err = e.call::<pb::RecoverReply>(Method::ResetAccount, &reset).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid, "starting fresh needs a url");
    let changes = pb::IdentityChangesRequest { space: vec![1; 16] };
    let err = e.call::<pb::IdentityChangesReply>(Method::IdentityChanges, &changes).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid, "private spaces need an account");
    let has = pb::AccountHasKeysRequest { token: "t".into(), url: String::new() };
    assert_eq!(e.call::<pb::AccountHasKeysReply>(Method::AccountHasKeys, &has).unwrap_err().code(), ErrorCode::Invalid);

    // Franking (design §7.6): a fresh 32-byte opening key each time; the commitment is HMAC-SHA256 under it; a
    // record that was never franked has none.
    let key = |e: &Engine| {
        e.call::<pb::FrankingOpeningKeyReply>(Method::FrankingOpeningKey, &pb::FrankingOpeningKeyRequest {})
    };
    let (k1, k2) = (key(&e).unwrap().key, key(&e).unwrap().key);
    assert_eq!((k1.len(), k2.len()), (32, 32));
    assert_ne!(k1, k2);
    let commit = pb::FrankingCommitmentRequest { opening_key: vec![7; 32], plaintext: b"meet at six".to_vec() };
    let c = e.call::<pb::FrankingCommitmentReply>(Method::FrankingCommitment, &commit).unwrap().commitment;
    let want: [u8; 32] = [
        0xd3, 0x6f, 0x2a, 0xb4, 0x8b, 0x07, 0x35, 0x67, 0x0d, 0x11, 0xd9, 0xf8, 0x19, 0xbd, 0x6f, 0x2f, 0xe7, 0xc6,
        0xa4, 0x30, 0x40, 0x50, 0xd3, 0x37, 0x43, 0x24, 0x41, 0xc7, 0xf0, 0xf8, 0x54, 0x52,
    ];
    assert_eq!(c, want, "HMAC-SHA256(key, plaintext)");
    let short = pb::FrankingCommitmentRequest { opening_key: vec![7; 31], ..commit };
    let err = e.call::<pb::FrankingCommitmentReply>(Method::FrankingCommitment, &short).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
    let none = pb::FrankingRequest { space: vec![1; 16], record: vec![2; 16] };
    assert_eq!(e.call::<pb::FrankingReply>(Method::Franking, &none).unwrap().franking, None);

    drop(e);
    assert_eq!(heard.next().0, TsyncStatus::Cancelled);
}

/// Signed records (#168, design §7.8): an engine with an account signs its creates in a `signed` collection, and
/// VERIFY_RECORD names the signer and says whether the record still verifies; without an account such a create fails.
#[test]
fn a_signed_record_verifies_through_the_abi() {
    let schema = r#"
version = 1
[collections.service]
id = 1
signed = true
fields = { work = { tag = 1, type = "text" }, sig = { tag = 9, type = "bytes", signature = true } }
"#;
    let space = SpaceId::new_v7(1);
    let write = |e: &Engine, op: write_op::Op| {
        let req = pb::WriteRequest {
            space: space.as_bytes().to_vec(),
            ops: vec![pb::WriteOp { op: Some(op) }],
            mutation: None,
        };
        e.call::<pb::WriteReply>(Method::Write, &req)
    };
    let create = || {
        write_op::Op::Create(write_op::Create {
            collection: "service".into(),
            id: vec![],
            fields: [("work".to_owned(), Value::from("new chain").into())].into(),
        })
    };
    let plain = Engine::open(&pb::OpenRequest { schema: schema.into(), ..Default::default() }).unwrap().0;
    assert_eq!(write(&plain, create()).unwrap_err().code(), ErrorCode::Invalid, "signing needs an account");

    let req = pb::OpenRequest { schema: schema.into(), account_root: vec![9; 32], ..Default::default() };
    let (e, opened) = Engine::open(&req).unwrap();
    let id = write(&e, create()).unwrap().created.remove(0);
    let verify = |id: Vec<u8>| {
        let req = pb::VerifyRecordRequest { space: space.as_bytes().to_vec(), collection: "service".into(), id };
        e.call::<pb::VerifyRecordReply>(Method::VerifyRecord, &req).unwrap().signature
    };
    let sig = verify(id.clone()).unwrap();
    assert_eq!(sig.status(), pb::SignatureStatus::Intact);
    let card = e.call::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest::default()).unwrap();
    assert_eq!((sig.device, sig.identity), (opened.device_id, card.identity));
    assert_eq!(sig.signed.get("work").cloned().map(|v| Value::try_from(v).unwrap()), Some(Value::from("new chain")));
    assert!(sig.edited.is_empty() && sig.problem.is_empty() && sig.signed_ms > 0);

    let edit = write_op::Op::Set(write_op::Set {
        collection: "service".into(),
        id: id.clone(),
        field: "work".into(),
        value: Some(Value::from("new chain and tyre").into()),
    });
    write(&e, edit).unwrap();
    let sig = verify(id).unwrap();
    assert_eq!((sig.status(), sig.edited), (pb::SignatureStatus::Edited, vec!["work".to_owned()]));
    assert_eq!(verify(SpaceId::new_v7(2).as_bytes().to_vec()), None, "no such record");
}

#[test]
fn invitations_say_what_they_need() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1).as_bytes().to_vec();
    let err = e.call::<pb::InvitationsReply>(Method::Invitations, &pb::InvitationsRequest {}).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid, "private spaces need an account");
    let accept = pb::AcceptRequest { space: space.clone() };
    assert_eq!(e.call::<pb::AcceptReply>(Method::Accept, &accept).unwrap_err().code(), ErrorCode::Invalid);

    let req = pb::OpenRequest { schema: SCHEMA.into(), account_root: vec![7; 32], ..Default::default() };
    let e = Engine::open(&req).unwrap().0;
    assert_eq!(
        e.call::<pb::InvitationsReply>(Method::Invitations, &pb::InvitationsRequest {}).unwrap().invitations.len(),
        0
    );
    let card = e.call::<pb::AccountCardReply>(Method::AccountCard, &pb::AccountCardRequest::default()).unwrap();
    let invite = pb::InviteRequest {
        space: space.clone(),
        who: Some(pb::invite_request::Who::Card(card.card)),
        role: pb::Role::Reader.into(),
        history: false,
    };
    // No server to post to (and no key for the space).
    assert_eq!(e.call::<pb::InviteReply>(Method::Invite, &invite).unwrap_err().code(), ErrorCode::Invalid);
    let nobody = pb::InviteRequest { who: None, ..invite.clone() };
    assert_eq!(e.call::<pb::InviteReply>(Method::Invite, &nobody).unwrap_err().code(), ErrorCode::Invalid);
    let no_role = pb::InviteRequest { role: 0, ..invite };
    assert_eq!(e.call::<pb::InviteReply>(Method::Invite, &no_role).unwrap_err().code(), ErrorCode::Invalid);
    let decline = pb::DeclineRequest { space };
    assert_eq!(e.call::<pb::DeclineReply>(Method::Decline, &decline).unwrap_err().code(), ErrorCode::Invalid);
}

#[test]
fn the_outbox_and_what_didnt_sync() {
    let eng = Engine::local();
    let (notes, prefs) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let id = eng.create(notes, "one");
    eng.create(notes, "two");
    let kv = pb::WriteRequest {
        space: prefs.as_bytes().to_vec(),
        ops: vec![pb::WriteOp {
            op: Some(write_op::Op::KvPut(write_op::KvPut {
                collection: "prefs".into(),
                key: b"theme".to_vec(),
                value: Some(Value::from("dark").into()),
                expires_at_ms: None,
            })),
        }],
        mutation: Some(pb::MutationCall { name: "prefs.set".into(), version: 2, args: Some(Value::from(1).into()) }),
    };
    let wrote: pb::WriteReply = eng.call(Method::Write, &kv).unwrap();

    let pending = |space: Option<SpaceId>, limit| {
        let req = pb::PendingRequest { space: space.map(|s| s.as_bytes().to_vec()).unwrap_or_default(), limit };
        eng.call::<pb::PendingReply>(Method::Pending, &req).unwrap().changes
    };
    let all = pending(None, 0);
    assert_eq!(all.len(), 3);
    let first = pending(Some(notes), 1);
    assert_eq!(first.len(), 1);
    let change = &first[0];
    assert_eq!(
        (change.space.as_slice(), change.device_seq, change.mutation.as_ref()),
        (notes.as_bytes().as_slice(), 1, None)
    );
    assert_eq!(change.change_id.len(), 16);
    assert!(change.hlc > 0);
    assert_eq!(change.records.len(), 1);
    assert_eq!((change.records[0].collection.as_str(), &change.records[0].ids), ("note", &vec![id]));
    let kv_change = &pending(Some(prefs), 0)[0];
    assert_eq!(kv_change.change_id, wrote.change_id);
    assert_eq!(kv_change.records.len(), 0);
    assert_eq!(kv_change.kv.iter().map(|t| t.collection.as_str()).collect::<Vec<_>>(), ["prefs"]);
    let call = kv_change.mutation.as_ref().unwrap();
    assert_eq!((call.name.as_str(), call.version), ("prefs.set", 2));
    let bad = pb::PendingRequest { space: vec![0; 2], limit: 0 };
    assert_eq!(eng.call::<pb::PendingReply>(Method::Pending, &bad).unwrap_err().code(), ErrorCode::Invalid);

    // Nothing was refused or quarantined.
    assert_eq!(
        eng.call::<pb::CouldntSyncReply>(Method::CouldntSync, &pb::CouldntSyncRequest {}).unwrap().changes.len(),
        0
    );
    assert_eq!(
        eng.call::<pb::QuarantinedReply>(Method::Quarantined, &pb::QuarantinedRequest {}).unwrap().changes.len(),
        0
    );
}

#[test]
fn attach_from_and_fetch_to_a_path() {
    let dir = std::env::temp_dir().join(format!("teisync-capi-files-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("clip.bin");
    let clip: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(&file, &clip).unwrap();
    let space = SpaceId::new_v7(1).as_bytes().to_vec();
    let req = pb::AttachPathRequest {
        space: space.clone(),
        path: file.display().to_string(),
        mode: pb::FileMode::Sealed.into(),
        media_type: "video/mp4".into(),
        name: Some("clip.bin".into()),
        ..Default::default()
    };
    // Files off.
    let e = Engine::local();
    assert_eq!(e.call::<pb::AttachReply>(Method::AttachPath, &req).unwrap_err().code(), ErrorCode::Invalid);
    drop(e);

    // Never started, so the file stays staged and reads back from this device.
    let files =
        Some(pb::FilesConfig { url: "http://127.0.0.1:9".into(), dir: dir.join("files").display().to_string() });
    let e = Engine::open(&pb::OpenRequest { schema: SCHEMA.into(), files, ..Default::default() }).unwrap().0;
    let value = e.call::<pb::AttachReply>(Method::AttachPath, &req).unwrap().value;
    let back = e.call::<pb::FetchReply>(Method::Fetch, &pb::FetchRequest { value: value.clone() }).unwrap();
    assert_eq!(back.data, clip);
    let copy = dir.join("copy.bin");
    let to_path = pb::FetchToPathRequest { value: value.clone(), path: copy.display().to_string() };
    let _: pb::FetchToPathReply = e.call(Method::FetchToPath, &to_path).unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), clip);
    let nowhere = pb::FetchToPathRequest { value, path: String::new() };
    assert_eq!(e.call::<pb::FetchToPathReply>(Method::FetchToPath, &nowhere).unwrap_err().code(), ErrorCode::Invalid);
    let not_a_file = pb::FetchToPathRequest { value: Some(Value::from("text").into()), path: to_path.path };
    let err = e.call::<pb::FetchToPathReply>(Method::FetchToPath, &not_a_file).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
    let missing = pb::AttachPathRequest { path: dir.join("nope").display().to_string(), ..req.clone() };
    assert_eq!(e.call::<pb::AttachReply>(Method::AttachPath, &missing).unwrap_err().code(), ErrorCode::Invalid);
    let empty = pb::AttachPathRequest { path: String::new(), ..req };
    assert_eq!(e.call::<pb::AttachReply>(Method::AttachPath, &empty).unwrap_err().code(), ErrorCode::Invalid);

    // Offloading a file this device holds the only copy of is refused; so is a value that isn't a file.
    let offload = pb::OffloadRequest { value: back_value(&e, &space, &file) };
    assert_eq!(e.call::<pb::OffloadReply>(Method::Offload, &offload).unwrap_err().code(), ErrorCode::Invalid);
    let text_value = pb::OffloadRequest { value: Some(Value::from("text").into()) };
    assert_eq!(e.call::<pb::OffloadReply>(Method::Offload, &text_value).unwrap_err().code(), ErrorCode::Invalid);
    // Background transfers: a file this device holds needs no task, it is written at once.
    let planned = dir.join("planned.bin");
    let held = back_value(&e, &space, &file);
    let plan = pb::PlanDownloadRequest { value: held.clone(), path: planned.display().to_string() };
    let reply = e.call::<pb::TransferPlanReply>(Method::PlanDownload, &plan).unwrap();
    assert_eq!(reply.tasks, vec![]);
    assert_eq!(std::fs::read(&planned).unwrap(), clip);
    let nowhere = pb::PlanDownloadRequest { path: String::new(), ..plan };
    assert_eq!(e.call::<pb::TransferPlanReply>(Method::PlanDownload, &nowhere).unwrap_err().code(), ErrorCode::Invalid);
    // Handing the upload off needs its URLs: with no server it goes back to the queue with backoff, and the plan
    // says when to try again.
    let reply = e.call::<pb::TransferPlanReply>(Method::PlanUploads, &pb::PlanUploadsRequest::default()).unwrap();
    assert!(reply.tasks.is_empty() && reply.next_at_ms > 0, "{reply:?}");
    assert!((reply.on_metered, reply.on_low_power) == (true, false), "the default policy");
    let state = pb::UploadStateRequest { value: held };
    let up = e.call::<pb::UploadStateReply>(Method::UploadState, &state).unwrap().state.unwrap();
    assert_eq!(up.attempts, 1, "{up:?}");
    // A report for a task the engine doesn't know changes nothing.
    let report = pb::ReportTransferRequest { task: 99, ok: true, error: String::new() };
    let r = e.call::<pb::ReportTransferReply>(Method::ReportTransfer, &report).unwrap();
    assert_eq!(r.state(), pb::TransferState::Unknown);

    // The host reports the network and the app sets its policy; releasing drops the queued upload and staging.
    let c = pb::SetTransferConditionsRequest { online: true, metered: true, low_power: false };
    let _: pb::SetTransferConditionsReply = e.call(Method::SetTransferConditions, &c).unwrap();
    let p = pb::SetTransferPolicyRequest { on_metered: false, on_low_power: false };
    let _: pb::SetTransferPolicyReply = e.call(Method::SetTransferPolicy, &p).unwrap();
    let state = pb::UploadStateRequest { value: back_value(&e, &space, &file) };
    assert!(e.call::<pb::UploadStateReply>(Method::UploadState, &state).unwrap().state.is_some());
    let release = pb::ReleaseFileRequest { space: space.clone(), value: state.value.clone() };
    let _: pb::ReleaseFileReply = e.call(Method::ReleaseFile, &release).unwrap();
    assert_eq!(e.call::<pb::UploadStateReply>(Method::UploadState, &state).unwrap().state, None);
    let bad = pb::ReleaseFileRequest { space: vec![1], value: state.value };
    assert_eq!(e.call::<pb::ReleaseFileReply>(Method::ReleaseFile, &bad).unwrap_err().code(), ErrorCode::Invalid);
    drop(e);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn export_a_space_and_import_it_into_a_local_one() {
    let dir = std::env::temp_dir().join(format!("teisync-capi-export-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let id = e.create(space, "kept");
    let path = dir.join("space.zip").display().to_string();
    let req = pb::ExportSpaceRequest { space: space.as_bytes().to_vec(), path: path.clone() };
    let out: pb::ExportSpaceReply = e.call(Method::ExportSpace, &req).unwrap();
    assert_eq!((out.counts.unwrap().records, out.files, out.missing_files.len()), (1, 0, 0));

    let back: pb::ImportSpaceReply = e.call(Method::ImportSpace, &pb::ImportSpaceRequest { path }).unwrap();
    assert_eq!((back.space.len(), back.counts.unwrap().records), (16, 1));
    let local = SpaceId::from_slice(&back.space).unwrap();
    assert_ne!(local, space);
    assert_eq!(text(&e.get(local, &id).unwrap(), "body"), Value::from("kept"));

    // A path is required; a file that isn't an export is refused.
    let none = pb::ExportSpaceRequest { space: space.as_bytes().to_vec(), path: String::new() };
    assert_eq!(e.call::<pb::ExportSpaceReply>(Method::ExportSpace, &none).unwrap_err().code(), ErrorCode::Invalid);
    let junk = dir.join("junk.zip");
    std::fs::write(&junk, b"no").unwrap();
    let req = pb::ImportSpaceRequest { path: junk.display().to_string() };
    assert_eq!(e.call::<pb::ImportSpaceReply>(Method::ImportSpace, &req).unwrap_err().code(), ErrorCode::Invalid);
    let req = pb::ImportSpaceRequest { path: dir.join("nope.zip").display().to_string() };
    assert_eq!(e.call::<pb::ImportSpaceReply>(Method::ImportSpace, &req).unwrap_err().code(), ErrorCode::Io);
    drop(e);
    let _ = std::fs::remove_dir_all(dir);
}

/// Sign-out through the C ABI (design §8b, #213): what is unsynced, a flush that can't move it offline, a copy kept
/// in a local space, discarding the rest, then the local space imported back and deleted.
#[test]
fn sign_out_keeps_a_local_copy_and_discards_the_rest() {
    use pb::copy_to_local_request::What;

    let e = Engine::local();
    let account = SpaceId::new_v7(1);
    let one = e.create(account, "one");
    let two = e.create(account, "two");
    let unsynced: pb::UnsyncedReply = e.call(Method::Unsynced, &pb::UnsyncedRequest {}).unwrap();
    assert_eq!((unsynced.changes, unsynced.uploads), (2, 0));
    // Offline (never started): nothing moves, and what is left comes back once the timeout passes.
    let left: pb::UnsyncedReply = e.call(Method::Flush, &pb::FlushRequest { timeout_ms: 50 }).unwrap();
    assert_eq!((left.changes, left.uploads), (2, 0));
    let pending: pb::PendingReply = e.call(Method::Pending, &pb::PendingRequest::default()).unwrap();
    let ids: Vec<Vec<u8>> = pending.changes.iter().map(|c| c.change_id.clone()).collect();
    assert_eq!(ids.len(), 2);

    // A local space to keep a copy in.
    let made: pb::CreateLocalSpaceReply =
        e.call(Method::CreateLocalSpace, &pb::CreateLocalSpaceRequest { kind: "guest".into() }).unwrap();
    let guest = SpaceId::from_slice(&made.space).unwrap();
    let listed: pb::LocalSpacesReply = e.call(Method::LocalSpaces, &pb::LocalSpacesRequest {}).unwrap();
    assert_eq!(listed.spaces.len(), 1);
    assert_eq!((listed.spaces[0].space.as_slice(), listed.spaces[0].kind.as_str()), (made.space.as_slice(), "guest"));
    assert!(listed.spaces[0].created_ms > 0);

    let copy = |what| pb::CopyToLocalRequest { target: made.space.clone(), what: Some(what) };
    let some = copy(What::Changes(pb::CopyChanges { changes: vec![ids[1].clone()] }));
    let copied: pb::CopyToLocalReply = e.call(Method::CopyToLocal, &some).unwrap();
    assert_eq!(copied.copied, 1);
    assert!(e.get(guest, &one).is_none());
    assert_eq!(text(&e.get(guest, &two).unwrap(), "body"), Value::from("two"));
    let copied: pb::CopyToLocalReply = e.call(Method::CopyToLocal, &copy(What::Pending(pb::CopyPending {}))).unwrap();
    assert_eq!(copied.copied, 2);
    assert_eq!(text(&e.get(guest, &one).unwrap(), "body"), Value::from("one"));
    // Nothing said what to copy; a target that syncs.
    let none = pb::CopyToLocalRequest { target: made.space.clone(), what: None };
    assert_eq!(e.call::<pb::CopyToLocalReply>(Method::CopyToLocal, &none).unwrap_err().code(), ErrorCode::Invalid);
    let synced =
        pb::CopyToLocalRequest { target: account.as_bytes().to_vec(), what: Some(What::Space(made.space.clone())) };
    assert_eq!(e.call::<pb::CopyToLocalReply>(Method::CopyToLocal, &synced).unwrap_err().code(), ErrorCode::Invalid);

    // Discard: the account's records go back to what the server had (nothing); the copy stays.
    let bad = pb::DiscardPendingRequest { changes: vec![vec![1, 2, 3]] };
    assert_eq!(e.call::<pb::DiscardPendingReply>(Method::DiscardPending, &bad).unwrap_err().code(), ErrorCode::Invalid);
    let _: pb::DiscardPendingReply =
        e.call(Method::DiscardPending, &pb::DiscardPendingRequest { changes: ids }).unwrap();
    let unsynced: pb::UnsyncedReply = e.call(Method::Unsynced, &pb::UnsyncedRequest {}).unwrap();
    assert_eq!((unsynced.changes, unsynced.uploads), (0, 0));
    let left: pb::UnsyncedReply = e.call(Method::Flush, &pb::FlushRequest { timeout_ms: u64::MAX }).unwrap();
    assert_eq!((left.changes, left.uploads), (0, 0), "nothing to wait for, whatever the timeout");
    assert!(e.get(account, &one).is_none() && e.get(account, &two).is_none());
    assert!(e.get(guest, &one).is_some() && e.get(guest, &two).is_some());

    // Signed in again: the copy goes into the account's space and syncs, once.
    let import = pb::ImportLocalRequest { from: made.space.clone(), into: account.as_bytes().to_vec() };
    let imported: pb::ImportLocalReply = e.call(Method::ImportLocal, &import).unwrap();
    assert_eq!((imported.records, imported.entries, imported.chunks), (2, 0, 0));
    assert_eq!(imported.duplicates, vec![]);
    assert_eq!(text(&e.get(account, &two).unwrap(), "body"), Value::from("two"));
    let unsynced: pb::UnsyncedReply = e.call(Method::Unsynced, &pb::UnsyncedRequest {}).unwrap();
    assert!(unsynced.changes > 0);
    let again: pb::ImportLocalReply = e.call(Method::ImportLocal, &import).unwrap();
    assert_eq!(again.records, 0, "idempotent");

    let gone = pb::DeleteLocalSpaceRequest { space: made.space.clone() };
    let _: pb::DeleteLocalSpaceReply = e.call(Method::DeleteLocalSpace, &gone).unwrap();
    let listed: pb::LocalSpacesReply = e.call(Method::LocalSpaces, &pb::LocalSpacesRequest {}).unwrap();
    assert_eq!(listed.spaces, vec![]);
    assert!(e.get(guest, &one).is_none());
    let synced = pb::DeleteLocalSpaceRequest { space: account.as_bytes().to_vec() };
    let err = e.call::<pb::DeleteLocalSpaceReply>(Method::DeleteLocalSpace, &synced).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
}

/// `METHOD_WIPE` (design §8b, sign-out and a removed device): keeping the local spaces leaves them in the file for
/// the next engine, under a new device id; a full wipe removes the file. Either way the engine is spent.
#[test]
fn wipe_keeping_local_spaces_then_everything() {
    let dir = std::env::temp_dir().join(format!("teisync-capi-wipe-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("device.db");
    let open = || {
        let req = pb::OpenRequest { schema: SCHEMA.into(), path: db.display().to_string(), ..Default::default() };
        Engine::open(&req).unwrap()
    };
    let (e, first) = open();
    let account = SpaceId::new_v7(1);
    let id = e.create(account, "kept words");
    let path = dir.join("space.zip").display().to_string();
    let req = pb::ExportSpaceRequest { space: account.as_bytes().to_vec(), path: path.clone() };
    let _: pb::ExportSpaceReply = e.call(Method::ExportSpace, &req).unwrap();
    let back: pb::ImportSpaceReply = e.call(Method::ImportSpace, &pb::ImportSpaceRequest { path }).unwrap();
    let local = SpaceId::from_slice(&back.space).unwrap();
    let gone = e.create(account, "account words");
    let bad = pb::WipeRequest { keep_local: true }.encode_to_vec().into_iter().chain([0xff]).collect::<Vec<_>>();
    let ctx = Ctx::new();
    let call = unsafe { tsync_v1_call(e.0, Method::Wipe as u32, bad.as_ptr(), bad.len(), Some(on_event), ctx.raw()) };
    assert_ne!(call, 0);
    assert_eq!(ctx.next().0, TsyncStatus::Error, "a request that doesn't decode wipes nothing");
    assert!(e.get(account, &id).is_some());

    let _: pb::WipeReply = e.call(Method::Wipe, &pb::WipeRequest { keep_local: true }).unwrap();
    // Spent: every later call and stream is refused.
    let refused = e.call::<pb::GetReply>(
        Method::Get,
        &pb::GetRequest { space: local.as_bytes().to_vec(), collection: "note".into(), id: id.clone() },
    );
    assert_eq!(refused.unwrap_err().code(), ErrorCode::Invalid);
    let again = e.call::<pb::WipeReply>(Method::Wipe, &pb::WipeRequest::default());
    assert_eq!(again.unwrap_err().code(), ErrorCode::Invalid);
    let ctx = Ctx::new();
    let s = e.stream(Method::Status, &ctx);
    e.credit(s, 1);
    let (status, bytes) = ctx.next();
    assert_eq!(status, TsyncStatus::Error);
    assert_eq!(pb::Error::decode(bytes.as_slice()).unwrap().code(), ErrorCode::Invalid);
    drop(e);
    assert!(db.exists(), "the file stays for the local spaces");

    // The next engine on the same path finds the local space, its search index built again, and nothing else.
    let (e, second) = open();
    assert_ne!(second.device_id, first.device_id, "a new device id");
    assert_eq!(text(&e.get(local, &id).unwrap(), "body"), Value::from("kept words"));
    assert!(e.get(account, &id).is_none() && e.get(account, &gone).is_none());
    let search = |text: &str| {
        let req = pb::SearchRequest { collection: "note".into(), text: text.into(), ..Default::default() };
        e.call::<pb::SearchReply>(Method::Search, &req).unwrap().hits
    };
    assert_eq!(search("kept").len(), 1);
    assert_eq!(search("account"), vec![]);

    // A full wipe removes the database files.
    let _: pb::WipeReply = e.call(Method::Wipe, &pb::WipeRequest::default()).unwrap();
    assert!(!db.exists());
    drop(e);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn series_append_read_by_range_and_delete() {
    let eng = Engine::local();
    let space = SpaceId::new_v7(1);
    let sb = space.as_bytes().to_vec();
    let ride = pb::WriteRequest {
        space: sb.clone(),
        ops: vec![pb::WriteOp {
            op: Some(write_op::Op::Create(write_op::Create {
                collection: "ride".into(),
                id: vec![],
                fields: [("name".to_owned(), Value::from("Hills").into())].into(),
            })),
        }],
        mutation: None,
    };
    let parent = eng.call::<pb::WriteReply>(Method::Write, &ride).unwrap().created.remove(0);
    // Two chunks of a 1 Hz track: time (ms), latitude and longitude (degrees × 10⁷).
    let points = |t0: i64, n: i64| pb::SeriesPoints {
        columns: 3,
        values: (t0..t0 + n).flat_map(|t| [t * 1000, 277_000_000 + t * 95, 853_000_000 - t * 61]).collect(),
    };
    let append = |p: pb::SeriesPoints| pb::AppendSeriesRequest {
        space: sb.clone(),
        collection: "track".into(),
        parent: parent.clone(),
        points: Some(p),
    };
    for (i, t0) in [0, 300].into_iter().enumerate() {
        let r: pb::AppendSeriesReply = eng.call(Method::AppendSeries, &append(points(t0, 300))).unwrap();
        assert_eq!((r.seq, r.change_id.len()), (i as u64 + 1, 16));
    }
    // The outbox shows the ride as touched in the track collection.
    let pending = eng.call::<pb::PendingReply>(Method::Pending, &pb::PendingRequest { space: sb.clone(), limit: 0 });
    let last = pending.unwrap().changes.pop().unwrap();
    assert_eq!((last.records[0].collection.as_str(), &last.records[0].ids), ("track", &vec![parent.clone()]));

    let read = |from, to, limit| {
        let req = pb::ReadSeriesRequest {
            space: sb.clone(),
            collection: "track".into(),
            parent: parent.clone(),
            from,
            to,
            limit,
        };
        eng.call::<pb::ReadSeriesReply>(Method::ReadSeries, &req).unwrap()
    };
    let r = read(Some(290_000), Some(310_000), 0);
    assert_eq!((r.parts.len(), r.more), (2, false));
    let keys: Vec<i64> =
        r.parts.iter().flat_map(|p| p.points.as_ref().unwrap().values.iter().step_by(3).copied()).collect();
    assert_eq!(keys, (290..310).map(|t| t * 1000).collect::<Vec<_>>());
    assert_eq!(r.parts[1].points.as_ref().unwrap().values[..3], [300_000, 277_028_500, 852_981_700]);
    let r = read(None, None, 400);
    assert_eq!((r.parts.iter().map(|p| p.points.as_ref().unwrap().values.len()).sum::<usize>(), r.more), (1200, true));

    // Points that aren't whole rows, or whose key goes down, are refused.
    let bad = pb::SeriesPoints { columns: 2, values: vec![1, 2, 3] };
    assert_eq!(
        eng.call::<pb::AppendSeriesReply>(Method::AppendSeries, &append(bad)).unwrap_err().code(),
        ErrorCode::Invalid
    );
    let back = pb::SeriesPoints { columns: 1, values: vec![5, 4] };
    assert_eq!(
        eng.call::<pb::AppendSeriesReply>(Method::AppendSeries, &append(back)).unwrap_err().code(),
        ErrorCode::Invalid
    );
    let none = pb::AppendSeriesRequest { points: None, ..append(points(0, 1)) };
    assert_eq!(eng.call::<pb::AppendSeriesReply>(Method::AppendSeries, &none).unwrap_err().code(), ErrorCode::Invalid);
    let table = pb::AppendSeriesRequest { collection: "note".into(), ..append(points(0, 1)) };
    assert_eq!(eng.call::<pb::AppendSeriesReply>(Method::AppendSeries, &table).unwrap_err().code(), ErrorCode::Invalid);

    let del = pb::DeleteSeriesRequest { space: sb.clone(), collection: "track".into(), parent: parent.clone() };
    assert_eq!(eng.call::<pb::DeleteSeriesReply>(Method::DeleteSeries, &del).unwrap().change_id.len(), 16);
    let r = read(None, None, 0);
    assert_eq!((r.parts.len(), r.more), (0, false));
    // A deleted series takes no more chunks.
    assert_eq!(
        eng.call::<pb::AppendSeriesReply>(Method::AppendSeries, &append(points(900, 1))).unwrap_err().code(),
        ErrorCode::Invalid
    );
}

/// Attaches the file at `file` to `space` again and returns its value.
fn back_value(e: &Engine, space: &[u8], file: &std::path::Path) -> Option<teisync_client_proto::ValueMsg> {
    let req = pb::AttachPathRequest {
        space: space.to_vec(),
        path: file.display().to_string(),
        mode: pb::FileMode::Sealed.into(),
        media_type: "application/octet-stream".into(),
        ..Default::default()
    };
    e.call::<pb::AttachReply>(Method::AttachPath, &req).unwrap().value
}

// ---- two engines through the real gateway ----

const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

fn token(sub: &str, exp_s: u64) -> String {
    let claims = serde_json::json!({ "iss": ISS, "sub": sub, "aud": "teisync", "exp": exp_s, "iat": exp_s - 3600 });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap()
}

#[test]
fn two_engines_sync_through_the_gateway() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let path = std::env::temp_dir().join(format!("teisync-capi-{}.db", uuid::Uuid::new_v4()));
    let space = SpaceId::new_v7(1);
    let url = rt.block_on(async {
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let server = Arc::new(Server::new(Arc::new(store), Some(schema), clock.clone()));
        let tenant = TenantId::new_random();
        let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
        let auth =
            TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
        let account = account_id(tenant, ISS, "user-1");
        let ns = NewSpace {
            account: None,
            capped: false,
            id: space,
            kind: "notes".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
        };
        server.store().create_space(tenant, ns).await.unwrap();
        let gw = Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/sync", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router(gw)).await });
        url
    });

    let exp = SystemClock.now_ms() / 1000 + 3600;
    let open = || {
        let req = pb::OpenRequest {
            schema: SCHEMA.into(),
            token: token("user-1", exp),
            build: "capi-test/1".into(),
            server_url: url.clone(),
            ..Default::default()
        };
        Engine::open(&req).unwrap().0
    };
    let (a, b) = (open(), open());
    let changes = Ctx::new();
    let s = b.stream(Method::Changes, &changes);
    b.credit(s, 100);
    for e in [&a, &b] {
        let _: pb::StartReply = e.call(Method::Start, &pb::StartRequest {}).unwrap();
        e.wait_for_status(pb::SyncStatus::Live);
    }

    let id = a.create(space, "over the C ABI");
    let (status, bytes) = changes.next();
    assert_eq!(status, TsyncStatus::Item, "b hears about a's write");
    assert_eq!(pb::ChangesItem::decode(bytes.as_slice()).unwrap().records[0].ids, vec![id.clone()]);
    assert_eq!(text(&b.get(space, &id).unwrap(), "body"), Value::from("over the C ABI"));

    // And back, with a token refresh and a stop/start on the way.
    let _: pb::SetTokenReply = b.call(Method::SetToken, &pb::SetTokenRequest { token: token("user-1", exp) }).unwrap();
    let _: pb::StopReply = b.call(Method::Stop, &pb::StopRequest {}).unwrap();
    let set = write_op::Op::Set(write_op::Set {
        collection: "note".into(),
        id: id.clone(),
        field: "body".into(),
        value: Some(Value::from("and back").into()),
    });
    let req =
        pb::WriteRequest { space: space.as_bytes().to_vec(), ops: vec![pb::WriteOp { op: Some(set) }], mutation: None };
    let _: pb::WriteReply = b.call(Method::Write, &req).unwrap();
    let _: pb::StartReply = b.call(Method::Start, &pb::StartRequest {}).unwrap();
    let deadline = std::time::Instant::now() + WAIT;
    while text(&a.get(space, &id).unwrap(), "body") != Value::from("and back") {
        assert!(std::time::Instant::now() < deadline, "a never saw b's edit");
        std::thread::sleep(Duration::from_millis(20));
    }

    drop((a, b));
    assert_eq!(changes.rx.try_iter().last().map(|e| e.0), Some(TsyncStatus::Cancelled));
    drop(rt);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn attach_for_a_field_checks_its_upload_policy() {
    const MEDIA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { photo = { tag = 1, type = "blob", upload = "direct", max_bytes = 10, types = ["image/*"] } }
"#;
    let dir = std::env::temp_dir().join(format!("teisync-capi-policy-{}", uuid::Uuid::new_v4()));
    let files =
        Some(pb::FilesConfig { url: "http://127.0.0.1:9".into(), dir: dir.join("files").display().to_string() });
    let e = Engine::open(&pb::OpenRequest { schema: MEDIA.into(), files, ..Default::default() }).unwrap().0;
    let req = pb::AttachRequest {
        space: SpaceId::new_v7(1).as_bytes().to_vec(),
        data: b"0123456789!".to_vec(),
        media_type: "image/png".into(),
        collection: "post".into(),
        field: "photo".into(),
        ..Default::default()
    };
    assert_eq!(e.call::<pb::AttachReply>(Method::Attach, &req).unwrap_err().code(), ErrorCode::TooLarge);
    let text = pb::AttachRequest { data: b"hi".to_vec(), media_type: "text/plain".into(), ..req.clone() };
    assert_eq!(e.call::<pb::AttachReply>(Method::Attach, &text).unwrap_err().code(), ErrorCode::Invalid);
    let nope = pb::AttachRequest { data: b"hi".to_vec(), field: "nope".into(), ..req.clone() };
    assert_eq!(e.call::<pb::AttachReply>(Method::Attach, &nope).unwrap_err().code(), ErrorCode::NotFound);
    // Within the policy, stored the way the field says (direct) whatever `mode` asks.
    let ok = pb::AttachRequest { data: b"png".to_vec(), mode: pb::FileMode::Sealed.into(), ..req };
    let value = e.call::<pb::AttachReply>(Method::Attach, &ok).unwrap().value;
    let back = e.call::<pb::FetchReply>(Method::Fetch, &pb::FetchRequest { value }).unwrap();
    assert_eq!(back.data, b"png");
    // A path is checked by its size before it is staged.
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("big.png");
    std::fs::write(&file, [0u8; 11]).unwrap();
    let path = pb::AttachPathRequest {
        space: ok.space.clone(),
        path: file.display().to_string(),
        media_type: "image/png".into(),
        collection: "post".into(),
        field: "photo".into(),
        ..Default::default()
    };
    assert_eq!(e.call::<pb::AttachReply>(Method::AttachPath, &path).unwrap_err().code(), ErrorCode::TooLarge);
    std::fs::write(&file, [0u8; 10]).unwrap();
    assert!(e.call::<pb::AttachReply>(Method::AttachPath, &path).is_ok());
    drop(e);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn file_info_and_variants() {
    const MEDIA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { photo = { tag = 1, type = "blob", variants = { thumb = { max = 32, format = "png" } } } }
"#;
    let dir = std::env::temp_dir().join(format!("teisync-capi-variants-{}", uuid::Uuid::new_v4()));
    // Local: needs no files config, nor the network.
    let e = Engine::local();
    let not_a_file = pb::FileInfoRequest { value: Some(Value::from("text").into()) };
    assert_eq!(e.call::<pb::FileInfoReply>(Method::FileInfo, &not_a_file).unwrap_err().code(), ErrorCode::Invalid);
    drop(e);

    let files =
        Some(pb::FilesConfig { url: "http://127.0.0.1:9".into(), dir: dir.join("files").display().to_string() });
    let e = Engine::open(&pb::OpenRequest { schema: MEDIA.into(), files, ..Default::default() }).unwrap().0;
    let img = image::RgbaImage::from_fn(128, 64, |x, y| image::Rgba([x as u8, y as u8, 0, 255]));
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(img).write_to(&mut png, image::ImageFormat::Png).unwrap();
    let req = pb::AttachRequest {
        space: SpaceId::new_v7(1).as_bytes().to_vec(),
        data: png.into_inner(),
        media_type: "image/png".into(),
        collection: "post".into(),
        field: "photo".into(),
        ..Default::default()
    };
    let value = e.call::<pb::AttachReply>(Method::Attach, &req).unwrap().value;
    let info = e.call::<pb::FileInfoReply>(Method::FileInfo, &pb::FileInfoRequest { value: value.clone() }).unwrap();
    assert_eq!((info.media_type.as_str(), info.mode()), ("image/png", pb::FileMode::Sealed));
    let thumb = pb::FetchVariantRequest { value: value.clone(), name: "thumb".into() };
    let got = e.call::<pb::FetchVariantReply>(Method::FetchVariant, &thumb).unwrap().data;
    let missing = pb::FetchVariantRequest { value: value.clone(), name: "preview".into() };
    assert_eq!(e.call::<pb::FetchVariantReply>(Method::FetchVariant, &missing).unwrap().data, None);
    let nowhere = pb::FetchVariantToPathRequest { value: value.clone(), name: "thumb".into(), path: String::new() };
    let err = e.call::<pb::FetchVariantToPathReply>(Method::FetchVariantToPath, &nowhere).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid);
    let to = pb::FetchVariantToPathRequest { value, name: "preview".into(), path: dir.join("p").display().to_string() };
    assert!(!e.call::<pb::FetchVariantToPathReply>(Method::FetchVariantToPath, &to).unwrap().found);
    if cfg!(feature = "variants") {
        // Made on this device and staged, so it reads back without the network.
        assert_eq!(info.variants, vec!["thumb".to_owned()]);
        assert_eq!((info.width, info.height), (Some(128), Some(64)));
        let back = image::load_from_memory(&got.unwrap()).unwrap();
        assert_eq!((back.width(), back.height()), (32, 16));
    } else {
        assert!(info.variants.is_empty() && got.is_none());
    }
    drop(e);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sync_info_and_conflicts_through_the_abi() {
    let e = Engine::local();
    let space = SpaceId::new_v7(1);
    let info: pb::SyncInfoReply = e.call(Method::SyncInfo, &pb::SyncInfoRequest {}).unwrap();
    assert_eq!(
        (info.status(), info.pending, info.uploads, info.couldnt_sync, info.last_error),
        (pb::SyncStatus::Stopped, 0, 0, 0, None)
    );
    let id = e.create(space, "hi");
    let info: pb::SyncInfoReply = e.call(Method::SyncInfo, &pb::SyncInfoRequest {}).unwrap();
    assert_eq!(info.pending, 1);

    let req = pb::ConflictsRequest { space: space.as_bytes().to_vec(), collection: "note".into(), id };
    let c: pb::ConflictsReply = e.call(Method::Conflicts, &req).unwrap();
    assert_eq!(c.conflicts, vec![]);
    let req = pb::ConflictedRequest { space: space.as_bytes().to_vec(), collection: "note".into() };
    let c: pb::ConflictedReply = e.call(Method::Conflicted, &req).unwrap();
    assert_eq!(c.ids, Vec::<Vec<u8>>::new());
    let bad = pb::ConflictedRequest { space: space.as_bytes().to_vec(), collection: "nope".into() };
    assert!(e.call::<pb::ConflictedReply>(Method::Conflicted, &bad).is_err());
}
