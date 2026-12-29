//! Every conformance scenario through the C ABI, the boundary Swift, Kotlin and the other SDKs sit on: the same
//! scenarios the Rust SDK runs (`crates/conformance`), with each device an engine opened by `tsync_v1_open`.
#![allow(clippy::unwrap_used, clippy::panic, clippy::undocumented_unsafe_blocks)]

use std::ffi::c_void;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use prost::Message;
use teisync_capi::{
    TsyncBytes, TsyncHandle, TsyncStatus, tsync_v1_call, tsync_v1_cancel, tsync_v1_close, tsync_v1_free_bytes,
    tsync_v1_open, tsync_v1_stream_credit, tsync_v1_stream_open,
};
use teisync_client_proto::pb::{self, Method, write_op};
use teisync_conformance::{Device, Driver, Failure, HistoryEntry, LostClaim, Op, Record, TrashItem, Undone, run_all};
use teisync_foundation::{ChangeId, ErrorKind, RecordId, SpaceId, Value};

const WAIT: Duration = Duration::from_secs(10);

type Event = (TsyncStatus, Vec<u8>);

unsafe extern "C" fn on_event(ctx: *mut c_void, status: TsyncStatus, data: *const u8, len: usize) {
    let bytes = if len == 0 { Vec::new() } else { unsafe { std::slice::from_raw_parts(data, len) }.to_vec() };
    // Its own handle on the channel: the test may free `ctx`, and the channel with it, once it has the last event,
    // while `send` is still at work here.
    let tx = unsafe { &*ctx.cast::<Sender<Event>>() }.clone();
    let _ = tx.send((status, bytes));
}

/// A callback context that lives until dropped. Drop it only after its call's or stream's last callback; when that
/// never came, [`Ctx::leak`] it, as the engine may still call it.
struct Ctx {
    ptr: *mut Sender<Event>,
    rx: Receiver<Event>,
}

impl Ctx {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self { ptr: Box::into_raw(Box::new(tx)), rx }
    }

    fn next(&self) -> Result<Event, Failure> {
        self.next_within(WAIT)
    }

    fn next_within(&self, wait: Duration) -> Result<Event, Failure> {
        self.rx.recv_timeout(wait).map_err(|_| Failure::new(ErrorKind::Io, "no callback"))
    }

    /// Leaves the sender to the engine for good.
    fn leak(self) {
        std::mem::forget(self);
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        drop(unsafe { Box::from_raw(self.ptr) });
    }
}

fn failure(e: &pb::Error) -> Failure {
    let kind = ErrorKind::ALL.into_iter().find(|k| pb::ErrorCode::from(*k) == e.code()).unwrap_or(ErrorKind::Internal);
    Failure::new(kind, e.message.clone())
}

/// An engine behind the C ABI.
struct AbiDevice(*mut TsyncHandle);

impl AbiDevice {
    fn call<R: Message + Default>(&self, method: Method, req: &impl Message) -> Result<R, Failure> {
        let ctx = Ctx::new();
        let bytes = req.encode_to_vec();
        let id = unsafe {
            tsync_v1_call(self.0, method as u32, bytes.as_ptr(), bytes.len(), Some(on_event), ctx.ptr.cast())
        };
        assert_ne!(id, 0);
        let (status, out) = match ctx.next() {
            Ok(event) => event,
            Err(e) => {
                ctx.leak();
                return Err(e);
            }
        };
        match status {
            TsyncStatus::Ok => Ok(R::decode(out.as_slice()).unwrap()),
            TsyncStatus::Error => Err(failure(&pb::Error::decode(out.as_slice()).unwrap())),
            s => panic!("call ended with {s:?}"),
        }
    }

    /// Waits (for [`WAIT`] at most) until the engine's status is `want`.
    fn wait_status(&self, want: pb::SyncStatus) -> Result<(), Failure> {
        let deadline = Instant::now() + WAIT;
        let ctx = Ctx::new();
        let s = unsafe {
            tsync_v1_stream_open(self.0, Method::Status as u32, std::ptr::null(), 0, Some(on_event), ctx.ptr.cast())
        };
        assert_ne!(s, 0);
        let result = loop {
            unsafe { tsync_v1_stream_credit(self.0, s, 1) };
            let left = deadline.saturating_duration_since(Instant::now());
            match ctx.next_within(left) {
                Ok((TsyncStatus::Item, bytes))
                    if pb::StatusItem::decode(bytes.as_slice()).unwrap().status() == want =>
                {
                    break Ok(());
                }
                Ok((TsyncStatus::Item, _)) => {}
                Ok((status, _)) => break Err(Failure::new(ErrorKind::Io, format!("status stream ended: {status:?}"))),
                Err(_) => break Err(Failure::new(ErrorKind::Io, format!("the device never went {want:?}"))),
            }
        };
        unsafe { tsync_v1_cancel(self.0, s) };
        // The context must outlive the stream: wait for its last callback before dropping it.
        loop {
            match ctx.next() {
                Ok((TsyncStatus::Cancelled | TsyncStatus::Ok | TsyncStatus::Error, _)) => break,
                Ok(_) => {}
                Err(_) => {
                    ctx.leak();
                    break;
                }
            }
        }
        result
    }
}

impl Drop for AbiDevice {
    fn drop(&mut self) {
        unsafe { tsync_v1_close(self.0) };
    }
}

fn id16(b: &[u8]) -> [u8; 16] {
    b.try_into().unwrap()
}

fn value(v: Option<teisync_client_proto::ValueMsg>) -> Value {
    v.map_or(Value::Null, |v| Value::try_from(v).unwrap())
}

fn row(r: pb::Row) -> Record {
    Record {
        id: RecordId::from_bytes(id16(&r.id)),
        deleted: r.deleted,
        fields: r.fields.into_iter().map(|(k, v)| (k, Value::try_from(v).unwrap())).collect(),
    }
}

fn write_op(op: &Op) -> write_op::Op {
    let id = |r: &RecordId| r.as_bytes().to_vec();
    match op {
        Op::Create { collection, id: r, fields } => write_op::Op::Create(write_op::Create {
            collection: collection.clone(),
            id: id(r),
            fields: fields.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect(),
        }),
        Op::Set { collection, id: r, field, value } => write_op::Op::Set(write_op::Set {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            value: Some(value.clone().into()),
        }),
        Op::Resolve { collection, id: r, field, value } => write_op::Op::Resolve(write_op::Set {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            value: Some(value.clone().into()),
        }),
        Op::Add { collection, id: r, field, delta } => write_op::Op::Add(write_op::Add {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            delta: *delta,
        }),
        Op::SetAdd { collection, id: r, field, value } => write_op::Op::SetAdd(write_op::SetElem {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            elem: Some(value.clone().into()),
        }),
        Op::SetRemove { collection, id: r, field, value } => write_op::Op::SetRemove(write_op::SetElem {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            elem: Some(value.clone().into()),
        }),
        Op::Delete { collection, id: r } => {
            write_op::Op::Delete(write_op::RecordRef { collection: collection.clone(), id: id(r) })
        }
        Op::Restore { collection, id: r } => {
            write_op::Op::Restore(write_op::RecordRef { collection: collection.clone(), id: id(r) })
        }
        Op::Put { collection, id: r, field, key, value } => write_op::Op::Put(write_op::Put {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            key: key.clone(),
            value: Some(value.clone().into()),
        }),
        Op::DelKey { collection, id: r, field, key } => write_op::Op::Del(write_op::Del {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            key: key.clone(),
        }),
        Op::Reset { collection, id: r, field, value } => write_op::Op::Reset(write_op::Set {
            collection: collection.clone(),
            id: id(r),
            field: field.clone(),
            value: Some(value.clone().into()),
        }),
        Op::Ensure { collection, key, fields } => write_op::Op::Ensure(write_op::Ensure {
            collection: collection.clone(),
            key: key.clone(),
            fields: fields.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect(),
        }),
        Op::KvDel { collection, key } => {
            write_op::Op::KvDel(write_op::KvDel { collection: collection.clone(), key: key.clone() })
        }
        Op::KvPut { collection, key, value } => write_op::Op::KvPut(write_op::KvPut {
            collection: collection.clone(),
            key: key.clone(),
            value: Some(value.clone().into()),
            expires_at_ms: None,
        }),
        other => panic!("this driver doesn't write {other:?} yet"),
    }
}

impl Device for AbiDevice {
    fn start(&mut self) -> Result<(), Failure> {
        let _: pb::StartReply = self.call(Method::Start, &pb::StartRequest {})?;
        self.wait_status(pb::SyncStatus::Live)
    }

    fn stop(&mut self) -> Result<(), Failure> {
        let _: pb::StopReply = self.call(Method::Stop, &pb::StopRequest {})?;
        // Stopped, so nothing more is pushed or pulled: the writes that follow are offline ones.
        self.wait_status(pb::SyncStatus::Stopped)
    }

    fn write(&mut self, space: SpaceId, ops: &[Op]) -> Result<(), Failure> {
        let ops = ops.iter().map(|o| pb::WriteOp { op: Some(write_op(o)) }).collect();
        let req = pb::WriteRequest { space: space.as_bytes().to_vec(), ops, mutation: None };
        let _: pb::WriteReply = self.call(Method::Write, &req)?;
        Ok(())
    }

    fn get(&mut self, space: SpaceId, collection: &str, id: RecordId) -> Result<Option<Record>, Failure> {
        let req = pb::GetRequest {
            space: space.as_bytes().to_vec(),
            collection: collection.into(),
            id: id.as_bytes().to_vec(),
        };
        Ok(self.call::<pb::GetReply>(Method::Get, &req)?.row.map(row))
    }

    fn list(&mut self, space: SpaceId, collection: &str) -> Result<Vec<Record>, Failure> {
        let req = pb::ListRequest { space: space.as_bytes().to_vec(), collection: collection.into(), trash: false };
        Ok(self.call::<pb::ListReply>(Method::List, &req)?.rows.into_iter().map(row).collect())
    }

    fn kv_get(&mut self, space: SpaceId, collection: &str, key: &[u8]) -> Result<Option<Value>, Failure> {
        let req =
            pb::KvGetRequest { space: space.as_bytes().to_vec(), collection: collection.into(), key: key.to_vec() };
        Ok(self.call::<pb::KvGetReply>(Method::KvGet, &req)?.value.map(|v| Value::try_from(v).unwrap()))
    }

    fn trash(&mut self, space: SpaceId) -> Result<Vec<TrashItem>, Failure> {
        let req = pb::TrashRequest { space: space.as_bytes().to_vec() };
        let reply: pb::TrashReply = self.call(Method::Trash, &req)?;
        Ok(reply
            .items
            .into_iter()
            .map(|t| TrashItem { collection: t.collection, record: row(t.row.unwrap()) })
            .collect())
    }

    fn history(&mut self, space: SpaceId, collection: &str, id: RecordId) -> Result<Vec<HistoryEntry>, Failure> {
        let req = pb::HistoryRequest {
            space: space.as_bytes().to_vec(),
            collection: collection.into(),
            id: id.as_bytes().to_vec(),
        };
        let reply: pb::HistoryReply = self.call(Method::History, &req)?;
        Ok(reply
            .entries
            .into_iter()
            .map(|h| HistoryEntry {
                change: ChangeId::from_bytes(id16(&h.change_id)),
                created: h.created,
                deleted: h.deleted,
                fields: h.fields.into_iter().map(|f| f.field).collect(),
            })
            .collect())
    }

    fn undo(&mut self, change: ChangeId) -> Result<Undone, Failure> {
        let req = pb::UndoRequest { change_id: change.as_bytes().to_vec() };
        let reply: pb::UndoReply = self.call(Method::Undo, &req)?;
        Ok(Undone { undone: reply.undone, skipped: reply.skipped.into_iter().map(|s| (s.field, s.reason)).collect() })
    }

    fn lost_claims(&mut self) -> Result<Vec<LostClaim>, Failure> {
        let reply: pb::LostClaimsReply = self.call(Method::LostClaims, &pb::LostClaimsRequest {})?;
        Ok(reply
            .claims
            .into_iter()
            .map(|c| LostClaim {
                space: SpaceId::from_bytes(id16(&c.space)),
                collection: c.collection,
                id: RecordId::from_bytes(id16(&c.id)),
                field: c.field,
                value: value(c.value),
                winner: value(c.winner),
            })
            .collect())
    }
}

struct AbiDriver;

impl Driver for AbiDriver {
    fn name(&self) -> &'static str {
        "c-abi"
    }

    fn open(&self, schema: &str, url: &str, token: &str) -> Result<Box<dyn Device>, Failure> {
        let req = pb::OpenRequest {
            schema: schema.into(),
            token: token.into(),
            build: "conformance-abi/1".into(),
            server_url: url.into(),
            ..Default::default()
        };
        let bytes = req.encode_to_vec();
        let mut handle = std::ptr::null_mut();
        let mut reply = TsyncBytes { data: std::ptr::null_mut(), len: 0, cap: 0 };
        let status = unsafe { tsync_v1_open(bytes.as_ptr(), bytes.len(), &raw mut handle, &raw mut reply) };
        let out = if reply.len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(reply.data, reply.len) } };
        let result = match status {
            TsyncStatus::Ok => Ok(Box::new(AbiDevice(handle)) as Box<dyn Device>),
            _ => Err(failure(&pb::Error::decode(out).unwrap())),
        };
        unsafe { tsync_v1_free_bytes(&raw mut reply) };
        result
    }
}

#[test]
fn the_c_abi_passes_every_scenario() {
    let failed = run_all(&AbiDriver).unwrap_or_else(|e| panic!("{e}"));
    assert!(failed.is_empty(), "{failed:#?}");
}
