//! The engine behind a handle: its own Tokio runtime, the client, and the calls and streams in flight. Safe Rust;
//! `lib.rs` only turns C pointers into the arguments these functions take.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use prost::Message;
use teisync::{BoxFuture, Client, Config, Link, Schema, Transport, WsTransport};
use teisync_client_proto::pb::{self, Method};
use teisync_foundation::ErrorKind;
use tokio::runtime::Runtime;
use tokio::sync::{Semaphore, broadcast};
use tokio::task::{AbortHandle, JoinError};

use crate::convert::{self, Fail, Op, invalid};
use crate::sink::{Completer, StreamSink};

/// How long `close` waits for work in flight before it lets the runtime go.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// A call or stream in flight.
#[derive(Debug)]
struct Task {
    abort: AbortHandle,
    /// Items the host is ready for (streams only).
    credit: Option<Arc<Semaphore>>,
}

/// Calls and streams in flight, by id.
#[derive(Debug, Default)]
struct Registry {
    tasks: Mutex<HashMap<u64, Task>>,
    /// Set when the engine starts closing: a stream whose source ends from then on was cut short by the close.
    closing: AtomicBool,
}

impl Registry {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Task>> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One open engine.
#[derive(Debug)]
pub(crate) struct Engine {
    rt: Runtime,
    client: Client,
    schema: Arc<Schema>,
    registry: Arc<Registry>,
    next: AtomicU64,
}

/// A transport for engines opened without a server URL: always offline.
#[derive(Debug)]
struct NoServer;

impl Transport for NoServer {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "no server configured")) })
    }
}

impl Engine {
    /// Opens an engine from an encoded `OpenRequest`.
    pub(crate) fn open(req: &[u8]) -> Result<(Self, pb::OpenReply), Fail> {
        let req = pb::OpenRequest::decode(req).map_err(|e| invalid(format!("OpenRequest: {e}")))?;
        let schema = match req.schema_format() {
            pb::SchemaFormat::Json => Schema::from_json(&req.schema),
            pb::SchemaFormat::Unspecified | pb::SchemaFormat::Toml => Schema::from_toml(&req.schema),
        }
        .map_err(|e| invalid(format!("schema: {e}")))?;
        let schema = Arc::new(schema);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(8)
            .thread_name("teisync")
            .enable_all()
            .build()
            .map_err(|e| pb::Error::new(ErrorKind::Io, format!("runtime: {e}")))?;
        let mut config = Config::new(schema.clone()).token(req.token);
        if !req.path.is_empty() {
            config = config.path(req.path);
        }
        if !req.build.is_empty() {
            config = config.build(req.build);
        }
        let opened = {
            let _in_rt = rt.enter();
            if req.server_url.is_empty() {
                Client::open(config, NoServer)
            } else {
                Client::open(config, WsTransport::new(req.server_url))
            }
        };
        let client = opened.map_err(|e| pb::Error::new(e.kind(), e.to_string()))?;
        let device_id = client.read(|s| Ok(s.device_id())).map_err(|e| pb::Error::new(e.kind(), e.to_string()))?;
        let engine = Self { rt, client, schema, registry: Arc::default(), next: AtomicU64::new(1) };
        Ok((engine, pb::OpenReply { device_id: device_id.as_bytes().to_vec() }))
    }

    /// A new call or stream id (never 0).
    pub(crate) fn id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    /// Starts unary call `id`. Takes the callback out of `done` only to hand it to the spawned task, the last step
    /// that can fail; from then on it fires exactly once, on an engine thread.
    pub(crate) fn call(&self, id: u64, method: u32, req: Vec<u8>, done: &mut Option<Completer>) {
        let registry = self.registry.clone();
        let client = self.client.clone();
        let mut tasks = self.registry.lock();
        let Some(done) = done.take() else { return };
        let handle = self.rt.spawn(async move {
            let work = tokio::task::spawn_blocking(move || {
                catch_unwind(AssertUnwindSafe(|| unary(&client, method, &req)))
                    .unwrap_or_else(|_| Err(pb::Error::new(ErrorKind::Internal, "the engine panicked")))
            });
            let joined = work.await;
            registry.lock().remove(&id);
            done.settle(outcome(joined));
        });
        tasks.insert(id, Task { abort: handle.abort_handle(), credit: None });
    }

    /// Opens stream `id`; items flow as the host grants credit ([`Engine::credit`]). Takes the sink out of `sink`
    /// as [`Engine::call`] takes its callback.
    pub(crate) fn stream(&self, id: u64, method: u32, req: &[u8], sink: &mut Option<StreamSink>) {
        let credit = Arc::new(Semaphore::new(0));
        let registry = self.registry.clone();
        let source = match Method::try_from(method as i32) {
            Ok(Method::Status) => pb::StatusRequest::decode(req)
                .map(|_| Source::Status(self.client.status()))
                .map_err(|e| invalid(format!("StatusRequest: {e}"))),
            Ok(Method::Changes) => pb::ChangesRequest::decode(req)
                .map(|_| Source::Changes(self.client.changes(), self.schema.clone()))
                .map_err(|e| invalid(format!("ChangesRequest: {e}"))),
            _ => Err(pb::Error::new(ErrorKind::Unsupported, format!("method {method} is not a stream"))),
        };
        let mut tasks = self.registry.lock();
        let Some(sink) = sink.take() else { return };
        let gate = credit.clone();
        let handle = self.rt.spawn(async move {
            let (sink, end) = match source {
                Ok(Source::Status(rx)) => status_stream(rx, gate, sink).await,
                Ok(Source::Changes(rx, schema)) => changes_stream(rx, schema, gate, sink).await,
                Err(e) => (sink, Err(e)),
            };
            registry.lock().remove(&id);
            if registry.closing.load(Ordering::Acquire) {
                // Its source ended because the engine is closing (the abort lost the race): CANCELLED, not END.
                drop(sink);
            } else {
                sink.finish(end);
            }
        });
        tasks.insert(id, Task { abort: handle.abort_handle(), credit: Some(credit) });
    }

    /// Lets a stream deliver `n` more items.
    pub(crate) fn credit(&self, id: u64, n: u32) {
        if let Some(Task { credit: Some(c), .. }) = self.registry.lock().get(&id) {
            c.add_permits((n as usize).min(Semaphore::MAX_PERMITS - c.available_permits()));
        }
    }

    /// Cancels a call or stream; its callback fires with `CANCELLED` unless it already finished.
    pub(crate) fn cancel(&self, id: u64) {
        if let Some(t) = self.registry.lock().remove(&id) {
            t.abort.abort();
        }
    }

    /// Cancels everything in flight and shuts the runtime down. Pending callbacks fire with `CANCELLED`.
    pub(crate) fn close(self) {
        let Self { rt, client, registry, .. } = self;
        registry.closing.store(true, Ordering::Release);
        for (_, t) in registry.lock().drain() {
            t.abort.abort();
        }
        client.stop();
        drop(client);
        if tokio::runtime::Handle::try_current().is_ok() {
            // Closed from an engine thread (inside a callback): blocking here would deadlock.
            rt.shutdown_background();
        } else {
            rt.shutdown_timeout(CLOSE_WAIT);
        }
    }
}

/// What a stream reads from.
enum Source {
    Status(tokio::sync::watch::Receiver<teisync::SyncStatus>),
    Changes(broadcast::Receiver<teisync::ChangeTags>, Arc<Schema>),
}

/// How a call's blocking work ended: its reply, or `None` when the runtime dropped the work before it ran (the
/// engine is closing), which the host sees as `CANCELLED` rather than an error.
fn outcome(joined: Result<Result<Vec<u8>, Fail>, JoinError>) -> Option<Result<Vec<u8>, Fail>> {
    match joined {
        Ok(reply) => Some(reply),
        Err(e) if e.is_cancelled() => None,
        Err(_) => Some(Err(pb::Error::new(ErrorKind::Internal, "the engine panicked"))),
    }
}

/// Runs one unary method.
fn unary(client: &Client, method: u32, req: &[u8]) -> Result<Vec<u8>, Fail> {
    fn decode<M: Message + Default>(req: &[u8]) -> Result<M, Fail> {
        M::decode(req).map_err(|e| invalid(format!("{}: {e}", std::any::type_name::<M>())))
    }
    let store = |e: teisync::Error| pb::Error::new(e.kind(), e.to_string());
    Ok(match Method::try_from(method as i32) {
        Ok(Method::Start) => {
            decode::<pb::StartRequest>(req)?;
            client.start();
            pb::StartReply {}.encode_to_vec()
        }
        Ok(Method::Stop) => {
            decode::<pb::StopRequest>(req)?;
            client.stop();
            pb::StopReply {}.encode_to_vec()
        }
        Ok(Method::SetToken) => {
            client.set_token(decode::<pb::SetTokenRequest>(req)?.token);
            pb::SetTokenReply {}.encode_to_vec()
        }
        Ok(Method::Write) => write(client, decode(req)?)?.encode_to_vec(),
        Ok(Method::Get) => {
            let r: pb::GetRequest = decode(req)?;
            let (space, id) = (convert::space(&r.space)?, convert::record(&r.id)?);
            let row = client.read(|s| s.get(space, &r.collection, id)).map_err(store)?;
            pb::GetReply { row: row.map(convert::row) }.encode_to_vec()
        }
        Ok(Method::List) => {
            let r: pb::ListRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let rows = client.read(|s| s.list(space, &r.collection, r.trash)).map_err(store)?;
            pb::ListReply { rows: rows.into_iter().map(convert::row).collect() }.encode_to_vec()
        }
        Ok(Method::KvGet) => {
            let r: pb::KvGetRequest = decode(req)?;
            let space = convert::space(&r.space)?;
            let value = client.read(|s| s.kv_get(space, &r.collection, &r.key)).map_err(store)?;
            pb::KvGetReply { value: value.map(Into::into) }.encode_to_vec()
        }
        Ok(Method::Query) => {
            let r: pb::QueryRequest = decode(req)?;
            let args = r.args.into_iter().map(|v| convert::value(Some(v))).collect::<Result<Vec<_>, _>>()?;
            let rows = client.read(|s| s.query(&r.sql, &args)).map_err(store)?;
            let rows =
                rows.into_iter().map(|r| pb::QueryRow { values: r.into_iter().map(Into::into).collect() }).collect();
            pb::QueryReply { rows }.encode_to_vec()
        }
        Ok(Method::Open | Method::Close) => {
            return Err(invalid("open and close go through tsync_v1_open and tsync_v1_close"));
        }
        Ok(Method::Status | Method::Changes) => return Err(invalid("a stream method needs tsync_v1_stream_open")),
        Ok(Method::Unspecified) | Err(_) => {
            return Err(pb::Error::new(ErrorKind::Unsupported, format!("unknown method {method}")));
        }
    })
}

/// Applies a write in one transaction.
fn write(client: &Client, req: pb::WriteRequest) -> Result<pb::WriteReply, Fail> {
    let space = convert::space(&req.space)?;
    let ops = req.ops.into_iter().map(Op::try_from).collect::<Result<Vec<_>, _>>()?;
    let mutation = req.mutation.map(|m| Ok::<_, Fail>((m.name, m.version, convert::value(m.args)?))).transpose()?;
    let (created, change) = client
        .write(space, move |w| {
            let mut created = Vec::new();
            for op in ops {
                match op {
                    Op::Create { coll, id: Some(id), fields } => {
                        w.create_with_id(&coll, id, fields.iter().map(|(n, v)| (n.as_str(), v.clone())))?;
                        created.push(id);
                    }
                    Op::Create { coll, id: None, fields } => {
                        created.push(w.create(&coll, fields.iter().map(|(n, v)| (n.as_str(), v.clone())))?);
                    }
                    Op::Set { coll, id, field, value } => w.set(&coll, id, &field, value)?,
                    Op::Resolve { coll, id, field, value } => w.resolve(&coll, id, &field, value)?,
                    Op::Add { coll, id, field, delta } => w.add(&coll, id, &field, delta)?,
                    Op::SetAdd { coll, id, field, elem } => w.set_add(&coll, id, &field, elem)?,
                    Op::SetRemove { coll, id, field, elem } => w.set_remove(&coll, id, &field, elem)?,
                    Op::Put { coll, id, field, key, value } => w.put(&coll, id, &field, &key, value)?,
                    Op::Del { coll, id, field, key } => w.del_key(&coll, id, &field, &key)?,
                    Op::Delete { coll, id } => w.delete(&coll, id)?,
                    Op::Restore { coll, id } => w.restore(&coll, id)?,
                    Op::KvPut { coll, key, value, expires_at } => w.kv_put(&coll, &key, value, expires_at)?,
                    Op::KvDel { coll, key } => w.kv_del(&coll, &key)?,
                    Op::Append { coll, items } => created.push(w.append(&coll, items)?),
                }
            }
            if let Some((name, version, args)) = mutation {
                w.mutation(&name, version, args);
            }
            Ok(created)
        })
        .map_err(|e| pb::Error::new(e.kind(), e.to_string()))?;
    Ok(pb::WriteReply {
        created: created.iter().map(|id| id.as_bytes().to_vec()).collect(),
        change_id: change.map(|c| c.as_bytes().to_vec()).unwrap_or_default(),
    })
}

/// Takes one unit of credit; `false` when the stream is being torn down.
async fn take(credit: &Semaphore) -> bool {
    match credit.acquire().await {
        Ok(p) => {
            p.forget();
            true
        }
        Err(_) => false,
    }
}

/// The latest status, once per credit; changes between credits coalesce.
async fn status_stream(
    mut rx: tokio::sync::watch::Receiver<teisync::SyncStatus>,
    credit: Arc<Semaphore>,
    mut sink: StreamSink,
) -> (StreamSink, Result<(), Fail>) {
    loop {
        if !take(&credit).await {
            return (sink, Ok(()));
        }
        let now = *rx.borrow_and_update();
        sink.item(&pb::StatusItem { status: convert::status(now).into() }.encode_to_vec());
        if rx.changed().await.is_err() {
            return (sink, Ok(()));
        }
    }
}

/// Every change, once per credit; a reader that falls behind gets one `lagged` item.
async fn changes_stream(
    mut rx: broadcast::Receiver<teisync::ChangeTags>,
    schema: Arc<Schema>,
    credit: Arc<Semaphore>,
    mut sink: StreamSink,
) -> (StreamSink, Result<(), Fail>) {
    loop {
        if !take(&credit).await {
            return (sink, Ok(()));
        }
        let item = match rx.recv().await {
            Ok(tags) => convert::changes(&schema, &tags),
            Err(broadcast::error::RecvError::Lagged(_)) => pb::ChangesItem { lagged: true, ..Default::default() },
            Err(broadcast::error::RecvError::Closed) => return (sink, Ok(())),
        };
        sink.item(&item.encode_to_vec());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn work_dropped_before_it_ran_is_cancelled_not_internal() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let never = rt.spawn(std::future::pending::<Result<Vec<u8>, Fail>>());
        never.abort();
        let joined = rt.block_on(never);
        assert!(joined.as_ref().is_err_and(JoinError::is_cancelled));
        assert_eq!(outcome(joined), None);

        let panicked = rt.block_on(rt.spawn(async { std::panic::panic_any::<_>("boom") as Result<Vec<u8>, Fail> }));
        let Some(Err(e)) = outcome(panicked) else { panic!("a panic is an error") };
        assert_eq!(e.code(), pb::ErrorCode::Internal);
        assert_eq!(outcome(Ok(Ok(vec![1]))), Some(Ok(vec![1])));
    }
}
