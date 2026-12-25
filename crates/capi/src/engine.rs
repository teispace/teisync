//! The engine behind a handle: its own Tokio runtime, the client, and the calls and streams in flight. Safe Rust;
//! `lib.rs` only turns C pointers into the arguments these functions take.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::FutureExt as _;
use prost::Message;
use teisync::keys::GroupKeysPolicy;
use teisync::{BoxFuture, Client, Config, FilesConfig, Link, Schema, Transport, WsTransport};
use teisync_client_proto::pb::{self, Method};
use teisync_foundation::ErrorKind;
use tokio::runtime::Runtime;
use tokio::sync::{Semaphore, broadcast};
use tokio::task::{AbortHandle, JoinError};
use zeroize::Zeroizing;

use crate::convert::{self, Fail, invalid};
use crate::methods;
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
    /// OpenRequest.api_url and the device links in progress.
    remote: Arc<methods::Remote>,
    registry: Arc<Registry>,
    next: AtomicU64,
    /// Set once a `METHOD_WIPE` starts: the engine refuses every later call and stream.
    spent: Arc<AtomicBool>,
}

/// The group-keys policy of `OpenRequest.auto_mls` (#186); none when absent, leaving the engine's default (the
/// automatic switch to MLS off).
fn group_keys(auto_mls: Option<bool>) -> Option<GroupKeysPolicy> {
    auto_mls.map(|on| GroupKeysPolicy::default().with_auto_mls(on))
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
        let mut req = pb::OpenRequest::decode(req).map_err(|e| invalid(format!("OpenRequest: {e}")))?;
        // Taken first, so the key is zeroed on every way out, early failures too.
        let store_key = Zeroizing::new(std::mem::take(&mut req.store_key));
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
        if !req.api_url.is_empty() {
            config = config.server(req.api_url.clone());
        }
        if let Some(ms) = req.window_ttl_ms {
            config = config.window_ttl(Duration::from_millis(ms));
        }
        if let Some(policy) = group_keys(req.auto_mls) {
            config = config.group_keys(policy);
        }
        let remote = Arc::new(methods::Remote::new(req.api_url.clone()));
        if !req.account_root.is_empty() {
            config = config.account_root(convert::array(&req.account_root, "account_root")?);
        }
        if !store_key.is_empty() {
            config = config.store_key(convert::array(&store_key, "store_key")?);
        }
        if let Some(files) = req.files {
            let url = if files.url.is_empty() { req.api_url } else { files.url };
            if url.is_empty() || files.dir.is_empty() {
                return Err(invalid("files need a url (files.url or api_url) and a dir"));
            }
            config = config.files(FilesConfig { url, dir: files.dir.into() });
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
        let engine = Self {
            rt,
            client,
            schema,
            remote,
            registry: Arc::default(),
            next: AtomicU64::new(1),
            spent: Arc::default(),
        };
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
        let (schema, remote, spent) = (self.schema.clone(), self.remote.clone(), self.spent.clone());
        let mut tasks = self.registry.lock();
        let Some(done) = done.take() else { return };
        // A wipe that decodes spends the engine as it starts, whatever its outcome (on an error the client may
        // already run on an empty in-memory database), and a second one can't run beside it.
        let wiping = method == Method::Wipe as u32 && pb::WipeRequest::decode(req.as_slice()).is_ok();
        let handle = self.rt.spawn(async move {
            let refused = if wiping { spent.swap(true, Ordering::AcqRel) } else { spent.load(Ordering::Acquire) };
            // Methods that wait on the network run on the runtime; the rest touch the database and run on the
            // blocking pool. Either way a panic is an INTERNAL error, not an unwind.
            let joined = match methods::remote(method) {
                _ if refused => Ok(Err(wiped())),
                Some(m) => Ok(AssertUnwindSafe(methods::call_remote(&client, &remote, m, &req))
                    .catch_unwind()
                    .await
                    .unwrap_or_else(|_| Err(panicked()))),
                None => {
                    tokio::task::spawn_blocking(move || {
                        catch_unwind(AssertUnwindSafe(|| methods::call_local(&client, &schema, method, &req)))
                            .unwrap_or_else(|_| Err(panicked()))
                    })
                    .await
                }
            };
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
            _ if self.spent.load(Ordering::Acquire) => Err(wiped()),
            Ok(Method::Status) => pb::StatusRequest::decode(req)
                .map(|_| Source::Status(self.client.status()))
                .map_err(|e| invalid(format!("StatusRequest: {e}"))),
            Ok(Method::Changes) => pb::ChangesRequest::decode(req)
                .map(|_| Source::Changes(self.client.changes(), self.schema.clone()))
                .map_err(|e| invalid(format!("ChangesRequest: {e}"))),
            Ok(Method::Ephemeral) => pb::EphemeralRequest::decode(req)
                .map(|_| Source::Ephemeral(self.client.ephemeral()))
                .map_err(|e| invalid(format!("EphemeralRequest: {e}"))),
            _ => Err(pb::Error::new(ErrorKind::Unsupported, format!("method {method} is not a stream"))),
        };
        let mut tasks = self.registry.lock();
        let Some(sink) = sink.take() else { return };
        let gate = credit.clone();
        let handle = self.rt.spawn(async move {
            let (sink, end) = match source {
                Ok(Source::Status(rx)) => status_stream(rx, gate, sink).await,
                Ok(Source::Changes(rx, schema)) => changes_stream(rx, schema, gate, sink).await,
                Ok(Source::Ephemeral(rx)) => ephemeral_stream(rx, gate, sink).await,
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
    Ephemeral(broadcast::Receiver<teisync::Ephemeral>),
}

/// How a call's blocking work ended: its reply, or `None` when the runtime dropped the work before it ran (the
/// engine is closing), which the host sees as `CANCELLED` rather than an error.
fn outcome(joined: Result<Result<Vec<u8>, Fail>, JoinError>) -> Option<Result<Vec<u8>, Fail>> {
    match joined {
        Ok(reply) => Some(reply),
        Err(e) if e.is_cancelled() => None,
        Err(_) => Some(Err(panicked())),
    }
}

/// The error of every call and stream after a wipe.
fn wiped() -> Fail {
    invalid("this engine's device was wiped: close it, and open a new one for the next account")
}

/// The error of a method that panicked.
fn panicked() -> Fail {
    pb::Error::new(ErrorKind::Internal, "the engine panicked")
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

/// Every ephemeral message, once per credit; a reader that falls behind gets one `lagged` item.
async fn ephemeral_stream(
    mut rx: broadcast::Receiver<teisync::Ephemeral>,
    credit: Arc<Semaphore>,
    mut sink: StreamSink,
) -> (StreamSink, Result<(), Fail>) {
    loop {
        if !take(&credit).await {
            return (sink, Ok(()));
        }
        let item = match rx.recv().await {
            Ok(e) => pb::EphemeralItem { message: Some(convert::ephemeral(e)), lagged: false },
            Err(broadcast::error::RecvError::Lagged(_)) => pb::EphemeralItem { message: None, lagged: true },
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

    #[test]
    fn auto_mls_sets_the_switch_and_absent_keeps_the_default() {
        assert_eq!(group_keys(None), None);
        let on = group_keys(Some(true)).unwrap();
        assert!(on.auto_mls);
        assert_eq!(on, GroupKeysPolicy::default().with_auto_mls(true));
        let off = group_keys(Some(false)).unwrap();
        assert_eq!(off, GroupKeysPolicy::default());
        assert!(!GroupKeysPolicy::default().auto_mls, "the switch stays off unless an app turns it on");
    }
}
