//! teisync for Rust apps: a local-first database that syncs.
//!
//! ```no_run
//! # async fn demo(schema: std::sync::Arc<teisync::Schema>) -> Result<(), teisync::Error> {
//! use teisync::{Client, Config, WsTransport};
//! let client = Client::open(
//!     Config::new(schema).path("app.db").token("<jwt>"),
//!     WsTransport::new("wss://sync.example.com/v1/sync"),
//! )?;
//! client.start();
//! let space = teisync::SpaceId::new_v7(1);
//! let (note, _) = client.write(space, |w| w.create("note", [("body", "hi".into())]))?;
//! let row = client.read(|s| s.get(space, "note", note))?;
//! # let _ = row; Ok(()) }
//! ```
//!
//! Writes commit locally at once and wait in the outbox; a background task (on the caller's Tokio runtime)
//! keeps one connection to the server, pushes the outbox, pulls other devices' changes and reconnects with backoff.

mod driver;
mod transport;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

pub use teisync_client::SyncStatus;
pub use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, ErrorKind, RecordId, Seq, SpaceId, SystemClock, Value,
};
pub use teisync_schema::Schema;
pub use teisync_store::{ChangeTags, Row, Store, StoreError, Writer};
use tokio::sync::{broadcast, mpsc, watch};
#[cfg(feature = "ws")]
pub use transport::WsTransport;
pub use transport::{BoxFuture, Link, Transport};

/// What went wrong.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The local database.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// `Client::open` was called outside a Tokio runtime.
    #[error("teisync needs a Tokio runtime")]
    NoRuntime,
}

impl Error {
    /// What the caller can do about it.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Store(e) => e.kind(),
            Self::NoRuntime => ErrorKind::Internal,
        }
    }
}

/// How to open a client.
#[derive(Clone)]
pub struct Config {
    schema: Arc<Schema>,
    path: Option<PathBuf>,
    token: String,
    build: String,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config").field("path", &self.path).field("build", &self.build).finish_non_exhaustive()
    }
}

impl Config {
    /// An in-memory database for `schema` (set [`Config::path`] to keep data).
    pub fn new(schema: Arc<Schema>) -> Self {
        Self {
            schema,
            path: None,
            token: String::new(),
            build: concat!("teisync-rust/", env!("CARGO_PKG_VERSION")).into(),
            clock: Arc::new(SystemClock),
        }
    }

    /// The database file.
    #[must_use]
    pub fn path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// The sign-in token sent in the handshake.
    #[must_use]
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    /// The app's build, such as `myapp-ios/2.3.1`, for server logs and upgrade checks.
    #[must_use]
    pub fn build(mut self, build: impl Into<String>) -> Self {
        self.build = build.into();
        self
    }

    /// The wall clock (tests use a fake one).
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

/// Commands for the background task.
#[derive(Debug)]
pub(crate) enum Cmd {
    Start,
    Stop,
    Wrote(SpaceId),
    Token(String),
}

/// A local database that syncs. Cheap to clone; the background task ends when the last clone is dropped.
#[derive(Clone, Debug)]
pub struct Client {
    store: Arc<Mutex<Store>>,
    cmds: mpsc::UnboundedSender<Cmd>,
    status: watch::Receiver<SyncStatus>,
    changes: broadcast::Sender<ChangeTags>,
}

impl Client {
    /// Opens the database and starts the background task (stopped until [`Client::start`]).
    pub fn open(config: Config, transport: impl Transport) -> Result<Self, Error> {
        let rt = tokio::runtime::Handle::try_current().map_err(|_| Error::NoRuntime)?;
        let mut store = match &config.path {
            Some(p) => Store::open(p, config.schema.clone(), config.clock.clone())?,
            None => Store::open_in_memory(config.schema.clone(), config.clock.clone())?,
        };
        let (changes, _) = broadcast::channel(256);
        let tx = changes.clone();
        store.on_change(move |tags| {
            let _ = tx.send(tags.clone());
        });
        let seed = u64::from_le_bytes(store.device_id().as_bytes()[..8].try_into().unwrap_or_default());
        let store = Arc::new(Mutex::new(store));
        let (cmds, rx) = mpsc::unbounded_channel();
        let (status_tx, status) = watch::channel(SyncStatus::Stopped);
        let d = driver::Driver::new(
            store.clone(),
            Arc::new(transport),
            config.clock,
            &config.token,
            &config.build,
            seed,
            status_tx,
        );
        rt.spawn(d.run(rx));
        Ok(Self { store, cmds, status, changes })
    }

    /// Starts syncing.
    pub fn start(&self) {
        let _ = self.cmds.send(Cmd::Start);
    }

    /// Stops syncing and closes the connection; local reads and writes keep working.
    pub fn stop(&self) {
        let _ = self.cmds.send(Cmd::Stop);
    }

    /// Replaces the sign-in token (used from the next handshake).
    pub fn set_token(&self, token: impl Into<String>) {
        let _ = self.cmds.send(Cmd::Token(token.into()));
    }

    /// Writes in one local transaction; the change syncs in the background.
    pub fn write<R>(
        &self,
        space: SpaceId,
        f: impl FnOnce(&mut Writer<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Option<ChangeId>), Error> {
        let out = self.store.lock().unwrap_or_else(PoisonError::into_inner).write(space, f)?;
        if out.1.is_some() {
            let _ = self.cmds.send(Cmd::Wrote(space));
        }
        Ok(out)
    }

    /// Reads from the local database.
    pub fn read<R>(&self, f: impl FnOnce(&Store) -> Result<R, StoreError>) -> Result<R, Error> {
        Ok(f(&self.store.lock().unwrap_or_else(PoisonError::into_inner))?)
    }

    /// The sync status, live.
    pub fn status(&self) -> watch::Receiver<SyncStatus> {
        self.status.clone()
    }

    /// What changed, after every local write and every applied batch from the server (re-run queries that use
    /// these collections).
    pub fn changes(&self) -> broadcast::Receiver<ChangeTags> {
        self.changes.subscribe()
    }
}
