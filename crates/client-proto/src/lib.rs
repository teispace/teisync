//! The client API (design §11.1): the `teisync.client.v1` messages that every language SDK exchanges with the
//! engine through the `tsync_v1_*` C ABI (`teisync-capi`).
//!
//! `proto/teisync/client/v1/client.proto` is the source of truth; method ids, error codes and field numbers are
//! frozen and append-only. Values reuse `teisync.sync.v1.ValueMsg` from [`teisync_proto`].

use teisync_foundation::ErrorKind;

/// The generated `teisync.client.v1` types.
#[allow(
    missing_docs,
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    clippy::doc_markdown,
    rustdoc::all
)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/teisync.client.v1.rs"));
}

pub use teisync_proto::pb::{ValueList, ValueMap, ValueMsg};

impl From<ErrorKind> for pb::ErrorCode {
    fn from(k: ErrorKind) -> Self {
        // The numbers are the sync protocol's, so one table serves both.
        Self::try_from(teisync_proto::pb::ErrorCode::from(k) as i32).unwrap_or(Self::Internal)
    }
}

impl pb::Error {
    /// An error reply of `kind` with a developer-facing message.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { code: pb::ErrorCode::from(kind).into(), message: message.into(), retry_after_ms: 0 }
    }

    /// The same error, telling the app how long the server asked it to wait before trying again (0 for no wait).
    #[must_use]
    pub fn with_retry_after_ms(mut self, ms: u64) -> Self {
        self.retry_after_ms = ms;
        self
    }
}
