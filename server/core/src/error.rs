//! Errors for one request.

use teisync_foundation::{ErrorKind, Seq};
use teisync_storage::StoreError;

/// Why a request failed. The connection stays open; send [`CoreError::kind`] to the client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoreError {
    /// The storage backend failed or refused.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Refused by a rule.
    #[error("{0}: {1}")]
    Refused(ErrorKind, String),
    /// The client broke the protocol.
    #[error("protocol: {0}")]
    Protocol(&'static str),
    /// A stored change can't be read.
    #[error("stored change {0:?} is damaged")]
    Corrupt(Seq),
    /// A change couldn't be encoded.
    #[error("couldn't encode a change")]
    Encode,
}

impl CoreError {
    /// What the client can do about it.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Store(e) => e.kind(),
            Self::Refused(k, _) => *k,
            Self::Protocol(_) => ErrorKind::Invalid,
            Self::Corrupt(_) => ErrorKind::Corrupt,
            Self::Encode => ErrorKind::Internal,
        }
    }
}
