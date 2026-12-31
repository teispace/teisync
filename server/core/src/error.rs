//! Errors for one request.

use teisync_fieldkeys::CipherError;
use teisync_foundation::{ErrorKind, Seq};
use teisync_storage::StoreError;

use crate::ReadsFull;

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
    /// The key of an encrypted field couldn't be made, opened or destroyed (design §7.7). Never an answer about the data:
    /// the request can be sent again once the key service is right. The source says why, for the server's log.
    #[error("a key for encrypted fields isn't available")]
    FieldKey(#[from] CipherError),
    /// A change couldn't be encoded.
    #[error("couldn't encode a change")]
    Encode,
    /// The device was removed from its account: it stays out, whatever token it holds, and is told so, to stop for
    /// good (design §8b).
    #[error("unauthorized: this device was removed")]
    DeviceRevoked,
    /// The node holds all it may for reads (design §8.4), and no room came free in time: ask again after its wait.
    #[error(transparent)]
    ReadsFull(#[from] ReadsFull),
}

impl CoreError {
    /// What the client can do about it.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Store(e) => e.kind(),
            Self::Refused(k, _) => *k,
            Self::Protocol(_) => ErrorKind::Invalid,
            Self::Corrupt(_) => ErrorKind::Corrupt,
            Self::FieldKey(_) => ErrorKind::Retry,
            Self::Encode => ErrorKind::Internal,
            Self::DeviceRevoked => ErrorKind::Unauthorized,
            Self::ReadsFull(_) => ErrorKind::Quota,
        }
    }
}
