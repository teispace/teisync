//! Storage errors.

use teisync_foundation::{ChangeId, DeviceId, DeviceSeq, ErrorKind, Seq};

use crate::types::SpaceStatus;

/// Why a storage call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The space doesn't exist in this tenant.
    #[error("space not found")]
    SpaceNotFound,
    /// A space with this id already exists in this tenant.
    #[error("space already exists")]
    SpaceExists,
    /// A membership wasn't as the update expected ([`SpaceUpdate::expect`](crate::SpaceUpdate::expect)): it changed
    /// meanwhile. Nothing was written.
    #[error("a membership changed meanwhile")]
    MemberChanged,
    /// A membership feed's event isn't the next of its stream: `expected` is the next one. One below it was applied
    /// before.
    #[error("the feed expects event {expected}")]
    FeedOrder {
        /// The next event's number.
        expected: u64,
    },
    /// The space doesn't accept writes in its current status.
    #[error("space is {0:?}")]
    NotWritable(SpaceStatus),
    /// A change id the space has already stored was committed again. The engine dedupes first, so this is a race.
    #[error("change {0} is already stored")]
    DuplicateChange(ChangeId),
    /// A device sequence isn't exactly one past the last one stored for that device.
    #[error("device {device} sent device_seq {got}, expected {expected}")]
    DeviceSeqGap {
        /// The device.
        device: DeviceId,
        /// The one expected.
        expected: DeviceSeq,
        /// The one sent.
        got: DeviceSeq,
    },
    /// The batch or one value is over the backend's limits.
    #[error("too large: {0}")]
    TooLarge(String),
    /// The requested position was pruned; the device must bootstrap again.
    #[error("changes below seq {floor} were pruned")]
    Pruned {
        /// The lowest seq still kept.
        floor: Seq,
    },
    /// The call breaks a rule.
    #[error("{0}")]
    Invalid(String),
    /// Stored data couldn't be decoded.
    #[error("stored data is damaged: {0}")]
    Corrupt(String),
    /// The file no space holds yet is bound to another account's upload
    /// ([`SyncStore::blob_claim`](crate::SyncStore::blob_claim)): only that account may commit it. Nothing was written.
    #[error("the file is another account's upload")]
    BlobTaken,
    /// A limit the app's backend set was reached (design §8.3); the message starts with `limit_reached`.
    #[error("{0}")]
    LimitReached(String),
    /// The database failed. `kind` says whether to retry (serialisation conflicts, lost connections).
    #[error("{kind}: {source}")]
    Backend {
        /// What a caller can do.
        kind: ErrorKind,
        /// The database's error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

impl StoreError {
    /// A database error of the given kind.
    pub fn backend(kind: ErrorKind, source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Backend { kind, source: source.into() }
    }

    /// The stable error kind.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::SpaceNotFound => ErrorKind::NotFound,
            Self::SpaceExists | Self::DuplicateChange(_) | Self::MemberChanged | Self::FeedOrder { .. } => {
                ErrorKind::Conflict
            }
            Self::NotWritable(_) | Self::BlobTaken => ErrorKind::Forbidden,
            Self::DeviceSeqGap { .. } | Self::Invalid(_) => ErrorKind::Invalid,
            Self::TooLarge(_) => ErrorKind::TooLarge,
            Self::Pruned { .. } => ErrorKind::MustResync,
            Self::Corrupt(_) => ErrorKind::Corrupt,
            Self::LimitReached(_) => ErrorKind::Quota,
            Self::Backend { kind, .. } => *kind,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(StoreError::SpaceNotFound.kind(), ErrorKind::NotFound);
        assert_eq!(StoreError::Pruned { floor: Seq(3) }.kind(), ErrorKind::MustResync);
        assert_eq!(StoreError::NotWritable(SpaceStatus::Frozen).kind(), ErrorKind::Forbidden);
        assert_eq!(StoreError::LimitReached("limit_reached".into()).kind(), ErrorKind::Quota);
        assert_eq!(StoreError::BlobTaken.kind(), ErrorKind::Forbidden);
        let e = StoreError::backend(ErrorKind::Retry, "serialization failure");
        assert_eq!(e.kind(), ErrorKind::Retry);
        assert_eq!(e.to_string(), "retry: serialization failure");
    }
}
