//! Store errors.

use teisync_foundation::ErrorKind;

/// Why a store call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// SQLite failed.
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    /// Stored state couldn't be decoded.
    #[error("stored state is damaged: {0}")]
    Corrupt(String),
    /// The name isn't in the schema.
    #[error("unknown {what} `{name}`")]
    Unknown {
        /// "collection" or "field".
        what: &'static str,
        /// The name asked for.
        name: String,
    },
    /// The call breaks a rule (a write to a retired field, raw SQL that writes…).
    #[error("{0}")]
    Invalid(String),
    /// The write is too much for one change ([`teisync_merge::MAX_CHANGE_OPS`]): write fewer records at a time.
    #[error("{0}")]
    TooLarge(String),
    /// A merge refused an op.
    #[error("op refused: {0}")]
    Apply(#[from] teisync_merge::ApplyError),
    /// The record left Trash for good: its collection's `retention_days` passed since its delete (design §6.5), so
    /// it can't be restored.
    #[error("{collection} {id} left Trash for good (retention_days) and can't be restored")]
    Expired {
        /// The collection.
        collection: String,
        /// The record.
        id: teisync_foundation::RecordId,
    },
    /// A file of the database couldn't be removed (a wipe).
    #[error("file: {0}")]
    File(#[from] std::io::Error),
    /// A store key was given, but the linked SQLite has no encryption codec: link SQLCipher or SQLite3 Multiple
    /// Ciphers, or open without a key. The store fails closed rather than keep the data in the clear.
    #[error("a store key was given, but the linked SQLite can't encrypt")]
    NoCipher,
    /// The store key doesn't open the database: the key is wrong, or the file isn't encrypted.
    #[error("the store key doesn't open the database (wrong key, or a file that isn't encrypted)")]
    WrongKey,
}

impl StoreError {
    /// The stable error kind.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Db(rusqlite::Error::SqliteFailure(e, _))
                if matches!(e.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) =>
            {
                ErrorKind::Retry
            }
            Self::Db(_) | Self::File(_) => ErrorKind::Io,
            Self::Corrupt(_) => ErrorKind::Corrupt,
            Self::Unknown { .. } | Self::Expired { .. } => ErrorKind::NotFound,
            Self::Invalid(_) | Self::Apply(_) | Self::WrongKey => ErrorKind::Invalid,
            Self::NoCipher => ErrorKind::Unsupported,
            Self::TooLarge(_) => ErrorKind::TooLarge,
        }
    }
}
