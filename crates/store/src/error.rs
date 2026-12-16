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
    /// A merge refused an op.
    #[error("op refused: {0}")]
    Apply(#[from] teisync_merge::ApplyError),
    /// A file of the database couldn't be removed (a wipe).
    #[error("file: {0}")]
    File(#[from] std::io::Error),
    /// A document didn't fit the schema or its format (an export read back).
    #[error(transparent)]
    Schema(#[from] teisync_schema::SchemaError),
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
            Self::Unknown { .. } => ErrorKind::NotFound,
            Self::Invalid(_) | Self::Apply(_) | Self::Schema(_) => ErrorKind::Invalid,
        }
    }
}
