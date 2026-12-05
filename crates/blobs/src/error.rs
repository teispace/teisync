//! The crate's error type and its mapping to the stable [`ErrorKind`].

use teisync_foundation::ErrorKind;

/// Why a blob operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BlobError {
    /// Reading the input failed.
    #[error("reading the file failed: {0}")]
    Io(#[from] std::io::Error),
    /// Stored bytes are damaged, tampered with, or opened with the wrong key: an address, tag or hash didn't match.
    #[error("blob data is corrupt: {0}")]
    Corrupt(&'static str),
    /// The input breaks a rule (with details in the message).
    #[error("invalid blob input: {0}")]
    Invalid(String),
    /// Over a size limit (an inline blob over 16 KiB, a file with too many chunks).
    #[error("blob is too large: {0}")]
    TooLarge(&'static str),
    /// The encoding has a version this build doesn't know.
    #[error("unknown blob reference version {0}")]
    UnknownVersion(u8),
    /// The operating system's random source failed.
    #[error("random source failed")]
    Random,
    /// A crypto primitive refused its input (a bug).
    #[error("internal blob error: {0}")]
    Internal(&'static str),
}

impl BlobError {
    /// The stable kind the wire and every SDK map to codes.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Io(_) => ErrorKind::Io,
            Self::Corrupt(_) => ErrorKind::Corrupt,
            Self::Invalid(_) => ErrorKind::Invalid,
            Self::TooLarge(_) => ErrorKind::TooLarge,
            Self::UnknownVersion(_) => ErrorKind::UpgradeRequired,
            Self::Random | Self::Internal(_) => ErrorKind::Internal,
        }
    }
}

/// Shorthand for results in this crate.
pub type Result<T, E = BlobError> = std::result::Result<T, E>;
