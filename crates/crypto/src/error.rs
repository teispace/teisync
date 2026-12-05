//! Crypto errors. Deliberately vague: a failed decryption never says why.

use teisync_foundation::ErrorKind;

/// Why a crypto operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The system's random source failed.
    #[error("random source failed")]
    Random,
    /// Bad lengths or encodings.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// Decryption failed: wrong key or tampered data.
    #[error("decryption failed")]
    Decrypt,
    /// A signature didn't verify.
    #[error("bad signature")]
    Signature,
    /// A chain or log is out of order or broken.
    #[error("broken chain: {0}")]
    Chain(&'static str),
}

impl CryptoError {
    /// The stable error kind.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Random => ErrorKind::Internal,
            Self::Malformed(_) => ErrorKind::Invalid,
            Self::Decrypt | Self::Signature | Self::Chain(_) => ErrorKind::Corrupt,
        }
    }
}
