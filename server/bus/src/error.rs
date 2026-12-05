//! Bus errors and their mapping to the shared [`ErrorKind`] vocabulary.

use teisync_foundation::ErrorKind;

/// Why a bus call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BusError {
    /// The connection to the bus backend failed or is being re-established. Retry with backoff.
    #[error("bus connection: {0}")]
    Connection(String),
    /// The bus has shut down.
    #[error("bus closed")]
    Closed,
    /// A frame on the bus could not be decoded.
    #[error("malformed bus frame: {0}")]
    Malformed(String),
    /// The backend refused the request for a reason other than the connection.
    #[error("bus backend: {0}")]
    Backend(String),
}

impl BusError {
    /// What the caller can do about it: connection problems (and a closing bus) are [`ErrorKind::Retry`].
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::Connection(_) | Self::Closed => ErrorKind::Retry,
            Self::Malformed(_) => ErrorKind::Corrupt,
            Self::Backend(_) => ErrorKind::Internal,
        }
    }
}

#[cfg(feature = "valkey")]
impl From<redis::RedisError> for BusError {
    fn from(e: redis::RedisError) -> Self {
        if e.is_io_error() || e.is_connection_dropped() || e.is_connection_refusal() || e.is_timeout() {
            Self::Connection(e.to_string())
        } else {
            Self::Backend(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(BusError::Connection("x".into()).kind(), ErrorKind::Retry);
        assert_eq!(BusError::Closed.kind(), ErrorKind::Retry);
        assert_eq!(BusError::Malformed("x".into()).kind(), ErrorKind::Corrupt);
        assert_eq!(BusError::Backend("x".into()).kind(), ErrorKind::Internal);
    }
}
