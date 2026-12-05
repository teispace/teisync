//! What can go wrong reading protocol bytes or turning messages into engine types.

use teisync_foundation::ErrorKind;

/// A frame or message that can't be read, or that breaks a rule of the protocol.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtoError {
    /// An id field doesn't hold exactly 16 bytes.
    #[error("{field} has {len} bytes, expected 16")]
    IdLength {
        /// The message field.
        field: &'static str,
        /// The length found.
        len: usize,
    },
    /// A required field or oneof is unset (or holds a kind from a newer protocol).
    #[error("{0} is missing")]
    Missing(&'static str),
    /// An enum field holds a value this build doesn't know.
    #[error("{field} has unknown value {value}")]
    UnknownEnum {
        /// The message field.
        field: &'static str,
        /// The raw value.
        value: i32,
    },
    /// A field has the wrong length or a number out of range.
    #[error("{0} has the wrong length or is out of range")]
    Bad(&'static str),
    /// An op the merge crate has but this protocol version can't carry.
    #[error("op not supported by protocol v1")]
    UnsupportedOp,
    /// The protobuf bytes are malformed.
    #[error("malformed protobuf: {0}")]
    Decode(String),
    /// The frame header names an encoding this build doesn't know.
    #[error("unknown frame encoding {0}")]
    Encoding(u8),
    /// The frame is empty.
    #[error("empty frame")]
    Empty,
    /// The compressed body can't be decompressed.
    #[error("bad compressed frame: {0}")]
    Decompress(String),
    /// The frame, once decoded, would be larger than the limit.
    #[error("frame exceeds {limit} bytes")]
    TooLarge {
        /// The limit in bytes.
        limit: usize,
    },
}

impl ProtoError {
    /// The stable error kind: always `invalid`, since the peer sent bytes that break the protocol.
    pub const fn kind(&self) -> ErrorKind {
        ErrorKind::Invalid
    }
}

impl From<prost::DecodeError> for ProtoError {
    fn from(e: prost::DecodeError) -> Self {
        Self::Decode(e.to_string())
    }
}
