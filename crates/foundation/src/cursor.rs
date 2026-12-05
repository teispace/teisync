//! A device's sync position in one space or bucket. Design §3: opaque, versioned bytes
//! `{version, backend_epoch, seq}`. Devices store it without interpreting it; only the server and the client
//! state machine read it.

use crate::seq::Seq;

const VERSION: u8 = 1;
const LEN: usize = 1 + 16 + 8;

/// Where a device is in a space's log, tied to the server database it came from.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Cursor {
    /// Random id of the server database (changes when a server is restored from a backup).
    pub backend_epoch: [u8; 16],
    /// The last space sequence number applied.
    pub seq: Seq,
}

/// Bytes that aren't a cursor this version understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CursorError {
    /// Wrong length.
    #[error("cursor has {0} bytes, expected {LEN}")]
    Length(usize),
    /// A newer cursor format.
    #[error("cursor version {0} is not supported")]
    Version(u8),
}

impl Cursor {
    /// A cursor at `seq` on the server database `backend_epoch`.
    pub const fn new(backend_epoch: [u8; 16], seq: Seq) -> Self {
        Self { backend_epoch, seq }
    }

    /// The opaque wire and storage form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEN);
        out.push(VERSION);
        out.extend_from_slice(&self.backend_epoch);
        out.extend_from_slice(&self.seq.0.to_be_bytes());
        out
    }

    /// Reads the opaque form.
    pub fn decode(bytes: &[u8]) -> Result<Self, CursorError> {
        if bytes.len() != LEN {
            return Err(CursorError::Length(bytes.len()));
        }
        if bytes[0] != VERSION {
            return Err(CursorError::Version(bytes[0]));
        }
        let mut epoch = [0u8; 16];
        epoch.copy_from_slice(&bytes[1..17]);
        let mut seq = [0u8; 8];
        seq.copy_from_slice(&bytes[17..25]);
        Ok(Self { backend_epoch: epoch, seq: Seq(u64::from_be_bytes(seq)) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_errors() {
        let c = Cursor::new([7; 16], Seq(42));
        assert_eq!(Cursor::decode(&c.encode()), Ok(c));
        assert_eq!(Cursor::decode(&[1, 2]), Err(CursorError::Length(2)));
        let mut bad = c.encode();
        bad[0] = 9;
        assert_eq!(Cursor::decode(&bad), Err(CursorError::Version(9)));
    }
}
