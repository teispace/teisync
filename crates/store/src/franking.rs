//! Message franking on the device (design §7.6): the server's tag for each franked message this device received,
//! kept in `_ts_franking` by `(space, record)` with the commitment it covers, so the app can hand both to a report.

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{RecordId, SpaceId};

use crate::sql::Cached;
use crate::{Store, StoreError};

/// A received message's franking: the sender's commitment and the server's tag on it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Franked {
    /// The franked record.
    pub record: RecordId,
    /// The sender's commitment to the plaintext (also in the record's franking field).
    pub commitment: [u8; 32],
    /// The server's tag binding the commitment to the space, the sender and the record.
    pub tag: [u8; 32],
}

impl Store {
    /// Keeps the franking of messages received in `space`; a later one for the same record (an edit) replaces it.
    pub fn put_franking(&mut self, space: SpaceId, franked: &[Franked]) -> Result<(), StoreError> {
        if franked.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for f in franked {
            tx.exec(
                "INSERT OR REPLACE INTO _ts_franking (space, id, commitment, tag) VALUES (?1, ?2, ?3, ?4)",
                params![space.as_bytes(), f.record.as_bytes(), f.commitment.as_slice(), f.tag.as_slice()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The franking of a message received in `space`, if the server tagged it.
    pub fn franking(&self, space: SpaceId, record: RecordId) -> Result<Option<Franked>, StoreError> {
        let row = self
            .conn
            .row(
                "SELECT commitment, tag FROM _ts_franking WHERE space = ?1 AND id = ?2",
                params![space.as_bytes(), record.as_bytes()],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(c, t)| Some(Franked { record, commitment: c.try_into().ok()?, tag: t.try_into().ok()? })))
    }
}
