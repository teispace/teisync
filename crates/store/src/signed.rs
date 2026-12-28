//! Signed records (design §7.8): in a `signed = true` collection, the device that creates a record signs what the
//! create wrote, and the store keeps the signature in the collection's signature field, part of the create. It is
//! an ordinary value from there on: snapshots, compaction, moves, exports and local copies carry it as they carry any
//! field. The store doesn't hold keys: the client gives it a [`RecordSigner`] ([`Store::set_record_signer`]).
//!
//! What is signed (the canonical record): the collection, the record id, the create's time and, for each field the
//! create wrote that a signature covers ([`teisync_schema::Field::signable`]), the value the record shows right after
//! the create. Not the space, so a moved record keeps its signature. Later edits don't re-sign: a reader compares the
//! signed values with the record as it is.

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{CollectionId, FieldTag, RecordId, SpaceId, Value};
use teisync_merge::Record;
use teisync_schema::{CollectionKind, sqlite};

use crate::codec::dec;
use crate::sql::Cached;
use crate::{Store, StoreError};

/// Signs the records of `signed` collections as this device creates them: the device's keys, held by the client.
pub trait RecordSigner: Send + Sync {
    /// The bundle a record's signature field holds: this device's signature over `values` (field tag and value,
    /// sorted by tag) of record `rec` in collection `coll`, created at `signed_ms` (Unix ms), with its certificate.
    /// An error refuses the write.
    fn sign(
        &self,
        coll: CollectionId,
        rec: RecordId,
        signed_ms: u64,
        values: &[(FieldTag, Value)],
    ) -> Result<Vec<u8>, String>;
}

impl Store {
    /// Gives the store this device's [`RecordSigner`] (or takes it away): without one, a create in a `signed`
    /// collection is refused.
    pub fn set_record_signer(&mut self, signer: Option<std::sync::Arc<dyn RecordSigner>>) {
        self.signer = signer;
    }

    /// A record's merged state as this device holds it (also when in Trash): every field by tag, those this schema
    /// doesn't know too. For checks that need the values themselves, such as a record's signature.
    pub fn record_state(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<Option<Record>, StoreError> {
        let c = self
            .schema
            .collection(coll)
            .filter(|c| c.kind != CollectionKind::Kv)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })?;
        let meta: Option<Option<Vec<u8>>> = self
            .conn
            .row(
                &format!("SELECT _meta FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)),
                params![space.as_bytes(), id.as_bytes()],
                |r| r.get(0),
            )
            .optional()?;
        meta.flatten().map(|b| dec::<Record>(&b)).transpose()
    }
}
