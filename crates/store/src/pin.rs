//! Pinned records (design §6.3): a person keeps a record on this device for offline use. A pin keeps it through
//! the evictions that come with time (load by recency, a stream's `since` window, the window TTL); it never keeps
//! what the account can no longer read, nor a record the server emptied from Trash. Pinning a record this device
//! let go of for its age marks it due, so it comes back without being opened.

use rusqlite::params;
use teisync_foundation::{RecordId, SpaceId};

use crate::{ChangeTags, Store, StoreError};

impl Store {
    /// Pins a record of the table collection `coll`, so time no longer evicts it from this device. Pinning a
    /// record twice is a no-op. The record need not be on the device yet; one evicted for its age is due to come
    /// back ([`Store::due_fetches`]).
    pub fn pin(&mut self, space: SpaceId, coll: &str, id: RecordId) -> Result<(), StoreError> {
        let c = self.pinnable(coll)?;
        let p = params![space.as_bytes(), c, id.as_bytes()];
        self.conn.execute("INSERT OR IGNORE INTO _ts_pin (space, coll, id) VALUES (?1, ?2, ?3)", p)?;
        if self.conn.execute("UPDATE _ts_evicted SET due = 1 WHERE space = ?1 AND coll = ?2 AND id = ?3", p)? > 0 {
            let mut tags = ChangeTags::default();
            tags.record(space, teisync_foundation::CollectionId(c), id);
            self.notify(&tags);
        }
        Ok(())
    }

    /// Unpins a record. If time would have evicted it already, it goes now; returns what went.
    pub fn unpin(&mut self, space: SpaceId, coll: &str, id: RecordId) -> Result<ChangeTags, StoreError> {
        let c = self.pinnable(coll)?;
        let n = self.conn.execute(
            "DELETE FROM _ts_pin WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![space.as_bytes(), c, id.as_bytes()],
        )?;
        if n == 0 {
            return Ok(ChangeTags::default());
        }
        let mut tags = self.evict_aged()?;
        tags.merge(self.evict_windows()?);
        tags.merge(self.evict_old()?);
        Ok(tags)
    }

    /// The records pinned in `space`, as `(collection, id)`, by collection then id.
    pub fn pinned(&self, space: SpaceId) -> Result<Vec<(String, RecordId)>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT coll, id FROM _ts_pin WHERE space = ?1 ORDER BY coll, id")?;
        let rows = st.query_map([space.as_bytes()], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (c, i) = row?;
            let id = RecordId::from_slice(&i).ok_or_else(|| StoreError::Corrupt("pinned record id".into()))?;
            // A collection retired from the schema leaves its pins behind; they no longer name anything.
            if let Some(c) = self.schema.by_id(teisync_foundation::CollectionId(c)) {
                out.push((c.name.clone(), id));
            }
        }
        Ok(out)
    }

    /// Whether a record is pinned.
    pub fn is_pinned(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<bool, StoreError> {
        let c = self.pinnable(coll)?;
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM _ts_pin WHERE space = ?1 AND coll = ?2 AND id = ?3)",
            params![space.as_bytes(), c, id.as_bytes()],
            |r| r.get(0),
        )?)
    }

    fn pinnable(&self, coll: &str) -> Result<u32, StoreError> {
        let c = self
            .schema
            .collection(coll)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })?;
        if c.log_only() {
            return Err(StoreError::Invalid(format!("collection `{coll}` has no records to pin")));
        }
        Ok(c.id.0)
    }
}
