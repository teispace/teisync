//! Subscriptions and windows (design §6.3, §6.4): ranked lists of records the device keeps as a cache, such as a
//! social feed. They survive restarts, so a feed reads offline with "loaded 2 h ago".
//!
//! A window's records come with their current server state; the device takes it as the record's base (the server
//! is the authority in server spaces) and replays its own pending changes on top, so a like queued offline still
//! shows.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{CollectionId, RecordId, SpaceId, Value};
use teisync_merge::Record;

use crate::codec::{dec, enc};
use crate::read::Row;
use crate::store::{pending_of, rebuild_records, save_base};
use crate::{ChangeTags, Store, StoreError};

/// A subscription and the last window the server sent for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Window {
    /// The subscription.
    pub id: u64,
    /// The stream's name.
    pub stream: String,
    /// Its parameters.
    pub params: BTreeMap<String, Value>,
    /// The space its records are in, once the server answered.
    pub space: Option<SpaceId>,
    /// The list's version (0 before the first answer).
    pub list_version: u64,
    /// When the list was last received (Unix ms; 0 before the first answer).
    pub updated_ms: u64,
    /// Why the server refused the subscription, if it did.
    pub error: Option<String>,
    /// The records, in order, as visible on this device.
    pub rows: Vec<Row>,
}

/// A subscription to (re)send.
#[derive(Clone, Debug, PartialEq)]
pub struct Subscription {
    /// Its id.
    pub id: u64,
    /// The stream.
    pub stream: String,
    /// Its parameters.
    pub params: BTreeMap<String, Value>,
}

type Ids = Vec<(u32, [u8; 16])>;

impl Store {
    /// Subscribes to `stream` with `params`; the same pair returns the same id.
    pub fn subscribe(&mut self, stream: &str, params: &BTreeMap<String, Value>) -> Result<u64, StoreError> {
        let p = enc(params)?;
        self.conn.execute(
            "INSERT INTO _ts_sub (stream, params) VALUES (?1, ?2) ON CONFLICT (stream, params) DO NOTHING",
            params![stream, p],
        )?;
        let id: i64 = self.conn.query_row(
            "SELECT id FROM _ts_sub WHERE stream = ?1 AND params = ?2",
            params![stream, p],
            |r| r.get(0),
        )?;
        Ok(u64::try_from(id).unwrap_or_default())
    }

    /// Ends a subscription and forgets its list (the records stay until evicted).
    pub fn unsubscribe(&mut self, id: u64) -> Result<(), StoreError> {
        self.conn.execute("DELETE FROM _ts_sub WHERE id = ?1", params![i64::try_from(id).unwrap_or(-1)])?;
        Ok(())
    }

    /// Every subscription, to send after connecting.
    pub fn subscriptions(&self) -> Result<Vec<Subscription>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT id, stream, params FROM _ts_sub ORDER BY id")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
        rows.map(|row| {
            let (id, stream, params) = row?;
            Ok(Subscription { id: u64::try_from(id).unwrap_or_default(), stream, params: dec(&params)? })
        })
        .collect()
    }

    /// Takes a window from the server. An older list version than the one held is ignored.
    pub fn apply_window(
        &mut self,
        id: u64,
        space: SpaceId,
        list_version: u64,
        ids: &[(CollectionId, RecordId)],
        records: &[Record],
    ) -> Result<ChangeTags, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let held: Option<i64> = tx
            .query_row(
                "SELECT list_version FROM _ts_sub WHERE id = ?1",
                params![i64::try_from(id).unwrap_or(-1)],
                |r| r.get(0),
            )
            .optional()?;
        let Some(held) = held else { return Ok(ChangeTags::default()) };
        if u64::try_from(held).unwrap_or_default() > list_version {
            return Ok(ChangeTags::default());
        }
        let keys: Vec<_> = records.iter().map(|r| (r.coll, r.id)).collect();
        for r in records {
            save_base(&tx, space, r)?;
        }
        let pending = pending_of(&tx, space)?;
        let tags = rebuild_records(&tx, &self.schema, space, &pending, keys)?;
        let list: Ids = ids.iter().map(|(c, r)| (c.0, *r.as_bytes())).collect();
        tx.execute(
            "UPDATE _ts_sub SET space = ?2, list_version = ?3, ids = ?4, updated_ms = ?5, error = NULL WHERE id = ?1",
            params![
                i64::try_from(id).unwrap_or(-1),
                space.as_bytes(),
                i64::try_from(list_version).unwrap_or(i64::MAX),
                enc(&list)?,
                i64::try_from(now).unwrap_or(i64::MAX)
            ],
        )?;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// The server refused a subscription.
    pub fn window_error(&mut self, id: u64, message: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE _ts_sub SET error = ?2 WHERE id = ?1",
            params![i64::try_from(id).unwrap_or(-1), message],
        )?;
        Ok(())
    }

    /// A subscription's list with its records as this device shows them (records not on the device are skipped).
    pub fn window(&self, id: u64) -> Result<Option<Window>, StoreError> {
        type Raw = (String, Vec<u8>, Option<Vec<u8>>, i64, Option<Vec<u8>>, i64, Option<String>);
        let raw: Option<Raw> = self
            .conn
            .query_row(
                "SELECT stream, params, space, list_version, ids, updated_ms, error FROM _ts_sub WHERE id = ?1",
                params![i64::try_from(id).unwrap_or(-1)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()?;
        let Some((stream, params, space, list_version, ids, updated_ms, error)) = raw else { return Ok(None) };
        let space =
            space.map(|b| SpaceId::from_slice(&b).ok_or_else(|| StoreError::Corrupt("space id".into()))).transpose()?;
        let ids: Ids = ids.map(|b| dec(&b)).transpose()?.unwrap_or_default();
        let mut rows = Vec::with_capacity(ids.len());
        if let Some(space) = space {
            for (coll, rec) in ids {
                let Some(name) = self.schema.by_id(CollectionId(coll)).map(|c| c.name.clone()) else { continue };
                if let Some(row) = self.get(space, &name, RecordId::from_bytes(rec))? {
                    rows.push(row);
                }
            }
        }
        Ok(Some(Window {
            id,
            stream,
            params: dec(&params)?,
            space,
            list_version: u64::try_from(list_version).unwrap_or_default(),
            updated_ms: u64::try_from(updated_ms).unwrap_or_default(),
            error,
            rows,
        }))
    }
}
