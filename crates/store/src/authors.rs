//! Who wrote a record (design §14.1, G1): a record's `created` and `updated` stamps carry a device, and the device
//! maps to its account.
//!
//! - Private spaces: the account identity whose device certificate this device verified in the space's key log
//!   (`_ts_key_device.account`). The server's account ids aren't attested there, so the author is the identity key,
//!   the name members already go by.
//! - Readable and server spaces: the account the server bound the device to when it first took a change of the
//!   device's in the space, as the server lists it (`GET /v1/spaces/{space}/authors`), kept in `_ts_author`. A record
//!   written to this device's tables notes its stamps' devices there, unknown until [`Store::set_authors`] names
//!   them; [`Store::unknown_authors`] says which spaces to ask about.
//! - This device's own writes are the signed-in account's ([`Store::account`]) outside private spaces, unless the
//!   server named another (a device id serves one account: signing out wipes the store and the next account gets a
//!   new id).
//!
//! `updated_by` is the account of the record's newest stamp, whatever op it came from and whether or not that op won
//! its field: the last writer.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{AccountId, DeviceId, SpaceId};
use teisync_merge::Record;

use teisync_schema::sqlite;

use crate::codec::dec;
use crate::sql::Cached;
use crate::store::{meta, set_meta};
use crate::{ChangeTags, Store, StoreError};

/// The account behind a record's stamp.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Author {
    /// In readable and server spaces: the account (16 bytes).
    Account(AccountId),
    /// In private spaces: the account's identity key (32 bytes), from the device certificate.
    Identity([u8; 32]),
}

impl Author {
    /// Its bytes: 16 for an account, 32 for an identity key.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Account(a) => a.as_bytes().to_vec(),
            Self::Identity(k) => k.to_vec(),
        }
    }

    /// Reads [`Author::to_bytes`]: an account from 16 bytes, an identity from 32.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b.len() {
            16 => AccountId::from_slice(b).map(Self::Account),
            32 => <[u8; 32]>::try_from(b).ok().map(Self::Identity),
            _ => None,
        }
    }
}

impl std::fmt::Display for Author {
    /// An account as its UUID text, an identity key as lowercase hex.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Account(a) => write!(f, "{a}"),
            Self::Identity(k) => k.iter().try_for_each(|b| write!(f, "{b:02x}")),
        }
    }
}

/// Notes the devices of a record's stamps in `_ts_author` (unknown until named). The newest stamp's device just
/// wrote: one the server named no account for before is asked about again, since the server may know it now.
pub(crate) fn note_authors(conn: &Connection, space: SpaceId, rec: &Record) -> Result<(), StoreError> {
    let mut note = conn.prepare_cached("INSERT OR IGNORE INTO _ts_author (space, device) VALUES (?1, ?2)")?;
    if let Some(c) = rec.created.filter(|c| c.device != DeviceId::nil()) {
        note.execute(params![space.as_bytes(), c.device.as_bytes()])?;
    }
    if rec.updated.device != DeviceId::nil() {
        conn.prepare_cached(
            "INSERT INTO _ts_author (space, device) VALUES (?1, ?2) \
             ON CONFLICT (space, device) DO UPDATE SET author = NULL WHERE author = x''",
        )?
        .execute(params![space.as_bytes(), rec.updated.device.as_bytes()])?;
    }
    Ok(())
}

/// Looks up authors for one read, remembering each `(space, device)` it answered.
pub(crate) struct Authors<'s> {
    store: &'s Store,
    account: Option<AccountId>,
    private: HashMap<SpaceId, bool>,
    known: HashMap<(SpaceId, DeviceId), Option<Author>>,
}

impl<'s> Authors<'s> {
    pub(crate) fn new(store: &'s Store) -> Result<Self, StoreError> {
        Ok(Self { store, account: store.account()?, private: HashMap::new(), known: HashMap::new() })
    }

    /// The author of `device`'s writes in `space`, when this device knows it.
    pub(crate) fn of(&mut self, space: SpaceId, device: DeviceId) -> Result<Option<Author>, StoreError> {
        if let Some(a) = self.known.get(&(space, device)) {
            return Ok(*a);
        }
        let private = if let Some(p) = self.private.get(&space) {
            *p
        } else {
            let p = is_private(&self.store.conn, space)?;
            self.private.insert(space, p);
            p
        };
        let conn = &self.store.conn;
        let a = if private {
            let b: Option<Option<Vec<u8>>> = conn
                .row(
                    "SELECT account FROM _ts_key_device WHERE space = ?1 AND device = ?2",
                    params![space.as_bytes(), device.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?;
            b.flatten().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).map(Author::Identity)
        } else {
            let b: Option<Option<Vec<u8>>> = conn
                .row(
                    "SELECT author FROM _ts_author WHERE space = ?1 AND device = ?2",
                    params![space.as_bytes(), device.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?;
            let named = b.flatten().and_then(|b| AccountId::from_slice(&b)).map(Author::Account);
            // This device's own writes are the signed-in account's until the server names it otherwise.
            named.or_else(|| (device == self.store.device_id()).then_some(self.account.map(Author::Account)).flatten())
        };
        self.known.insert((space, device), a);
        Ok(a)
    }

    /// A record's `created_by` and `updated_by`.
    pub(crate) fn of_record(
        &mut self,
        space: SpaceId,
        rec: &Record,
    ) -> Result<(Option<Author>, Option<Author>), StoreError> {
        let created = rec.created.map(|s| self.of(space, s.device)).transpose()?.flatten();
        Ok((created, self.of(space, rec.updated.device)?))
    }
}

fn is_private(conn: &Connection, space: SpaceId) -> Result<bool, StoreError> {
    Ok(conn
        .row("SELECT private FROM _ts_key_space WHERE space = ?1", [space.as_bytes()], |r| r.get::<_, i64>(0))
        .optional()?
        .is_some_and(|p| p != 0))
}

impl Store {
    /// Whether this device holds `space` as private (end-to-end encrypted): its authors are identities.
    pub fn space_is_private(&self, space: SpaceId) -> Result<bool, StoreError> {
        is_private(&self.conn, space)
    }

    /// The author of `device`'s writes in `space`, when this device knows it (see the module docs).
    pub fn author(&self, space: SpaceId, device: DeviceId) -> Result<Option<Author>, StoreError> {
        Authors::new(self)?.of(space, device)
    }

    /// Names the accounts devices write for in a readable or server space, as the server lists them (`GET
    /// /v1/spaces/{space}/authors`), and tells listeners about the records they wrote. `asked` are the devices the
    /// caller asked about: those the list leaves out are marked as having no account the server knows (the server
    /// wrote, an account was erased, or the device wrote before the server kept authors), and are asked about again
    /// only after their next write.
    pub fn set_authors(
        &mut self,
        space: SpaceId,
        named: &[(DeviceId, AccountId)],
        asked: &[DeviceId],
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        {
            let mut none = tx.prepare_cached(
                "INSERT INTO _ts_author (space, device, author) VALUES (?1, ?2, x'') \
                 ON CONFLICT (space, device) DO UPDATE SET author = x'' WHERE author IS NULL",
            )?;
            for d in asked {
                none.execute(params![space.as_bytes(), d.as_bytes()])?;
            }
            let mut set = tx.prepare_cached(
                "INSERT INTO _ts_author (space, device, author) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (space, device) DO UPDATE SET author = excluded.author",
            )?;
            for (d, a) in named {
                set.execute(params![space.as_bytes(), d.as_bytes(), a.as_bytes()])?;
            }
        }
        tx.commit()?;
        // Views showing the records these devices wrote read them again.
        if !named.is_empty() {
            let devices: Vec<DeviceId> = named.iter().map(|(d, _)| *d).collect();
            let tags = self.written_by(space, &devices)?;
            self.notify(&tags);
        }
        Ok(())
    }

    /// The records of `space` whose create or newest stamp `devices` made.
    fn written_by(&self, space: SpaceId, devices: &[DeviceId]) -> Result<ChangeTags, StoreError> {
        let mut tags = ChangeTags::default();
        for c in self.schema.collections.values().filter(|c| !c.log_only()) {
            let mut st =
                self.conn.prepare_cached(&format!("SELECT _meta FROM {} WHERE _space = ?1", sqlite::table_name(c)))?;
            let rows = st.query_map([space.as_bytes()], |r| r.get::<_, Option<Vec<u8>>>(0))?;
            for meta in rows {
                let Some(meta) = meta? else { continue };
                let rec: Record = dec(&meta)?;
                if rec.created.iter().chain([&rec.updated]).any(|s| devices.contains(&s.device)) {
                    tags.record(space, c.id, rec.id);
                }
            }
        }
        Ok(tags)
    }

    /// The readable and server spaces holding records whose authors this device doesn't know yet, each with those
    /// devices (this device's own writes need no asking).
    pub fn unknown_authors(&self) -> Result<Vec<(SpaceId, Vec<DeviceId>)>, StoreError> {
        self.note_older_authors()?;
        let mut st = self.conn.prepare_cached(
            "SELECT a.space, a.device FROM _ts_author a LEFT JOIN _ts_key_space k ON k.space = a.space \
             WHERE a.author IS NULL AND coalesce(k.private, 0) = 0 AND a.device <> ?1 ORDER BY a.space, a.device",
        )?;
        let rows =
            st.query_map([self.device_id().as_bytes()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out: Vec<(SpaceId, Vec<DeviceId>)> = Vec::new();
        for r in rows {
            let (s, d) = r?;
            let space = SpaceId::from_slice(&s).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
            let device = DeviceId::from_slice(&d).ok_or_else(|| StoreError::Corrupt("device id".into()))?;
            match out.last_mut() {
                Some((last, devices)) if *last == space => devices.push(device),
                _ => out.push((space, vec![device])),
            }
        }
        Ok(out)
    }
}

impl Store {
    /// Notes the stamps' devices of records written before this device kept authors, once.
    fn note_older_authors(&self) -> Result<(), StoreError> {
        if meta(&self.conn, NOTED)?.is_some() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        // Series collections have no table: their chunks live in the log.
        for c in self.schema.collections.values().filter(|c| !c.log_only()) {
            let mut st = tx.prepare(&format!("SELECT _space, _meta FROM {}", sqlite::table_name(c)))?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let (Some(space), Some(meta)) = (r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)
                else {
                    continue;
                };
                let space = SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
                note_authors(&tx, space, &dec::<Record>(&meta)?)?;
            }
        }
        set_meta(&tx, NOTED, &[1])?;
        tx.commit()?;
        Ok(())
    }
}

/// The meta key set once the records written before authors were kept had their devices noted.
const NOTED: &str = "authors_noted";

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn authors_round_trip_as_bytes_and_text() {
        let a = Author::Account(AccountId::from_bytes([7; 16]));
        assert_eq!(Author::from_bytes(&a.to_bytes()), Some(a));
        let k = Author::Identity([0xab; 32]);
        assert_eq!(Author::from_bytes(&k.to_bytes()), Some(k));
        assert_eq!(k.to_string(), "ab".repeat(32));
        assert_eq!(Author::from_bytes(&[1; 20]), None);
        assert_eq!(Author::from_bytes(&[]), None);
    }
}
