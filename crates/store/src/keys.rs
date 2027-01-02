//! The device keyring's tables (design §7.3): which spaces are private, each space's key cursor, epoch keys,
//! membership log entries and member devices' signing keys with the accounts that certified them.
//!
//! The store keeps bytes only. Secrets arrive sealed by the caller (under the account's vault key), so the
//! database never holds an epoch key or a device seed in the clear, and the account root key is never stored.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use teisync_foundation::{DeviceId, Seq, SpaceId};

use crate::sql::Cached;
use crate::store::{meta, set_meta};
use crate::{Store, StoreError};

/// Everything the keyring keeps, as stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyringRows {
    /// Per space: whether it is private, and the last key seq applied.
    pub spaces: Vec<(SpaceId, bool, Seq)>,
    /// Sealed epoch keys by space and epoch.
    pub epochs: Vec<(SpaceId, u32, Vec<u8>)>,
    /// Membership log entries by space and index.
    pub members: Vec<(SpaceId, u64, Vec<u8>)>,
    /// Member devices' signing keys by space, with the account identity that certified each.
    pub devices: Vec<DeviceRow>,
}

/// A member device as stored: the space, the device, its signing key, and the account identity that certified it
/// (`None` for a device stored before the account was kept).
pub type DeviceRow = (SpaceId, DeviceId, [u8; 32], Option<[u8; 32]>);

/// What one applied key event changes, written in one transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyringUpdate {
    /// Marks the space private (never unmarks).
    pub private: bool,
    /// Moves the space's key cursor.
    pub cursor: Option<Seq>,
    /// A sealed epoch key.
    pub epoch: Option<(u32, Vec<u8>)>,
    /// A membership log entry at its index.
    pub member: Option<(u64, Vec<u8>)>,
    /// A member device's signing key, and the account identity that certified it.
    pub device: Option<(DeviceId, [u8; 32], [u8; 32])>,
    /// Keyring secrets to replace ([`Store::set_keyring_secret`]): what has to be on disk when the cursor moves.
    pub secrets: Vec<(&'static str, Vec<u8>)>,
}

/// A row of a space's MLS group as read: its id and bytes.
pub type MlsRow = (Vec<u8>, Vec<u8>);

/// A write to a space's MLS group: the kind, the id, and the bytes (`None` deletes the row).
pub type MlsWrite = (u8, Vec<u8>, Option<Vec<u8>>);

/// The meta key prefix of a space's key hold, and the first key after every such key.
const HOLD: &str = "keyhold:";
const HOLD_END: &str = "keyhold;";

fn space_of(b: &[u8]) -> Result<SpaceId, StoreError> {
    SpaceId::from_slice(b).ok_or_else(|| StoreError::Corrupt("space id".into()))
}

/// Marks `space` private, in a transaction of the caller's.
pub(crate) fn mark_private(tx: &Connection, space: SpaceId) -> Result<(), StoreError> {
    tx.exec(
        "INSERT INTO _ts_key_space (space, private) VALUES (?1, 1) ON CONFLICT (space) DO UPDATE SET private = 1",
        [space.as_bytes()],
    )?;
    Ok(())
}

impl Store {
    /// Reads the whole keyring.
    pub fn keyring_rows(&self) -> Result<KeyringRows, StoreError> {
        let c = &self.conn;
        let spaces = c
            .prepare("SELECT space, private, cursor FROM _ts_key_space ORDER BY space")?
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, bool>(1)?, r.get::<_, i64>(2)?)))?
            .map(|r| {
                let (s, p, q) = r?;
                Ok((space_of(&s)?, p, Seq(q as u64)))
            })
            .collect::<Result<_, StoreError>>()?;
        let epochs = c
            .prepare("SELECT space, epoch, sealed FROM _ts_key_epoch ORDER BY space, epoch")?
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get(2)?)))?
            .map(|r| {
                let (s, e, k) = r?;
                Ok((space_of(&s)?, u32::try_from(e).map_err(|_| StoreError::Corrupt("epoch".into()))?, k))
            })
            .collect::<Result<_, StoreError>>()?;
        let members = c
            .prepare("SELECT space, idx, entry FROM _ts_key_member ORDER BY space, idx")?
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get(2)?)))?
            .map(|r| {
                let (s, i, e) = r?;
                Ok((space_of(&s)?, i as u64, e))
            })
            .collect::<Result<_, StoreError>>()?;
        let devices = c
            .prepare("SELECT space, device, sign, account FROM _ts_key_device ORDER BY space, device")?
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                ))
            })?
            .map(|r| {
                let (s, d, k, by) = r?;
                let device = DeviceId::from_slice(&d).ok_or_else(|| StoreError::Corrupt("device id".into()))?;
                let key = <[u8; 32]>::try_from(k.as_slice()).map_err(|_| StoreError::Corrupt("device key".into()))?;
                let account = by
                    .map(|a| <[u8; 32]>::try_from(a.as_slice()))
                    .transpose()
                    .map_err(|_| StoreError::Corrupt("device account".into()))?;
                Ok((space_of(&s)?, device, key, account))
            })
            .collect::<Result<_, StoreError>>()?;
        Ok(KeyringRows { spaces, epochs, members, devices })
    }

    /// Applies one key event's changes to `space` in one transaction.
    pub fn keyring_update(&mut self, space: SpaceId, u: &KeyringUpdate) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let s = space.as_bytes();
        tx.exec("INSERT INTO _ts_key_space (space) VALUES (?1) ON CONFLICT DO NOTHING", [s])?;
        if u.private {
            tx.exec("UPDATE _ts_key_space SET private = 1 WHERE space = ?1", [s])?;
        }
        if let Some(c) = u.cursor {
            tx.exec("UPDATE _ts_key_space SET cursor = max(cursor, ?2) WHERE space = ?1", params![s, c.0 as i64])?;
        }
        if let Some((e, k)) = &u.epoch {
            tx.exec(
                "INSERT OR REPLACE INTO _ts_key_epoch (space, epoch, sealed) VALUES (?1, ?2, ?3)",
                params![s, i64::from(*e), k],
            )?;
        }
        if let Some((i, e)) = &u.member {
            tx.exec(
                "INSERT OR REPLACE INTO _ts_key_member (space, idx, entry) VALUES (?1, ?2, ?3)",
                params![s, *i as i64, e],
            )?;
        }
        if let Some((d, k, a)) = &u.device {
            tx.exec(
                "INSERT OR REPLACE INTO _ts_key_device (space, device, sign, account) VALUES (?1, ?2, ?3, ?4)",
                params![s, d.as_bytes(), &k[..], &a[..]],
            )?;
        }
        for (name, sealed) in &u.secrets {
            set_meta(&tx, &format!("key:{name}"), sealed)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Rewinds `space`'s key cursor to `cursor` (back too) after a server restore (design §6.5), to read its key log
    /// again; with `members_from`, the membership entries from that index on go (the device takes another branch of
    /// the log in their place). Epoch keys always stay. One transaction.
    pub fn keyring_rewind(&mut self, space: SpaceId, cursor: Seq, members_from: Option<u64>) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let s = space.as_bytes();
        tx.exec("INSERT INTO _ts_key_space (space) VALUES (?1) ON CONFLICT DO NOTHING", [s])?;
        tx.exec("UPDATE _ts_key_space SET cursor = ?2 WHERE space = ?1", params![s, cursor.0 as i64])?;
        if let Some(from) = members_from {
            tx.exec("DELETE FROM _ts_key_member WHERE space = ?1 AND idx >= ?2", params![s, from as i64])?;
        }
        tx.exec("DELETE FROM _ts_meta WHERE k = ?1", [format!("{HOLD}{space}")])?;
        tx.commit()?;
        Ok(())
    }

    /// Takes `epochs`' keys of `space` out of the keyring, for the caller to keep apart (design §6.5: a forked space's
    /// lineage it left): `keep` gets them as stored (sealed) and gives the keyring secrets to store in their place. One
    /// transaction.
    pub fn keyring_set_aside(
        &mut self,
        space: SpaceId,
        epochs: &[u32],
        keep: impl FnOnce(Vec<(u32, Vec<u8>)>) -> Vec<(&'static str, Vec<u8>)>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let s = space.as_bytes();
        let mut out = Vec::new();
        for e in epochs {
            let sealed: Option<Vec<u8>> = tx
                .row(
                    "SELECT sealed FROM _ts_key_epoch WHERE space = ?1 AND epoch = ?2",
                    params![s, i64::from(*e)],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(b) = sealed {
                out.push((*e, b));
                tx.exec("DELETE FROM _ts_key_epoch WHERE space = ?1 AND epoch = ?2", params![s, i64::from(*e)])?;
            }
        }
        for (name, sealed) in keep(out) {
            set_meta(&tx, &format!("key:{name}"), &sealed)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Holds `space`'s sealing until its key cursor reaches `upto` (a removal this device posted but hasn't
    /// applied yet). Survives a restart.
    pub fn set_key_hold(&mut self, space: SpaceId, upto: Seq) -> Result<(), StoreError> {
        set_meta(&self.conn, &format!("{HOLD}{space}"), &upto.0.to_le_bytes())
    }

    /// Marks `spaces` private ([`KeyringUpdate::private`]), in one transaction.
    pub fn keyring_mark_private(&mut self, spaces: &[SpaceId]) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        for space in spaces {
            mark_private(&tx, *space)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Marks `space` plain again: a space opened private ahead of time that the server keeps readable, with no key
    /// and nothing waiting to go ([`KeyringUpdate::private`] alone never unmarks).
    pub fn keyring_unmark_private(&mut self, space: SpaceId) -> Result<(), StoreError> {
        self.conn.exec("UPDATE _ts_key_space SET private = 0 WHERE space = ?1", [space.as_bytes().as_slice()])?;
        Ok(())
    }

    /// Lifts `space`'s hold.
    pub fn clear_key_hold(&mut self, space: SpaceId) -> Result<(), StoreError> {
        self.conn.exec("DELETE FROM _ts_meta WHERE k = ?1", [format!("{HOLD}{space}")])?;
        Ok(())
    }

    /// Every held space and the seq it waits for.
    pub fn key_holds(&self) -> Result<Vec<(SpaceId, Seq)>, StoreError> {
        self.conn
            .prepare("SELECT k, v FROM _ts_meta WHERE k >= ?1 AND k < ?2 ORDER BY k")?
            .query_map([HOLD, HOLD_END], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?
            .map(|r| {
                let (k, v) = r?;
                let space = k[HOLD.len()..].parse().map_err(|_| StoreError::Corrupt("key hold".into()))?;
                let upto = <[u8; 8]>::try_from(v.as_slice()).map_err(|_| StoreError::Corrupt("key hold".into()))?;
                Ok((space, Seq(u64::from_le_bytes(upto))))
            })
            .collect()
    }

    /// The rows of `space`'s MLS group of one `kind` (the keyring's numbering), by id.
    pub fn mls_rows(&self, space: SpaceId, kind: u8) -> Result<Vec<MlsRow>, StoreError> {
        let mut st =
            self.conn.prepare_cached("SELECT id, bytes FROM _ts_key_mls WHERE space = ?1 AND kind = ?2 ORDER BY id")?;
        let rows = st.query_map(params![space.as_bytes(), i64::from(kind)], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// One row of `space`'s MLS group.
    pub fn mls_row(&self, space: SpaceId, kind: u8, id: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .conn
            .row(
                "SELECT bytes FROM _ts_key_mls WHERE space = ?1 AND kind = ?2 AND id = ?3",
                params![space.as_bytes(), i64::from(kind), id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Writes rows of `space`'s MLS group in one transaction: `(kind, id, Some(bytes))` puts one, `None` deletes it;
    /// `clear` first deletes every row of those kinds.
    pub fn mls_write(&mut self, space: SpaceId, clear: &[u8], rows: &[MlsWrite]) -> Result<(), StoreError> {
        self.mls_write_with_keys(space, clear, rows, &[])
    }

    /// [`Store::mls_write`] with sealed epoch keys (by epoch) in the same transaction, so a crash can't keep a group
    /// that moved on and lose the keys it gave. A key makes `space` private, as [`Store::keyring_update`] does.
    pub fn mls_write_with_keys(
        &mut self,
        space: SpaceId,
        clear: &[u8],
        rows: &[MlsWrite],
        epochs: &[(u32, Vec<u8>)],
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let s = space.as_bytes();
        if !epochs.is_empty() {
            mark_private(&tx, space)?;
        }
        for (epoch, sealed) in epochs {
            tx.exec(
                "INSERT OR REPLACE INTO _ts_key_epoch (space, epoch, sealed) VALUES (?1, ?2, ?3)",
                params![s, i64::from(*epoch), sealed],
            )?;
        }
        for kind in clear {
            tx.exec("DELETE FROM _ts_key_mls WHERE space = ?1 AND kind = ?2", params![s, i64::from(*kind)])?;
        }
        for (kind, id, bytes) in rows {
            match bytes {
                Some(b) => tx.exec(
                    "INSERT OR REPLACE INTO _ts_key_mls (space, kind, id, bytes) VALUES (?1, ?2, ?3, ?4)",
                    params![s, i64::from(*kind), id, b],
                )?,
                None => tx.exec(
                    "DELETE FROM _ts_key_mls WHERE space = ?1 AND kind = ?2 AND id = ?3",
                    params![s, i64::from(*kind), id],
                )?,
            };
        }
        tx.commit()?;
        Ok(())
    }

    /// The spaces with MLS rows of `kind`.
    pub fn mls_spaces(&self, kind: u8) -> Result<Vec<SpaceId>, StoreError> {
        let mut st =
            self.conn.prepare_cached("SELECT DISTINCT space FROM _ts_key_mls WHERE kind = ?1 ORDER BY space")?;
        let rows = st.query_map([i64::from(kind)], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| space_of(&b?)).collect()
    }

    /// A sealed keyring secret by name (this device's key seeds).
    pub fn keyring_secret(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        meta(&self.conn, &format!("key:{name}"))
    }

    /// Stores a sealed keyring secret.
    pub fn set_keyring_secret(&mut self, name: &str, sealed: &[u8]) -> Result<(), StoreError> {
        set_meta(&self.conn, &format!("key:{name}"), sealed)
    }

    /// Stores sealed epoch keys (by space and epoch) and keyring secrets by name in one transaction, for keys that arrive
    /// together with what they open. A key makes its space private. Only while the keyring secret named in `under` is the
    /// one given there: otherwise the keyring moved to another vault key ([`Self::keyring_reseal`]), nothing is stored and
    /// this returns `false`.
    pub fn keyring_take(
        &mut self,
        epochs: &[(SpaceId, u32, Vec<u8>)],
        secrets: &[(&str, Vec<u8>)],
        under: (&str, &[u8]),
    ) -> Result<bool, StoreError> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if meta(&tx, &format!("key:{}", under.0))?.as_deref() != Some(under.1) {
            return Ok(false);
        }
        for (space, epoch, sealed) in epochs {
            tx.exec(
                "INSERT INTO _ts_key_space (space, private) VALUES (?1, 1) ON CONFLICT (space) DO UPDATE SET private = 1",
                [space.as_bytes()],
            )?;
            tx.exec(
                "INSERT OR REPLACE INTO _ts_key_epoch (space, epoch, sealed) VALUES (?1, ?2, ?3)",
                params![space.as_bytes(), i64::from(*epoch), sealed],
            )?;
        }
        for (name, sealed) in secrets {
            set_meta(&tx, &format!("key:{name}"), sealed)?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Replaces sealed secrets in one transaction: every epoch key in `epochs` (by space and epoch), and each named
    /// keyring secret in `secrets` (`None` deletes it). For moving the keyring to another vault key (the account
    /// changed its root key) without a crash leaving it half moved.
    pub fn keyring_reseal(
        &mut self,
        epochs: &[(SpaceId, u32, Vec<u8>)],
        secrets: &[(&str, Option<Vec<u8>>)],
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        for (space, epoch, sealed) in epochs {
            tx.exec(
                "UPDATE _ts_key_epoch SET sealed = ?3 WHERE space = ?1 AND epoch = ?2",
                params![space.as_bytes(), i64::from(*epoch), sealed],
            )?;
        }
        for (name, sealed) in secrets {
            let k = format!("key:{name}");
            match sealed {
                Some(v) => set_meta(&tx, &k, v)?,
                None => {
                    tx.exec("DELETE FROM _ts_meta WHERE k = ?1", [k])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The key cursor of `space` (0 when none).
    pub fn key_cursor(&self, space: SpaceId) -> Result<Seq, StoreError> {
        let q: Option<i64> = self
            .conn
            .row("SELECT cursor FROM _ts_key_space WHERE space = ?1", [space.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(Seq(q.unwrap_or(0) as u64))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::Arc;

    use teisync_foundation::SystemClock;
    use teisync_schema::Schema;

    use super::*;

    #[test]
    fn keyring_rows_round_trip() {
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
        let (s, d) = (SpaceId::new_v7(1), DeviceId::new_random());
        assert_eq!(store.keyring_rows().unwrap(), KeyringRows::default());
        store.keyring_update(s, &KeyringUpdate { private: true, ..KeyringUpdate::default() }).unwrap();
        let u = KeyringUpdate {
            private: false,
            cursor: Some(Seq(3)),
            epoch: Some((1, vec![1])),
            member: Some((0, vec![2])),
            device: Some((d, [3; 32], [4; 32])),
            secrets: vec![("one", vec![5])],
        };
        store.keyring_update(s, &u).unwrap();
        assert_eq!(store.keyring_secret("one").unwrap(), Some(vec![5]));
        store.keyring_update(s, &KeyringUpdate { cursor: Some(Seq(2)), ..KeyringUpdate::default() }).unwrap();
        let rows = store.keyring_rows().unwrap();
        assert_eq!(rows.spaces, vec![(s, true, Seq(3))], "private stays, the cursor never goes back");
        assert_eq!(rows.epochs, vec![(s, 1, vec![1])]);
        assert_eq!(rows.members, vec![(s, 0, vec![2])]);
        assert_eq!(rows.devices, vec![(s, d, [3; 32], Some([4; 32]))]);
        // A device stored before the account was kept reads back without one.
        store.conn.exec("UPDATE _ts_key_device SET account = NULL", []).unwrap();
        assert_eq!(store.keyring_rows().unwrap().devices, vec![(s, d, [3; 32], None)]);
        assert_eq!(store.key_cursor(s).unwrap(), Seq(3));
        assert_eq!(store.key_cursor(SpaceId::new_v7(2)).unwrap(), Seq::ZERO);
        store.keyring_unmark_private(s).unwrap();
        assert_eq!(store.keyring_rows().unwrap().spaces, vec![(s, false, Seq(3))], "unmarked on its own");
        assert_eq!(store.keyring_secret("device").unwrap(), None);
        store.set_keyring_secret("device", &[9]).unwrap();
        assert_eq!(store.keyring_secret("device").unwrap(), Some(vec![9]));
    }

    #[test]
    fn a_group_and_its_epoch_keys_are_written_together_or_not_at_all() {
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
        let s = SpaceId::new_v7(1);
        store.mls_write(s, &[], &[(1, vec![], Some(vec![1])), (2, vec![], Some(vec![2]))]).unwrap();
        assert_eq!(store.keyring_rows().unwrap(), KeyringRows::default(), "rows alone don't make a space private");
        let write = |store: &mut Store| {
            store.mls_write_with_keys(s, &[2], &[(1, vec![], Some(vec![3]))], &[(4, vec![6]), (5, vec![7])])
        };
        store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER full BEFORE INSERT ON main._ts_key_epoch WHEN NEW.epoch = 5 \
                 BEGIN SELECT RAISE(ABORT, 'full'); END",
            )
            .unwrap();
        assert!(write(&mut store).is_err());
        assert_eq!(store.keyring_rows().unwrap(), KeyringRows::default());
        assert_eq!(store.mls_row(s, 1, &[]).unwrap(), Some(vec![1]));
        store.conn.execute_batch("DROP TRIGGER full").unwrap();
        write(&mut store).unwrap();
        let rows = store.keyring_rows().unwrap();
        assert_eq!(rows.spaces, vec![(s, true, Seq::ZERO)]);
        assert_eq!(rows.epochs, vec![(s, 4, vec![6]), (s, 5, vec![7])]);
        assert_eq!(store.mls_row(s, 1, &[]).unwrap(), Some(vec![3]));
        assert_eq!(store.mls_row(s, 2, &[]).unwrap(), None);
    }
}
