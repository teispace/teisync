//! The spaces the account belongs to, as of the last handshake: readable offline.

use rusqlite::params;
use teisync_foundation::{AccountId, SpaceGrant, SpaceId, SpaceMode, SpaceStatus};

use crate::sql::Cached;
use crate::store::{meta, set_meta};
use crate::{Store, StoreError};

impl Store {
    /// Replaces the account and its spaces with what the server granted at the handshake.
    pub fn set_grants(&mut self, account: AccountId, grants: &[SpaceGrant]) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        set_meta(&tx, "account", account.as_bytes())?;
        tx.exec("DELETE FROM _ts_grant", [])?;
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO _ts_grant (space, kind, mode, status, role, parent) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for g in grants {
                st.execute(params![
                    g.space.as_bytes().as_slice(),
                    g.kind,
                    g.mode.code(),
                    g.status.code(),
                    g.role,
                    g.parent.map(|p| p.as_bytes().to_vec()),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Adds or updates the spaces a handshake listed, keeping the others: with the account feed (design §6.3) a
    /// handshake lists only what changed. [`Store::apply_account_feed`] then says whether the list was complete.
    pub fn merge_grants(&mut self, account: AccountId, grants: &[SpaceGrant]) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        set_meta(&tx, "account", account.as_bytes())?;
        {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO _ts_grant (space, kind, mode, status, role, parent) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for g in grants {
                st.execute(params![
                    g.space.as_bytes().as_slice(),
                    g.kind,
                    g.mode.code(),
                    g.status.code(),
                    g.role,
                    g.parent.map(|p| p.as_bytes().to_vec()),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Takes a handshake's account feed: with a `complete` list, grants not in `listed` go; grants of the spaces the
    /// account `left` go; and `cursor` is kept for the next handshake. Call it after the handshake's pokes were
    /// noted ([`Store::note_head`]), so a crash before the pulls finish loses nothing.
    pub fn apply_account_feed(
        &mut self,
        cursor: &[u8],
        complete: bool,
        listed: &[SpaceId],
        left: &[SpaceId],
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        if complete {
            let held: Vec<Vec<u8>> = {
                let mut st = tx.prepare_cached("SELECT space FROM _ts_grant")?;
                st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
            };
            for s in held {
                if !listed.iter().any(|l| l.as_bytes().as_slice() == s.as_slice()) {
                    tx.exec("DELETE FROM _ts_grant WHERE space = ?1", [&s])?;
                }
            }
        }
        for s in left {
            tx.exec("DELETE FROM _ts_grant WHERE space = ?1", [s.as_bytes().as_slice()])?;
        }
        set_meta(&tx, "account_cursor", cursor)?;
        tx.commit()?;
        Ok(())
    }

    /// The account-feed cursor from the last handshake, if any.
    pub fn account_cursor(&self) -> Result<Option<Vec<u8>>, StoreError> {
        meta(&self.conn, "account_cursor")
    }

    /// Notes a space's head from a poke, so a space the device hasn't caught up with is pulled again after a
    /// restart even if no handshake lists it ([`Store::behind`]).
    pub fn note_head(&mut self, space: SpaceId, head: teisync_foundation::Seq) -> Result<(), StoreError> {
        self.conn.exec(
            "INSERT INTO _ts_head (space, head) VALUES (?1, ?2) \
             ON CONFLICT (space) DO UPDATE SET head = max(head, excluded.head)",
            params![space.as_bytes().as_slice(), i64::try_from(head.0).unwrap_or(i64::MAX)],
        )?;
        Ok(())
    }

    /// Spaces whose last known head is past what the device applied: they need a pull.
    pub fn behind(&self) -> Result<Vec<SpaceId>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT h.space FROM _ts_head h LEFT JOIN _ts_space s ON s.space = h.space \
             WHERE h.head > coalesce(s.applied_seq, 0) ORDER BY h.space",
        )?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| SpaceId::from_slice(&b?).ok_or_else(|| StoreError::Corrupt("space id".into()))).collect()
    }

    /// The signed-in account, once a handshake told it.
    pub fn account(&self) -> Result<Option<AccountId>, StoreError> {
        Ok(meta(&self.conn, "account")?.and_then(|b| AccountId::from_slice(&b)))
    }

    /// The spaces the account belonged to at the last handshake, by kind then id.
    pub fn grants(&self) -> Result<Vec<SpaceGrant>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT space, kind, mode, status, role, parent FROM _ts_grant ORDER BY kind, space")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i16>(2)?,
                r.get::<_, i16>(3)?,
                r.get::<_, u32>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (space, kind, mode, status, role, parent) = row?;
            // A row a newer engine wrote with a mode or status this one doesn't know is skipped.
            let (Some(space), Some(mode), Some(status)) =
                (SpaceId::from_slice(&space), SpaceMode::from_code(mode), SpaceStatus::from_code(status))
            else {
                continue;
            };
            out.push(SpaceGrant {
                space,
                kind,
                mode,
                status,
                role,
                parent: parent.and_then(|p| SpaceId::from_slice(&p)),
            });
        }
        Ok(out)
    }
}
