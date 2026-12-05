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
