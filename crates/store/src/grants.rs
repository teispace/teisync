//! The spaces the account belongs to, as of the last handshake: readable offline.

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{AccountId, SpaceGrant, SpaceId, SpaceMode, SpaceStatus};
use teisync_schema::DEFAULT_WRITE_ROLES;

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

    /// The member roles that may write `space`: its kind's `write_roles` in the schema (design §7.3), by the kind
    /// the last handshake listed; the schema's default until a handshake lists the space.
    pub fn write_roles(&self, space: SpaceId) -> Result<Vec<u16>, StoreError> {
        let kind: Option<String> = self
            .conn
            .row("SELECT kind FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(kind.map_or(DEFAULT_WRITE_ROLES, |k| self.schema.write_roles(&k)).to_vec())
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
    fn a_space_writes_with_the_roles_its_kind_declares() {
        let schema = Schema::from_toml("version = 1\n[spaces.workshop]\nwrite_roles = [1, 4]").unwrap();
        let mut store = Store::open_in_memory(Arc::new(schema), Arc::new(SystemClock)).unwrap();
        let (workshop, notes, unknown) = (SpaceId::new_v7(1), SpaceId::new_v7(2), SpaceId::new_v7(3));
        let grant = |space, kind: &str| SpaceGrant {
            space,
            kind: kind.into(),
            mode: SpaceMode::Private,
            status: SpaceStatus::Active,
            role: 2,
            parent: None,
        };
        store
            .set_grants(AccountId::from_bytes([1; 16]), &[grant(workshop, "workshop"), grant(notes, "notes")])
            .unwrap();
        assert_eq!(store.write_roles(workshop).unwrap(), [1, 4]);
        assert_eq!(store.write_roles(notes).unwrap(), [1, 2]);
        assert_eq!(store.write_roles(unknown).unwrap(), [1, 2], "not listed yet: the default");
    }
}
