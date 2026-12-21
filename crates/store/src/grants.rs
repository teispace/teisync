//! The spaces the account belongs to, as of the last handshake: readable offline.

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{AccountId, SpaceGrant, SpaceId, SpaceMode, SpaceStatus};
use teisync_merge::ChangeSet;
use teisync_schema::DEFAULT_WRITE_ROLES;

use crate::left::{drop_left, pending_in};
use crate::sql::Cached;
use crate::store::{meta, set_meta};
use crate::{ChangeTags, Store, StoreError};

impl Store {
    /// Replaces the account and its spaces with what the server granted at the handshake (the account's whole list,
    /// from a `Welcome`). A space this list doesn't have that the last list had, or whose log this device has read,
    /// is one the account lost access to: in the same transaction this device drops what it holds of it, its pending
    /// changes go to "Couldn't sync", and its log position goes back to 0 (see [`Store::left_spaces`], design §8b).
    /// The log counts because an open connection reads a space it just joined before the list that has it comes, so
    /// an account removed meanwhile never sees it listed. A space listed again comes off [`Store::left_spaces`].
    /// Spaces it never listed and never read the log of (local spaces, server spaces read through windows or sync
    /// rules, a private space made here that the server doesn't have yet) are left alone. Returns the spaces dropped;
    /// listeners hear of them in [`ChangeTags::left`].
    pub fn set_grants(&mut self, account: AccountId, grants: &[SpaceGrant]) -> Result<Vec<SpaceId>, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        // Each candidate once, with the kind the last list said (empty when no list had it), and whether one did.
        let before: Vec<(Vec<u8>, String, bool)> = {
            let mut st = tx.prepare_cached(
                "SELECT space, max(kind), max(listed) FROM (SELECT space, kind, 1 AS listed FROM _ts_grant \
                 UNION ALL SELECT space, '', 0 FROM _ts_space WHERE applied_seq > 0 \
                 UNION ALL SELECT space, '', 0 FROM _ts_boot) \
                 WHERE space NOT IN (SELECT space FROM _ts_local_space) GROUP BY space",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?
        };
        let mut tags = ChangeTags::default();
        for (space, kind, listed) in before {
            let Some(space) = SpaceId::from_slice(&space) else { continue };
            if grants.iter().any(|g| g.space == space) {
                continue;
            }
            // Never listed, and written here: its changes go up first, and the server's answer to them decides
            // (refused for good, or taken if the account is in after all); a later list drops the rest.
            if !listed && pending_in(&tx, space)? {
                continue;
            }
            tags.merge(drop_left(&tx, &self.schema, space, &kind, now)?);
        }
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
                tx.exec("DELETE FROM _ts_left WHERE space = ?1", [g.space.as_bytes()])?;
            }
        }
        tx.commit()?;
        self.notify(&tags);
        Ok(tags.left.into_iter().collect())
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

    /// The kind the last handshake listed `space` as, if it did.
    pub fn space_kind(&self, space: SpaceId) -> Result<Option<String>, StoreError> {
        Ok(self.conn.row("SELECT kind FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| r.get(0)).optional()?)
    }

    /// Why this account may not push `cs` (design §14.1 Rules), by its role and the space's kind and mode as the last
    /// handshake listed them: its role doesn't write the kind (`write_roles`), or a collection's or field group's
    /// table refuses an op. The server would refuse it the same way (`forbidden`), so the engine sends such a change
    /// to "Couldn't sync" instead of pushing it. `None` when it may, when no handshake listed the space yet, in
    /// server spaces (only the server writes them), and for a mutation call (its handler decides on the server).
    pub fn own_write_refusal(&self, space: SpaceId, cs: &ChangeSet) -> Result<Option<String>, StoreError> {
        if cs.mutation.is_some() {
            return Ok(None);
        }
        let row: Option<(String, i16, u32)> = self
            .conn
            .row("SELECT kind, mode, role FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((kind, mode, role)) = row else { return Ok(None) };
        if SpaceMode::from_code(mode).is_none_or(|m| m == SpaceMode::Server) {
            return Ok(None);
        }
        let role = u16::try_from(role).unwrap_or(u16::MAX);
        Ok(self.schema.kind_rules(Some(&kind)).permits_all(role, &cs.ops).err())
    }

    /// The member roles that may write `space`: its kind's `write_roles` in the schema (design §7.3), by the kind
    /// the last handshake listed; the schema's default until a handshake lists the space.
    pub fn write_roles(&self, space: SpaceId) -> Result<Vec<u16>, StoreError> {
        let kind = self.space_kind(space)?;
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
