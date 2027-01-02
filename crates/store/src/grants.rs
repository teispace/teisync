//! The spaces the account belongs to, as of the last handshake: readable offline.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{AccountId, CollectionId, RecordId, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::DEFAULT_WRITE_ROLES;

use crate::keys::mark_private;
use crate::left::{drop_left, pending_in};
use crate::sql::Cached;
use crate::store::{grant_mode, meta, set_meta};
use crate::{ChangeTags, Contents, Store, StoreError};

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
        let fresh = newly_granted(&tx, grants)?;
        let tags = replace_grants(&tx, &self.schema, account, grants, now)?;
        tx.commit()?;
        self.settle_leaving()?;
        self.notify(&tags);
        // Best effort: the grants are in; a pass that fails runs again with the next changes or hourly.
        if fresh {
            let _ = self.evict_old();
        }
        Ok(tags.left.into_iter().collect())
    }

    /// Takes a `Welcome` that answered the account feed (design §6.3), in one transaction: with a partial list, the
    /// listed spaces replace or join the grants held and the spaces `left` go, which makes the account's whole
    /// list; a full list replaces them. Then, as [`Store::set_grants`] with that whole list, what the account lost
    /// is dropped. Each listed space's heads are noted ([`Store::noted_heads`]) and the cursor is kept for the next
    /// handshake, so a stop before the pulls end loses nothing. When the whole list doesn't match the server's
    /// digest, the cursor is forgotten instead: the next handshake brings the full list.
    pub fn apply_feed(&mut self, account: AccountId, list: &FeedList<'_>) -> Result<FeedApplied, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let whole: Vec<SpaceGrant> = if list.partial {
            let mut held = read_grants(&tx)?;
            held.retain(|g| !list.left.contains(&g.space) && !list.grants.iter().any(|l| l.space == g.space));
            held.extend(list.grants.iter().cloned());
            held
        } else {
            list.grants.to_vec()
        };
        let fresh = newly_granted(&tx, &whole)?;
        let tags = replace_grants(&tx, &self.schema, account, &whole, now)?;
        for (g, (head, keys)) in list.grants.iter().zip(list.heads) {
            tx.exec(
                "INSERT INTO _ts_head (space, head, keys) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (space) DO UPDATE SET head = excluded.head, keys = excluded.keys",
                params![g.space.as_bytes().as_slice(), sql_seq(*head), sql_seq(*keys)],
            )?;
        }
        let listed = whole.iter().map(|g| g.space).filter(|s| !list.kept.contains(s));
        let matches = list.digest.is_none_or(|d| d == teisync_foundation::spaces_digest(listed));
        if matches {
            set_meta(&tx, "account_cursor", list.cursor)?;
        } else {
            tx.exec("DELETE FROM _ts_meta WHERE k = 'account_cursor'", [])?;
        }
        tx.commit()?;
        self.settle_leaving()?;
        self.notify(&tags);
        if fresh {
            let _ = self.evict_old();
        }
        Ok(FeedApplied { dropped: tags.left.into_iter().collect(), grants: whole, matches })
    }

    /// The account-feed cursor from the last handshake that answered it, if any (design §6.3).
    pub fn account_cursor(&self) -> Result<Option<Vec<u8>>, StoreError> {
        meta(&self.conn, "account_cursor")
    }

    /// Forgets the account-feed cursor: the next handshake says where the device is in each space, and gets the full
    /// list (a server that answered without the feed).
    pub fn forget_account_cursor(&mut self) -> Result<(), StoreError> {
        self.conn.exec("DELETE FROM _ts_meta WHERE k = 'account_cursor'", [])?;
        Ok(())
    }

    /// The heads of each space's log and key log the last feed `Welcome`s listed, in space order: a space whose log
    /// is past what the device applied needs a pull, even after a restart.
    pub fn noted_heads(&self) -> Result<Vec<(SpaceId, Seq, Seq)>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT space, head, keys FROM _ts_head ORDER BY space")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?;
        rows.map(|row| {
            let (space, head, keys) = row?;
            let space = SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
            Ok((space, Seq(head.max(0) as u64), Seq(keys.max(0) as u64)))
        })
        .collect()
    }

    /// The signed-in account, once a handshake told it.
    pub fn account(&self) -> Result<Option<AccountId>, StoreError> {
        Ok(meta(&self.conn, "account")?.and_then(|b| AccountId::from_slice(&b)))
    }

    /// The spaces the account belonged to at the last handshake, by kind then id.
    pub fn grants(&self) -> Result<Vec<SpaceGrant>, StoreError> {
        read_grants(&self.conn)
    }

    /// The kind the last handshake listed `space` as, if it did.
    pub fn space_kind(&self, space: SpaceId) -> Result<Option<String>, StoreError> {
        Ok(self.conn.row("SELECT kind FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| r.get(0)).optional()?)
    }

    /// Whether the newest list of the account's spaces has `space` as private.
    pub fn listed_private(&self, space: SpaceId) -> Result<bool, StoreError> {
        Ok(grant_mode(&self.conn, space)? == Some(SpaceMode::Private))
    }

    /// Whether nothing of `space` may go up plain: this device keeps it as private, as it does every space a list had
    /// as private, or the newest list does (one from before such a list was noted).
    pub fn only_sealed(&self, space: SpaceId) -> Result<bool, StoreError> {
        Ok(self.space_is_private(space)? || self.listed_private(space)?)
    }

    /// Why this account may not push `cs` in a private space (design §14.1 Rules): no server can read it to refuse
    /// it, and members' devices would refuse it (their check is the same), so the engine sends such a change to
    /// "Couldn't sync" (`forbidden`) instead of pushing it. `role`: this account's role by the space's membership log
    /// (the keyring's), else the one the last handshake listed. A `Create` of a record this device holds as synced
    /// (unless this change created it, and goes again after a server restore), or of one an earlier change of the
    /// push creates (`made`, which this one's creates join), writes over it: an update. `None` when it may, and
    /// outside private spaces (the server checks those, and its refusal lands in "Couldn't sync" the same way).
    pub fn own_write_refusal(
        &self,
        space: SpaceId,
        cs: &ChangeSet,
        role: Option<u16>,
        made: &mut BTreeSet<(CollectionId, RecordId)>,
    ) -> Result<Option<String>, StoreError> {
        let row: Option<(String, i16, u32)> = self
            .conn
            .row("SELECT kind, mode, role FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((kind, grant_mode, listed)) = row else { return Ok(None) };
        if SpaceMode::from_code(grant_mode) != Some(SpaceMode::Private) {
            return Ok(None);
        }
        let role = role.unwrap_or_else(|| u16::try_from(listed).unwrap_or(u16::MAX));
        let by = Contents::of(cs);
        let held = |coll, rec| self.was_there(space, coll, rec, &by, made.contains(&(coll, rec))).unwrap_or(true);
        let refused = self.schema.kind_rules(Some(&kind)).permits_all(role, &cs.ops, &held).err();
        if refused.is_none() {
            made.extend(cs.ops.iter().filter_map(|op| match op {
                Op::Create { coll, rec, .. } => Some((*coll, *rec)),
                _ => None,
            }));
        }
        Ok(refused)
    }

    /// Whether this device holds record `rec` of `coll` in `space` as synced (deleted or not): applied from the
    /// space's log, not only written here and pending.
    pub fn holds_synced(&self, space: SpaceId, coll: CollectionId, rec: RecordId) -> Result<bool, StoreError> {
        // A record evicted for its age (load by recency, design §6.3) is held too: the server has it.
        let row = self
            .conn
            .row(
                "SELECT 1 FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3 UNION ALL \
                 SELECT 1 FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3 LIMIT 1",
                params![space.as_bytes(), coll.0, rec.as_bytes()],
                |_| Ok(()),
            )
            .optional()?;
        Ok(row.is_some())
    }

    /// Whether record `rec` of `coll` was in `space` before change `by` came, as far as this device knows: it holds
    /// the record ([`Store::holds_synced`]) and can't tell that `by` created it, or doesn't hold it and `made` says
    /// that a change before `by` in the same run creates it. The change that created it is judged as a create each
    /// time it is met (design §6.3): this device's own back from the server, in the log read again after a server
    /// restore, in the answer that brings an evicted record back. It is known by its whole contents, which its device
    /// signed, not by its id and stamp. For a record kept without them (from before, or from a snapshot), every
    /// `Create` is an update.
    pub fn was_there(
        &self,
        space: SpaceId,
        coll: CollectionId,
        rec: RecordId,
        by: &Contents<'_>,
        made: bool,
    ) -> Result<bool, StoreError> {
        crate::recent::was_there(&self.conn, space, coll, rec, by, made)
    }

    /// The member roles that may write `space`: its kind's `write_roles` in the schema (design §7.3), by the kind
    /// the last handshake listed; the schema's default until a handshake lists the space.
    pub fn write_roles(&self, space: SpaceId) -> Result<Vec<u16>, StoreError> {
        let kind = self.space_kind(space)?;
        Ok(kind.map_or(DEFAULT_WRITE_ROLES, |k| self.schema.write_roles(&k)).to_vec())
    }
}

/// [`Store::set_grants`] in a transaction of the caller's: replaces the grants with `grants` and drops what the
/// account lost. Returns what listeners hear of.
fn replace_grants(
    tx: &rusqlite::Transaction<'_>,
    schema: &teisync_schema::Schema,
    account: AccountId,
    grants: &[SpaceGrant],
    now: u64,
) -> Result<ChangeTags, StoreError> {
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
        if !listed && pending_in(tx, space)? {
            continue;
        }
        tags.merge(drop_left(tx, schema, space, &kind, now)?);
    }
    set_meta(tx, "account", account.as_bytes())?;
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
            // With the list itself, and for good: a later one without the space, or with it as readable, changes nothing.
            if g.mode == SpaceMode::Private {
                mark_private(tx, g.space)?;
            }
        }
    }
    // Heads noted for spaces no longer listed would have them pulled again and again.
    tx.exec("DELETE FROM _ts_head WHERE space NOT IN (SELECT space FROM _ts_grant)", [])?;
    Ok(tags)
}

/// The grants held, by kind then id.
/// Whether `grants` name a space the grants held don't, or in another mode: changes may have arrived for it before
/// its grant (a member just added gets the space's log and its grant in either order), and load by recency (design
/// §6.3) evicts only in spaces it knows the mode of, so a pass runs once the grant is there.
fn newly_granted(conn: &rusqlite::Connection, grants: &[SpaceGrant]) -> Result<bool, StoreError> {
    let held = read_grants(conn)?;
    Ok(grants.iter().any(|g| !held.iter().any(|h| h.space == g.space && h.mode == g.mode)))
}

fn read_grants(conn: &rusqlite::Connection) -> Result<Vec<SpaceGrant>, StoreError> {
    let mut st =
        conn.prepare_cached("SELECT space, kind, mode, status, role, parent FROM _ts_grant ORDER BY kind, space")?;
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
        out.push(SpaceGrant { space, kind, mode, status, role, parent: parent.and_then(|p| SpaceId::from_slice(&p)) });
    }
    Ok(out)
}

/// A seq as SQLite stores it.
fn sql_seq(seq: Seq) -> i64 {
    i64::try_from(seq.0).unwrap_or(i64::MAX)
}

/// A `Welcome` that answered the account feed (design §6.3), for [`Store::apply_feed`].
#[derive(Clone, Copy, Debug)]
pub struct FeedList<'a> {
    /// The spaces listed.
    pub grants: &'a [SpaceGrant],
    /// Per listed space, in the same order: the heads of its log and key log.
    pub heads: &'a [(Seq, Seq)],
    /// Only the spaces that moved since the device's cursor; otherwise all of them.
    pub partial: bool,
    /// With `partial`: the spaces the account left.
    pub left: &'a [SpaceId],
    /// With `partial`: the digest of the account's whole list ([`teisync_foundation::spaces_digest`]).
    pub digest: Option<[u8; 16]>,
    /// Spaces this device keeps although the server's list left them out (one whose membership a server restore may
    /// have lost, design §6.5): the digest doesn't count them.
    pub kept: &'a [SpaceId],
    /// The cursor for the next handshake.
    pub cursor: &'a [u8],
}

/// What [`Store::apply_feed`] did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FeedApplied {
    /// The spaces the account lost, whose data this device dropped.
    pub dropped: Vec<SpaceId>,
    /// The account's whole list now.
    pub grants: Vec<SpaceGrant>,
    /// The whole list matches the server's digest; when not, the cursor was forgotten and the device should connect
    /// again for the full list.
    pub matches: bool,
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

    /// The rule cases (`crates/schema/conformance/rules.toml`) as a device's own writes in private spaces, made
    /// through the write API, with the records they change synced first.
    #[test]
    fn the_rule_cases_hold_for_own_writes_in_private_spaces() {
        use teisync_foundation::{DeviceId, Seq, Value};
        use teisync_schema::conformance::{CaseOp, CaseValue, Suite, record_id, sample, seed};

        let suite = Suite::rules().unwrap();
        let schema = Arc::new(suite.schema.clone());
        for case in &suite.cases {
            let mut store = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
            let space = SpaceId::new_v7(1);
            let grant = SpaceGrant {
                space,
                kind: case.kind.clone(),
                mode: SpaceMode::Private,
                status: SpaceStatus::Active,
                role: u32::from(case.role),
                parent: None,
            };
            store.set_grants(AccountId::from_bytes([1; 16]), &[grant]).unwrap();
            for (n, op) in (1..).zip(&case.ops) {
                if let Some(rec) = op.existing() {
                    let cs = ChangeSet {
                        change_id: teisync_foundation::ChangeId::new_random(),
                        space_id: space,
                        device_id: DeviceId::new_random(),
                        device_seq: teisync_foundation::DeviceSeq(1),
                        base_seq: Seq::ZERO,
                        hlc: teisync_foundation::Hlc::new(1, 0),
                        schema: 1,
                        mutation: None,
                        ops: vec![seed(schema.collection(op.collection()).unwrap(), rec)],
                    };
                    store.apply_remote(space, &[(Seq(n), cs)]).unwrap();
                }
            }
            let ty = |coll: &str, f: &str| sample(&schema.collection(coll).unwrap().fields[f].ty);
            store
                .write(space, |w| {
                    for op in &case.ops {
                        match op {
                            CaseOp::Create { coll, rec, fields, .. } => {
                                let values: Vec<_> = fields.iter().map(|f| (f.as_str(), ty(coll, f))).collect();
                                w.create_with_id(coll, record_id(rec), values)?;
                            }
                            CaseOp::Set { coll, rec, field, value } => {
                                let v = value.as_ref().map_or_else(|| ty(coll, field), CaseValue::value);
                                w.set(coll, record_id(rec), field, v)?;
                            }
                            CaseOp::Add { coll, rec, field, delta } => {
                                w.add(coll, record_id(rec), field, delta.unwrap_or(1))?;
                            }
                            CaseOp::Delete { coll, rec } => w.delete(coll, record_id(rec))?,
                            CaseOp::Restore { coll, rec } => w.restore(coll, record_id(rec))?,
                            CaseOp::Append { coll, rec } => {
                                w.append_with_id(coll, record_id(rec), vec![Value::I64(1)])?;
                            }
                            CaseOp::KvPut { coll, key } => w.kv_put(coll, key.as_bytes(), Value::I64(1), None)?,
                            CaseOp::KvDel { coll, key } => w.kv_del(coll, key.as_bytes())?,
                            op => panic!("no device write for {op:?}"),
                        }
                    }
                    Ok(())
                })
                .unwrap();
            let cs = store.pending(space, 10).unwrap().pop().unwrap();
            let got = store.own_write_refusal(space, &cs, None, &mut BTreeSet::new()).unwrap();
            assert_eq!(got.is_none(), case.allowed, "{}: {got:?}", case.name);
        }
    }

    /// In a private space a device checks its own writes (design §14.1 Rules): by the role the membership log gives
    /// it, else the handshake's; a create of a record it holds synced is an update. Elsewhere the server decides.
    #[test]
    fn a_device_checks_its_own_writes_in_private_spaces() {
        let schema = Schema::from_toml(
            "version = 1\n[spaces.workshop]\nwrite_roles = [1, 4, 5]\nroles = { mechanic = 4, learner = 5 }\n\
             [collections.service]\nid = 1\naccess = { create = [\"mechanic\"], update = [] }\n\
             [collections.service.fields]\nwork = { tag = 1, type = \"text\" }",
        )
        .unwrap();
        let mut store = Store::open_in_memory(Arc::new(schema), Arc::new(SystemClock)).unwrap();
        let (private, readable) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let grant = |space, mode| SpaceGrant {
            space,
            kind: "workshop".into(),
            mode,
            status: SpaceStatus::Active,
            role: 5,
            parent: None,
        };
        let grants = [grant(private, SpaceMode::Private), grant(readable, SpaceMode::Readable)];
        store.set_grants(AccountId::from_bytes([1; 16]), &grants).unwrap();
        let rec = RecordId::from_bytes([7; 16]);
        let entry = |store: &mut Store, space| {
            store.write(space, |w| w.create_with_id("service", rec, [("work", "x".into())])).unwrap();
            store.pending(space, 10).unwrap().pop().unwrap()
        };
        let (mine, theirs) = (entry(&mut store, private), entry(&mut store, readable));
        let refusal = |store: &Store, space, cs: &ChangeSet, role| {
            store.own_write_refusal(space, cs, role, &mut BTreeSet::new()).unwrap()
        };
        assert_eq!(refusal(&store, private, &mine, None).as_deref(), Some("this role can't create in service"));
        assert_eq!(refusal(&store, private, &mine, Some(4)), None, "the log made this account a mechanic");
        assert_eq!(refusal(&store, readable, &theirs, None), None, "the server decides there");
        // The same create twice in one push: the second writes over the first.
        let mut made = BTreeSet::new();
        assert_eq!(store.own_write_refusal(private, &mine, Some(4), &mut made).unwrap(), None);
        assert!(store.own_write_refusal(private, &mine, Some(4), &mut made).unwrap().is_some());
        // Once the record is synced here, creating it again is an update, which nobody may make.
        let mut synced = mine.clone();
        synced.change_id = teisync_foundation::ChangeId::new_random();
        synced.device_id = teisync_foundation::DeviceId::new_random();
        store.apply_remote(private, &[(teisync_foundation::Seq(1), synced)]).unwrap();
        assert!(store.holds_synced(private, CollectionId(1), rec).unwrap());
        assert_eq!(refusal(&store, private, &mine, Some(4)).as_deref(), Some("this role can't update in service"));
        // The change that created it is still a create when it goes again (after a server restore).
        let own = RecordId::from_bytes([8; 16]);
        store.write(private, |w| w.create_with_id("service", own, [("work", "y".into())])).unwrap();
        let cs = store.pending(private, 10).unwrap().pop().unwrap();
        store.ack(cs.change_id, teisync_foundation::Seq(2)).unwrap();
        assert!(store.holds_synced(private, CollectionId(1), own).unwrap());
        assert_eq!(refusal(&store, private, &cs, Some(4)), None);
    }
}
