//! Bootstrap snapshots and log compaction (design §6.5).
//!
//! In readable and server spaces the server keeps every record's merged state, so the log below a history window
//! can go: [`Server::compact`] drops changes stamped before the window, a bounded number per call. A device whose
//! position fell below the floor asks for the log as usual and gets the space's records instead, a page at a time
//! ([`Incoming::Snapshot`]), then the log after the snapshot's seq. It keeps its outbox and pushes it again, so
//! nothing it wrote offline is lost, and the tombstones in the snapshot keep deleted records deleted.
//!
//! kv collections that keep only their latest entries (`log = "latest"`) come along as the change each key keeps:
//! a prune leaves those below the floor, and the device merges them like pulled changes.
//!
//! Not compacted: private spaces (the server can't read their records; a member-built sealed snapshot comes later)
//! and servers whose schema has series collections or kv collections that keep their history (their chunks and
//! entries live only in the log), or no schema at all.
//!
//! Trash expiry is separate: [`Server::expire_trash`] removes the records of table collections with `retention_days`
//! that have been deleted that long, in readable and server spaces under any schema. It leaves the log alone.

use teisync_client::{Incoming, SnapshotPos};
use teisync_foundation::{CollectionId, ErrorKind, Hlc, RecordId, Seq, SpaceId, TenantId};
use teisync_storage::{KvLatestRow, Limit, PAGE_BYTES, SpaceInfo, SpaceMode, StoredChange, SyncStore};

use crate::{CoreError, PageIn, ROOM_PAGES, ReadBy, Server, Session, decode_body, kv_latest};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Tombstones read per page while looking for expired ones.
const TRASH_PAGE: u32 = 500;

impl<S: SyncStore> Server<S> {
    /// Whether the server can answer for `space` from its records and the changes latest kv keys keep: a readable
    /// or server space, under a schema with no series collections and no kv collections that keep their history.
    pub fn keeps_records(&self, space: &SpaceInfo) -> bool {
        space.mode != SpaceMode::Private
            && self.schema.as_ref().is_some_and(|s| s.collections.values().all(|c| !c.log_only() || c.latest()))
    }

    /// Drops the changes of `space` stamped before `before_ms`, at most `max_changes` past its floor, when the
    /// server keeps its records. Returns how many went. Run it again to go further.
    pub async fn compact(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        before_ms: u64,
        max_changes: u64,
    ) -> Result<u64, CoreError> {
        if !self.keeps_records(space) || max_changes == 0 {
            return Ok(0);
        }
        let cut = self.store.first_seq_since(tenant, space.id, Hlc::new(before_ms, 0)).await?;
        let before = cut.min(Seq(space.floor.0.saturating_add(max_changes)));
        if before <= space.floor {
            return Ok(0);
        }
        self.reindex_kv(tenant, space, before).await?;
        Ok(self.store.prune(tenant, space.id, before).await?)
    }

    /// Before a prune below `before` (design §6.5): the changes it would drop that write one key of a kv collection
    /// keeping only its latest entries become the key's kept change when they are its newest (`kv_reindex`), so the
    /// prune keeps them. Changes written while the collection kept its history have no index otherwise (#309). Ones
    /// lapsed by now go with the prune, and so do changes from then that wrote several keys or other ops too: a key
    /// keeps one change of its own, so those can't be indexed.
    async fn reindex_kv(&self, tenant: TenantId, space: &SpaceInfo, before: Seq) -> Result<(), CoreError> {
        let schema = self.schema.as_deref();
        if !schema.is_some_and(|s| s.collections.values().any(teisync_schema::Collection::latest)) {
            return Ok(());
        }
        // The floor as it is now: another node may have pruned since `space` was read.
        let floor = self.store.space_head(tenant, space.id).await?.floor;
        if before <= floor {
            return Ok(());
        }
        let now = self.clock.now_ms();
        let mut after = Seq(floor.0.saturating_sub(1));
        let mut found = Vec::new();
        while after.next() < before {
            let page = self.store.changes_after(tenant, space.id, after, Limit { rows: 500, bytes: 4 << 20 }).await?;
            for c in page.changes.iter().take_while(|c| c.seq < before) {
                let Some(kv) = decode_body(space.mode, &c.body).and_then(|e| kv_latest(schema, &e)) else { continue };
                if kv.lapses_ms.is_some_and(|at| at <= now) {
                    continue;
                }
                let stamp = teisync_foundation::Stamp::new(c.hlc, c.device_id);
                let row = KvLatestRow { change: c.seq, stamp, bytes: c.body.len() as u64, lapses_ms: kv.lapses_ms };
                found.push((kv.key, row));
            }
            match page.changes.last() {
                Some(last) if page.has_more => after = last.seq,
                _ => break,
            }
        }
        if !found.is_empty() {
            self.store.kv_reindex(tenant, space.id, &found).await?;
        }
        Ok(())
    }

    /// Expires `space`'s Trash (design §6.5): in each table collection with `retention_days`, the records deleted
    /// that many days before `now_ms` (by the stamp that deleted them, as devices count Trash) leave the records, at
    /// most `max` per collection. It reads the collection's whole Trash, which `retention_days` keeps short. The log
    /// is left alone: devices behind still get the delete, and later writes to an expired record are refused.
    /// Readable and server spaces only: in a private space the server can't read a delete. Returns how many records
    /// expired.
    pub async fn expire_trash(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        now_ms: u64,
        max: u32,
    ) -> Result<u64, CoreError> {
        let Some(schema) = self.schema.as_ref().filter(|_| space.mode != SpaceMode::Private) else {
            return Ok(0);
        };
        let mut expired = 0;
        for c in schema.collections.values().filter(|c| c.expires_trash()) {
            let before = Hlc::new(now_ms.saturating_sub(u64::from(c.retention_days).saturating_mul(DAY_MS)), 0);
            let mut due = Vec::new();
            let mut after = None;
            while due.len() < max as usize {
                let page = self.store.trash_page(tenant, space.id, c.id, after, TRASH_PAGE).await?;
                for row in &page {
                    // A body that doesn't read stays (a snapshot reports it); the rest of the pass goes on.
                    let Some(rec) = crate::materialise::stored_record(&row.body) else { continue };
                    if rec.deleted.0 && rec.deleted.1.hlc < before && due.len() < max as usize {
                        due.push((row.key, row.seq));
                    }
                }
                match page.last() {
                    // A page of large records may be short of its rows: only an empty one is the end.
                    Some(last) => after = Some(last.key.rec),
                    None => break,
                }
            }
            if !due.is_empty() {
                expired += self.store.trash_expire(tenant, space.id, &due).await?;
            }
        }
        Ok(expired)
    }

    /// Drops `space`'s entries of kv collections that keep only their latest entries once their `ttl_ms` has passed
    /// by `now_ms` (design §5): each one's change leaves the log, at most `max` in one call, and so do late writes a
    /// commit kept as its head once a change follows them. A device behind still holds at most an older entry for
    /// the key, which lapsed no later on it. Returns how many changes went.
    pub async fn expire_kv(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        now_ms: u64,
        max: u32,
    ) -> Result<u64, CoreError> {
        if !self.schema.as_ref().is_some_and(|s| s.collections.values().any(teisync_schema::Collection::latest)) {
            return Ok(0);
        }
        Ok(self.store.kv_expire(tenant, space.id, now_ms, max).await?)
    }

    /// The next pages of `space`'s bootstrap snapshot from `after` (design §6.5). A device also asks for one from
    /// the start, at its applied seq, when a schema update lifted a visibility restriction (design §6.3.2): the log
    /// it read left that collection's records out. Its log is there, so the snapshot needs only the records: under a
    /// schema with key-value or series collections too, whose entries and chunks the device already has from the log.
    pub async fn pull_snapshot(
        &self,
        session: &Session,
        space: SpaceId,
        upto: Seq,
        after: SnapshotPos,
    ) -> Result<Vec<Incoming>, CoreError> {
        self.pull_snapshot_in(session, space, upto, after, None).await
    }

    /// [`Server::pull_snapshot`] in the room reserved for it ([`Server::pull_room`]). The page holds what other pages a
    /// device pulls do, or up to [`PageIn::snapshot`] when there is room for that at once: that becomes its room then.
    pub async fn pull_snapshot_in(
        &self,
        session: &Session,
        space: SpaceId,
        upto: Seq,
        after: SnapshotPos,
        page: Option<PageIn<'_>>,
    ) -> Result<Vec<Incoming>, CoreError> {
        let info = self.readable_log(session, space).await?;
        let bytes = self.snapshot_bytes(session, page);
        self.snapshot(session.tenant, &info, Some(upto), after, bytes).await
    }

    /// The bytes the next page of a snapshot holds; the room of `page` is what is held for it from now on.
    pub(crate) fn snapshot_bytes(&self, session: &Session, page: Option<PageIn<'_>>) -> u32 {
        let by = ReadBy::Account(session.tenant, session.account);
        if let Some(PageIn { room, snapshot }) = page.filter(|p| p.snapshot > self.config.pull_bytes) {
            let bytes = snapshot.min(PAGE_BYTES);
            let needs = ROOM_PAGES * u64::from(bytes);
            // One that fits what is held already.
            if needs <= room.bytes() {
                return bytes;
            }
            if let Some(large) = self.reads.reserve_now(by, needs).filter(|r| r.bytes() >= needs) {
                *room = large;
                return bytes;
            }
        }
        self.config.pull_bytes
    }

    /// The snapshot's page from `pos`: one per request, so the device's pace is the flow control and nothing is
    /// held for it. Empty collections are skipped. `upto` is `None` when it begins: the first page's head becomes it.
    /// A device behind the floor gets one only where [`Server::keeps_records`]; a readable or server space under any
    /// schema has one of its records, which is what a device that read the log asks for.
    pub(crate) async fn snapshot(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        upto: Option<Seq>,
        mut pos: SnapshotPos,
        bytes: u32,
    ) -> Result<Vec<Incoming>, CoreError> {
        let Some(schema) = self.schema.as_ref().filter(|_| space.mode != SpaceMode::Private) else {
            return Err(CoreError::Refused(ErrorKind::Unsupported, "this space has no server snapshot".into()));
        };
        // Restricted collections (design §6.3.2) reach devices through their visibility buckets only; series chunks
        // and history kv entries only through the log. A latest kv collection comes as the change each key keeps.
        let mut colls: Vec<(CollectionId, bool)> = schema
            .collections
            .values()
            .filter(|c| !c.restricted() && (!c.log_only() || c.latest()))
            .map(|c| (c.id, c.latest()))
            .collect();
        colls.sort_unstable();
        let start = pos;
        let mut upto = upto;
        let mut limit = Limit { rows: self.config.pull_rows, bytes };
        loop {
            let Some(&(coll, latest)) = colls.iter().find(|(c, _)| *c >= pos.coll) else {
                // Past the last collection (or none at all): an empty last page.
                let upto = match upto {
                    Some(u) => u,
                    None => self.store.space_head(tenant, space.id).await?.seq,
                };
                return Ok(vec![Incoming::Snapshot {
                    space: space.id,
                    upto,
                    after: start,
                    next: pos,
                    records: vec![],
                    kv: vec![],
                    more: false,
                }]);
            };
            if coll != pos.coll {
                pos = SnapshotPos { coll, after: None };
            }
            let (as_of, after, records, kv, stored) = if latest {
                // A latest kv collection: the change each key keeps, by key digest.
                let page = self.store.kv_page(tenant, space.id, coll, pos.after.map(|r| *r.as_bytes()), limit).await?;
                let mut kv = page
                    .changes
                    .iter()
                    .map(|c| {
                        let env = decode_body(space.mode, &c.body).ok_or(CoreError::Corrupt(c.seq))?;
                        Ok((c.seq, self.for_devices(env)))
                    })
                    .collect::<Result<Vec<_>, CoreError>>()?;
                self.open_changes(tenant, space.id, &mut kv).await?;
                let stored = page.changes.iter().map(StoredChange::size).sum();
                (page.as_of, page.next.map(RecordId::from_bytes), Vec::new(), kv, stored)
            } else {
                let page = self.store.snapshot_page(tenant, space.id, coll, pos.after, limit).await?;
                let mut records = page
                    .records
                    .iter()
                    .map(|r| crate::materialise::stored_record(&r.body).ok_or(CoreError::Corrupt(r.seq)))
                    .collect::<Result<Vec<_>, _>>()?;
                self.open_records(tenant, space.id, &mut records).await?;
                let stored = page.records.iter().map(|r| r.body.len()).sum();
                (page.as_of, page.next, records, Vec::new(), stored)
            };
            let at = *upto.get_or_insert(as_of);
            let next = match after {
                Some(rec) => SnapshotPos { coll, after: Some(rec) },
                None => SnapshotPos { coll: CollectionId(coll.0.saturating_add(1)), after: None },
            };
            let more = after.is_some() || colls.iter().any(|(c, _)| *c > coll);
            if records.is_empty() && kv.is_empty() && more {
                pos = next;
                continue;
            }
            let rows = records.len() + kv.len();
            let reply = Incoming::Snapshot { space: space.id, upto: at, after: start, next, records, kv, more };
            // Larger in a frame than a device takes: read again as far as it takes them.
            if rows > 1
                && let Some(fit) = crate::fitting(&reply, stored)?
            {
                limit.rows = crate::shorter(rows, fit);
                continue;
            }
            return Ok(vec![reply]);
        }
    }
}
