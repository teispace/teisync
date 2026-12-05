//! Bootstrap snapshots and log compaction (design §6.5).
//!
//! In readable and server spaces the server keeps every record's merged state, so the log below a history window
//! can go: [`Server::compact`] drops changes stamped before the window, a bounded number per call. A device whose
//! position fell below the floor asks for the log as usual and gets the space's records instead, a page at a time
//! ([`Incoming::Snapshot`]), then the log after the snapshot's seq. It keeps its outbox and pushes it again, so
//! nothing it wrote offline is lost, and the tombstones in the snapshot keep deleted records deleted.
//!
//! Not compacted: private spaces (the server can't read their records; a member-built sealed snapshot comes later)
//! and servers whose schema has key-value collections (their entries live only in the log), or no schema at all.

use teisync_client::{Incoming, SnapshotPos};
use teisync_foundation::{CollectionId, ErrorKind, Hlc, Seq, SpaceId, TenantId};
use teisync_merge::Record;
use teisync_schema::CollectionKind;
use teisync_storage::{SpaceInfo, SpaceMode, SyncStore};

use crate::{CoreError, Server, Session};

impl<S: SyncStore> Server<S> {
    /// Whether the server can answer for `space` from its records: a readable or server space, under a schema
    /// with no key-value collections.
    pub fn keeps_records(&self, space: &SpaceInfo) -> bool {
        space.mode != SpaceMode::Private
            && self.schema.as_ref().is_some_and(|s| s.collections.values().all(|c| c.kind != CollectionKind::Kv))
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
        Ok(self.store.prune(tenant, space.id, before).await?)
    }

    /// The next pages of `space`'s bootstrap snapshot from `after` (design §6.5).
    pub async fn pull_snapshot(
        &self,
        session: &Session,
        space: SpaceId,
        upto: Seq,
        after: SnapshotPos,
    ) -> Result<Vec<Incoming>, CoreError> {
        let info = self.readable_log(session, space).await?;
        self.snapshot(session.tenant, &info, Some(upto), after).await
    }

    /// The snapshot's page from `pos`: one per request, so the device's pace is the flow control and nothing is
    /// held for it. Empty collections are skipped. `upto` is `None` when it begins: the first page's head becomes it.
    pub(crate) async fn snapshot(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        upto: Option<Seq>,
        mut pos: SnapshotPos,
    ) -> Result<Vec<Incoming>, CoreError> {
        let Some(schema) = self.schema.as_ref().filter(|_| self.keeps_records(space)) else {
            return Err(CoreError::Refused(ErrorKind::Unsupported, "this space has no server snapshot".into()));
        };
        let mut colls: Vec<CollectionId> = schema.collections.values().map(|c| c.id).collect();
        colls.sort_unstable();
        let start = pos;
        let mut upto = upto;
        loop {
            let Some(&coll) = colls.iter().find(|c| **c >= pos.coll) else {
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
                    more: false,
                }]);
            };
            if coll != pos.coll {
                pos = SnapshotPos { coll, after: None };
            }
            let page = self.store.snapshot_page(tenant, space.id, coll, pos.after, self.config.pull_rows).await?;
            let at = *upto.get_or_insert(page.as_of);
            let next = match page.next {
                Some(rec) => SnapshotPos { coll, after: Some(rec) },
                None => SnapshotPos { coll: CollectionId(coll.0.saturating_add(1)), after: None },
            };
            let more = page.next.is_some() || colls.iter().any(|c| *c > coll);
            if page.records.is_empty() && more {
                pos = next;
                continue;
            }
            let records = page
                .records
                .iter()
                .map(|r| postcard::from_bytes::<Record>(&r.body).map_err(|_| CoreError::Corrupt(r.seq)))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(vec![Incoming::Snapshot { space: space.id, upto: at, after: start, next, records, more }]);
        }
    }
}
