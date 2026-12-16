//! The server's export of a readable or server space (design §8b, #174), in the format devices write
//! ([`teisync_schema::export`]): what a member can take with them without a device.
//!
//! Records come from the materialised state. kv entries and series live only in the log, so they are rebuilt from
//! it, merged as devices merge them. The server never decrypts: a private space's data is sealed, and its export
//! is the device export.

use std::collections::BTreeMap;

use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, Points, RecordId, Seq, SeriesKey, SpaceId, Stamp, TenantId,
};
use teisync_merge::{ChangeSet, KvEntry, Op, Record};
use teisync_schema::CollectionKind;
use teisync_schema::export::{Export, ExportedEntry, ExportedRecord, ExportedSeries};
use teisync_storage::{Limit, MemberState, SpaceInfo, SpaceMode, StoreError, SyncStore};

use crate::{CoreError, ROLE_ADMIN, Server};

/// Rows read per page.
const PAGE: u32 = 500;

/// A series chunk found in the log: its number, id and packed points.
type Chunk = (u64, RecordId, Vec<u8>);

impl<S: SyncStore> Server<S> {
    /// Exports `space` for one of its members (`GET /v1/spaces/{space}/export`): its active admins only, since the
    /// export holds every record, and a space that syncs by rules may show other members less. See
    /// [`Server::export_space`].
    pub async fn export_for(&self, tenant: TenantId, account: AccountId, space: SpaceId) -> Result<Export, CoreError> {
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        let me = self.store.membership(tenant, space, account).await?;
        if !me.is_some_and(|m| m.state == MemberState::Active && m.role == ROLE_ADMIN) {
            return Err(CoreError::Refused(ErrorKind::Forbidden, "only the space's admins export it".into()));
        }
        self.export_space(tenant, &info).await
    }

    /// Exports `space`: live records (tombstones left out), kv entries and series, by collection and field name.
    /// [`ErrorKind::Forbidden`] for a private space (its export is made on a device), [`ErrorKind::Unsupported`]
    /// without a schema, or when the log behind kv entries or series was compacted.
    pub async fn export_space(&self, tenant: TenantId, space: &SpaceInfo) -> Result<Export, CoreError> {
        if space.mode == SpaceMode::Private {
            return Err(CoreError::Refused(
                ErrorKind::Forbidden,
                "a private space is sealed: export it from a member's device".into(),
            ));
        }
        let Some(schema) = self.schema.clone() else {
            return Err(CoreError::Refused(ErrorKind::Unsupported, "exports need the server's schema".into()));
        };
        let mut export = Export::new(space.id, schema.version, self.clock.now_ms());
        for c in schema.collections.values().filter(|c| !c.log_only()) {
            let mut after = None;
            loop {
                let page = self.store.snapshot_page(tenant, space.id, c.id, after, PAGE).await?;
                for row in page.records.iter().filter(|r| !r.deleted) {
                    let r: Record = postcard::from_bytes(&row.body).map_err(|_| CoreError::Corrupt(row.seq))?;
                    if let Some(rec) = ExportedRecord::from_record(c, &r) {
                        export.collections.entry(c.name.clone()).or_default().records.push(rec);
                    }
                }
                match page.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
        }
        if schema.collections.values().any(teisync_schema::Collection::log_only) {
            let (kv, series) = self.replay(tenant, space).await?;
            for ((coll, key), e) in kv {
                let (Some(c), Some(value)) = (schema.by_id(coll), e.value) else { continue };
                let entry = ExportedEntry::new(key, value, e.expires_at);
                export.collections.entry(c.name.clone()).or_default().entries.push(entry);
            }
            for (key, mut chunks) in series {
                let Some(c) = schema.by_id(key.coll).filter(|c| c.kind == CollectionKind::Append) else { continue };
                chunks.sort_by_key(|(n, id, _)| (*n, *id));
                let Some(columns) = chunks.first().and_then(|(_, _, p)| Points::decode(p).ok()).map(|p| p.columns())
                else {
                    continue;
                };
                // A chunk that doesn't unpack, or has another shape, is skipped, as every device skips it.
                let chunks = chunks
                    .into_iter()
                    .filter_map(|(_, _, p)| Points::decode(&p).ok())
                    .filter(|p| p.columns() == columns)
                    .map(Points::into_values)
                    .collect();
                let s = ExportedSeries::new(key.parent, columns, chunks);
                export.collections.entry(c.name.clone()).or_default().series.push(s);
            }
        }
        Ok(export)
    }

    /// kv entries and series chunks of `space`, rebuilt from the whole log.
    #[allow(clippy::type_complexity, reason = "two maps, named where they are used")]
    async fn replay(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
    ) -> Result<(BTreeMap<(CollectionId, Vec<u8>), KvEntry>, BTreeMap<SeriesKey, Vec<Chunk>>), CoreError> {
        let mut kv: BTreeMap<_, Option<KvEntry>> = BTreeMap::new();
        let mut series: BTreeMap<SeriesKey, Vec<Chunk>> = BTreeMap::new();
        let mut after = Seq(0);
        loop {
            let page = match self.store.changes_after(tenant, space.id, after, Limit::rows(PAGE)).await {
                Ok(p) => p,
                Err(StoreError::Pruned { .. }) => {
                    return Err(CoreError::Refused(
                        ErrorKind::Unsupported,
                        "the log behind this space's kv entries and series was compacted".into(),
                    ));
                }
                Err(e) => return Err(e.into()),
            };
            for c in &page.changes {
                let cs: ChangeSet = postcard::from_bytes(&c.body).map_err(|_| CoreError::Corrupt(c.seq))?;
                let stamp = Stamp::new(cs.hlc, cs.device_id);
                for op in cs.ops {
                    match op {
                        Op::KvPut { coll, key, value, expires_at } => {
                            KvEntry::merge(kv.entry((coll, key)).or_default(), Some(value), stamp, expires_at);
                        }
                        Op::KvDel { coll, key } => {
                            KvEntry::merge(kv.entry((coll, key)).or_default(), None, stamp, None);
                        }
                        Op::Append { coll, rec, series: Some(s), .. } => {
                            series
                                .entry(SeriesKey { coll, parent: s.parent })
                                .or_default()
                                .push((s.seq, rec, s.points));
                        }
                        Op::DeleteSeries { coll, parent } => {
                            series.remove(&SeriesKey { coll, parent });
                        }
                        _ => {}
                    }
                }
            }
            match page.changes.last() {
                Some(last) if page.has_more => after = last.seq,
                _ => break,
            }
        }
        Ok((kv.into_iter().filter_map(|(k, e)| e.map(|e| (k, e))).collect(), series))
    }
}
