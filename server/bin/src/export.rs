//! A space as JSON lines (`application/x-ndjson`), streamed a page at a time so a large space never sits in memory:
//!
//! ```text
//! {"type":"space", "id", "tenant", "residency"?, "kind", "mode", "status", "parent", "head", "floor", "created_ms"}
//! {"type":"member", "account", "role", "state"}                                   … every member
//! {"type":"change", "seq", "change_id", "device", "device_seq", "hlc", "body"}    … kept kv changes below the floor,
//!                                                                                   then the log up to `head`
//! {"type":"record", "collection", "id", "seq", "deleted", "body"}                  … materialised records
//! {"type":"end", "members", "changes", "records"}
//! ```
//!
//! The change each key of a kv collection with `log = "latest"` keeps stays below the floor (design §6.5): those come
//! first, by collection and key, so their seqs are below the floor's (or past the head, when a write replaced one
//! while the export ran).
//!
//! Bodies are the stored bytes in base64 (sealed in private spaces), so an export is lossless. Changes stop at the
//! head read first; records are read after, so a record may be newer than the last change (its `seq` says so). A
//! stream without its `end` line was cut short.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use base64::Engine;
use futures_util::Stream;
use teisync_foundation::{AccountId, CollectionId, RecordId, Seq, TenantId};
use teisync_gateway::held;
use teisync_server_core::{CoreError, PAGE_ROOM, ReadBudget, ReadBy, ReadRoom};
use teisync_storage::{Limit, SpaceInfo, StoreError, StoredChange, SyncStore};

/// Rows per page read from storage.
const PAGE: u32 = 500;
/// Body bytes per page of changes.
const LOG_BYTES: u32 = 4 << 20;

enum Phase {
    Space,
    Members(Option<AccountId>),
    /// The `n`th latest kv collection's kept changes below the floor, after this key digest.
    Kept(usize, Option<[u8; 16]>),
    Changes(Seq),
    Records(usize, Option<RecordId>),
    End,
    Done,
}

struct Export<S> {
    store: Arc<S>,
    reads: ReadBudget,
    tenant: TenantId,
    space: SpaceInfo,
    /// The tenant's residency label (`[[tenants]] residency`), carried on the space line.
    residency: Option<String>,
    collections: Vec<CollectionId>,
    /// The kv collections that keep only their latest entries.
    latest: Vec<CollectionId>,
    phase: Phase,
    counts: [u64; 3],
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn line(out: &mut Vec<u8>, v: &serde_json::Value) {
    // Writing JSON to a Vec can't fail.
    let _ = serde_json::to_writer(&mut *out, v);
    out.push(b'\n');
}

fn change_line(out: &mut Vec<u8>, c: &StoredChange) {
    line(
        out,
        &serde_json::json!({
            "type": "change",
            "seq": c.seq.0,
            "change_id": c.change_id.to_string(),
            "device": c.device_id.to_string(),
            "device_seq": c.device_seq.0,
            "hlc": c.hlc.as_u64(),
            "body": b64(&c.body),
        }),
    );
}

impl<S: SyncStore> Export<S> {
    /// The next chunk of lines, or `None` when done.
    async fn next(&mut self) -> Result<Option<Vec<u8>>, StoreError> {
        let (t, s) = (self.tenant, self.space.id);
        let mut out = Vec::new();
        match self.phase {
            Phase::Space => {
                let mut v = crate::admin::space_json(t, &self.space);
                v["type"] = "space".into();
                if let Some(r) = &self.residency {
                    v["residency"] = r.clone().into();
                }
                line(&mut out, &v);
                self.phase = Phase::Members(None);
            }
            Phase::Members(after) => {
                let page = self.store.members_page(t, s, after, PAGE).await?;
                for m in &page {
                    let mut v = crate::admin::member_json(m);
                    v["type"] = "member".into();
                    line(&mut out, &v);
                }
                self.counts[0] += page.len() as u64;
                self.phase = match page.last() {
                    Some(m) if page.len() == PAGE as usize => Phase::Members(Some(m.account)),
                    _ => Phase::Kept(0, None),
                };
            }
            Phase::Kept(i, after) => {
                let Some(&coll) = self.latest.get(i) else {
                    self.phase = Phase::Changes(Seq(self.space.floor.0.saturating_sub(1)));
                    return Ok(Some(out));
                };
                let page = self.store.kv_page(t, s, coll, after, Limit { rows: PAGE, bytes: LOG_BYTES }).await?;
                // Those from the floor to the head come with the log. One past the head replaced a kept change
                // since the export began (the log stops at the head): it goes here, or the key would be missing.
                let (floor, head) = (self.space.floor, self.space.seq);
                for c in page.changes.iter().filter(|c| c.seq < floor || c.seq > head) {
                    change_line(&mut out, c);
                    self.counts[1] += 1;
                }
                self.phase = match page.next {
                    Some(key) => Phase::Kept(i, Some(key)),
                    None => Phase::Kept(i + 1, None),
                };
            }
            Phase::Changes(after) => {
                let head = self.space.seq;
                let page = self.store.changes_after(t, s, after, Limit { rows: PAGE, bytes: LOG_BYTES }).await?;
                let mut last = after;
                for c in page.changes.iter().take_while(|c| c.seq <= head) {
                    change_line(&mut out, c);
                    self.counts[1] += 1;
                    last = c.seq;
                }
                self.phase = if page.has_more && last < head && last > after {
                    Phase::Changes(last)
                } else {
                    Phase::Records(0, None)
                };
            }
            Phase::Records(i, after) => {
                let Some(&coll) = self.collections.get(i) else {
                    self.phase = Phase::End;
                    return Ok(Some(out));
                };
                let page = self.store.snapshot_page(t, s, coll, after, Limit::page(PAGE)).await?;
                for r in &page.records {
                    line(
                        &mut out,
                        &serde_json::json!({
                            "type": "record",
                            "collection": r.key.coll.0,
                            "id": r.key.rec.to_string(),
                            "seq": r.seq.0,
                            "deleted": r.deleted,
                            "body": b64(&r.body),
                        }),
                    );
                }
                self.counts[2] += page.records.len() as u64;
                self.phase = match page.next {
                    Some(next) => Phase::Records(i, Some(next)),
                    None => Phase::Records(i + 1, None),
                };
            }
            Phase::End => {
                let [members, changes, records] = self.counts;
                line(
                    &mut out,
                    &serde_json::json!({ "type": "end", "members": members, "changes": changes, "records": records }),
                );
                self.phase = Phase::Done;
            }
            Phase::Done => return Ok(None),
        }
        Ok(Some(out))
    }
}

/// How long an export waits for room for its next page, before it ends short: other reads give theirs back well within
/// it, and the client's connection isn't idle for too long.
const ROOM_WAIT: Duration = Duration::from_secs(60);

/// Room for an export's next page.
pub(crate) async fn room(reads: &ReadBudget) -> Result<ReadRoom, CoreError> {
    Ok(reads.reserve_within(ReadBy::Backend, PAGE_ROOM, ROOM_WAIT).await?)
}

/// The export's body. `residency` is the tenant's label; `collections` are the schema's (records exist only with a
/// schema), `latest` its kv collections that keep only their latest entries.
pub(crate) fn body<S: SyncStore>(
    (store, reads): (Arc<S>, ReadBudget),
    (tenant, residency): (TenantId, Option<String>),
    space: SpaceInfo,
    collections: Vec<CollectionId>,
    latest: Vec<CollectionId>,
) -> Body {
    let state =
        Export { store, reads, tenant, space, residency, collections, latest, phase: Phase::Space, counts: [0; 3] };
    Body::from_stream(stream(state))
}

fn stream<S: SyncStore>(state: Export<S>) -> impl Stream<Item = Result<Bytes, CoreError>> + Send {
    futures_util::stream::try_unfold(state, |mut st| async move {
        // Room for one page at a time (design §8.4): it goes back once the client has taken the page.
        let room = room(&st.reads).await?;
        // Skip empty chunks (a collection with no records) without ending the stream.
        loop {
            match st.next().await? {
                Some(b) if b.is_empty() => {}
                Some(b) => return Ok(Some((held(b, room), st))),
                None => return Ok(None),
            }
        }
    })
}

/// The ids a space's export reads records for.
pub(crate) fn collections(schema: Option<&teisync_schema::Schema>) -> Vec<CollectionId> {
    let mut ids: Vec<CollectionId> = schema.map(|s| s.collections.values().map(|c| c.id).collect()).unwrap_or_default();
    ids.sort_unstable();
    ids
}

/// The ids of a schema's kv collections that keep only their latest entries, whose kept changes an export reads
/// below the floor.
pub(crate) fn latest(schema: Option<&teisync_schema::Schema>) -> Vec<CollectionId> {
    let mut ids: Vec<CollectionId> =
        schema.map(|s| s.collections.values().filter(|c| c.latest()).map(|c| c.id).collect()).unwrap_or_default();
    ids.sort_unstable();
    ids
}

#[cfg(test)]
mod tests {
    use teisync_foundation::{ChangeId, DeviceId, DeviceSeq, Hlc, SpaceId};
    use teisync_storage::{BatchEntry, CommitBatch, KvKey, KvLatest, NewChange, NewSpace, SpaceMode, SpaceWrite as _};
    use teisync_storage_sqlite::SqliteStore;

    use super::*;

    /// The change a latest kv key keeps below the floor is exported, once, and so is one that replaced it after the
    /// export began; the log from the floor to the head follows.
    #[tokio::test]
    async fn kept_kv_changes_below_the_floor_are_exported() {
        let path = std::env::temp_dir().join(format!("teisync-export-{}.db", uuid::Uuid::new_v4()));
        let store = Arc::new(SqliteStore::open(&path).await.unwrap());
        store.migrate().await.unwrap();
        let (t, s) = (TenantId::new_random(), SpaceId::new_v7(1));
        let space = NewSpace {
            account: None,
            capped: false,
            id: s,
            kind: "t".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![],
        };
        store.create_space(t, space).await.unwrap();
        let device = DeviceId::new_random();
        let change = |n: u64, kv: Option<KvLatest>| NewChange {
            change_id: ChangeId::new_random(),
            device_id: device,
            device_seq: DeviceSeq(n),
            hlc: Hlc::new(1_000, n as u16),
            body: vec![n as u8],
            series: None,
            kv,
            months: Vec::new(),
        };
        let key = |k: u8| Some(KvLatest { key: KvKey { coll: CollectionId(5), key: [k; 16] }, lapses_ms: None });
        // 1: a key, 2: plain, 3: another key, 4: plain.
        let entries = vec![change(1, key(1)), change(2, None), change(3, key(2)), change(4, None)];
        let batch =
            CommitBatch { entries: entries.into_iter().map(BatchEntry::Accept).collect(), ..CommitBatch::default() };
        store.begin_write(t, s).await.unwrap().commit(batch).await.unwrap();
        assert_eq!(store.prune(t, s, Seq(4)).await.unwrap(), 1);

        let info = store.space(t, s).await.unwrap().unwrap();
        // Once the export has read the space, key 2 is written again: its kept change moves past the head.
        let batch = CommitBatch { entries: vec![BatchEntry::Accept(change(5, key(2)))], ..CommitBatch::default() };
        store.begin_write(t, s).await.unwrap().commit(batch).await.unwrap();
        let mut export = Export {
            reads: ReadBudget::new(teisync_server_core::ReadLimits::default(), 0),
            store: store.clone(),
            tenant: t,
            space: info,
            residency: None,
            collections: vec![],
            latest: vec![CollectionId(5)],
            phase: Phase::Space,
            counts: [0; 3],
        };
        let mut seqs = Vec::new();
        while let Some(chunk) = export.next().await.unwrap() {
            for l in chunk.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                let v: serde_json::Value = serde_json::from_slice(l).unwrap();
                if v["type"] == "change" {
                    seqs.push(v["seq"].as_u64().unwrap());
                }
            }
        }
        assert_eq!(seqs, vec![1, 5, 4], "the kept ones below the floor or past the head, then the log to the head");
        assert_eq!(export.counts[1], 3);
        drop(export);
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
