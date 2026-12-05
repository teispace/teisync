//! A space as JSON lines (`application/x-ndjson`), streamed a page at a time so a large space never sits in memory:
//!
//! ```text
//! {"type":"space", "id", "tenant", "kind", "mode", "status", "parent", "head", "floor", "created_ms"}
//! {"type":"member", "account", "role", "state"}                                   … every member
//! {"type":"change", "seq", "change_id", "device", "device_seq", "hlc", "body"}    … the log up to `head`
//! {"type":"record", "collection", "id", "seq", "deleted", "body"}                  … materialised records
//! {"type":"end", "members", "changes", "records"}
//! ```
//!
//! Bodies are the stored bytes in base64 (sealed in private spaces), so an export is lossless. Changes stop at the
//! head read first; records are read after, so a record may be newer than the last change (its `seq` says so). A
//! stream without its `end` line was cut short.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use base64::Engine;
use futures_util::Stream;
use teisync_foundation::{AccountId, CollectionId, RecordId, Seq, TenantId};
use teisync_storage::{Limit, SpaceInfo, StoreError, SyncStore};

/// Rows per page read from storage.
const PAGE: u32 = 500;

enum Phase {
    Space,
    Members(Option<AccountId>),
    Changes(Seq),
    Records(usize, Option<RecordId>),
    End,
    Done,
}

struct Export<S> {
    store: Arc<S>,
    tenant: TenantId,
    space: SpaceInfo,
    collections: Vec<CollectionId>,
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

impl<S: SyncStore> Export<S> {
    /// The next chunk of lines, or `None` when done.
    async fn next(&mut self) -> Result<Option<Bytes>, StoreError> {
        let (t, s) = (self.tenant, self.space.id);
        let mut out = Vec::new();
        match self.phase {
            Phase::Space => {
                let mut v = crate::admin::space_json(t, &self.space);
                v["type"] = "space".into();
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
                    _ => Phase::Changes(Seq(self.space.floor.0.saturating_sub(1))),
                };
            }
            Phase::Changes(after) => {
                let head = self.space.seq;
                let page = self.store.changes_after(t, s, after, Limit { rows: PAGE, bytes: 4 << 20 }).await?;
                let mut last = after;
                for c in page.changes.iter().take_while(|c| c.seq <= head) {
                    line(
                        &mut out,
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
                    return Ok(Some(Bytes::new()));
                };
                let page = self.store.snapshot_page(t, s, coll, after, PAGE).await?;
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
        Ok(Some(Bytes::from(out)))
    }
}

/// The export's body. `collections` are the schema's (records exist only with a schema).
pub(crate) fn body<S: SyncStore>(
    store: Arc<S>,
    tenant: TenantId,
    space: SpaceInfo,
    collections: Vec<CollectionId>,
) -> Body {
    let state = Export { store, tenant, space, collections, phase: Phase::Space, counts: [0; 3] };
    Body::from_stream(stream(state))
}

fn stream<S: SyncStore>(state: Export<S>) -> impl Stream<Item = Result<Bytes, StoreError>> + Send {
    futures_util::stream::try_unfold(state, |mut st| async move {
        // Skip empty chunks (a collection with no records) without ending the stream.
        loop {
            match st.next().await? {
                Some(b) if b.is_empty() => {}
                Some(b) => return Ok(Some((b, st))),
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
