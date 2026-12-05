//! Sync rules on the server (design §6.3): streams that compile into buckets, read by devices from their positions.
//!
//! Every commit to a readable or server space works out, for each stream on a touched record's collection, which
//! buckets the record is in now and which it left ([`crate::materialise::moves`]), and stores those bucket rows
//! with the commit's seq. A subscription names its stream and parameters; the server resolves them to one bucket
//! per space (the subscriber's own account and parameters are the key) and sends each bucket's rows after the
//! device's position, page by page, then a [`Incoming::StreamStatus`] with every bucket the device now holds.
//!
//! What a subscriber may read is decided here and nowhere else:
//! - The space: [`Access::can_subscribe`] (default: an active member, or anyone signed in when the stream says
//!   `who = "anyone"` and the space is a server space). Private spaces never: the server can't read them.
//! - The bucket: derived from the stream, the subscriber's own account and its parameters, never named by the
//!   device. A bucket keyed by `account` holds only records whose key field holds that account, so a subscriber
//!   reads only those. A bucket keyed by parameters alone holds what any subscriber of the space passing those
//!   values reads: parameters select, they never protect.
//!
//! [`Access::can_subscribe`]: crate::Access::can_subscribe

use std::collections::{BTreeMap, HashMap};

use teisync_client::Incoming;
use teisync_foundation::{BucketId, BucketPos, RecordId, Seq, SpaceId, TenantId, Value};
use teisync_merge::Record;
use teisync_schema::{Stream, SyncMode};
use teisync_storage::{BucketRead, BucketUpsert, Limit, SpaceInfo, SpaceMode, StoreError, SyncStore};

use crate::{CoreError, Server, Session, materialise};

/// The most spaces one subscription reads (spaces of the account that the stream applies to).
pub const MAX_RULE_SPACES: usize = 64;
/// Pages per bucket one subscribe answers before the device asks again from where it got to.
const PAGES_PER_BUCKET: usize = 4;
/// Records per page of the startup build.
const BUILD_PAGE: u32 = 500;
/// The parameter that names one space.
pub const SPACE_PARAM: &str = "space";

/// What a sync-rule subscription produced.
#[derive(Clone, Debug, PartialEq)]
pub struct RuleAnswer {
    /// The pages, then the stream status (or a stream error alone).
    pub msgs: Vec<Incoming>,
    /// The buckets the subscription reads, with the device's position in each after `msgs`.
    pub positions: Vec<(SpaceId, BucketId, BucketPos)>,
}

/// Whether `stream` reads `space`: a readable or server space of one of its kinds (any kind when it lists none).
pub fn applies(stream: &Stream, space: &SpaceInfo) -> bool {
    space.mode != SpaceMode::Private && (stream.kinds.is_empty() || stream.kinds.contains(&space.kind))
}

impl<S: SyncStore> Server<S> {
    /// The streams that read `space`.
    pub(crate) fn streams_for(&self, space: &SpaceInfo) -> Vec<&Stream> {
        self.schema.as_ref().map_or_else(Vec::new, |s| s.streams.values().filter(|st| applies(st, space)).collect())
    }

    /// Whether devices hold only what their streams select in `space`: its kind syncs by rules (private spaces
    /// always sync in full). The server never sends such a space's log.
    pub fn syncs_by_rules(&self, space: &SpaceInfo) -> bool {
        space.mode != SpaceMode::Private
            && self.schema.as_ref().is_some_and(|s| s.sync_mode(&space.kind) == SyncMode::Rules)
    }

    /// Answers a subscription to a sync-rule stream; `None` when the schema has no stream of that name (it may be
    /// a window). `positions` are the device's; `only` reads that one bucket to the end (a live update) and sends
    /// no stream status.
    pub async fn subscribe_rules(
        &self,
        session: &Session,
        id: u64,
        name: &str,
        params: &BTreeMap<String, Value>,
        positions: &[(SpaceId, BucketId, BucketPos)],
        only: Option<(SpaceId, BucketId)>,
    ) -> Result<Option<RuleAnswer>, CoreError> {
        let Some(stream) = self.schema.as_ref().and_then(|s| s.streams.get(name)) else { return Ok(None) };
        let refuse = |kind, message: String| {
            Ok(Some(RuleAnswer { msgs: vec![Incoming::StreamError { id, kind, message }], positions: Vec::new() }))
        };
        let bucket = match stream.bucket_for(session.account, params) {
            Ok(b) => b,
            Err(why) => return refuse(teisync_foundation::ErrorKind::Invalid, why),
        };
        let spaces = match self.rule_spaces(session, stream, params).await? {
            Ok(s) => s,
            Err((kind, why)) => return refuse(kind, why),
        };
        let mut msgs = Vec::new();
        let mut out = Vec::with_capacity(spaces.len());
        for info in &spaces {
            if only.is_some_and(|(s, b)| s != info.id || b != bucket) {
                continue;
            }
            let from = positions
                .iter()
                .find(|(s, b, _)| *s == info.id && *b == bucket)
                .map_or(BucketPos::START, |(_, _, p)| *p);
            let pages = if only.is_some() { usize::MAX } else { PAGES_PER_BUCKET };
            let at = self.read_bucket(session.tenant, info.id, stream, bucket, from, id, pages, &mut msgs).await?;
            out.push((info.id, bucket, at));
        }
        if only.is_none() {
            msgs.push(Incoming::StreamStatus {
                id,
                buckets: out.iter().map(|(s, b, _)| (*s, *b)).collect(),
                since: stream.since.map(|s| (s.tag, u64::from(s.days) * 86_400_000)),
            });
        }
        Ok(Some(RuleAnswer { msgs, positions: out }))
    }

    /// The spaces a subscription reads: the `space` parameter's, else the account's active spaces the stream
    /// applies to. Each must pass [`crate::Access::can_subscribe`]; a named space that doesn't is refused.
    async fn rule_spaces(
        &self,
        session: &Session,
        stream: &Stream,
        params: &BTreeMap<String, Value>,
    ) -> Result<Result<Vec<SpaceInfo>, (teisync_foundation::ErrorKind, String)>, CoreError> {
        use teisync_foundation::ErrorKind;
        let t = session.tenant;
        if let Some(v) = params.get(SPACE_PARAM) {
            let Some(space) = space_param(v) else {
                return Ok(Err((ErrorKind::Invalid, format!("parameter `{SPACE_PARAM}` isn't a space id"))));
            };
            let not_found = || Ok(Err((ErrorKind::NotFound, "no such space".to_owned())));
            let Some(info) = self.store.space(t, space).await? else { return not_found() };
            let member = self.store.membership(t, space, session.account).await?;
            // A space the account can't read looks the same as one that doesn't exist.
            if !self.access.can_subscribe(&info, member.as_ref(), stream.who) {
                return not_found();
            }
            if !applies(stream, &info) {
                return Ok(Err((ErrorKind::Invalid, format!("stream {} doesn't read this space", stream.name))));
            }
            return Ok(Ok(vec![info]));
        }
        let mut out = Vec::new();
        for (space, member) in self.store.account_spaces(t, session.account).await? {
            let Some(info) = self.store.space(t, space).await? else { continue };
            if applies(stream, &info) && self.access.can_subscribe(&info, Some(&member), stream.who) {
                out.push(info);
                if out.len() == MAX_RULE_SPACES {
                    break;
                }
            }
        }
        Ok(Ok(out))
    }

    /// Sends up to `pages` pages of one bucket after `from`; returns the device's position after them.
    #[allow(clippy::too_many_arguments)]
    async fn read_bucket(
        &self,
        t: TenantId,
        space: SpaceId,
        stream: &Stream,
        bucket: BucketId,
        from: BucketPos,
        id: u64,
        pages: usize,
        out: &mut Vec<Incoming>,
    ) -> Result<BucketPos, CoreError> {
        let horizon = stream.since.map(|s| s.horizon(self.clock.now_ms()));
        let limit = Limit { rows: self.config.pull_rows, bytes: self.config.pull_bytes };
        let (mut pos, mut reset) = (from, false);
        let mut sent = 0;
        while sent < pages {
            // From the start there is nothing to drop: only what is in, and in the time window.
            let fresh = pos.is_start();
            let read =
                BucketRead { after: pos, present_only: fresh, min_sort: if fresh { horizon } else { None }, limit };
            let page = self.store.bucket_page(t, space, bucket, read).await?;
            if !fresh && sent == 0 && !reset && pos.needs_from() < page.floor {
                // Removals the device needs were pruned with the log: it reads the bucket again from the start.
                (pos, reset) = (BucketPos::START, true);
                continue;
            }
            // A read from the start remembers the head it began at, until it reaches the end.
            let base = if fresh { page.head } else { pos.base };
            let mut records = Vec::new();
            let mut removed = Vec::new();
            let last = page.rows.last().map(|r| BucketPos::inside(r.seq, r.key.coll, r.key.rec));
            for row in page.rows {
                let aged = horizon.is_some_and(|h| row.sort.is_none_or(|s| s < h));
                match row.body {
                    Some(body) if row.present && !aged => {
                        records.push(postcard::from_bytes::<Record>(&body).map_err(|_| CoreError::Corrupt(row.seq))?);
                    }
                    _ => removed.push((row.key.coll, row.key.rec)),
                }
            }
            let upto = match last {
                Some(l) if page.more => l.based(base),
                _ => BucketPos::at(page.head).max(BucketPos::at(pos.seq)),
            };
            out.push(Incoming::Rows {
                id,
                space,
                bucket,
                after: pos,
                upto,
                records,
                removed,
                reset: reset && sent == 0,
                more: page.more,
            });
            sent += 1;
            pos = upto;
            if !page.more {
                break;
            }
        }
        Ok(pos)
    }

    /// Builds the buckets of every stream not built yet (one added since the last start) from the records already
    /// stored, then marks it built. Commits index new streams themselves from the moment a node runs the schema
    /// that has them; a row this build writes never replaces a newer one. Run it at startup, once every node runs
    /// the new schema (a node on the old one doesn't index the new stream's writes). A stored record that doesn't
    /// decode is left out of every bucket (never sent) and counted, so one damaged row can't stop the server.
    pub async fn build_rules(&self) -> Result<RulesBuilt, CoreError> {
        let mut out = RulesBuilt::default();
        let Some(schema) = self.schema.clone() else { return Ok(out) };
        let built: Vec<[u8; 16]> = self.store.rules_built().await?;
        let mut spaces: HashMap<(TenantId, SpaceId), Option<SpaceInfo>> = HashMap::new();
        for stream in schema.streams.values().filter(|s| !built.contains(&s.id.0)) {
            let mut after: Option<(TenantId, SpaceId, RecordId)> = None;
            loop {
                let page = self.store.records_scan(stream.collection, after, BUILD_PAGE).await?;
                let full = page.len() == BUILD_PAGE as usize;
                after = page.last().map(|r| (r.tenant, r.space, r.row.key.rec));
                let mut rows: BTreeMap<(TenantId, SpaceId), Vec<(BucketUpsert, Seq)>> = BTreeMap::new();
                for r in page {
                    let key = (r.tenant, r.space);
                    if let std::collections::hash_map::Entry::Vacant(e) = spaces.entry(key) {
                        e.insert(self.store.space(r.tenant, r.space).await?);
                    }
                    if !spaces.get(&key).and_then(Option::as_ref).is_some_and(|i| applies(stream, i)) {
                        continue;
                    }
                    let Ok(rec) = postcard::from_bytes::<Record>(&r.row.body) else {
                        out.skipped += 1;
                        continue;
                    };
                    let moves = materialise::moves(stream, r.row.key, None, &rec);
                    rows.entry(key).or_default().extend(moves.into_iter().map(|m| (m, r.row.seq)));
                }
                for ((t, s), rows) in rows {
                    match self.store.bucket_index(t, s, &rows).await {
                        // Deleted meanwhile: nothing to index.
                        Ok(()) | Err(StoreError::SpaceNotFound) => out.rows += rows.len() as u64,
                        Err(e) => return Err(e.into()),
                    }
                }
                if !full {
                    break;
                }
            }
            let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
            self.store.rule_built(stream.id.0, now).await?;
            out.streams += 1;
        }
        Ok(out)
    }

    /// Drops the bucket rows of every rule the schema no longer has (a stream removed or redefined). Run it by hand
    /// once every node runs the new schema: a node on the old one still reads and writes the old rules.
    pub async fn retire_rules(&self) -> Result<u64, CoreError> {
        let keep: Vec<[u8; 16]> =
            self.schema.as_ref().map_or_else(Vec::new, |s| s.streams.values().map(|st| st.id.0).collect());
        Ok(self.store.rules_retire(&keep).await?)
    }
}

/// What [`Server::build_rules`] did.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct RulesBuilt {
    /// Streams built (added since the last start).
    pub streams: u64,
    /// Bucket rows written.
    pub rows: u64,
    /// Stored records left out because they didn't decode.
    pub skipped: u64,
}

/// A space id passed as a parameter: 16 bytes, a uuid value, or its text form.
fn space_param(v: &Value) -> Option<SpaceId> {
    match v {
        Value::Uuid(b) => Some(SpaceId::from_bytes(*b)),
        Value::Bytes(b) => SpaceId::from_slice(b),
        Value::Text(t) => t.parse().ok(),
        _ => None,
    }
}

/// The buckets a commit touched, once each.
pub(crate) fn touched(rows: &[BucketUpsert]) -> Vec<BucketId> {
    let mut out: Vec<BucketId> = rows.iter().map(|r| r.bucket).collect();
    out.sort_unstable();
    out.dedup();
    out
}
