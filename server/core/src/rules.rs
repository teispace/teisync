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
//! - Visibility (design §6.3.2): a restricted collection's implicit stream (`@visible/<collection>`) resolves, per
//!   space, to the bucket of the subscriber's role class (and its account, when records have subjects); a role that
//!   can't see the collection reads nothing there. Every row of a restricted collection, from any stream, is cut to
//!   what the subscriber sees ([`teisync_schema::Collection::view`]) when it is read.
//!
//! [`Access::can_subscribe`]: crate::Access::can_subscribe

use std::collections::{BTreeMap, HashMap};
use std::future::ready;
use std::time::Duration;

use teisync_client::Incoming;
use teisync_foundation::{BucketId, BucketPos, RecordId, Seq, SpaceId, TenantId, Value};
use teisync_schema::{Reader, Stream, SyncMode, Visibility};
use teisync_storage::{BucketRead, BucketUpsert, Limit, Member, SpaceInfo, SpaceMode, StoreError, SyncStore};

use tokio::time::Instant;

use crate::{CoreError, ROOM_PAGES, Server, Session, materialise};

/// The most spaces one subscription reads (spaces of the account that the stream applies to).
pub const MAX_RULE_SPACES: usize = 64;
/// Pages of a bucket one answer holds, before the device (or the gateway, for a live update) asks again from where it got
/// to.
const PAGES_PER_BUCKET: usize = 4;
/// How long a read goes on, waits for room included, before storage is asked again whether the subscriber may still read.
/// Most end sooner.
const CHECK_EVERY: Duration = Duration::from_secs(1);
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

/// Where a subscription's pages go as they are read, one at a time ([`Server::read_rules`]), so a subscription of many
/// buckets never sits in memory whole. A `Vec` takes them all.
pub trait PageSink: Send {
    /// Called before each page is read, which may hold `bytes` in memory: waits for the room. An error ends the read.
    fn room(&mut self, bytes: u64) -> impl Future<Output = Result<(), CoreError>> + Send;

    /// Takes a page, after which the device is at `at` in the bucket. An error ends the read.
    fn page(
        &mut self,
        page: Incoming,
        at: (SpaceId, BucketId, BucketPos),
    ) -> impl Future<Output = Result<(), CoreError>> + Send;
}

impl PageSink for Vec<Incoming> {
    fn room(&mut self, _: u64) -> impl Future<Output = Result<(), CoreError>> + Send {
        ready(Ok(()))
    }

    fn page(
        &mut self,
        page: Incoming,
        _: (SpaceId, BucketId, BucketPos),
    ) -> impl Future<Output = Result<(), CoreError>> + Send {
        self.push(page);
        ready(Ok(()))
    }
}

/// Where a connection goes on from in a bucket after an answer, when it was sent the bucket up to some place before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoOn {
    /// From where it was sent to before, however far the answer went.
    Sent,
    /// From where the answer got to: the bucket began again with it, or is new to the connection.
    Answer,
    /// From the further of the two.
    Further,
}

impl GoOn {
    /// Fits an answer to a connection that was sent its bucket up to `sent` already, which the device may not have had
    /// when it asked, by the answer's `first` page of the bucket: it goes on from where it was sent to, rather than from
    /// an earlier place the device asked from.
    ///
    /// Asked for from the start, that page names no removals, and the device may have records deleted since from what it
    /// was sent before. If the page reaches commits whose removals `sent` still needs, the bucket starts over (`reset`).
    /// Otherwise the later pages name them, and the connection goes on from `sent` even when the answer went further.
    /// (Removals pruned from the log between the two reads aren't named: retention keeps them for days, and the two are
    /// moments apart.)
    pub fn after(first: &mut Incoming, sent: BucketPos) -> Self {
        let Incoming::Rows { after, upto, reset, .. } = first else { return Self::Further };
        if *reset || sent.is_start() {
            Self::Answer
        } else if !after.is_start() {
            Self::Further
        } else if upto.seq >= sent.needs_from() {
            *reset = true;
            Self::Answer
        } else {
            Self::Sent
        }
    }

    /// The place itself, for a connection that was sent the bucket up to `sent` and now `answer`.
    pub fn from(self, sent: BucketPos, answer: BucketPos) -> BucketPos {
        match self {
            Self::Sent => sent,
            Self::Answer => answer,
            Self::Further => sent.max(answer),
        }
    }
}

impl RuleAnswer {
    /// Fits a whole answer to a connection that was sent these buckets up to `sent` already ([`GoOn::after`]).
    pub fn after(&mut self, sent: &[(SpaceId, BucketId, BucketPos)]) {
        for (space, bucket, pos) in &mut self.positions {
            let Some((_, _, sent)) = sent.iter().find(|(s, b, p)| (s, b) == (&*space, &*bucket) && !p.is_start())
            else {
                continue;
            };
            let first = self
                .msgs
                .iter_mut()
                .find(|m| matches!(m, Incoming::Rows { space: s, bucket: b, .. } if (s, b) == (&*space, &*bucket)));
            *pos = first.map_or(GoOn::Further, |m| GoOn::after(m, *sent)).from(*sent, *pos);
        }
    }
}

/// Whether `stream` reads `space`: a readable or server space of one of its kinds (any kind when it lists none).
pub fn applies(stream: &Stream, space: &SpaceInfo) -> bool {
    space.mode != SpaceMode::Private && (stream.kinds.is_empty() || stream.kinds.contains(&space.kind))
}

impl<S: SyncStore> Server<S> {
    /// The streams whose buckets a commit to `space` indexes: declared streams and every role class of the
    /// visibility streams.
    pub(crate) fn streams_for(&self, space: &SpaceInfo) -> Vec<&Stream> {
        self.schema.as_ref().map_or_else(Vec::new, |s| s.rule_streams().filter(|st| applies(st, space)).collect())
    }

    /// Whether devices hold only what their streams select in `space`: its kind syncs by rules (private spaces
    /// always sync in full). The server never sends such a space's log.
    pub fn syncs_by_rules(&self, space: &SpaceInfo) -> bool {
        space.mode != SpaceMode::Private
            && self.schema.as_ref().is_some_and(|s| s.sync_mode(&space.kind) == SyncMode::Rules)
    }

    /// Answers a subscription to a sync-rule stream; `None` when the schema has no stream of that name (it may be
    /// a window). `positions` are the device's; `only` reads that one bucket (a live update) and sends no
    /// stream status. Either way at most 4 pages of a bucket come: when its last says more follow, the rest is read by
    /// asking again from the positions answered.
    pub async fn subscribe_rules(
        &self,
        session: &Session,
        id: u64,
        name: &str,
        params: &BTreeMap<String, Value>,
        positions: &[(SpaceId, BucketId, BucketPos)],
        only: Option<(SpaceId, BucketId)>,
    ) -> Result<Option<RuleAnswer>, CoreError> {
        let mut pages = Vec::new();
        let answer = self.read_rules(session, id, name, params, positions, only, &mut pages).await?;
        Ok(answer.map(|mut a| {
            pages.append(&mut a.msgs);
            RuleAnswer { msgs: pages, ..a }
        }))
    }

    /// [`Server::subscribe_rules`] with each page given to `sink` as it is read; the answer's `msgs` hold only what
    /// comes after them (the stream status, or a stream error). A read that goes on for a second asks storage, once a
    /// second at most, whether the device and the account's place in the space are still what they were: it ends with
    /// [`Server::still_registered`]'s error, or with `retry` for the caller to read again as things are now.
    #[allow(clippy::too_many_arguments)]
    pub async fn read_rules(
        &self,
        session: &Session,
        id: u64,
        name: &str,
        params: &BTreeMap<String, Value>,
        positions: &[(SpaceId, BucketId, BucketPos)],
        only: Option<(SpaceId, BucketId)>,
        sink: &mut impl PageSink,
    ) -> Result<Option<RuleAnswer>, CoreError> {
        let Some(schema) = self.schema.clone() else { return Ok(None) };
        // A declared stream reads the same bucket everywhere; a visibility stream the bucket of the subscriber's
        // role class in each space.
        let (declared, visible) = match (schema.stream(name), schema.visible(name)) {
            (Some(s), _) => (Some(s), None),
            (None, Some(v)) => (None, Some(v)),
            (None, None) => return Ok(None),
        };
        let refuse = |kind, message: String| {
            Ok(Some(RuleAnswer { msgs: vec![Incoming::StreamError { id, kind, message }], positions: Vec::new() }))
        };
        // A sync-rule stream is read whole, bucket by bucket; it has no pages (design §6.4, queries).
        if params.contains_key(teisync_client::LIMIT_PARAM) || params.contains_key(teisync_client::CURSOR_PARAM) {
            let why = format!("{name} syncs by rules and has no pages: subscribe without a limit or cursor");
            return refuse(teisync_foundation::ErrorKind::Invalid, why);
        }
        // The stream that stands for the subscription (its collection and its `since` window).
        let any = match (declared, visible) {
            (Some(s), _) => s,
            (None, Some(v)) => match v.streams().next() {
                Some(s) => s,
                None => return refuse(teisync_foundation::ErrorKind::NotFound, format!("no stream {name}")),
            },
            (None, None) => return Ok(None),
        };
        let coll = schema.by_id(any.collection);
        let bucket = match declared.map(|s| s.bucket_for(session.account, params)).transpose() {
            Ok(b) => b,
            Err(why) => return refuse(teisync_foundation::ErrorKind::Invalid, why),
        };
        let spaces = match self.rule_spaces(session, any, params).await? {
            Ok(s) => s,
            Err((kind, why)) => return refuse(kind, why),
        };
        let mut msgs = Vec::new();
        let mut out = Vec::with_capacity(spaces.len());
        let mut checked = Instant::now();
        for (info, member) in &spaces {
            let reader = member.as_ref().map(|m| Reader { role: m.role, account: session.account });
            // The stream and bucket this subscriber reads in this space, if it may read the collection here.
            let (stream, bucket) = match (declared, visible, reader) {
                (Some(s), _, _) if !coll.is_some_and(teisync_schema::Collection::restricted) => (s, bucket),
                (Some(s), _, Some(r)) if roles_allow(coll.map(|c| &c.visibility), r.role) => (s, bucket),
                (None, Some(v), Some(r)) => match v.stream_for(r.role) {
                    Some(s) => (s, s.bucket_for(session.account, params).ok()),
                    None => continue,
                },
                _ => continue,
            };
            let Some(bucket) = bucket else { continue };
            if only.is_some_and(|(s, b)| s != info.id || b != bucket) {
                continue;
            }
            let held = positions.iter().filter(|(s, _, _)| *s == info.id);
            let (from, reset) = match held.clone().find(|(_, b, _)| *b == bucket) {
                Some((_, _, p)) => (*p, false),
                // The device read another bucket of this subscription here (its role class or the rule changed):
                // it reads this one from the start and drops what that one gave it.
                None => (BucketPos::START, held.count() > 0),
            };
            let reader = reader.unwrap_or(Reader { role: 0, account: session.account });
            let read = Read { stream, bucket, reader, space: info, member: member.as_ref() };
            let at = self.read_bucket(session, &read, from, reset, id, sink, &mut checked).await?;
            out.push((info.id, bucket, at));
        }
        if only.is_none() {
            msgs.push(Incoming::StreamStatus {
                id,
                buckets: out.iter().map(|(s, b, _)| (*s, *b)).collect(),
                since: any.since.map(|s| (s.tag, u64::from(s.days) * 86_400_000)),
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
    ) -> Result<Result<Vec<(SpaceInfo, Option<Member>)>, (teisync_foundation::ErrorKind, String)>, CoreError> {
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
            return Ok(Ok(vec![(info, member)]));
        }
        let mut out = Vec::new();
        for (space, member) in self.store.account_spaces(t, session.account).await? {
            let Some(info) = self.store.space(t, space).await? else { continue };
            if applies(stream, &info) && self.access.can_subscribe(&info, Some(&member), stream.who) {
                out.push((info, Some(member)));
                if out.len() == MAX_RULE_SPACES {
                    break;
                }
            }
        }
        Ok(Ok(out))
    }

    /// Sends up to [`PAGES_PER_BUCKET`] pages of one bucket after `from` (from the start, dropping what the device held there,
    /// when `reset`); returns the device's position after them.
    #[allow(clippy::too_many_arguments)]
    async fn read_bucket(
        &self,
        session: &Session,
        read: &Read<'_>,
        from: BucketPos,
        reset: bool,
        id: u64,
        sink: &mut impl PageSink,
        checked: &mut Instant,
    ) -> Result<BucketPos, CoreError> {
        let Read { stream, bucket, reader, .. } = *read;
        let (t, space, subscriber) = (session.tenant, read.space.id, read);
        let horizon = stream.since.map(|s| s.horizon(self.clock.now_ms()));
        let mut limit = Limit { rows: self.config.pull_rows, bytes: self.config.pull_bytes };
        // A restricted collection's rows are cut to what the reader sees.
        let coll = self.schema.as_ref().and_then(|s| s.by_id(stream.collection)).filter(|c| c.restricted());
        let (mut pos, mut reset) = (from, reset);
        let mut sent = 0;
        while sent < PAGES_PER_BUCKET {
            // From the start there is nothing to drop: only what is in, and in the time window.
            let fresh = pos.is_start();
            sink.room(ROOM_PAGES * u64::from(limit.bytes)).await?;
            if checked.elapsed() >= CHECK_EVERY {
                *checked = Instant::now();
                self.still_reads(session, subscriber).await?;
            }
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
            let rows = page.rows.len();
            let stored = page.rows.iter().filter_map(|r| r.body.as_ref()).map(Vec::len).sum();
            let last = page.rows.last().map(|r| BucketPos::inside(r.seq, r.key.coll, r.key.rec));
            // Where each record sent is among the rows.
            let mut at = Vec::new();
            for (i, row) in page.rows.into_iter().enumerate() {
                let aged = horizon.is_some_and(|h| row.sort.is_none_or(|s| s < h));
                let rec = match row.body {
                    Some(body) if row.present && !aged => {
                        let mut rec = crate::materialise::stored_record(&body).ok_or(CoreError::Corrupt(row.seq))?;
                        self.open_records(t, space, std::slice::from_mut(&mut rec)).await?;
                        match coll {
                            Some(c) => c.view(reader, rec),
                            None => Some(rec),
                        }
                    }
                    _ => None,
                };
                match rec {
                    Some(rec) => {
                        records.push(rec);
                        at.push(i);
                    }
                    None => removed.push((row.key.coll, row.key.rec)),
                }
            }
            let upto = match last {
                Some(l) if page.more => l.based(base),
                _ => BucketPos::at(page.head).max(BucketPos::at(pos.seq)),
            };
            let reply = Incoming::Rows {
                id,
                space,
                bucket,
                after: pos,
                upto,
                records,
                removed,
                reset: reset && sent == 0,
                more: page.more,
            };
            // Larger in a frame than a device takes: read again up to the first record that is past it.
            if rows > 1
                && let Some(fit) = crate::fitting(&reply, stored)?
            {
                limit.rows = crate::shorter(rows, at.get(fit).copied().unwrap_or(fit));
                continue;
            }
            limit.rows = self.config.pull_rows;
            sink.page(reply, (space, bucket, upto)).await?;
            sent += 1;
            pos = upto;
            if !page.more {
                break;
            }
        }
        Ok(pos)
    }

    /// Whether the subscriber may read on: its device is still registered, and its place in the space is what it was.
    async fn still_reads(&self, session: &Session, read: &Read<'_>) -> Result<(), CoreError> {
        self.still_registered(session).await?;
        let now = self.store.membership(session.tenant, read.space.id, session.account).await?;
        if self.access.can_subscribe(read.space, now.as_ref(), read.stream.who)
            && now.as_ref().map(|m| m.role) == read.member.map(|m| m.role)
        {
            return Ok(());
        }
        let why = "the account's place in the space changed while it was read";
        Err(CoreError::Refused(teisync_foundation::ErrorKind::Retry, why.into()))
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
        for stream in schema.rule_streams().filter(|s| !built.contains(&s.id.0)) {
            let mut after: Option<(TenantId, SpaceId, RecordId)> = None;
            loop {
                let page = self.store.records_scan(stream.collection, after, BUILD_PAGE).await?;
                // A page of large records may be short of its rows: only an empty one is the end.
                if page.is_empty() {
                    break;
                }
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
                    let Some(rec) = crate::materialise::stored_record(&r.row.body) else {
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
            self.schema.as_ref().map_or_else(Vec::new, |s| s.rule_streams().map(|st| st.id.0).collect());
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

/// One bucket as one subscriber reads it.
#[derive(Clone, Copy)]
struct Read<'a> {
    stream: &'a Stream,
    bucket: BucketId,
    reader: Reader,
    space: &'a SpaceInfo,
    /// The subscriber's membership when the read began.
    member: Option<&'a Member>,
}

/// Whether a member with `role` may read a collection whose records are visible as `v` through a declared stream:
/// a role list must hold it. A `subject:` collection's declared streams key on the subject (the schema makes
/// sure), so their buckets hold only the subscriber's records.
fn roles_allow(v: Option<&Visibility>, role: u16) -> bool {
    match v {
        Some(Visibility::Roles(r)) => r.contains(&role),
        _ => true,
    }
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

#[cfg(test)]
mod tests {
    use teisync_foundation::CollectionId;

    use super::*;

    /// A second ask from the start, while a first read of the bucket (begun at head 9) is on its way. The answer's first
    /// page names no removals: past commit 9 it must start over. Otherwise the connection goes on from where it was,
    /// remembering what the first read still needs, in case the log is pruned past it.
    #[test]
    fn a_second_ask_from_the_start_starts_over_only_past_the_first_read() {
        let (space, bucket) = (SpaceId::new_v7(1), BucketId([1; 16]));
        let inside = |seq| BucketPos::inside(Seq(seq), CollectionId(1), RecordId::nil());
        let after = |pages: &[BucketPos], at: BucketPos, sent: BucketPos| {
            let mut from = BucketPos::START;
            let page = |&upto: &BucketPos| Incoming::Rows {
                id: 1,
                space,
                bucket,
                after: std::mem::replace(&mut from, upto),
                upto,
                records: Vec::new(),
                removed: Vec::new(),
                reset: false,
                more: true,
            };
            let mut a = RuleAnswer { msgs: pages.iter().map(page).collect(), positions: vec![(space, bucket, at)] };
            a.after(&[(space, bucket, sent)]);
            let resets = a.msgs.iter().filter(|m| matches!(m, Incoming::Rows { reset: true, .. })).count();
            (resets, a.positions[0].2)
        };
        let sent = inside(6).based(Seq(9));
        let page = |seq| inside(seq).based(Seq(12));
        assert_eq!(after(&[page(2), page(4)], page(4), sent), (0, sent));
        // Its pages went further than the first read had: that one's place still counts.
        assert_eq!(after(&[page(2), page(8)], page(8), sent), (0, sent));
        assert_eq!(after(&[page(9), page(11)], page(11), sent), (0, sent));
        assert_eq!(after(&[page(10), page(11)], page(11), sent), (1, page(11)));
        // Read to the end at 9, then at 12.
        let done = BucketPos::at(Seq(9));
        assert_eq!(after(&[page(4), BucketPos::at(Seq(12))], BucketPos::at(Seq(12)), done), (0, done));
        assert_eq!(after(&[done], done, done), (0, done));
        assert_eq!(after(&[BucketPos::at(Seq(12))], BucketPos::at(Seq(12)), done), (1, BucketPos::at(Seq(12))));
    }
}
