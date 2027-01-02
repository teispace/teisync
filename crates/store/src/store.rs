//! The store: opening, the write path, applying server results, and rebuilding records.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use teisync_foundation::{
    ChangeId, Clock, CollectionId, DeviceId, DeviceSeq, Hlc, HlcClock, RecordId, Seq, SpaceId, SpaceMode, Stamp,
};
use teisync_merge::{ChangeSet, Counted, KvEntry, MAX_CHANGE_OPS, MutationCall, Op, Record};
use teisync_schema::{CollectionKind, Schema, sqlite};

use crate::codec::{dec, enc, to_column};
use crate::leaving::Leaving;
use crate::split::{PART_BYTES, Room, split};
use crate::sql::Cached;
use crate::tags::ChangeTags;
use crate::unknown::Place;
use crate::write::Writer;
use crate::{Contents, Opened, StoreError, StoreKey, asof, cipher, engine, local, recent, series};

type Listener = Box<dyn Fn(&ChangeTags) + Send>;

/// A remote change this device couldn't open, held until it can (design §7: a missing epoch key or a bad
/// signature must not stop the stream).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Quarantined {
    /// Its space.
    pub space: SpaceId,
    /// Its seq in the space's log.
    pub seq: Seq,
    /// Its change id.
    pub change_id: ChangeId,
    /// Why it couldn't be opened.
    pub reason: String,
    /// The envelope as it arrived (opaque to the store).
    pub body: Vec<u8>,
}

/// How long a record stays on the device after the last window that listed it (7 days): a post opened from a feed
/// still reads offline after the feed moves on.
pub const WINDOW_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// What [`Store::write_in`] wrote.
pub(crate) struct Written {
    /// The change for the server, if any of it goes there.
    pub(crate) change: Option<ChangeId>,
    pub(crate) tags: ChangeTags,
}

fn push_part(w: &mut Writer<'_>, call: Option<&MutationCall>, ops: Vec<Op>) -> Result<(), StoreError> {
    if let Some(call) = call {
        w.mutation(&call.name, call.version, call.args.clone());
    }
    ops.into_iter().try_for_each(|op| w.push_op(op))
}

/// One account's local database.
pub struct Store {
    pub(crate) conn: Connection,
    pub(crate) schema: Arc<Schema>,
    device: DeviceId,
    pub(crate) clock: HlcClock,
    pub(crate) wall: Arc<dyn Clock>,
    listeners: Vec<Listener>,
    pub(crate) window_ttl_ms: u64,
    /// Signs creates in `signed` collections (design §7.8), when the client gave it this device's keys.
    pub(crate) signer: Option<Arc<dyn crate::RecordSigner>>,
    /// Writes that would go to the server are refused ([`Store::close_outbox`]).
    pub(crate) outbox_closed: bool,
    /// Spaces the account is leaving or left, whose writes that would go to the server are refused
    /// ([`Store::close_space`]).
    pub(crate) leaving: BTreeMap<SpaceId, Leaving>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("device", &self.device).finish_non_exhaustive()
    }
}

impl Store {
    /// Opens (or creates) the database at `path` for `schema`.
    pub fn open(path: impl AsRef<Path>, schema: Arc<Schema>, wall: Arc<dyn Clock>) -> Result<Self, StoreError> {
        Self::with_connection(Connection::open(path)?, schema, wall)
    }

    /// Opens (or creates) the database at `path`, encrypted at rest under `key` (design §7.5). The key is applied
    /// before anything reads or writes the file, so a new file is encrypted from its first page. The codec comes from
    /// the SQLite the app links (SQLCipher, or SQLite3 Multiple Ciphers in SQLCipher v4 mode); without one the open
    /// fails with [`StoreError::NoCipher`] rather than write in the clear. A wrong key, or a plaintext file, fails with
    /// [`StoreError::WrongKey`]: moving a plaintext store into an encrypted one is the app's step, before this.
    pub fn open_keyed(
        path: impl AsRef<Path>,
        key: &StoreKey,
        schema: Arc<Schema>,
        wall: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        cipher::apply(&conn, key)?;
        Self::with_connection(conn, schema, wall)
    }

    /// An in-memory database (tests, the simulator).
    pub fn open_in_memory(schema: Arc<Schema>, wall: Arc<dyn Clock>) -> Result<Self, StoreError> {
        Self::with_connection(Connection::open_in_memory()?, schema, wall)
    }

    fn with_connection(mut conn: Connection, schema: Arc<Schema>, wall: Arc<dyn Clock>) -> Result<Self, StoreError> {
        conn.set_prepared_statement_cache_capacity(crate::sql::CACHE_CAPACITY);
        crate::fts::register(&conn)?;
        engine::prepare(&conn, &schema)?;
        recent::follow_schema(&mut conn, &schema)?;
        // What an earlier build stored as unknown and this one knows applies now (design §4.3).
        crate::unknown::replay(&mut conn, &schema, wall.now_ms())?;
        let device = if let Some(b) = meta(&conn, "device_id")? {
            DeviceId::from_slice(&b).ok_or_else(|| StoreError::Corrupt("device id".into()))?
        } else {
            let d = DeviceId::new_random();
            set_meta(&conn, "device_id", d.as_bytes())?;
            d
        };
        let clock = match meta(&conn, "hlc")? {
            Some(b) => dec::<(u64, i64)>(&b).map(|(h, o)| HlcClock::resume(teisync_foundation::Hlc::from_u64(h), o))?,
            None => HlcClock::new(),
        };
        crate::history::prune(&conn, &schema, wall.now_ms())?;
        let leaving = crate::leaving::still_closed(&conn)?;
        let mut store = Self {
            conn,
            schema,
            device,
            clock,
            wall,
            listeners: Vec::new(),
            window_ttl_ms: WINDOW_TTL_MS,
            signer: None,
            outbox_closed: false,
            leaving,
        };
        store.follow_visibility()?;
        Ok(store)
    }

    /// Subscribes to the visibility stream of every restricted collection (design §6.3.2): its records come through
    /// that stream alone, so the device always reads it. Subscribing again is a no-op.
    ///
    /// A collection that became restricted since the store was last open may have records here from the space's log,
    /// which this account may not see any more. They go like own writes: at the next stream status, unless a
    /// subscription holds them by then. Private spaces keep theirs, since the server can't send them any other way.
    /// Streams the schema no longer has are let go of. When the collection is still there, its restriction was
    /// lifted: see [`Store::lift_visibility`].
    fn follow_visibility(&mut self) -> Result<(), StoreError> {
        use teisync_schema::visibility::VISIBLE_PREFIX;
        let schema = Arc::clone(&self.schema);
        let subs = self.subscriptions()?;
        for sub in subs.iter().filter(|s| s.stream.starts_with(VISIBLE_PREFIX) && schema.visible(&s.stream).is_none()) {
            let lifted = sub.stream.strip_prefix(VISIBLE_PREFIX).and_then(|name| schema.collection(name));
            if let Some(c) = lifted.filter(|c| !c.restricted()) {
                self.lift_visibility(sub.id, c.id)?;
            }
            self.unsubscribe(sub.id)?;
        }
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        for (name, v) in schema.visible.iter().filter(|(name, _)| !subs.iter().any(|s| s.stream == **name)) {
            // Marked before subscribing, so a crash in between marks them again rather than never.
            self.conn.exec(
                "INSERT INTO _ts_own (space, coll, id, at_ms) SELECT b.space, b.coll, b.id, ?2 FROM _ts_base b \
                 JOIN _ts_grant g ON g.space = b.space WHERE b.coll = ?1 AND g.mode <> ?3 \
                 ON CONFLICT (space, coll, id) DO UPDATE SET at_ms = excluded.at_ms",
                params![v.collection.0, now, SpaceMode::Private.code()],
            )?;
            self.subscribe(name, &std::collections::BTreeMap::new())?;
        }
        Ok(())
    }

    /// A schema update lifted collection `coll`'s restriction, whose records subscription `sub` read (design
    /// §6.3.2). In the spaces this device syncs in full the log carries the collection from now on, but the
    /// changes it already read came without its ops, and the device skips changes it has applied: those spaces
    /// are due a snapshot bootstrap ([`Store::due_snapshots`]), which brings every record. Readable and server
    /// spaces only (a private space's log always carried them), and only those it has read the log of.
    ///
    /// What the subscription held, and the own writes waiting for a stream status, stay there for good: the full
    /// sync keeps them now. In a space that syncs by rules they go as an ended subscription's do.
    fn lift_visibility(&mut self, sub: u64, coll: CollectionId) -> Result<(), StoreError> {
        // The account's readable and server spaces, and whether this device has read their log.
        let granted: Vec<(Vec<u8>, bool)> = {
            let mut st = self.conn.prepare_cached(
                "SELECT g.space, EXISTS (SELECT 1 FROM _ts_space s WHERE s.space = g.space AND s.applied_seq > 0) \
                 FROM _ts_grant g WHERE g.mode <> ?1",
            )?;
            st.query_map([SpaceMode::Private.code()], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
        };
        let mut full = Vec::with_capacity(granted.len());
        for (s, read) in granted {
            let space = SpaceId::from_slice(&s).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
            if self.syncs_in_full(space)? {
                full.push((space, read));
            }
        }
        let sub = i64::try_from(sub).unwrap_or(-1);
        let tx = self.conn.transaction()?;
        for (space, read) in full {
            let s = space.as_bytes().as_slice();
            if read {
                tx.exec("INSERT INTO _ts_resnap (space) VALUES (?1) ON CONFLICT DO NOTHING", [s])?;
            }
            tx.exec("DELETE FROM _ts_held WHERE sub = ?1 AND space = ?2", params![sub, s])?;
            tx.exec("DELETE FROM _ts_own WHERE space = ?1 AND coll = ?2", params![s, coll.0])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Spaces due a snapshot bootstrap although their log is there, because a schema update lifted a visibility
    /// restriction (design §6.3.2): ask for one ([`Store::apply_snapshot`] from the start, at the applied seq). The
    /// last page of any snapshot of the space settles it.
    pub fn due_snapshots(&self) -> Result<Vec<SpaceId>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT space FROM _ts_resnap ORDER BY space")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| SpaceId::from_slice(&b?).ok_or_else(|| StoreError::Corrupt("space id".into()))).collect()
    }

    /// Forgets that `space` is due a snapshot ([`Store::due_snapshots`]): it isn't the account's any more, or the
    /// server can't send one.
    pub fn forget_due_snapshot(&mut self, space: SpaceId) -> Result<(), StoreError> {
        self.conn.exec("DELETE FROM _ts_resnap WHERE space = ?1", [space.as_bytes()])?;
        Ok(())
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.wall.now_ms()
    }

    /// This install's device id.
    pub fn device_id(&self) -> DeviceId {
        self.device
    }

    /// The schema.
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// The schema, shared: for holding it while the store changes.
    pub fn shared_schema(&self) -> Arc<Schema> {
        self.schema.clone()
    }

    /// Calls `f` after every commit that changed data.
    pub fn on_change(&mut self, f: impl Fn(&ChangeTags) + Send + 'static) {
        self.listeners.push(Box::new(f));
    }

    /// A floor for this device's ephemeral message order (design §6.6): every `seq` it used is below it, so after a
    /// restart, even with the clock set back, its messages still rise. 0 at first.
    pub fn ephemeral_floor(&self) -> Result<u64, StoreError> {
        Ok(meta(&self.conn, "ephemeral_seq")?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, u64::from_le_bytes))
    }

    /// Raises the floor for this device's ephemeral message order ([`Store::ephemeral_floor`]).
    pub fn set_ephemeral_floor(&mut self, floor: u64) -> Result<(), StoreError> {
        set_meta(&self.conn, "ephemeral_seq", &floor.to_le_bytes())
    }

    /// The share links this device seals live copies for (#173), as [`Store::set_live_share`] kept them, by id.
    pub fn live_shares(&self) -> Result<Vec<LiveShareRecord>, StoreError> {
        self.conn
            .prepare("SELECT k, v FROM _ts_meta WHERE k >= ?1 AND k < ?2 ORDER BY k")?
            .query_map([LIVE_SHARE, LIVE_SHARE_END], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?
            .map(|r| {
                let (k, v) = r?;
                let id = k
                    .get(LIVE_SHARE.len()..)
                    .and_then(|h| u128::from_str_radix(h, 16).ok())
                    .ok_or_else(|| StoreError::Corrupt("live share id".into()))?
                    .to_be_bytes();
                Ok((id, v))
            })
            .collect()
    }

    /// Keeps what this device needs to seal live copies for share link `id` (the caller's encoding; it holds the
    /// link's secret, so it stays in this database only).
    pub fn set_live_share(&mut self, id: [u8; 16], record: &[u8]) -> Result<(), StoreError> {
        set_meta(&self.conn, &live_share_key(id), record)
    }

    /// Forgets share link `id`'s live record; `false` when there was none.
    pub fn drop_live_share(&mut self, id: [u8; 16]) -> Result<bool, StoreError> {
        Ok(self.conn.exec("DELETE FROM _ts_meta WHERE k = ?1", [live_share_key(id)])? > 0)
    }

    /// Learns the server's time (sent with every server response) so local stamps stay within the drift bound.
    pub fn set_server_time(&mut self, server_ms: u64) {
        self.clock.set_server_time(server_ms, self.wall.now_ms());
    }

    pub(crate) fn notify(&self, tags: &ChangeTags) {
        if !tags.is_empty() {
            for l in &self.listeners {
                l(tags);
            }
        }
    }

    /// Refuses (`true`) or takes again (`false`) writes that would go to the server: a device handing its account
    /// over closes its outbox before it checks it is empty, so nothing written after the check is lost. Writes to
    /// local-only data still apply. Not kept in the database: a new open takes writes.
    pub fn close_outbox(&mut self, closed: bool) {
        self.outbox_closed = closed;
    }

    /// Whether the server's log of `space` is known to be past what this device has read of it: past the head the last
    /// handshake listed ([`Store::noted_heads`]), or past a change of this device the server took. `false` for a space
    /// that syncs by rules, whose log no device reads.
    pub fn is_behind(&self, space: SpaceId) -> Result<bool, StoreError> {
        let head = self.conn.row("SELECT head FROM _ts_head WHERE space = ?1", [space.as_bytes()], |r| r.get(0));
        let head = Seq(u64::try_from(head.optional()?.unwrap_or(0_i64)).unwrap_or(0));
        let head = head.max(crate::asof::reached(&self.conn, space)?);
        Ok(head > self.applied_seq(space)? && !self.syncs_by_rules(space)?)
    }

    /// Runs one local transaction in `space`. Every op `f` makes is applied and appended to the outbox in one commit,
    /// except local-only data (a local space, a `sync = false` collection), which is applied and never uploaded.
    /// Returns `f`'s result and the change id (`None` when nothing goes to the server). A write of more than
    /// [`MAX_CHANGE_OPS`] ops for the server, which would refuse it, fails with [`StoreError::TooLarge`] and changes
    /// nothing. A change refused because it points at a record of a later change goes again under a new id: match by
    /// record, or read [`Store::pending_summary`] and [`Store::couldnt_sync`] afresh before acting on ids.
    pub fn write<R>(
        &mut self,
        space: SpaceId,
        f: impl FnOnce(&mut Writer<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Option<ChangeId>), StoreError> {
        self.write_at(space, None, f)
    }

    /// [`Store::write`] with the change's stamp given: that of an earlier write it takes the place of, so whatever was
    /// written after that one still wins (design §4.2). A server takes any stamp that isn't ahead of its time (§3).
    fn write_at<R>(
        &mut self,
        space: SpaceId,
        at: Option<Hlc>,
        f: impl FnOnce(&mut Writer<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Option<ChangeId>), StoreError> {
        let mut clock = self.clock.clone();
        let wrote = self.write_committed(&mut clock, space, at, f);
        // A reading given to a write that failed isn't given again.
        self.clock = clock;
        let (out, written) = wrote?;
        let Some(Written { change, tags }) = written else { return Ok((out, None)) };
        self.notify(&tags);
        Ok((out, change))
    }

    /// [`Store::write_in`] in a transaction of its own.
    fn write_committed<R>(
        &self,
        clock: &mut HlcClock,
        space: SpaceId,
        at: Option<Hlc>,
        f: impl FnOnce(&mut Writer<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Option<Written>), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let (out, written) = self.write_in(&tx, clock, space, at, f)?;
        if written.is_some() {
            tx.commit()?;
        }
        Ok((out, written))
    }

    /// [`Store::write_at`] in the open transaction `tx`, with the stamps of `clock`. Whoever commits it keeps the clock
    /// and tells the listeners. `None` when `f` wrote nothing.
    fn write_in<R>(
        &self,
        tx: &Connection,
        clock: &mut HlcClock,
        space: SpaceId,
        at: Option<Hlc>,
        f: impl FnOnce(&mut Writer<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Option<Written>), StoreError> {
        let wall = self.wall.now_ms();
        // This device's next stamp comes after `at` too, so no two writes of it share one by chance.
        if let Some(at) = at {
            let _ = clock.observe(at, wall);
        }
        let hlc = at.unwrap_or_else(|| clock.now(wall));
        let stamp = Stamp::new(hlc, self.device);
        let change = ChangeId::new_random();
        let mut w = Writer::new(tx, &self.schema, space, stamp, change, wall, self.signer.as_deref());
        let out = f(&mut w)?;
        let (mut ops, mut mutation, mut tags, before) = w.finish()?;
        if ops.is_empty() && mutation.is_none() {
            return Ok((out, None));
        }
        if ops.iter().any(|op| op.series_chunk().is_some()) && teisync_merge::series_index(&ops).chunk.is_none() {
            // The server drops a chunk's whole change when its series is deleted, so a change that writes chunks
            // writes nothing else.
            return Err(StoreError::Invalid(
                "series chunks are written alone: one series per write, no other ops".into(),
            ));
        }
        before.record(tx, &self.schema, space, change, stamp, wall)?;
        crate::brought::note(tx, &self.schema, space, change, mutation.as_ref(), &ops, true)?;
        // Local-only data is applied above and never enters the outbox: a local space keeps everything, a
        // `sync = false` collection its ops, and a `local = true` field its values (kept aside for rebuilds).
        local::save_local_fields(tx, &self.schema, space, &ops)?;
        if local::is_local_space(tx, space)? {
            ops.clear();
            mutation = None;
        } else {
            ops = ops.into_iter().filter_map(|op| local::synced(&self.schema, op)).collect();
        }
        if ops.is_empty() && mutation.is_none() {
            save_clock(tx, clock)?;
            return Ok((out, Some(Written { change: None, tags })));
        }
        // The server drops a write to a kv collection that keeps only its latest entries once a newer one for the
        // key arrives, so such a write carries that one key and nothing else (design §5).
        if let Some(c) = ops.iter().filter_map(|op| self.schema.by_id(op.collection())).find(|c| c.latest())
            && teisync_merge::kv_key(&ops).is_none()
        {
            return Err(StoreError::Invalid(format!(
                "collection {} keeps only its latest entries: write one key of it per write, with no other ops",
                c.name
            )));
        }
        // The server can't read a private space, so it couldn't keep a restricted collection's records from members
        // who may not see them (design §6.3.2).
        if let Some(c) = ops.iter().filter_map(|op| self.schema.by_id(op.collection())).find(|c| c.restricted())
            && grant_mode(tx, space)? == Some(SpaceMode::Private)
        {
            return Err(StoreError::Invalid(format!(
                "collection {} has visibility, which a private space can't enforce",
                c.name
            )));
        }
        if self.outbox_closed {
            return Err(StoreError::Invalid(
                "this device is leaving its account: writes that would sync are refused".into(),
            ));
        }
        if self.leaving.get(&space).is_some_and(|how| how.closed()) {
            return Err(StoreError::Invalid("this account is leaving the space: writes there are refused".into()));
        }
        tx.exec("INSERT INTO _ts_space (space) VALUES (?1) ON CONFLICT DO NOTHING", [space.as_bytes()])?;
        let (device_seq, applied): (i64, i64) = tx.row(
            "UPDATE _ts_space SET device_seq = device_seq + 1 WHERE space = ?1 RETURNING device_seq, applied_seq",
            [space.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut cs = ChangeSet {
            change_id: change,
            space_id: space,
            device_id: self.device,
            device_seq: DeviceSeq(device_seq as u64),
            base_seq: Seq(applied as u64),
            hlc,
            schema: self.schema.version,
            mutation,
            ops: std::mem::take(&mut ops),
        };
        cs.squash_adds();
        if cs.ops.len() > MAX_CHANGE_OPS {
            return Err(StoreError::TooLarge(format!(
                "a write of {} ops; at most {MAX_CHANGE_OPS} go in one (write fewer records at a time)",
                cs.ops.len()
            )));
        }
        tx.exec(
            "INSERT INTO _ts_outbox (change_id, space, body) VALUES (?1, ?2, ?3)",
            params![change.as_bytes(), space.as_bytes(), enc(&cs)?],
        )?;
        save_clock(tx, clock)?;
        tags.outbox = true;
        Ok((out, Some(Written { change: Some(change), tags })))
    }

    /// Writes `ops` into `space` in the name of `mutation`, in as many changes as it takes ([`crate::split`]) with at
    /// most `records` records and [`PART_BYTES`] each. Writes nothing when they can't be cut into changes a server
    /// takes; a record too large for a change goes in one of its own, for the server to judge. Each change is a
    /// transaction of its own: when one fails, those before it stay written. `at`: their stamp, when it isn't now.
    pub(crate) fn write_ops(
        &mut self,
        space: SpaceId,
        (mutation, args): (&str, &teisync_foundation::Value),
        mut ops: Vec<Op>,
        records: usize,
        at: Option<Hlc>,
    ) -> Result<(), StoreError> {
        crate::write::complete_groups(&self.conn, &self.schema, space, &mut ops)?;
        let call = MutationCall { name: mutation.into(), version: 1, args: args.clone() };
        for ops in self.parts(space, ops, records, PART_BYTES)? {
            self.write_at(space, at, |w| push_part(w, Some(&call), ops))?;
        }
        Ok(())
    }

    /// One change as [`Store::write_ops`] writes them, in the open transaction `tx` ([`Store::write_in`]).
    pub(crate) fn write_part(
        &self,
        tx: &Connection,
        clock: &mut HlcClock,
        space: SpaceId,
        call: Option<&MutationCall>,
        ops: Vec<Op>,
        at: Option<Hlc>,
    ) -> Result<Option<Written>, StoreError> {
        let ((), written) = self.write_in(tx, clock, space, at, |w| push_part(w, call, ops))?;
        Ok(written)
    }

    /// `ops` cut into changes of at most `records` records and `bytes` bytes for `space`.
    pub(crate) fn parts(
        &self,
        space: SpaceId,
        ops: Vec<Op>,
        records: usize,
        bytes: usize,
    ) -> Result<Vec<Vec<Op>>, StoreError> {
        // The server can't read a private space, so it checks no refs there.
        let strict = grant_mode(&self.conn, space)? != Some(SpaceMode::Private);
        let redirect = |(coll, rec): (CollectionId, RecordId)| {
            Ok(load_visible(&self.conn, &self.schema, space, coll, rec)?.and_then(|r| r.redirect))
        };
        split(&self.schema, ops, Room { records, bytes, strict: strict.then_some(&redirect) })
    }

    /// Applies changes the server delivered for `space`, in seq order. Our own changes move from the outbox to the
    /// base; others apply to both base and visible state. Already-applied changes are skipped.
    /// A change applied here leaves the quarantine if it was there.
    pub fn apply_remote(&mut self, space: SpaceId, changes: &[(Seq, ChangeSet)]) -> Result<ChangeTags, StoreError> {
        self.apply_changes(space, changes, &[], true)
    }

    /// Like [`Store::apply_remote`], and in the same transaction puts the changes of the run this device couldn't
    /// open into quarantine. The applied seq moves past them, so the stream goes on; they are applied later with
    /// [`Store::apply_remote`] once they open (a key arrived).
    pub fn apply_remote_quarantining(
        &mut self,
        space: SpaceId,
        changes: &[(Seq, ChangeSet)],
        quarantine: &[Quarantined],
    ) -> Result<ChangeTags, StoreError> {
        self.apply_changes(space, changes, quarantine, true)
    }

    /// Changes in quarantine, oldest first.
    pub fn quarantined(&self) -> Result<Vec<Quarantined>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT space, seq, change_id, reason, body FROM _ts_quarantine ORDER BY space, seq")?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get(3)?, r.get(4)?))
        })?;
        rows.map(|r| {
            let (space, seq, change, reason, body) = r?;
            Ok(Quarantined {
                space: SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                seq: Seq(seq as u64),
                change_id: ChangeId::from_slice(&change).ok_or_else(|| StoreError::Corrupt("change id".into()))?,
                reason,
                body,
            })
        })
        .collect()
    }

    /// `advance`: the changes come from the ordered stream, so the applied seq moves. An ack doesn't move it: the
    /// stream may still hold earlier changes from other devices.
    fn apply_changes(
        &mut self,
        space: SpaceId,
        changes: &[(Seq, ChangeSet)],
        quarantine: &[Quarantined],
        advance: bool,
    ) -> Result<ChangeTags, StoreError> {
        self.apply_with(space, changes.iter().map(|(seq, cs)| (*seq, Contents::of(cs), None)), quarantine, advance)
    }

    /// [`Store::apply_remote_quarantining`] for a private space's changes ([`Store::apply_remote_months`]).
    pub(crate) fn apply_opened(
        &mut self,
        space: SpaceId,
        changes: &[(Seq, Opened)],
        quarantine: &[Quarantined],
    ) -> Result<ChangeTags, StoreError> {
        let changes = changes.iter().map(|(seq, o)| (*seq, o.contents(), Some(&o.months)));
        self.apply_with(space, changes, quarantine, true)
    }

    /// The apply itself: `advance` as in [`Store::apply_remote`]; with each remote change of a private space the months
    /// it named (load by recency), heard in the same transaction; this device's own change (an ack, not `advance`) is
    /// heard as it was sealed.
    fn apply_with<'a>(
        &mut self,
        space: SpaceId,
        changes: impl ExactSizeIterator<Item = (Seq, Contents<'a>, Option<&'a BTreeSet<u32>>)>,
        quarantine: &[Quarantined],
        advance: bool,
    ) -> Result<ChangeTags, StoreError> {
        let wall = self.wall.now_ms();
        let tx = self.conn.transaction()?;
        let mut tags = ChangeTags::default();
        let any = changes.len() > 0;
        let hears = recent::hears(&tx, &self.schema)?;
        let again = crate::restore::any_queued(&tx, space)?;
        // Ops whose records are rebuilt once at the end: each rebuild reads the whole queue.
        let mut redo = Vec::new();
        for (seq, contents, months) in changes {
            let cs = contents.change();
            // The server already checked drift; a far-ahead stamp just doesn't move our clock.
            let _ = self.clock.observe(cs.hlc, wall);
            let missing = match months {
                _ if !hears => Vec::new(),
                Some(_) => recent::note(&tx, &self.schema, space, seq, &contents, months, &mut tags)?,
                None if !advance => recent::note_own(&tx, &self.schema, space, seq, &contents, &mut tags)?,
                None => Vec::new(),
            };
            for (coll, id, whole) in missing {
                let missing = Missing { coll, id, whole, counted: Counted::default() };
                apply_missing(&tx, &self.schema, space, seq, cs, missing, &mut tags)?;
            }
            // Members' devices judge writes in a private space, by which change created each record.
            let creates = recent::creates(&tx, space, &cs.ops)?;
            if advance && again {
                crate::restore::another_there(&tx, space, seq, cs.change_id, &mut redo)?;
            }
            tags.merge(apply_one(&tx, &self.schema, space, seq, cs, (advance, wall), &mut redo)?);
            recent::created(&tx, space, &creates, &contents)?;
            tx.exec("DELETE FROM _ts_quarantine WHERE change_id = ?1", [cs.change_id.as_bytes()])?;
        }
        if !redo.is_empty() {
            tags.merge(rebuild(&tx, &self.schema, space, &redo)?);
        }
        if advance && any {
            // Read from the log after a restore: no snapshot replaces what it applied (design §6.5).
            tx.exec("DELETE FROM _ts_restored WHERE space = ?1", [space.as_bytes()])?;
        }
        for q in quarantine {
            tx.exec(
                "INSERT OR REPLACE INTO _ts_quarantine (change_id, space, seq, reason, body) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![q.change_id.as_bytes(), space.as_bytes(), q.seq.0 as i64, q.reason, q.body],
            )?;
            advance_seq(&tx, space, q.seq)?;
        }
        if advance {
            crate::applied::prune_due(&tx, wall)?;
        }
        save_clock(&tx, &self.clock)?;
        tx.commit()?;
        self.notify(&tags);
        let gone = self.evict_touched(&tags)?;
        tags.merge(gone);
        tags.merge(self.evict_old_if_due()?);
        Ok(tags)
    }

    /// The server already had one of our changes, at `seq` (a `Duplicate` in `PushResult`). As [`Store::ack`], except
    /// for a change going again after a server restore (design §6.5): it only leaves its queue, since the space as the
    /// server has it holds it already (in a snapshot read again, or in the log still to come).
    pub fn ack_duplicate(&mut self, change: ChangeId, seq: Seq) -> Result<(), StoreError> {
        if let Some((space, cs)) = outbox_get(&self.conn, change)? {
            let itself = is_discarded(&cs) && crate::left::had_itself(&self.conn, change)?;
            self.ack(change, seq)?;
            if itself {
                let tx = self.conn.transaction()?;
                crate::left::synced_after_all(&tx, change, space)?;
                tx.commit()?;
            }
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        if let Some((space, cs)) = crate::restore::queued(&tx, change)?
            && is_discarded(&cs)
        {
            crate::restore::keep_acked(&tx, space, &cs, self.wall.now_ms())?;
            if crate::left::had_itself(&tx, change)? {
                crate::left::synced_after_all(&tx, change, space)?;
            }
        }
        let tags = crate::restore::repush_held(&tx, &self.schema, change, seq)?;
        tx.commit()?;
        self.notify(&tags);
        Ok(())
    }

    /// The server accepted one of our changes at `seq` (from `PushResult`).
    pub fn ack(&mut self, change: ChangeId, seq: Seq) -> Result<(), StoreError> {
        let Some((space, cs)) = outbox_get(&self.conn, change)? else {
            let tx = self.conn.transaction()?;
            let tags = crate::restore::repush_taken(&tx, &self.schema, change, seq, None, self.wall.now_ms())?;
            tx.commit()?;
            self.notify(&tags);
            return Ok(());
        };
        if is_discarded(&cs) {
            // The server took its turn. If it had the change itself already (it was on its way when discarded), the
            // stream brings it here like another device's change: it isn't marked applied.
            let tx = self.conn.transaction()?;
            tx.exec("DELETE FROM _ts_outbox WHERE change_id = ?1", [change.as_bytes()])?;
            crate::restore::keep_acked(&tx, space, &cs, self.wall.now_ms())?;
            tx.commit()?;
            self.notify(&ChangeTags { outbox: true, ..ChangeTags::default() });
            return Ok(());
        }
        // In a space that syncs by rules, and for a restricted collection anywhere (design §6.3.2), what this device
        // wrote stays while a subscription selects it (or a window lists it); otherwise until the next stream
        // status, or the window TTL if none comes.
        let by_rules = self.syncs_by_rules(space)?;
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        let mut st = self.conn.prepare_cached(
            "INSERT INTO _ts_own (space, coll, id, at_ms) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (space, coll, id) DO UPDATE SET at_ms = excluded.at_ms",
        )?;
        let records = cs.ops.iter().filter(|op| op.series_chunk().is_none());
        for (coll, rec) in records.filter_map(|op| op.record().map(|r| (op.collection(), r))) {
            if by_rules || self.schema.restricted(coll) {
                st.execute(params![space.as_bytes(), coll.0, rec.as_bytes(), now])?;
            }
        }
        drop(st);
        // In a private space, whether its records may be evicted (load by recency) follows what it was sealed with:
        // heard as it applies.
        self.apply_changes(space, &[(seq, cs)], &[], false).map(|_| ())
    }

    /// The server refused one of our changes for good: it moves to "Couldn't sync" and its effects are undone. A part
    /// of a move or an import that was too large goes again in smaller ones instead ([`Store::copy_records`],
    /// [`Store::import_local`]), as far as records can be parted; so does any change whose strict refs point at records
    /// of a change that waits behind it, as a part that went again does, and whatever the app wrote under that one's
    /// records. They keep their stamps. All of it happens or, when the database fails, none: the change is still
    /// pending then, and the server refuses it again.
    pub fn reject(&mut self, change: ChangeId, code: &str, message: &str) -> Result<ChangeTags, StoreError> {
        let mut clock = self.clock.clone();
        let mut tx = self.conn.unchecked_transaction()?;
        let Some((cs, mut tags)) = unpend(&tx, &self.schema, change, false)? else {
            let mut tags =
                crate::restore::repush_refused(&tx, &self.schema, change, (code, message), self.wall.now_ms())?;
            tags.outbox = true;
            tx.commit()?;
            self.notify(&tags);
            return Ok(tags);
        };
        // The refusal took the change's turn in the device sequence. A server restored from before it forgets
        // that, so an empty copy is kept like an accepted change and goes again after a restore, taking the turn
        // once more: without it the restored server would wait for that turn for ever (design §6.5).
        crate::restore::keep_acked(&tx, cs.space_id, &emptied(&cs), self.wall.now_ms())?;
        // A discarded change the server refused had nothing in it to show.
        if !is_discarded(&cs) && !self.goes_again(&mut tx, &mut clock, &cs, code, &mut tags)? {
            tx.exec(
                "INSERT OR REPLACE INTO _ts_couldnt_sync (change_id, space, code, message, body) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![change.as_bytes(), cs.space_id.as_bytes(), code, message, enc(&cs)?],
            )?;
        }
        tx.commit()?;
        self.clock = clock;
        tags.outbox = true;
        self.notify(&tags);
        Ok(tags)
    }

    /// [`Store::write_again`], undone by itself where what it writes isn't taken: `cs` counts as refused then. Only a
    /// failure of the database is one of the whole refusal.
    fn goes_again(
        &self,
        tx: &mut Transaction<'_>,
        clock: &mut HlcClock,
        cs: &ChangeSet,
        code: &str,
        tags: &mut ChangeTags,
    ) -> Result<bool, StoreError> {
        let step = tx.savepoint()?;
        match self.write_again(&step, clock, cs, code) {
            Ok(Some(more)) => {
                step.commit()?;
                tags.merge(more);
                Ok(true)
            }
            Err(e @ StoreError::Db(_)) => Err(e),
            Ok(None) | Err(_) => Ok(false),
        }
    }

    /// The server accepted one of our changes at `seq` but replaced its ops with its own (a re-run mutation).
    pub fn rewritten(&mut self, change: ChangeId, seq: Seq, ops: Vec<Op>) -> Result<ChangeTags, StoreError> {
        let tx = self.conn.transaction()?;
        let Some((space, mut cs)) = outbox_get(&tx, change)? else {
            let tags = crate::restore::repush_taken(&tx, &self.schema, change, seq, Some(ops), self.wall.now_ms())?;
            tx.commit()?;
            self.notify(&tags);
            return Ok(tags);
        };
        tx.exec("DELETE FROM _ts_outbox WHERE change_id = ?1", [change.as_bytes()])?;
        crate::restore::keep_acked(&tx, space, &cs, self.wall.now_ms())?;
        let mut touched = std::mem::replace(&mut cs.ops, ops);
        let mut tags = ChangeTags::default();
        series::unwrite(&tx, space, &touched, &mut tags)?;
        let stamp = Stamp::new(cs.hlc, cs.device_id);
        let mut counted = CountedIn::new();
        // Its history entry is redone from what the server made of it.
        let mut before = crate::history::Before::confirmed(true);
        let claims = crate::claims::Watch::before(&tx, &self.schema, space, &cs.ops)?;
        let cut = crate::rules::Cut::before(&tx, &self.schema, space, seq, &cs.ops)?;
        let all: Vec<&Op> = cs.ops.iter().collect();
        for (idx, op) in cs.ops.iter().enumerate() {
            if recent::skip(&tx, &self.schema, space, op, (seq, stamp), &mut tags)?
                || asof::holds(&tx, &self.schema, space, op, seq)?
            {
                continue;
            }
            before.note(&tx, &self.schema, space, op)?;
            apply_base(&tx, &self.schema, space, op, (seq, stamp), (cs.change_id, Place::In(&all, idx)), &mut counted)?;
        }
        before.record(&tx, &self.schema, space, change, stamp, self.wall.now_ms())?;
        claims.after(&tx, space, &cs, (true, false), self.wall.now_ms(), &mut tags)?;
        let again = crate::applied::again(&self.schema, cs.ops.iter().chain(&touched));
        mark_applied(&tx, space, change, seq, false, again)?;
        touched.extend(cs.ops);
        tags.merge(cut.after(&tx, &self.schema, space)?);
        tags.merge(rebuild(&tx, &self.schema, space, &touched)?);
        tags.outbox = true;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// Up to `limit` pending change sets of `space`, oldest first (upload is FIFO per space): what this device wrote
    /// that the server hasn't taken. Changes going again after a server restore aren't among them (they synced
    /// once; see [`Store::pending_within`]).
    pub fn pending(&self, space: SpaceId, limit: usize) -> Result<Vec<ChangeSet>, StoreError> {
        self.queue(space, limit, usize::MAX, false)
    }

    /// The push queue of `space`, oldest first: the change sets going again after a server restore (design §6.5),
    /// then the pending ones. At most `limit` of them, and no more than `max_bytes` of stored bodies in all, except
    /// that the first always comes (so one large change still goes, alone). Rows past the budget are never read.
    pub fn pending_within(&self, space: SpaceId, limit: usize, max_bytes: usize) -> Result<Vec<ChangeSet>, StoreError> {
        self.queue(space, limit, max_bytes, true)
    }

    fn queue(&self, space: SpaceId, limit: usize, max_bytes: usize, again: bool) -> Result<Vec<ChangeSet>, StoreError> {
        // Change sets going again after a server restore come first: they are older than the outbox.
        let mut st = self.conn.prepare_cached(
            "SELECT body FROM (SELECT 0 AS q, device_seq AS o, body FROM _ts_repush WHERE space = ?1 AND ?3 \
             UNION ALL SELECT 1, n, body FROM _ts_outbox WHERE space = ?1) ORDER BY q, o LIMIT ?2",
        )?;
        let mut rows = st.query(params![space.as_bytes(), limit as i64, again])?;
        let (mut out, mut bytes) = (Vec::new(), 0usize);
        while let Some(row) = rows.next()? {
            let body: Vec<u8> = row.get(0)?;
            bytes = bytes.saturating_add(body.len());
            if !out.is_empty() && bytes > max_bytes {
                break;
            }
            out.push(dec(&body)?);
        }
        Ok(out)
    }

    /// Spaces with pending changes (see [`Store::pending`]).
    pub fn pending_spaces(&self) -> Result<Vec<SpaceId>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT DISTINCT space FROM _ts_outbox")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| SpaceId::from_slice(&b?).ok_or_else(|| StoreError::Corrupt("space id".into()))).collect()
    }

    /// Spaces with a push queue (see [`Store::pending_within`]).
    pub fn push_spaces(&self) -> Result<Vec<SpaceId>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT space FROM _ts_outbox UNION SELECT space FROM _ts_repush")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| SpaceId::from_slice(&b?).ok_or_else(|| StoreError::Corrupt("space id".into()))).collect()
    }

    /// How many local changes wait to reach the server (as many as [`Store::pending_count`]), and how many it
    /// refused (as many as [`Store::couldnt_sync`] lists).
    pub fn sync_counts(&self) -> Result<(u64, u64), StoreError> {
        let pending = u64::try_from(self.pending_count()?).unwrap_or(u64::MAX);
        let refused = self.conn.row("SELECT count(*) FROM _ts_couldnt_sync", [], |r| r.get::<_, i64>(0))?;
        Ok((pending, u64::try_from(refused).unwrap_or(0)))
    }

    /// Changes the server refused: (change, code, message). One that went again before has a new id ([`Store::write`]).
    pub fn couldnt_sync(&self) -> Result<Vec<(ChangeSet, String, String)>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT body, code, message FROM _ts_couldnt_sync")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?)))?;
        rows.map(|r| {
            let (b, c, m) = r?;
            Ok((dec(&b)?, c, m))
        })
        .collect()
    }

    /// The highest server seq applied in `space`.
    pub fn applied_seq(&self, space: SpaceId) -> Result<Seq, StoreError> {
        let v: Option<i64> = self
            .conn
            .row("SELECT applied_seq FROM _ts_space WHERE space = ?1", [space.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(Seq(v.unwrap_or(0) as u64))
    }

    /// Erases everything this device holds for the account, keys included: every row of every table (records,
    /// outbox, "Couldn't sync", cursors, sealed key material, the device id) is deleted with SQLite's
    /// `secure_delete` on, so the freed pages are overwritten with zeros, the write-ahead log is truncated, and the
    /// database files are removed. Nothing is uploaded first: call it after the outbox is flushed, or after the
    /// user chose to discard what it holds.
    ///
    /// The store then runs on a fresh in-memory database with a new device id, so a late call (a frame that was
    /// already on its way) writes nothing to disk. Drop it and open a new store for the next account.
    pub fn wipe(&mut self) -> Result<(), StoreError> {
        let path = self.conn.path().filter(|p| !p.is_empty()).map(std::path::PathBuf::from);
        self.conn.pragma_update(None, "secure_delete", true)?;
        let tx = self.conn.transaction()?;
        // Search indexes first: their FTS5 shadow tables can't be emptied row by row.
        crate::fts::drop_all(&tx)?;
        let tables: Vec<String> = {
            let mut st =
                tx.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND substr(name, 1, 7) <> 'sqlite_'")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        for t in &tables {
            tx.exec(&format!("DELETE FROM {}", sqlite::quote(t)), [])?;
        }
        tx.commit()?;
        // Copies the scrubbed pages back and empties the log, so neither file keeps old content.
        self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        self.retire()?;
        if let Some(p) = path {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let mut f = p.clone().into_os_string();
                f.push(suffix);
                match std::fs::remove_file(&f) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Closes the database and goes on with a fresh in-memory one with a new device id (after a wipe), so a late
    /// call writes nothing to the file.
    pub(crate) fn retire(&mut self) -> Result<(), StoreError> {
        let mut fresh = Self::with_connection(Connection::open_in_memory()?, self.schema.clone(), self.wall.clone())?;
        fresh.listeners = std::mem::take(&mut self.listeners);
        fresh.window_ttl_ms = self.window_ttl_ms;
        let old = std::mem::replace(self, fresh);
        old.conn.close().map_err(|(_, e)| e)?;
        Ok(())
    }
}

pub(crate) fn save_clock(conn: &Connection, clock: &HlcClock) -> Result<(), StoreError> {
    set_meta(conn, "hlc", &enc(&(clock.last().as_u64(), clock.offset_ms()))?)
}

/// A share link's id and its live record as the SDK encoded it ([`Store::live_shares`]).
pub type LiveShareRecord = ([u8; 16], Vec<u8>);

/// Where share links' live records are kept in `_ts_meta`: the prefix, then the id in hex.
const LIVE_SHARE: &str = "share_live:";
const LIVE_SHARE_END: &str = "share_live;";

fn live_share_key(id: [u8; 16]) -> String {
    format!("{LIVE_SHARE}{:032x}", u128::from_be_bytes(id))
}

pub(crate) fn meta(conn: &Connection, k: &str) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn.row("SELECT v FROM _ts_meta WHERE k = ?1", [k], |r| r.get(0)).optional()?)
}

pub(crate) fn set_meta(conn: &Connection, k: &str, v: &[u8]) -> Result<(), StoreError> {
    conn.exec("INSERT OR REPLACE INTO _ts_meta (k, v) VALUES (?1, ?2)", params![k, v])?;
    Ok(())
}

pub(crate) fn outbox_get(conn: &Connection, change: ChangeId) -> Result<Option<(SpaceId, ChangeSet)>, StoreError> {
    let body: Option<Vec<u8>> =
        conn.row("SELECT body FROM _ts_outbox WHERE change_id = ?1", [change.as_bytes()], |r| r.get(0)).optional()?;
    body.map(|b| dec::<ChangeSet>(&b).map(|cs| (cs.space_id, cs))).transpose()
}

/// Undoes a pending change: the records, kv entries and series it touched are rebuilt from the base and the changes
/// still pending. A refused change (`keep_turn` false) leaves the outbox. A discarded one (`keep_turn` true) stays
/// in its place as an empty change (see [`is_discarded`]): the server takes each device's changes in an unbroken
/// device sequence, so the changes after it would otherwise wait for it for ever. `None` when it isn't pending
/// (acknowledged, refused, already discarded, or never written).
pub(crate) fn unpend(
    conn: &Connection,
    schema: &Schema,
    change: ChangeId,
    keep_turn: bool,
) -> Result<Option<(ChangeSet, ChangeTags)>, StoreError> {
    let Some((space, cs)) = outbox_get(conn, change)? else { return Ok(None) };
    if keep_turn {
        if is_discarded(&cs) {
            return Ok(None);
        }
        conn.exec(
            "UPDATE _ts_outbox SET body = ?2 WHERE change_id = ?1",
            params![change.as_bytes(), enc(&emptied(&cs))?],
        )?;
    } else {
        conn.exec("DELETE FROM _ts_outbox WHERE change_id = ?1", [change.as_bytes()])?;
    }
    let mut tags = rebuild(conn, schema, space, &cs.ops)?;
    series::unwrite(conn, space, &cs.ops, &mut tags)?;
    // It never happened, so it leaves the records' history too.
    crate::history::forget_change(conn, change)?;
    crate::brought::undo(conn, &cs)?;
    Ok(Some((cs, tags)))
}

/// `cs` with nothing in it: it only keeps its turn in the device sequence (see [`is_discarded`]).
pub(crate) fn emptied(cs: &ChangeSet) -> ChangeSet {
    ChangeSet {
        change_id: cs.change_id,
        space_id: cs.space_id,
        device_id: cs.device_id,
        device_seq: cs.device_seq,
        base_seq: cs.base_seq,
        hlc: cs.hlc,
        schema: cs.schema,
        mutation: None,
        ops: Vec::new(),
    }
}

/// Whether an outbox change is one the person discarded: no ops and no mutation. A write never makes one (it
/// commits nothing when `f` changed nothing), so only a discard does.
pub(crate) fn is_discarded(cs: &ChangeSet) -> bool {
    cs.ops.is_empty() && cs.mutation.is_none()
}

/// Marks `change` applied at `seq`. `again`: it may apply again harmlessly (see [`crate::applied`]).
pub(crate) fn mark_applied(
    conn: &Connection,
    space: SpaceId,
    change: ChangeId,
    seq: Seq,
    advance: bool,
    again: bool,
) -> Result<(), StoreError> {
    conn.exec(
        // Applied once more (a change going again after a server restore, at its new seq, perhaps with ops the server
        // re-ran): the row takes the new seq, and stays if either time had a counter.
        "INSERT INTO _ts_applied (change_id, space, seq, again, log) VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT (change_id) DO UPDATE SET \
         seq = CASE WHEN log < excluded.log THEN excluded.seq ELSE max(seq, excluded.seq) END, \
         again = min(coalesce(again, 0), excluded.again), log = excluded.log",
        params![change.as_bytes(), space.as_bytes(), seq.0 as i64, i64::from(again), asof::log(conn)?],
    )?;
    if advance {
        advance_seq(conn, space, seq)?;
    } else {
        asof::note_reached(conn, space, seq)?;
    }
    Ok(())
}

pub(crate) fn advance_seq(conn: &Connection, space: SpaceId, seq: Seq) -> Result<(), StoreError> {
    conn.exec(
        "INSERT INTO _ts_space (space, applied_seq) VALUES (?1, ?2) \
         ON CONFLICT(space) DO UPDATE SET applied_seq = max(applied_seq, ?2)",
        params![space.as_bytes(), seq.0 as i64],
    )?;
    Ok(())
}

/// Whether `change` is in the confirmed state (as far as [`crate::applied`] keeps count).
pub(crate) fn is_applied(conn: &Connection, change: ChangeId) -> Result<bool, StoreError> {
    let seen =
        conn.row("SELECT 1 FROM _ts_applied WHERE change_id = ?1", [change.as_bytes()], |_| Ok(true)).optional()?;
    Ok(seen.unwrap_or(false))
}

/// Applies the change the log has at `seq`. The caller rebuilds the records of the ops it adds to `redo`.
pub(crate) fn apply_one(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    seq: Seq,
    cs: &ChangeSet,
    (advance, now_ms): (bool, u64),
    redo: &mut Vec<Op>,
) -> Result<ChangeTags, StoreError> {
    let mut tags = ChangeTags::default();
    let met: Option<i64> = conn
        .row("SELECT log FROM _ts_applied WHERE change_id = ?1", [cs.change_id.as_bytes()], |r| r.get(0))
        .optional()?;
    if let Some(met) = met {
        for op in &cs.ops {
            recent::seen_again(conn, schema, space, op, seq)?;
        }
        // Met again (a log read again after a server restore): its row stays until the log is past its new seq.
        let log = asof::log(conn)?;
        conn.exec(
            "UPDATE _ts_applied SET seq = CASE WHEN log < ?3 THEN ?2 ELSE max(seq, ?2) END, log = ?3 \
             WHERE change_id = ?1",
            params![cs.change_id.as_bytes(), seq.0 as i64, log],
        )?;
        asof::note_reached(conn, space, seq)?;
        if met < log {
            crate::unknown::met_again(conn, cs.change_id, seq)?;
        }
        tags.merge(asof::apply_lacking(conn, schema, space, seq, cs, met, now_ms)?);
        // Its `first_wins` claims rank by the seq the log gives it now (design §4.2).
        tags.merge(crate::claims::resequence(conn, schema, space, cs, seq, now_ms)?);
        if advance {
            advance_seq(conn, space, seq)?;
        }
        return Ok(tags);
    }
    // Our own change, back from the stream before its ack. The server sends changes without the ops of restricted
    // collections (design §6.3.2), so those come from the outbox copy, and only a subscription keeps their records
    // (as after an ack).
    // One going again after a server restore has its pushed copy in that queue.
    let mine = match outbox_get(conn, cs.change_id)? {
        Some(m) => Some(m),
        None => crate::restore::queued(conn, cs.change_id)?,
    };
    // This device wrote it: its history entry, written with it, is redone (also for one going again). One the app
    // discarded, or whose space was left, after it went up is only a kept turn here: it comes like another device's.
    let ours = mine.as_ref().is_some_and(|(_, m)| !is_discarded(m));
    // Records it didn't count on top of: it counts there now, or is in their state.
    let left_out = if ours { asof::maybe_holding(conn, space, cs.change_id, &cs.ops)? } else { asof::Records::new() };
    let own = conn.exec("DELETE FROM _ts_outbox WHERE change_id = ?1", [cs.change_id.as_bytes()])? > 0;
    tags.outbox |= own;
    if let Some((_, sent)) = &mine {
        // What was pushed, kept to push again after a server restore (the stream's copy can lack hidden ops).
        crate::restore::keep_acked(conn, space, sent, now_ms)?;
    }
    if !cs.ops.is_empty() {
        // The change itself, and not the empty copy that kept its turn while its space was left.
        crate::left::synced_after_all(conn, cs.change_id, space)?;
    }
    let hidden: Vec<Op> = mine
        .map(|(_, m)| m.ops.into_iter().filter(|op| op.record().is_some() && schema.restricted(op.collection())))
        .into_iter()
        .flatten()
        .filter(|op| !cs.ops.contains(op))
        .collect();
    if !hidden.is_empty() {
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let mut st = conn.prepare_cached(
            "INSERT INTO _ts_own (space, coll, id, at_ms) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (space, coll, id) DO UPDATE SET at_ms = excluded.at_ms",
        )?;
        for op in hidden.iter().filter(|op| op.series_chunk().is_none()) {
            if let Some(rec) = op.record() {
                st.execute(params![space.as_bytes(), op.collection().0, rec.as_bytes(), now])?;
            }
        }
    }
    let stamp = Stamp::new(cs.hlc, cs.device_id);
    if !ours {
        crate::brought::note_theirs(conn, schema, space, cs.change_id, cs.mutation.as_ref(), &cs.ops)?;
    }
    let (mut base, mut visible) = (CountedIn::new(), CountedIn::new());
    // History follows the confirmed state, in the server's order: what a pending change of ours hides or a refused
    // one shows never gets in. Our own change's entry, written with it, is redone from it.
    let mut before = crate::history::Before::confirmed(ours);
    // The `first_wins` fields it claims (design §4.2), as the server's order decided them so far.
    let claims = crate::claims::Watch::before(conn, schema, space, cs.ops.iter().chain(&hidden))?;
    let all: Vec<&Op> = cs.ops.iter().chain(&hidden).collect();
    let cut = if ours { Some(crate::rules::Cut::before(conn, schema, space, seq, all.iter().copied())?) } else { None };
    // Records whose state the server sent with this change in it: ahead of the log here.
    let mut ahead = asof::Records::new();
    for (idx, op) in all.iter().copied().enumerate() {
        // A record this device let go of for its age: the server holds the change, and a fetch brings it back.
        if recent::skip(conn, schema, space, op, (seq, stamp), &mut tags)? {
            continue;
        }
        if let Some(rec) = asof::record_of(op)
            && (ahead.contains(&rec) || asof::holds(conn, schema, space, op, seq)?)
        {
            ahead.insert(rec);
            continue;
        }
        before.note(conn, schema, space, op)?;
        apply_base(conn, schema, space, op, (seq, stamp), (cs.change_id, Place::In(&all, idx)), &mut base)?;
        // Our own shows already.
        if !ours {
            apply_visible(conn, schema, space, op, (Some(seq), stamp), cs.change_id, &mut tags, &mut visible)?;
        }
    }
    before.record(conn, schema, space, cs.change_id, stamp, now_ms)?;
    // Our own change's claims now have their seq: what the device shows of them is redone from the base (they ranked
    // as pending there), and a claim it lost is noted.
    let recs = claims.records();
    claims.after(conn, space, cs, (ours, false), now_ms, &mut tags)?;
    let recs: asof::Records = recs.into_iter().chain(ahead).chain(left_out).collect();
    if own && !recs.is_empty() {
        tags.merge(rebuild_records(conn, schema, space, &pending_of(conn, space)?, recs)?);
    }
    if let Some(cut) = cut {
        tags.merge(cut.after(conn, schema, space)?);
    }
    let again = crate::applied::again(schema, cs.ops.iter().chain(&hidden));
    mark_applied(conn, space, cs.change_id, seq, advance, again)?;
    if ours && !own {
        // It goes again after a server restore, still queued, but no longer on top of the confirmed state.
        redo.extend(all.into_iter().cloned());
    }
    Ok(tags)
}

/// A record here that a change is to apply to again.
pub(crate) struct Missing {
    pub(crate) coll: CollectionId,
    pub(crate) id: RecordId,
    /// Its ops too, not only the chunks of its series.
    pub(crate) whole: bool,
    /// What of the change the record's counters may hold already.
    pub(crate) counted: Counted,
}

/// Applies to a record held here its ops of `cs`: a change this device applied before a server restore,
/// which the record came back without ([`recent::note`], [`asof::apply_lacking`]). The other records the change touches
/// have it.
pub(crate) fn apply_missing(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    seq: Seq,
    cs: &ChangeSet,
    missing: Missing,
    tags: &mut ChangeTags,
) -> Result<(), StoreError> {
    let stamp = Stamp::new(cs.hlc, cs.device_id);
    let Missing { coll, id, whole, counted } = missing;
    let mut counted = CountedIn::from([((coll, id), counted)]);
    let all: Vec<&Op> = cs.ops.iter().collect();
    for (idx, op) in all.iter().copied().enumerate() {
        if recent::target(schema, op) != Some((coll, id)) || !(whole || op.series_chunk().is_some()) {
            continue;
        }
        if !series::apply(conn, schema, space, op, tags)? {
            apply_base(conn, schema, space, op, (seq, stamp), (cs.change_id, Place::In(&all, idx)), &mut counted)?;
        }
    }
    if whole {
        tags.merge(rebuild_records(conn, schema, space, &pending_of(conn, space)?, [(coll, id)])?);
    }
    Ok(())
}

/// The counter fields one change has counted so far, per record, while its ops apply one at a time to one state
/// (base or visible): a change counts once per counter field, as the sum of its contributions.
pub(crate) type CountedIn = BTreeMap<(CollectionId, RecordId), Counted>;

/// Every device skips an op that can't apply in the same way, so a refused op isn't an error here.
/// `at`: the seq the server gave the change, and its stamp. `(change, place)`: the change and where the op is in it.
pub(crate) fn apply_base(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    op: &Op,
    (seq, stamp): (Seq, Stamp),
    (change, place): (ChangeId, crate::unknown::Place<'_>),
    counted: &mut CountedIn,
) -> Result<(), StoreError> {
    // An op of a newer kind: skipped, and kept for a build that knows it (design §4.3).
    if op.is_unknown() {
        return crate::unknown::note_op(conn, space, (change, place.k()), (seq, stamp), op);
    }
    // Series chunks have one copy, visible from the start (see `series`); the tags go with the visible apply.
    if series::apply(conn, schema, space, op, &mut ChangeTags::default())? {
        return Ok(());
    }
    match op {
        Op::KvPut { coll, key, value, expires_at } => {
            kv_merge(conn, space, *coll, key, Some(value.clone()), stamp, *expires_at, true)
        }
        Op::KvDel { coll, key } => kv_merge(conn, space, *coll, key, None, stamp, None, true),
        _ => {
            let Some(id) = op.record() else { return Ok(()) };
            let coll = op.collection();
            if !fits(schema, op) {
                return Ok(());
            }
            let mut rec = load_base(conn, space, coll, id)?.unwrap_or_else(|| Record::new(coll, id));
            // A write a field state of a newer kind holds off, kept like an unknown op.
            if let Some(held) = rec.blocked(op) {
                crate::unknown::note_op(conn, space, (change, place.k()), (seq, stamp), &held)?;
            }
            let (kind_of, policy) = kinds(schema, coll);
            let counted = counted.entry((coll, id)).or_default();
            let _ = rec.apply_op(op, stamp, change, Some(seq), &kind_of, policy, counted);
            save_base(conn, space, &rec)
        }
    }
}

/// `at`: the seq the server gave the change (`None` for one still pending here), and its stamp.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_visible(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    op: &Op,
    (seq, stamp): (Option<Seq>, Stamp),
    change: ChangeId,
    tags: &mut ChangeTags,
    counted: &mut CountedIn,
) -> Result<(), StoreError> {
    if series::apply(conn, schema, space, op, tags)? {
        return Ok(());
    }
    match op {
        Op::KvPut { coll, key, value, expires_at } => {
            kv_merge(conn, space, *coll, key, Some(value.clone()), stamp, *expires_at, false)?;
            tags.kv.insert((space, *coll));
        }
        Op::KvDel { coll, key } => {
            kv_merge(conn, space, *coll, key, None, stamp, None, false)?;
            tags.kv.insert((space, *coll));
        }
        _ => {
            let Some(id) = op.record() else { return Ok(()) };
            let coll = op.collection();
            if !fits(schema, op) {
                return Ok(());
            }
            let mut rec = load_visible(conn, schema, space, coll, id)?.unwrap_or_else(|| Record::new(coll, id));
            let (kind_of, policy) = kinds(schema, coll);
            let counted = counted.entry((coll, id)).or_default();
            let _ = rec.apply_op(op, stamp, change, seq, &kind_of, policy, counted);
            flush_visible(conn, schema, space, &rec)?;
            tags.record(space, coll, id);
        }
    }
    Ok(())
}

/// Whether an op fits what the schema says of its field beyond the merge kind: a `Reset` writes a resettable field
/// only (design §4.2), so one aimed at a plain `max` or `min` (which the server refuses) is skipped on every device
/// alike, in private spaces too.
pub(crate) fn fits(schema: &Schema, op: &Op) -> bool {
    let Op::Reset { coll, tag, .. } = op else { return true };
    schema.by_id(*coll).and_then(|c| c.field_by_tag(*tag)).is_none_or(|f| f.resettable)
}

pub(crate) fn kinds(
    schema: &Schema,
    coll: CollectionId,
) -> (impl Fn(teisync_foundation::FieldTag) -> Option<teisync_merge::MergeKind> + '_, teisync_merge::DeletePolicy) {
    let c = schema.by_id(coll);
    (move |t| c.and_then(|c| c.merge_kind(t)), c.map(|c| c.delete).unwrap_or_default())
}

#[allow(clippy::too_many_arguments)]
fn kv_merge(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    key: &[u8],
    value: Option<teisync_foundation::Value>,
    stamp: Stamp,
    expires_at: Option<u64>,
    base: bool,
) -> Result<(), StoreError> {
    let (entry, base_entry): (Option<Vec<u8>>, Option<Vec<u8>>) = conn
        .row(
            "SELECT entry, base FROM _ts_kv WHERE space = ?1 AND coll = ?2 AND key = ?3",
            params![space.as_bytes(), coll.0, key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .unwrap_or((None, None));
    let mut visible: Option<KvEntry> = entry.map(|b| dec(&b)).transpose()?;
    let mut confirmed: Option<KvEntry> = base_entry.map(|b| dec(&b)).transpose()?;
    if base {
        KvEntry::merge(&mut confirmed, value, stamp, expires_at);
    } else {
        KvEntry::merge(&mut visible, value, stamp, expires_at);
    }
    // A base write with no visible entry yet makes it visible too (it's the first we've heard of the key).
    let visible = visible.or_else(|| confirmed.clone());
    let Some(v) = visible else { return Ok(()) };
    conn.exec(
        "INSERT OR REPLACE INTO _ts_kv (space, coll, key, entry, base) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![space.as_bytes(), coll.0, key, enc(&v)?, confirmed.map(|c| enc(&c)).transpose()?],
    )?;
    Ok(())
}

pub(crate) fn load_base(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
) -> Result<Option<Record>, StoreError> {
    let b: Option<Vec<u8>> = conn
        .row(
            "SELECT state FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![space.as_bytes(), coll.0, id.as_bytes()],
            |r| r.get(0),
        )
        .optional()?;
    b.map(|b| dec(&b)).transpose()
}

pub(crate) fn save_base(conn: &Connection, space: SpaceId, rec: &Record) -> Result<(), StoreError> {
    conn.exec(
        "INSERT INTO _ts_base (space, coll, id, state) VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT (space, coll, id) DO UPDATE SET state = excluded.state",
        params![space.as_bytes(), rec.coll.0, rec.id.as_bytes(), enc(rec)?],
    )?;
    if rec.holds_unknown() {
        crate::unknown::note_record(conn, space, rec)?;
    }
    Ok(())
}

/// The visible state of a record. Records of collections this schema doesn't know live only in the base.
pub(crate) fn load_visible(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
) -> Result<Option<Record>, StoreError> {
    let Some(c) = schema.by_id(coll).filter(|c| c.kind != CollectionKind::Kv) else {
        return load_base(conn, space, coll, id);
    };
    let b: Option<Option<Vec<u8>>> = conn
        .row(
            &format!("SELECT _meta FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)),
            params![space.as_bytes(), id.as_bytes()],
            |r| r.get(0),
        )
        .optional()?;
    b.flatten().map(|b| dec(&b)).transpose()
}

/// Writes a record's visible state to its typed table (or removes the row when nothing is left of it).
pub(crate) fn flush_visible(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    rec: &Record,
) -> Result<(), StoreError> {
    let Some(c) = schema.by_id(rec.coll).filter(|c| c.kind != CollectionKind::Kv) else {
        return save_base(conn, space, rec);
    };
    let table = sqlite::table_name(c);
    // Only a record nothing has touched goes away. One holding just a stamp (a restore that arrived before its
    // create) keeps its row: dropping it would forget the stamp, and an older delete arriving next would win here
    // but not on devices that saw the two in the other order.
    if *rec == Record::new(rec.coll, rec.id) {
        conn.exec(
            &format!("DELETE FROM {table} WHERE _space = ?1 AND id = ?2"),
            params![space.as_bytes(), rec.id.as_bytes()],
        )?;
        return Ok(());
    }
    let mut cols = vec!["id", "_space", "_deleted", "_created_hlc", "_updated_hlc", "_meta", "_redirect"];
    let mut vals: Vec<rusqlite::types::Value> = vec![
        rec.id.as_bytes().to_vec().into(),
        space.as_bytes().to_vec().into(),
        i64::from(rec.is_deleted()).into(),
        rec.created.map(|s| s.hlc.as_u64() as i64).into(),
        (rec.updated.hlc.as_u64() as i64).into(),
        enc(rec)?.into(),
        rec.redirect.map(|r| r.as_bytes().to_vec()).into(),
    ];
    if c.kind == CollectionKind::Append {
        cols.push("items");
        let items = rec.get(teisync_foundation::FieldTag(0)).unwrap_or(teisync_foundation::Value::List(Vec::new()));
        vals.push(enc(&items)?.into());
    } else {
        for f in c.live_fields() {
            cols.push(&f.name);
            vals.push(rec.get(f.tag).map_or(rusqlite::types::Value::Null, |v| to_column(&v, &f.ty)));
        }
    }
    let marks = (1..=cols.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    conn.exec(
        &format!(
            "INSERT OR REPLACE INTO {table} ({}) VALUES ({marks})",
            cols.iter().map(|c| sqlite::quote(c)).collect::<Vec<_>>().join(", ")
        ),
        rusqlite::params_from_iter(vals),
    )?;
    crate::authors::note_authors(conn, space, rec)
}

/// Rebuilds the visible state of every record and kv entry `ops` touch: base plus the remaining pending ops.
/// The space's outbox, oldest first.
pub(crate) fn pending_of(conn: &Connection, space: SpaceId) -> Result<Vec<ChangeSet>, StoreError> {
    // A change going again after a server restore whose effects aren't in the confirmed state (a snapshot replaced
    // it, design §6.5) is on top too, until the server takes it.
    let mut st = conn.prepare_cached(
        "SELECT body FROM (SELECT 0 AS q, device_seq AS o, body FROM _ts_repush r WHERE space = ?1 AND NOT EXISTS \
         (SELECT 1 FROM _ts_applied a WHERE a.change_id = r.change_id) \
         UNION ALL SELECT 1, n, body FROM _ts_outbox WHERE space = ?1) ORDER BY q, o",
    )?;
    let rows = st.query_map([space.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|b| dec(&b?)).collect()
}

/// Recomputes the visible state of `recs`: base plus the pending changes.
pub(crate) fn rebuild_records(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    pending: &[ChangeSet],
    recs: impl IntoIterator<Item = (CollectionId, RecordId)>,
) -> Result<ChangeTags, StoreError> {
    let mut tags = ChangeTags::default();
    let (mut queued, mut places) = (asof::Queued::default(), asof::Places::default());
    for (coll, id) in recs {
        let base = load_base(conn, space, coll, id)?;
        // An evicted record shows again only once the server sends it whole (a fetch, a snapshot, a window, a
        // bucket): then it is an ordinary record again.
        if recent::is_evicted(conn, space, coll, id)? {
            if base.is_none() {
                continue;
            }
            recent::unmark(conn, space, coll, id)?;
        }
        let mut rec = base.unwrap_or_else(|| Record::new(coll, id));
        let (kind_of, policy) = kinds(schema, coll);
        let state = rec.clone();
        for cs in queued.of(conn, space, (coll, id))?.iter().chain(pending) {
            if cs.ops.iter().any(|op| op.collection() == coll && op.record() == Some(id)) {
                rec.apply_change_again(cs, &kind_of, policy, places.counted(conn, space, &state, cs.change_id)?);
            }
        }
        local::overlay_local_fields(conn, space, &mut rec)?;
        flush_visible(conn, schema, space, &rec)?;
        tags.record(space, coll, id);
    }
    Ok(tags)
}

pub(crate) fn rebuild(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    ops: &[Op],
) -> Result<ChangeTags, StoreError> {
    let mut recs: BTreeSet<(CollectionId, RecordId)> = BTreeSet::new();
    let mut keys: BTreeSet<(CollectionId, Vec<u8>)> = BTreeSet::new();
    for op in ops {
        match op {
            Op::KvPut { coll, key, .. } | Op::KvDel { coll, key } => {
                keys.insert((*coll, key.clone()));
            }
            // Series chunks aren't records; `series::unwrite` handles them.
            _ if op.series_chunk().is_some() => {}
            _ => {
                if let Some(id) = op.record() {
                    recs.insert((op.collection(), id));
                }
            }
        }
    }
    let pending = pending_of(conn, space)?;
    let mut tags = rebuild_records(conn, schema, space, &pending, recs)?;
    for (coll, key) in keys {
        let base: Option<Option<Vec<u8>>> = conn
            .row(
                "SELECT base FROM _ts_kv WHERE space = ?1 AND coll = ?2 AND key = ?3",
                params![space.as_bytes(), coll.0, key],
                |r| r.get(0),
            )
            .optional()?;
        let mut entry: Option<KvEntry> = base.flatten().map(|b| dec(&b)).transpose()?;
        for cs in &pending {
            let stamp = Stamp::new(cs.hlc, cs.device_id);
            for op in &cs.ops {
                match op {
                    Op::KvPut { coll: c, key: k, value, expires_at } if *c == coll && *k == key => {
                        KvEntry::merge(&mut entry, Some(value.clone()), stamp, *expires_at);
                    }
                    Op::KvDel { coll: c, key: k } if *c == coll && *k == key => {
                        KvEntry::merge(&mut entry, None, stamp, None);
                    }
                    _ => {}
                }
            }
        }
        match entry {
            Some(e) => conn.exec(
                "UPDATE _ts_kv SET entry = ?4 WHERE space = ?1 AND coll = ?2 AND key = ?3",
                params![space.as_bytes(), coll.0, key, enc(&e)?],
            )?,
            None => conn.exec(
                "DELETE FROM _ts_kv WHERE space = ?1 AND coll = ?2 AND key = ?3",
                params![space.as_bytes(), coll.0, key],
            )?,
        };
        tags.kv.insert((space, coll));
    }
    Ok(tags)
}

/// A space's mode from the last handshake's grants, if this device has one.
pub(crate) fn grant_mode(conn: &Connection, space: SpaceId) -> Result<Option<SpaceMode>, StoreError> {
    let mode: Option<i16> =
        conn.row("SELECT mode FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| r.get(0)).optional()?;
    Ok(mode.and_then(SpaceMode::from_code))
}
