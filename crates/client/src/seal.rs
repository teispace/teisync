//! Private spaces on the device (design §7.2): changes are sealed on push and opened on receive.
//!
//! An [`Envelope`] is a change set as it travels: plain in readable and server spaces, sealed in private ones. The
//! [`Keyring`] says which spaces are private and holds the keys; [`seal`] and [`open`] turn one into the other.
//! The sealed body is the change set's protobuf encoding (`ChangeSetMsg`, frozen field numbers), padded by the
//! crypto layer.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use prost::Message;
use teisync_crypto::CryptoError;
use teisync_crypto::franking::Franking;
use teisync_crypto::keys::{DeviceKeys, EpochKey, SignPublic};
use teisync_crypto::sealed::{SealInput, SealedChange};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, Hlc, RecordId, Seq, SpaceGrant, SpaceId, Value};
use teisync_merge::{ChangeSet, Op, SeriesIndex};
use teisync_proto::ProtoError;
use teisync_proto::pb::{self, change_envelope::Body};
use teisync_schema::{KindRules, Schema};
use teisync_store::{Store, StoreError};

/// A change set as it travels.
#[derive(Clone, PartialEq, Debug)]
pub enum Envelope {
    /// Readable and server spaces: the server reads it.
    Plain(ChangeSet),
    /// Private spaces: the server sees the header only.
    Sealed(SealedChange),
}

impl Envelope {
    /// The change id.
    pub fn change_id(&self) -> ChangeId {
        match self {
            Self::Plain(c) => c.change_id,
            Self::Sealed(s) => s.header.change_id,
        }
    }

    /// The space.
    pub fn space(&self) -> SpaceId {
        match self {
            Self::Plain(c) => c.space_id,
            Self::Sealed(s) => s.header.space,
        }
    }

    /// The writing device.
    pub fn device(&self) -> DeviceId {
        match self {
            Self::Plain(c) => c.device_id,
            Self::Sealed(s) => s.header.device,
        }
    }

    /// The device's count in the space.
    pub fn device_seq(&self) -> DeviceSeq {
        match self {
            Self::Plain(c) => c.device_seq,
            Self::Sealed(s) => DeviceSeq(s.header.device_seq),
        }
    }

    /// The clock stamp.
    pub fn hlc(&self) -> Hlc {
        match self {
            Self::Plain(c) => c.hlc,
            Self::Sealed(s) => s.header.hlc,
        }
    }

    /// What the change says about series: from the ops when plain, from the header's ext slot when sealed (all a
    /// server can see; members check it against the body when they open the change).
    pub fn series_index(&self) -> Result<SeriesIndex, ProtoError> {
        match self {
            Self::Plain(c) => Ok(c.series_index()),
            Self::Sealed(s) => teisync_proto::series_from_ext(&s.header.ext),
        }
    }

    /// The key the change writes in a kv collection that keeps only its latest entries, as the server indexes it
    /// (design §5, §7.2): the collection and the key blinded with the epoch's blind subkey, from the header's ext
    /// slot of a sealed change. `None` for plain changes (the server reads their ops) and when the header names none.
    pub fn kv_index(&self) -> Result<Option<(CollectionId, [u8; 16])>, ProtoError> {
        match self {
            Self::Plain(_) => Ok(None),
            Self::Sealed(s) => teisync_proto::kv_from_ext(&s.header.ext),
        }
    }

    /// The blinded months of a sealed change's records, from its header's months index (load by recency, design
    /// §6.3, §7.2), as the server indexes it. `None` for plain changes and when the header carries none.
    pub fn months_index(&self) -> Result<Option<BTreeSet<[u8; 16]>>, ProtoError> {
        match self {
            Self::Plain(_) => Ok(None),
            Self::Sealed(s) => teisync_proto::months_from_ext(&s.header.ext),
        }
    }

    /// The epoch a sealed change's months index is blinded under, with its buckets; `None` for plain changes and
    /// when the header carries none (or one that doesn't read).
    pub fn months_named(&self) -> Option<(u32, BTreeSet<[u8; 16]>)> {
        match self {
            Self::Plain(_) => None,
            Self::Sealed(s) => Some((s.header.epoch, self.months_index().ok().flatten()?)),
        }
    }

    /// The protobuf bytes (what the quarantine keeps).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(pb::ChangeEnvelope::try_from(self.clone())?.encode_to_vec())
    }

    /// Reads [`Envelope::to_bytes`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, ProtoError> {
        pb::ChangeEnvelope::decode(b)?.try_into()
    }
}

impl TryFrom<Envelope> for pb::ChangeEnvelope {
    type Error = ProtoError;

    fn try_from(e: Envelope) -> Result<Self, ProtoError> {
        Ok(Self {
            body: Some(match e {
                Envelope::Plain(c) => Body::Plain(c.try_into()?),
                Envelope::Sealed(s) => Body::Sealed(s.into()),
            }),
        })
    }
}

impl TryFrom<pb::ChangeEnvelope> for Envelope {
    type Error = ProtoError;

    fn try_from(m: pb::ChangeEnvelope) -> Result<Self, ProtoError> {
        match m.body.ok_or(ProtoError::Missing("ChangeEnvelope.body"))? {
            Body::Plain(c) => Ok(Self::Plain(c.try_into()?)),
            Body::Sealed(s) => Ok(Self::Sealed(s.try_into()?)),
        }
    }
}

/// Why a change couldn't be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealError {
    /// The keyring has no key for this (an epoch key, this device's keys, or the writer's public key).
    #[error("no {0} for this change")]
    NoKey(&'static str),
    /// Verification or decryption failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The body isn't a change set.
    #[error(transparent)]
    Body(#[from] ProtoError),
    /// The envelope doesn't fit the space: plain in a private space, sealed elsewhere, or a body that
    /// disagrees with its signed header.
    #[error("{0}")]
    Mismatch(&'static str),
    /// The writer's account held no role that writes the space in the change's epoch or later, by this device's
    /// copy of the membership log (a reader, or a member removed or demoted before that epoch). It may open once
    /// the log catches up.
    #[error("the writer's account can't write in this epoch")]
    NotWriter,
    /// The space's rules policy needs a newer schema than this device's (design §7.3): it neither seals nor opens
    /// there until the app updates.
    #[error("the space's rules need schema version {0} or later: update the app")]
    Outdated(u32),
}

/// The keys a device holds, per space. The host fills it from its key store and the membership log
/// (`teisync-crypto`'s `wrap` and `membership`), and tells the engine with `Event::KeysChanged` when keys arrive.
pub trait Keyring: Send + Sync + std::fmt::Debug {
    /// Whether `space` is private: its changes are sealed on push and must arrive sealed.
    fn is_private(&self, space: SpaceId) -> bool;
    /// The space's current epoch key, for sealing.
    fn current(&self, space: SpaceId) -> Option<EpochKey>;
    /// One epoch's key (the key id is `(space, epoch)`), for opening.
    fn epoch(&self, space: SpaceId, epoch: u32) -> Option<EpochKey>;
    /// This device's keys, which sign what it seals.
    fn device_keys(&self) -> Option<Arc<DeviceKeys>>;
    /// A member device's signing key in `space` (from its certificate).
    fn device_public(&self, space: SpaceId, device: DeviceId) -> Option<SignPublic>;
    /// Whether the account that certified `device` could write `space` under `epoch`: it held a role `roles` takes
    /// at some point of the space's membership log from that epoch's start on (design §7.3).
    /// Keyrings that keep no membership log answer true; a wrapper must pass it on.
    fn may_write(&self, space: SpaceId, device: DeviceId, epoch: u32, roles: &dyn Fn(u16) -> bool) -> bool;
    /// This account's role in `space` by its membership log, for checking its own writes before they are sealed;
    /// `None` (the default) when this keyring keeps no log, and the handshake's role counts.
    fn own_role(&self, _space: SpaceId) -> Option<u16> {
        None
    }
    /// The oldest schema version whose rules `space` takes, by the newest rules policy this keyring took for it
    /// (design §7.3); 0 (the default) when none says. A device on an older schema neither seals nor opens there.
    fn min_rules(&self, _space: SpaceId) -> u32 {
        0
    }
    /// The last key seq applied in `space`, for keyrings fed by the server's key events (design §7.3); `None`
    /// (the default) when this keyring takes no key events, and the engine ignores them.
    fn key_cursor(&self, _space: SpaceId) -> Option<Seq> {
        None
    }
    /// Applies the key event at `seq` (an empty payload only moves the cursor) and stores the result. Returns
    /// whether keys changed. Events that don't check out are skipped, and the cursor moves past them.
    fn receive(&self, _store: &mut Store, _space: SpaceId, _seq: Seq, _payload: &[u8]) -> Result<bool, StoreError> {
        Ok(false)
    }
    /// A handshake listed this account's spaces (`grants`), before anything of theirs is pulled or pushed: the
    /// keyring corrects what it assumed about them ahead of time. The default does nothing.
    fn granted(&self, _store: &mut Store, _grants: &[SpaceGrant]) -> Result<(), StoreError> {
        Ok(())
    }
    /// The server was restored from a backup (a new backend epoch, design §6.5): the keyring reads every private
    /// space's key log again from the start and, until it is back in step with the server's, seals nothing there.
    /// The default does nothing.
    fn restore(&self, _store: &mut Store) -> Result<(), StoreError> {
        Ok(())
    }
    /// The private spaces whose key log is being read again after a restore: the engine pulls them.
    fn resyncing(&self) -> Vec<SpaceId> {
        Vec::new()
    }
    /// A pull of `space`'s key log reached the server's head: a space read again after a restore settles what the
    /// server lost ([`CaughtUp`]).
    fn caught_up(&self, _store: &mut Store, _space: SpaceId) -> Result<CaughtUp, StoreError> {
        Ok(CaughtUp::Nothing)
    }
    /// The server refused a pull of `space`'s key log for good (the account isn't a member there).
    fn key_refused(&self, _store: &mut Store, _space: SpaceId) -> Result<(), StoreError> {
        Ok(())
    }
    /// The spaces read again after a restore whose membership the server may yet give back: a whole handshake
    /// list that leaves them out doesn't drop them.
    fn settling_spaces(&self) -> Vec<SpaceId> {
        self.resyncing()
    }
    /// A handshake's list dropped `space` (the account is out of it): it isn't brought back in step any more.
    fn resync_dropped(&self, _store: &mut Store, _space: SpaceId) -> Result<(), StoreError> {
        Ok(())
    }
}

pub use crate::resync::CaughtUp;

/// No private spaces: everything travels plain.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeys;

impl Keyring for NoKeys {
    fn is_private(&self, _: SpaceId) -> bool {
        false
    }
    fn current(&self, _: SpaceId) -> Option<EpochKey> {
        None
    }
    fn epoch(&self, _: SpaceId, _: u32) -> Option<EpochKey> {
        None
    }
    fn device_keys(&self) -> Option<Arc<DeviceKeys>> {
        None
    }
    fn device_public(&self, _: SpaceId, _: DeviceId) -> Option<SignPublic> {
        None
    }
    fn may_write(&self, _: SpaceId, _: DeviceId, _: u32, _: &dyn Fn(u16) -> bool) -> bool {
        true
    }
}

#[derive(Debug, Default)]
struct Keys {
    private: BTreeSet<SpaceId>,
    epochs: BTreeMap<(SpaceId, u32), EpochKey>,
    devices: BTreeMap<(SpaceId, DeviceId), SignPublic>,
}

/// A keyring in memory (tests, the simulator, hosts that keep keys elsewhere and load them at start).
#[derive(Debug)]
pub struct MemoryKeyring {
    device: Option<Arc<DeviceKeys>>,
    keys: RwLock<Keys>,
}

impl MemoryKeyring {
    /// A keyring for a device with these keys (`None`: this device can open but not seal).
    pub fn new(device: Option<Arc<DeviceKeys>>) -> Self {
        Self { device, keys: RwLock::new(Keys::default()) }
    }

    fn with(&self, f: impl FnOnce(&mut Keys)) {
        if let Ok(mut k) = self.keys.write() {
            f(&mut k);
        }
    }

    /// Marks `space` private.
    pub fn set_private(&self, space: SpaceId) {
        self.with(|k| {
            k.private.insert(space);
        });
    }

    /// Adds an epoch key; the highest epoch of a space is the current one.
    pub fn add_epoch(&self, key: EpochKey) {
        self.with(|k| {
            k.private.insert(key.space);
            k.epochs.insert((key.space, key.epoch), key);
        });
    }

    /// Adds a member device's signing key.
    pub fn add_device(&self, space: SpaceId, device: DeviceId, key: SignPublic) {
        self.with(|k| {
            k.devices.insert((space, device), key);
        });
    }

    fn read<T>(&self, f: impl FnOnce(&Keys) -> Option<T>) -> Option<T> {
        self.keys.read().ok().and_then(|k| f(&k))
    }
}

impl Keyring for MemoryKeyring {
    fn is_private(&self, space: SpaceId) -> bool {
        self.read(|k| k.private.contains(&space).then_some(())).is_some()
    }
    fn current(&self, space: SpaceId) -> Option<EpochKey> {
        self.read(|k| k.epochs.range((space, 0)..=(space, u32::MAX)).next_back().map(|(_, v)| v.clone()))
    }
    fn epoch(&self, space: SpaceId, epoch: u32) -> Option<EpochKey> {
        self.read(|k| k.epochs.get(&(space, epoch)).cloned())
    }
    fn device_keys(&self) -> Option<Arc<DeviceKeys>> {
        self.device.clone()
    }
    fn device_public(&self, space: SpaceId, device: DeviceId) -> Option<SignPublic> {
        self.read(|k| k.devices.get(&(space, device)).copied())
    }
    /// Keeps no membership log: every device it knows writes.
    fn may_write(&self, _: SpaceId, _: DeviceId, _: u32, _: &dyn Fn(u16) -> bool) -> bool {
        true
    }
}

/// The envelope a change set travels in: sealed with the space's current epoch key when the space is private.
///
/// The header's blinded collection is the first op's; its ext slot carries the change's series index, and the
/// blinded key it writes in a kv collection that keeps only its latest entries. The per-device hash chain (`prev_hash`) is not linked yet:
/// a retry re-seals with a fresh nonce, so the chain needs the sealed form kept in the outbox first.
pub fn seal(cs: ChangeSet, keys: &dyn Keyring, schema: &Schema) -> Result<Envelope, SealError> {
    if !keys.is_private(cs.space_id) {
        return Ok(Envelope::Plain(cs));
    }
    let min = keys.min_rules(cs.space_id);
    if schema.version < min {
        return Err(SealError::Outdated(min));
    }
    let key = keys.current(cs.space_id).ok_or(SealError::NoKey("epoch key"))?;
    let device = keys.device_keys().ok_or(SealError::NoKey("device key"))?;
    let collection = cs.ops.first().and_then(|o| schema.by_id(o.collection())).map_or("", |c| c.name.as_str());
    let input = SealInput {
        change_id: cs.change_id,
        device: cs.device_id,
        device_seq: cs.device_seq.0,
        hlc: cs.hlc,
        collection,
        prev_hash: [0; 32],
        exposed: BTreeMap::new(),
        // The server indexes series chunks and deletes them by the series index alone (design §7.2), and tags a
        // franked message by its record and commitment (§7.6).
        ext: teisync_proto::series_ext(&cs.series_index())
            .map(|b| (teisync_proto::EXT_SERIES, b))
            .into_iter()
            .chain(franking_of(&cs, schema).map(|f| (teisync_proto::EXT_FRANKING, f.to_bytes().to_vec())))
            // The server keeps one change per key of a kv collection that keeps only its latest entries (§5), by
            // the key blinded for this epoch.
            .chain(
                cs.kv_key()
                    .filter(|(coll, _)| schema.by_id(*coll).is_some_and(teisync_schema::Collection::latest))
                    .map(|(coll, k)| (teisync_proto::EXT_KV, teisync_proto::kv_ext(coll, key.blind_kv(coll.0, k)))),
            )
            // The server hands an old record's changes back by the month it was made in (load by recency, §6.3),
            // blinded for this epoch: it groups them without learning the month.
            .chain(
                teisync_proto::months_ext(
                    &teisync_store::recent_months(schema, &cs.ops).into_iter().map(|m| key.blind_month(m)).collect(),
                )
                .map(|b| (teisync_proto::EXT_MONTHS, b)),
            )
            .collect(),
        body: &pb::ChangeSetMsg::try_from(cs.clone())?.encode_to_vec(),
    };
    Ok(Envelope::Sealed(SealedChange::seal(&key, &device, &input)?))
}

/// Who may write what in a space, as devices check a sealed change's author (design §7.3, §14.1 Rules): a list of
/// roles (`write_roles`), or a space kind's rules, which also say who may make each op.
pub trait Writers {
    /// Whether `role` writes the space at all.
    fn writes(&self, role: u16) -> bool;
    /// Whether `role` may make every op of `cs` (by default: whether it writes at all).
    fn permits_all(&self, role: u16, _cs: &ChangeSet) -> bool {
        self.writes(role)
    }
    /// Whether ops need checking one by one ([`Writers::permits_all`]).
    fn per_op(&self) -> bool {
        false
    }
    /// Whether a member moving from role `from` to `to` loses a right: then a private space starts a new key epoch
    /// with the change (design §7.3). By default: whether it stops writing.
    fn narrows(&self, from: u16, to: u16) -> bool {
        self.writes(from) && !self.writes(to)
    }
    /// Hears of a change that opened, before the next of its run opens: the records it creates are there for those.
    fn opened(&self, _cs: &ChangeSet) {}
    /// The schema these rules come from, when they come from one: its version is checked against the space's
    /// minimum, and its collection names against sealed headers. `None` (the default): neither is checked.
    fn schema(&self) -> Option<&Schema> {
        None
    }
}

impl Writers for [u16] {
    fn writes(&self, role: u16) -> bool {
        self.contains(&role)
    }
}

impl<const N: usize> Writers for [u16; N] {
    fn writes(&self, role: u16) -> bool {
        self.contains(&role)
    }
}

impl Writers for Vec<u16> {
    fn writes(&self, role: u16) -> bool {
        self.contains(&role)
    }
}

/// A space kind's rules with no records known: every `Create` makes a new record.
impl Writers for KindRules<'_> {
    fn writes(&self, role: u16) -> bool {
        KindRules::writes(self, role)
    }
    fn permits_all(&self, role: u16, cs: &ChangeSet) -> bool {
        KindRules::permits_all(self, role, &cs.ops, &|_, _| false).is_ok()
    }
    fn per_op(&self) -> bool {
        KindRules::per_op(self)
    }
    fn narrows(&self, from: u16, to: u16) -> bool {
        KindRules::narrows(self, from, to)
    }
    fn schema(&self) -> Option<&Schema> {
        Some(KindRules::schema(self))
    }
}

/// A space kind's rules over the records a device holds (`held`: those it has applied), and those the changes
/// opened so far in a run create: a `Create` of one writes over it, an update (design §14.1 Rules).
pub struct HeldRules<'a> {
    rules: KindRules<'a>,
    /// `None`: a run of changes applied before ([`HeldRules::replaying`]).
    held: Option<&'a dyn Fn(CollectionId, RecordId) -> bool>,
    made: std::sync::Mutex<BTreeSet<(CollectionId, RecordId)>>,
}

impl<'a> HeldRules<'a> {
    /// The rules of a space kind over the records `held` says are there.
    pub fn new(rules: KindRules<'a>, held: &'a dyn Fn(CollectionId, RecordId) -> bool) -> Self {
        Self { rules, held: Some(held), made: std::sync::Mutex::new(BTreeSet::new()) }
    }

    /// The rules for changes this device judged and applied before, opened once more in log order (load by recency,
    /// design §6.3): what it holds now says nothing of what was there when each came. A `Create` of a record the run
    /// hasn't created may have been its first or have written over it, so it passes when the role may do either;
    /// after that it is an update, as ever.
    pub fn replaying(rules: KindRules<'a>) -> Self {
        Self { rules, held: None, made: std::sync::Mutex::new(BTreeSet::new()) }
    }

    fn made(&self) -> std::sync::MutexGuard<'_, BTreeSet<(CollectionId, RecordId)>> {
        self.made.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for HeldRules<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldRules").field("rules", &self.rules).finish_non_exhaustive()
    }
}

impl Writers for HeldRules<'_> {
    fn writes(&self, role: u16) -> bool {
        self.rules.writes(role)
    }
    fn permits_all(&self, role: u16, cs: &ChangeSet) -> bool {
        let made = self.made();
        // In a replay: whether every `Create` of the record passes as an update; if not, it is judged as the first.
        let updates = |c: CollectionId, r: RecordId| {
            cs.ops
                .iter()
                .filter(|op| matches!(op, Op::Create { coll, rec, .. } if (*coll, *rec) == (c, r)))
                .all(|op| self.rules.permits(role, op, true).is_ok())
        };
        let there = |c, r| made.contains(&(c, r)) || self.held.map_or_else(|| updates(c, r), |held| held(c, r));
        self.rules.permits_all(role, &cs.ops, &there).is_ok()
    }
    fn per_op(&self) -> bool {
        self.rules.per_op()
    }
    fn narrows(&self, from: u16, to: u16) -> bool {
        self.rules.narrows(from, to)
    }
    fn schema(&self) -> Option<&Schema> {
        Some(self.rules.schema())
    }
    fn opened(&self, cs: &ChangeSet) {
        if self.rules.per_op() {
            self.made().extend(cs.ops.iter().filter_map(|op| match op {
                Op::Create { coll, rec, .. } => Some((*coll, *rec)),
                _ => None,
            }));
        }
    }
}

/// The change set in an envelope that arrived in `space`. Refuses plain changes in private spaces, sealed ones
/// elsewhere, bodies that disagree with their signed header, and sealed changes whose writer's account held no
/// role that `writers` lets write (the space kind's `write_roles`) in the change's epoch or later
/// ([`Keyring::may_write`]), or none that may make all of its ops (a collection's or field group's table).
pub fn open(
    space: SpaceId,
    env: &Envelope,
    keys: &dyn Keyring,
    writers: &(impl Writers + ?Sized),
) -> Result<ChangeSet, SealError> {
    let s = match env {
        Envelope::Plain(_) if keys.is_private(space) => {
            return Err(SealError::Mismatch("a plain change in a private space"));
        }
        Envelope::Plain(cs) => return Ok(cs.clone()),
        Envelope::Sealed(_) if !keys.is_private(space) => {
            return Err(SealError::Mismatch("a sealed change outside a private space"));
        }
        Envelope::Sealed(s) => s,
    };
    let h = &s.header;
    if h.space != space {
        return Err(SealError::Mismatch("a sealed change for another space"));
    }
    // The space's rules may be newer than this device's: it can't judge the change (design §7.3).
    let min = keys.min_rules(space);
    if writers.schema().is_some_and(|sc| sc.version < min) {
        return Err(SealError::Outdated(min));
    }
    let key = keys.epoch(space, h.epoch).ok_or(SealError::NoKey("epoch key"))?;
    let author = keys.device_public(space, h.device).ok_or(SealError::NoKey("writer's public key"))?;
    let body = s.open(&key, &author)?;
    // The header is the device's signed word now: its account must have been able to write in that epoch or later.
    if !keys.may_write(space, h.device, h.epoch, &|r| writers.writes(r)) {
        return Err(SealError::NotWriter);
    }
    let cs = ChangeSet::try_from(pb::ChangeSetMsg::decode(body.as_slice()).map_err(ProtoError::from)?)?;
    if (cs.change_id, cs.space_id, cs.device_id, cs.device_seq.0, cs.hlc)
        != (h.change_id, h.space, h.device, h.device_seq, h.hlc)
    {
        return Err(SealError::Mismatch("the sealed body disagrees with its header"));
    }
    // The server checks the header's collection against the space's rules policy (design §7.3): it must be the
    // first op's, as sealing names it. A collection this device's schema doesn't have is left alone.
    if let Some(name) = cs.ops.first().and_then(|op| writers.schema()?.by_id(op.collection())).map(|c| c.name.as_str())
        && key.blind(name) != h.collection
    {
        return Err(SealError::Mismatch("the sealed body disagrees with its blinded collection"));
    }
    // The server acts on the series index in the clear: it must say what the body does.
    if teisync_proto::series_from_ext(&h.ext)? != cs.series_index() {
        return Err(SealError::Mismatch("the sealed body disagrees with its series index"));
    }
    // The server drops the changes a newer one for the same blinded key supersedes: the body must write that key.
    if let Some((coll, blinded)) = teisync_proto::kv_from_ext(&h.ext)?
        && cs.kv_key().is_none_or(|(c, k)| c != coll || key.blind_kv(c.0, k) != blinded)
    {
        return Err(SealError::Mismatch("the sealed body disagrees with its kv index"));
    }
    // The server hands changes back by their months index: it may name only months of records the body touches (an
    // op this build doesn't know may touch others). A month it leaves out keeps that record whole on each device.
    if let Some(buckets) = teisync_proto::months_from_ext(&h.ext)?
        && !cs.ops.iter().any(Op::is_unknown)
        && !buckets.is_subset(&cs.created_months().into_iter().map(|m| key.blind_month(m)).collect())
    {
        return Err(SealError::Mismatch("the sealed body disagrees with its months index"));
    }
    // The server tags the franking in the clear: the body must write that commitment to that record.
    if let Some(b) = h.ext.get(&teisync_proto::EXT_FRANKING) {
        let f = Franking::from_bytes(b).ok_or(SealError::Mismatch("a franking slot that doesn't read"))?;
        if !writes_value(&cs, f.record, &f.commitment) {
            return Err(SealError::Mismatch("the sealed body disagrees with its franking"));
        }
    }
    // Every op by one role its author held then: the server can't read the body to check a collection's table.
    if writers.per_op() && !keys.may_write(space, h.device, h.epoch, &|r| writers.permits_all(r, &cs)) {
        return Err(SealError::NotWriter);
    }
    writers.opened(&cs);
    Ok(cs)
}

/// The months of `cs`'s records its months index named (`named`: [`Envelope::months_named`]), unblinded with the
/// epoch's key this device holds: the records the server hands back with the change (design §6.3). Empty without the
/// key.
pub fn named_months(
    keys: &dyn Keyring,
    space: SpaceId,
    named: &(u32, BTreeSet<[u8; 16]>),
    cs: &ChangeSet,
) -> BTreeSet<u32> {
    let Some(key) = keys.epoch(space, named.0) else { return BTreeSet::new() };
    cs.created_months().into_iter().filter(|m| named.1.contains(&key.blind_month(*m))).collect()
}

/// The franked record and commitment a change set writes: its first write of a collection's franking field
/// (design §7.6) with a 32-byte value, in a create or a set.
pub fn franking_of(cs: &ChangeSet, schema: &Schema) -> Option<Franking> {
    cs.ops.iter().find_map(|op| {
        let (rec, value) = match op {
            Op::Create { coll, rec, fields } => {
                let tag = schema.by_id(*coll)?.franking_field()?.tag;
                (rec, &fields.iter().find(|(t, _)| *t == tag)?.1)
            }
            Op::Set { coll, rec, tag, value } if schema.by_id(*coll)?.franking_field()?.tag == *tag => (rec, value),
            _ => return None,
        };
        match value {
            Value::Bytes(b) => Some(Franking { record: *rec, commitment: b.as_slice().try_into().ok()? }),
            _ => None,
        }
    })
}

/// Whether the change set writes `value` (as bytes) to a field of `record`, in a create or a set.
fn writes_value(cs: &ChangeSet, record: RecordId, value: &[u8; 32]) -> bool {
    let is = |v: &Value| matches!(v, Value::Bytes(b) if b.as_slice() == value);
    cs.ops.iter().any(|op| match op {
        Op::Create { rec, fields, .. } => *rec == record && fields.iter().any(|(_, v)| is(v)),
        Op::Set { rec, value: v, .. } => *rec == record && is(v),
        _ => false,
    })
}

/// The server's franking of a sealed change this device received: the record and commitment of its header's
/// franking slot with the tag the server stamped. `None` when it isn't franked or carries no tag.
pub fn franked(env: &Envelope) -> Option<teisync_store::Franked> {
    let Envelope::Sealed(s) = env else { return None };
    let f = Franking::from_bytes(s.header.ext.get(&teisync_proto::EXT_FRANKING)?)?;
    let tag = s.stamps.get(&teisync_proto::STAMP_FRANKING_TAG)?.as_slice().try_into().ok()?;
    Some(teisync_store::Franked { record: f.record, commitment: f.commitment, tag })
}

#[cfg(test)]
mod tests {
    use teisync_foundation::FieldTag;

    use super::*;

    const RIDE: CollectionId = CollectionId(1);
    const NOTE: CollectionId = CollectionId(2);
    const ADMIN: u16 = 1;
    const WRITER: u16 = 2;

    fn change(ops: Vec<Op>) -> ChangeSet {
        ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: SpaceId::new_v7(1),
            device_id: DeviceId::new_random(),
            device_seq: DeviceSeq(1),
            base_seq: Seq(0),
            hlc: Hlc::new(1, 0),
            schema: 1,
            mutation: None,
            ops,
        }
    }

    /// A replay of changes applied before doesn't know which records each `Create` found: it passes as the first or
    /// as an update, until the run created the record. Every other op is judged as ever.
    #[test]
    fn a_replay_takes_a_create_as_the_first_or_an_update_until_the_run_made_the_record() {
        let schema = Schema::from_toml(
            "version = 1\n[collections.ride]\nid = 1\nfields = { t = { tag = 1, type = \"text\" } }\n\
             access = { create = [\"writer\"], update = [\"admin\"], delete = [\"admin\"] }\n\
             [collections.note]\nid = 2\nfields = { t = { tag = 1, type = \"text\" } }\n\
             access = { create = [\"admin\"], update = [\"writer\"], delete = [\"admin\"] }\n",
        )
        .unwrap();
        let rules = || schema.kind_rules(None);
        let create = |coll, n: u8| Op::Create {
            coll,
            rec: RecordId::from_bytes([n; 16]),
            fields: vec![(FieldTag(1), Value::from("x"))],
        };
        let set = Op::Set { coll: RIDE, rec: RecordId::from_bytes([1; 16]), tag: FieldTag(1), value: Value::from("y") };
        let first = change(vec![create(RIDE, 1)]);

        // Judged by what the device holds now, the ride's own create is an update.
        assert!(!HeldRules::new(rules(), &|_, _| true).permits_all(WRITER, &first));
        let replay = HeldRules::replaying(rules());
        assert!(replay.permits_all(WRITER, &first), "the ride's create");
        assert!(replay.permits_all(ADMIN, &first), "an admin's create over it");
        // One change that creates a ride and writes over a note that was there.
        assert!(replay.permits_all(WRITER, &change(vec![create(RIDE, 1), create(NOTE, 2)])));
        assert!(!replay.permits_all(WRITER, &change(vec![create(RIDE, 1), set.clone()])), "an update stays one");
        assert!(
            !replay.permits_all(WRITER, &change(vec![create(RIDE, 1), create(RIDE, 1)])),
            "the second is an update"
        );
        // Once the run made the ride, another create of it is an update.
        replay.opened(&first);
        assert!(!replay.permits_all(WRITER, &first));
        assert!(replay.permits_all(ADMIN, &first));
        assert!(!replay.permits_all(3, &change(vec![create(RIDE, 3)])), "a reader writes nothing");
    }
}
