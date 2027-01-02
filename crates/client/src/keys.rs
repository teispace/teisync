//! A keyring kept in the device store (design §7.3), fed by the space key logs the server relays.
//!
//! [`StoreKeyring`] holds this account's keys in memory (the host supplies the root key; it is never written to
//! the database) and keeps the rest in the store: which spaces are private, each space's key cursor, its
//! membership log, member devices' signing keys and its epoch keys. Epoch keys and this device's key seeds are
//! sealed under the account's vault key before they are stored.
//!
//! Key events arrive in order per space ([`Keyring::receive`]): membership entries are checked and replayed with
//! [`Log`], device certificates must come from a member account, and an epoch key counts only when it is wrapped
//! to this account and signed by an admin for an epoch the log has reached. Anything else is skipped.
//!
//! **Revoking a device.** Every device of an account holds its root key, so the box key derived from it can't
//! leave a revoked device out. [`StoreKeyring::rotate_box`] makes a random box key (the next generation) and an
//! [`AccountBox`] that seals every generation's seed to the devices the account keeps; then, per space,
//! [`StoreKeyring::rekey_events`] moves this account's box in the log and starts a new epoch wrapped only to box
//! keys the revoked device doesn't have. A wrap to a box key this device doesn't hold yet is parked until
//! [`StoreKeyring::add_box`] brings it.
//!
//! The same type builds the events a member sends: [`StoreKeyring::create_events`],
//! [`StoreKeyring::add_events`], [`StoreKeyring::remove_events`] and [`StoreKeyring::device_event`]. Nothing it
//! builds changes local state: the events take effect when the server relays them back.
//!
//! **Parents.** The members of a space's parent are members of it too, and its epoch keys come once for all of them,
//! sealed under the parent's epoch key ([`ChildWrap`]); one that arrives before the parent's key waits for it. A space
//! under a parent is sealed only with the key of its log's newest epoch, and only while that epoch is under the
//! parent's newest: when the parent moves on (someone left the family), [`StoreKeyring::pending_rotations`] names the
//! space and any member of the parent starts its next epoch. [`StoreKeyring::attach_events`] and
//! [`StoreKeyring::detach_events`] put a space under a parent and take it out.
//!
//! **Leaving.** [`StoreKeyring::leave_events`] signs this account's own `Leave`. The leaver can't start the next
//! epoch, so until a remaining member does ([`StoreKeyring::pending_rotations`], [`StoreKeyring::rotate_events`],
//! which the SDK posts on its own) no device seals anything new in the space: the leaver still holds the current
//! key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use teisync_crypto::CryptoError;
use teisync_crypto::child::ChildWrap;
use teisync_crypto::delivery::{AccountBox, AccountCard, KeyPayload, SignedWrap, open_at_rest, seal_at_rest};
use teisync_crypto::identity::{IdentityLink, RemovalRequest, ResetNotice, chain_from_bytes, chain_to_bytes};
use teisync_crypto::invite::{InviteClaim, InviteCode, InviteId, Offer};
use teisync_crypto::keys::{AccountKeys, BoxKeys, BoxPublic, DeviceCert, DeviceKeys, EpochKey, Secret, SignPublic};
use teisync_crypto::membership::{Action, Entry, GroupKeys, Log, Member, ROLE_ADMIN};
use teisync_crypto::notice::{NoticeKey, SealPurpose, notice_header, open_notice, seal_notice};
use teisync_crypto::policy::{Policy, PolicyTerms};
use teisync_crypto::wrap::Recipient;
use teisync_foundation::{DeviceId, Seq, SpaceGrant, SpaceId, SpaceMode};
use teisync_schema::Schema;
use teisync_store::{KeyringUpdate, Store, StoreError};
use zeroize::Zeroizing;

use crate::group_keys::{GroupKeysPolicy, MLS_SUITE};
use crate::policy::{MAX_POLICY_BATCH, SpacePolicy};
use crate::resync::{CaughtUp, Phase, Resync};
use crate::seal::{Keyring, Writers};

/// Why a keyring operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeysError {
    /// The device store.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A key operation.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The stored keys were sealed by another account's root key.
    #[error("this database belongs to another account")]
    OtherAccount,
    /// The operation doesn't fit the space's membership.
    #[error("{0}")]
    Membership(&'static str),
    /// This device holds no key for the space, or for the epoch a sealed notice names (sealed before this account
    /// joined, or under a rotation that hasn't arrived here yet).
    #[error("no key for the space or its epoch on this device")]
    NoKey,
    /// This device is still reading the space's keys (again, after a server restore): what it would hand out now lacks
    /// some. Try again later.
    #[error("this device is still reading the space's keys: try again later")]
    StillReading,
    /// The account isn't a member of the space (any more): the sender of a sealed notice, or this account sealing.
    #[error("not a member of the space")]
    NotMember,
}

/// The epoch that `invite`'s author started right after it (its binding aside), by the entries `after` it: the
/// invitation was one without history, whose account gets that epoch's key and no earlier one. (One with history whose
/// author rotates next looks the same.)
fn epoch_with_invite(invite: &Entry, after: &[Entry]) -> Option<u32> {
    let next = after.iter().find(|n| !matches!(n.action(), Action::BindPq { .. }))?;
    match next.action() {
        Action::Rotate { epoch } | Action::Follow { epoch, .. } if next.author() == invite.author() => Some(*epoch),
        _ => None,
    }
}

/// Whether `log` has an invitation without history between the starts of the MLS epoch `from` and of `to`. It starts a
/// phase-1 epoch, one not in `committed` (the epochs that MLS commits started).
#[cfg(feature = "mls")]
pub(crate) fn invited_without_history(log: &Log, from: u32, to: u32, committed: &[u32]) -> bool {
    let entries = log.entries();
    let start = entries.iter().rposition(|e| matches!(e.action(), Action::Rotate { epoch } if *epoch == from));
    let since = &entries[start.map_or(0, |i| i + 1)..];
    since.iter().enumerate().any(|(i, e)| {
        matches!(e.action(), Action::Invite { .. })
            && epoch_with_invite(e, &since[i + 1..]).is_some_and(|n| n < to && !committed.contains(&n))
    })
}

/// A sealed notice, opened ([`StoreKeyring::open_sealed`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Unsealed {
    /// What the sender sealed.
    pub plaintext: Vec<u8>,
    /// The sender's account identity: a current member of the space.
    pub sender: SignPublic,
    /// The epoch it was sealed under.
    pub epoch: u32,
}

#[derive(Debug, Default)]
struct State {
    private: BTreeSet<SpaceId>,
    cursors: BTreeMap<SpaceId, Seq>,
    epochs: BTreeMap<(SpaceId, u32), EpochKey>,
    logs: BTreeMap<SpaceId, Log>,
    devices: BTreeMap<(SpaceId, DeviceId), SignPublic>,
    /// The account identity that certified each member device (devices stored before it was kept have none).
    certified_by: BTreeMap<(SpaceId, DeviceId), SignPublic>,
    /// Spaces whose posted key events this device hasn't applied yet (a removal's new epoch): no sealing until
    /// the cursor reaches the seq.
    holds: BTreeMap<SpaceId, Seq>,
    /// The account's random box keys, generations 1 to n (empty: the box derived from the root key).
    boxes: Vec<BoxKeys>,
    /// Checked wraps to a box key of this account that this device doesn't hold yet.
    parked: Vec<(SpaceId, Vec<u8>)>,
    /// Epoch keys of spaces with a parent, wrapped under a key of the parent this device doesn't hold yet.
    children: Vec<(SpaceId, Vec<u8>)>,
    /// Another device of this account announced itself: it may need a grant of the account box.
    top_up: bool,
    /// A box key made here that the server doesn't have yet.
    box_pending: bool,
    /// The server has this device's certificate with its ML-KEM key: a classic grant of the account box to it
    /// is a downgrade from now on.
    pq_registered: bool,
    /// Checked claims of invite codes (this account is an admin of the space) that no one acted on yet: the log's
    /// length when each came (8 bytes, big-endian), then the claim (claims kept before #188: the claim alone).
    claims: Vec<(SpaceId, Vec<u8>)>,
    /// The invite ids of every claim this device saw in each space, oldest first: a claim acts once, so the same
    /// invite's claim put in the log again is dropped (#188).
    claim_ids: Vec<(SpaceId, Vec<u8>)>,
    /// Checked notices of members that started fresh ([`ResetNotice`]), in the order they arrived.
    resets: Vec<(SpaceId, Vec<u8>)>,
    /// The newest request of each space to remove accounts the app's backend removed ([`RemovalRequest`]): it lists
    /// every account still waiting, and one is settled once an entry of the log from the request on names it.
    removals: Vec<(SpaceId, Vec<u8>)>,
    /// The account's earlier root keys, oldest first (it moved to a new identity): wraps made to them before a
    /// space heard of the move still open here.
    previous: Vec<AccountKeys>,
    /// The earlier identities' random box keys.
    previous_boxes: Vec<BoxKeys>,
    /// The identity links from the earliest identity to this one, oldest first.
    chain: Vec<IdentityLink>,
    /// Spaces opened private here ([`StoreKeyring::open_private`]) whose key log hasn't reached this device yet.
    starts: BTreeSet<SpaceId>,
    /// Those of `starts` that stay private whatever the server lists them as ([`StoreKeyring::start_private`]), and
    /// whether this account created the space (its log then starts with this account's own entry).
    own_starts: BTreeMap<SpaceId, bool>,
    /// The rules policies taken, per space (design §7.3).
    policies: BTreeMap<SpaceId, SpacePolicy>,
    /// Each private space's kind, from the handshakes: an admin's device makes the space's rules policy from it.
    kinds: BTreeMap<SpaceId, String>,
    /// Private spaces bringing their key log back in step with a restored server ([`crate::resync`]): nothing is
    /// sealed there meanwhile.
    resync: BTreeMap<SpaceId, Resync>,
    /// Spaces where this device's certificate goes to the server again after a restore.
    recert: BTreeSet<SpaceId>,
    /// The wraps to this account as they came, to post back to a restored server that lost them.
    received: Vec<(SpaceId, Vec<u8>)>,
    /// Wraps to post back to a restored server that has the entries again.
    wraps_due: Vec<(SpaceId, Vec<u8>)>,
    /// Epoch keys of a lineage a forked space left when this device took the server's branch: kept (sealed at rest,
    /// the epoch first), never sealed with.
    set_aside: Vec<(SpaceId, Vec<u8>)>,
}

/// A member's move to a new identity in a private space ([`StoreKeyring::identity_changes`]): the same account,
/// with new keys. Show it as a key-change notice.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct IdentityMove {
    /// The identity before.
    pub old: SignPublic,
    /// The identity after.
    pub new: SignPublic,
    /// True when the old identity signed the move (the account locked everything): the space moved the member
    /// with its role. False for a fresh start the server reports: nothing signed by `old` backs it, and the space
    /// still names `old` until an admin who confirmed it with the account's owner removes `old` and adds `card`.
    pub signed: bool,
    /// The new identity's card (postcard bytes), for a fresh start; `None` for a signed move.
    pub card: Option<Vec<u8>>,
}

/// A new invitation by code, ready to post: the code to hand out and what the server files.
#[derive(Debug)]
pub struct NewInvite {
    /// The code (shown once, to the admin, to pass on).
    pub code: InviteCode,
    /// The id the server files it under.
    pub id: InviteId,
    /// The offer, sealed under the invite key.
    pub offer: Vec<u8>,
    /// The invite key, sealed under the epoch key of `epoch`.
    pub escrow: Vec<u8>,
    /// The epoch.
    pub epoch: u32,
}

/// An invitation to a private space this account hasn't answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invitation {
    /// The space.
    pub space: SpaceId,
    /// The role it offers.
    pub role: u16,
    /// The admin who invited (an account identity).
    pub by: SignPublic,
}

/// A keyring stored in the device database.
pub struct StoreKeyring {
    account: Arc<AccountKeys>,
    /// The device's schema: the rules an admin's device signs into a space's policy, and the version checked against
    /// a policy's minimum.
    schema: Arc<Schema>,
    device: Arc<DeviceKeys>,
    device_id: DeviceId,
    state: RwLock<State>,
    /// The keyring moved to another root key ([`StoreKeyring::adopt_identity`]): it takes no more key events, and
    /// the client opens again with the new key.
    retired: AtomicBool,
    /// This device's keys as the store has them, sealed under the account's vault key. Others there: the account moved to
    /// another root key through another keyring.
    sealed_device: Vec<u8>,
    /// Whether keys that waited opened as the keyring did ([`Self::opened_at_start`]).
    opened_at_start: AtomicBool,
    /// The host registers this device with the server ([`StoreKeyring::await_registration`]).
    registers: AtomicBool,
    /// This device's registration is on the way, the first or one the server lost: nothing sealed goes up before the
    /// server answers it.
    registering: AtomicBool,
    /// [`Self::was_restored`].
    restored: AtomicBool,
    /// When a space's keys move to an MLS group, and how often an MLS space gets a post-quantum rotation (#186).
    group_keys: RwLock<GroupKeysPolicy>,
    /// This device's MLS groups (#186).
    #[cfg(feature = "mls")]
    pub(crate) mls: crate::mls::MlsState,
}

impl std::fmt::Debug for StoreKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreKeyring").field("device", &self.device_id).finish_non_exhaustive()
    }
}

const DEVICE_SECRET: &str = "device";
const BOXES: &str = "boxes";
const PARKED: &str = "parked";
const BOX_PENDING: &str = "box-pending";
const PQ_REGISTERED: &str = "pq-registered";
const CLAIMS: &str = "claims";
const CLAIM_IDS: &str = "claim-ids";
const PREVIOUS_ROOTS: &str = "previous-roots";
const PREVIOUS_BOXES: &str = "previous-boxes";
const IDENTITY_CHAIN: &str = "identity-chain";
const PENDING_ROOT: &str = "pending-root";
const RESETS: &str = "resets";
const REMOVALS: &str = "removal-requests";
const STARTS: &str = "starts";
const OWN_STARTS: &str = "own-starts";
const CHILDREN: &str = "parked-children";
const POLICIES: &str = "rules-policies";
const RESYNC: &str = "restore-resync";
const RECERT: &str = "restore-recert";
const RECEIVED: &str = "received-wraps";
const WRAPS_DUE: &str = "restore-wraps";
const SET_ASIDE: &str = "restore-set-aside";
/// The most wraps to this account and member certificates kept to post back after a restore (the oldest go first).
const MAX_RECEIVED: usize = 4096;
/// The most membership entries posted back to a restored server at a time (each at most 3 KB; the server takes up to
/// 1000 events and a bounded body per post).
const MAX_RELAY: usize = 100;
/// The most wraps kept waiting for a box key.
const MAX_PARKED: usize = 4096;
/// The most wraps of spaces with a parent kept waiting for the parent's key; the oldest go first.
const MAX_CHILDREN: usize = 1024;
/// The most invite ids of claims remembered (the oldest go first).
const MAX_CLAIM_IDS: usize = 4096;
/// The most invite claims kept waiting for this device to act on them.
const MAX_CLAIMS: usize = 256;
/// The most fresh-start notices kept.
const MAX_RESETS: usize = 256;

/// Adds `w` to `waiting`, last. One that waits already, as its log is read again, is there once.
fn wait_once(waiting: &mut Vec<(SpaceId, Vec<u8>)>, space: SpaceId, w: Vec<u8>) {
    waiting.retain(|(sp, b)| *sp != space || *b != w);
    waiting.push((space, w));
}

fn parked_bytes(parked: &[(SpaceId, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (space, p) in parked {
        out.extend_from_slice(space.as_bytes());
        out.extend_from_slice(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn parked_from(mut b: &[u8]) -> Result<Vec<(SpaceId, Vec<u8>)>, KeysError> {
    let bad = || KeysError::Crypto(CryptoError::Malformed("parked wraps"));
    let mut out = Vec::new();
    while !b.is_empty() {
        let (space, rest) = b.split_first_chunk::<16>().ok_or_else(bad)?;
        let (len, rest) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
        let len = u32::from_be_bytes(*len) as usize;
        let p = rest.get(..len).ok_or_else(bad)?;
        out.push((SpaceId::from_bytes(*space), p.to_vec()));
        b = &rest[len..];
    }
    Ok(out)
}

fn spaces_bytes(spaces: &BTreeSet<SpaceId>) -> Vec<u8> {
    spaces.iter().flat_map(|s| *s.as_bytes()).collect()
}

fn spaces_from(b: &[u8]) -> Result<BTreeSet<SpaceId>, KeysError> {
    let (chunks, rest) = b.as_chunks::<16>();
    if !rest.is_empty() {
        return Err(KeysError::Crypto(CryptoError::Malformed("pending starts")));
    }
    Ok(chunks.iter().map(|c| SpaceId::from_bytes(*c)).collect())
}

fn own_starts_bytes(own: &BTreeMap<SpaceId, bool>) -> Vec<u8> {
    parked_bytes(&own.iter().map(|(space, created)| (*space, vec![u8::from(*created)])).collect::<Vec<_>>())
}

pub(crate) fn epoch_ctx(space: SpaceId, epoch: u32) -> Vec<u8> {
    [space.as_bytes().as_slice(), &epoch.to_be_bytes()].concat()
}

fn secret32(b: &[u8]) -> Result<Secret, KeysError> {
    <[u8; 32]>::try_from(b).map(Secret::from_bytes).map_err(|_| KeysError::Crypto(CryptoError::Malformed("key")))
}

impl StoreKeyring {
    /// Opens the keyring of `store` for `account` (whose root key the host keeps). Makes this device's keys on
    /// first use. Fails with [`KeysError::OtherAccount`] when the database was keyed by another account.
    #[allow(clippy::too_many_lines)] // one read per kind of kept state
    pub fn open(store: &mut Store, account: Arc<AccountKeys>) -> Result<Self, KeysError> {
        let vault = account.vault().clone();
        let device_id = store.device_id();
        let ctx = device_id.as_bytes().to_vec();
        let (device, sealed_device) = if let Some(sealed) = store.keyring_secret(DEVICE_SECRET)? {
            let seeds = open_at_rest(&vault, "device-keys", &ctx, &sealed).map_err(|_| KeysError::OtherAccount)?;
            if seeds.len() != 64 {
                return Err(KeysError::Crypto(CryptoError::Malformed("device seeds")));
            }
            (DeviceKeys::from_seeds(secret32(&seeds[..32])?, secret32(&seeds[32..])?), sealed)
        } else {
            let d = DeviceKeys::generate()?;
            let (a, b) = d.seeds();
            let seeds = [a.expose().as_slice(), b.expose()].concat();
            let sealed = seal_at_rest(&vault, "device-keys", &ctx, &seeds)?;
            store.set_keyring_secret(DEVICE_SECRET, &sealed)?;
            (d, sealed)
        };
        let rows = store.keyring_rows()?;
        let mut st = State::default();
        for (space, private, cursor) in rows.spaces {
            if private {
                st.private.insert(space);
            }
            st.cursors.insert(space, cursor);
        }
        for (space, epoch, sealed) in rows.epochs {
            let k = open_at_rest(&vault, "epoch-key", &epoch_ctx(space, epoch), &sealed)
                .map_err(|_| KeysError::OtherAccount)?;
            st.epochs.insert((space, epoch), EpochKey::from_bytes(space, epoch, secret32(&k)?));
        }
        let mut entries: BTreeMap<SpaceId, Vec<_>> = BTreeMap::new();
        for (space, _, bytes) in rows.members {
            if let KeyPayload::Member(e) = KeyPayload::from_bytes(&bytes)? {
                entries.entry(space).or_default().push(e);
            }
        }
        for (space, list) in entries {
            st.logs.insert(space, Log::replay(space, list)?);
        }
        for (space, device, key, account) in rows.devices {
            st.devices.insert((space, device), SignPublic(key));
            if let Some(a) = account {
                st.certified_by.insert((space, device), SignPublic(a));
            }
        }
        for (space, upto) in store.key_holds()? {
            st.holds.insert(space, upto);
        }
        if let Some(sealed) = store.keyring_secret(BOXES)? {
            let seeds = open_at_rest(&vault, "account-boxes", &[], &sealed).map_err(|_| KeysError::OtherAccount)?;
            st.boxes = seeds.chunks(32).map(|c| secret32(c).map(BoxKeys::from_seed)).collect::<Result<_, _>>()?;
        }
        let kept = |name: &str| -> Result<Vec<(SpaceId, Vec<u8>)>, KeysError> {
            store.keyring_secret(name)?.map_or(Ok(Vec::new()), |b| parked_from(&b))
        };
        (st.parked, st.children, st.claims) = (kept(PARKED)?, kept(CHILDREN)?, kept(CLAIMS)?);
        (st.claim_ids, st.resets, st.removals) = (kept(CLAIM_IDS)?, kept(RESETS)?, kept(REMOVALS)?);
        if let Some(b) = store.keyring_secret(STARTS)? {
            st.starts = spaces_from(&b)?;
        }
        // (A store of an earlier version has none.)
        st.own_starts = kept(OWN_STARTS)?.into_iter().map(|(space, created)| (space, created == [1])).collect();
        st.box_pending = store.keyring_secret(BOX_PENDING)?.is_some_and(|v| v == [1]);
        st.pq_registered = store.keyring_secret(PQ_REGISTERED)?.is_some_and(|v| v == [1]);
        if let Some(sealed) = store.keyring_secret(PREVIOUS_ROOTS)? {
            let roots = Zeroizing::new(
                open_at_rest(&vault, "previous-roots", &[], &sealed).map_err(|_| KeysError::OtherAccount)?,
            );
            st.previous =
                roots.chunks(32).map(|c| secret32(c).map(AccountKeys::from_root)).collect::<Result<_, _>>()?;
        }
        if let Some(sealed) = store.keyring_secret(PREVIOUS_BOXES)? {
            let seeds = Zeroizing::new(
                open_at_rest(&vault, "previous-boxes", &[], &sealed).map_err(|_| KeysError::OtherAccount)?,
            );
            st.previous_boxes =
                seeds.chunks(32).map(|c| secret32(c).map(BoxKeys::from_seed)).collect::<Result<_, _>>()?;
        }
        if let Some(b) = store.keyring_secret(IDENTITY_CHAIN)? {
            st.chain = chain_from_bytes(&b)?;
        }
        Self::load_policies(store, &mut st)?;
        if let Some(b) = store.keyring_secret(RESYNC)? {
            st.resync = crate::resync::from_bytes(&b).ok_or(KeysError::Crypto(CryptoError::Malformed("resync")))?;
        }
        if let Some(b) = store.keyring_secret(RECERT)? {
            st.recert = spaces_from(&b)?;
        }
        (st.received, st.wraps_due, st.set_aside) = (kept(RECEIVED)?, kept(WRAPS_DUE)?, kept(SET_ASIDE)?);
        st.top_up = !st.boxes.is_empty();
        let ring = Self {
            account,
            schema: store.shared_schema(),
            device: Arc::new(device),
            device_id,
            state: RwLock::new(st),
            retired: AtomicBool::new(false),
            sealed_device,
            opened_at_start: AtomicBool::new(false),
            registers: AtomicBool::new(false),
            registering: AtomicBool::new(false),
            restored: AtomicBool::new(false),
            group_keys: RwLock::new(GroupKeysPolicy::default()),
            #[cfg(feature = "mls")]
            mls: crate::mls::MlsState::default(),
        };
        #[cfg(feature = "mls")]
        ring.mls_load(store)?;
        // The app may have ended after a key was stored and before what waits for it was opened. If that can't be stored
        // now either, the next handshake tries again.
        ring.opened_at_start.store(ring.open_waiting(store).unwrap_or(false), Ordering::Relaxed);
        Ok(ring)
    }

    /// Whether keys that had waited for another opened when this keyring did: then the engine has to hear that the keys
    /// changed. `true` once.
    pub fn opened_at_start(&self) -> bool {
        self.opened_at_start.swap(false, Ordering::Relaxed)
    }

    /// Whether the account moved to another root key, here or through another keyring on the same store: this one stores
    /// nothing more under the old key. What comes next is taken when the client reopens.
    fn moved(&self, store: &Store) -> Result<bool, StoreError> {
        if store.keyring_secret(DEVICE_SECRET)?.as_ref() != Some(&self.sealed_device) {
            self.retired.store(true, Ordering::Relaxed);
        }
        Ok(self.retired.load(Ordering::Relaxed))
    }

    /// The rules policies taken, and the kinds of the spaces with a log (design §7.3).
    fn load_policies(store: &Store, st: &mut State) -> Result<(), KeysError> {
        if let Some(b) = store.keyring_secret(POLICIES)? {
            st.policies =
                crate::policy::from_bytes(&b).ok_or(KeysError::Crypto(CryptoError::Malformed("rules policies")))?;
        }
        for space in st.logs.keys() {
            if let Some(kind) = store.space_kind(*space)? {
                st.kinds.insert(*space, kind);
            }
        }
        Ok(())
    }

    fn read<T>(&self, f: impl FnOnce(&State) -> T) -> Option<T> {
        self.state.read().ok().map(|s| f(&s))
    }

    fn write(&self, f: impl FnOnce(&mut State)) {
        if let Ok(mut s) = self.state.write() {
            f(&mut s);
        }
    }

    /// Drops every key and membership state this keyring holds in memory (a wipe); the epoch and box keys are
    /// zeroed as they drop. The keyring then knows no space: drop it, and the client that holds it.
    pub fn forget(&self) {
        // Even past a panic elsewhere: the keys must go.
        *self.state.write().unwrap_or_else(std::sync::PoisonError::into_inner) = State::default();
        #[cfg(feature = "mls")]
        self.mls_forget();
    }

    /// The account's keys.
    pub fn account(&self) -> &AccountKeys {
        &self.account
    }

    /// This device's certificate, made now.
    pub fn cert(&self, now_ms: u64) -> DeviceCert {
        self.account.certify(self.device_id, &self.device.public(), now_ms)
    }

    /// This account's card (its identity, current box key and the ML-KEM key that goes with it), for others to
    /// add it to spaces.
    pub fn card(&self) -> Result<AccountCard, KeysError> {
        Ok(AccountCard::with_box(&self.account, &self.box_recipient())?)
    }

    /// The account's current box key: the newest random one, or the one derived from the root key.
    pub fn box_public(&self) -> BoxPublic {
        self.read(|s| s.boxes.last().map(BoxKeys::public)).flatten().unwrap_or_else(|| self.account.box_public())
    }

    /// The account's current box keys: [`Self::box_public`] and its ML-KEM key.
    pub fn box_recipient(&self) -> Recipient {
        self.read(|s| s.boxes.last().map(|b| Recipient::hybrid(b.public(), b.pq_public().clone())))
            .flatten()
            .unwrap_or_else(|| Recipient::hybrid(self.account.box_public(), self.account.pq_public().clone()))
    }

    /// Notes that the server has this device's certificate with its ML-KEM key (it registered one), so a classic
    /// grant of the account box to this device is refused from now on. Survives a restart.
    pub fn set_pq_registered(&self, store: &mut Store) -> Result<(), StoreError> {
        if self.read(|s| s.pq_registered).unwrap_or(false) {
            return Ok(());
        }
        store.set_keyring_secret(PQ_REGISTERED, &[1])?;
        self.write(|s| s.pq_registered = true);
        Ok(())
    }

    /// This device is about to be registered by its host: unless it was before, nothing it seals goes up until
    /// [`Self::registration_answered`].
    pub fn await_registration(&self) {
        self.registers.store(true, Ordering::Relaxed);
        self.registering.store(!self.read(|s| s.pq_registered).unwrap_or(false), Ordering::Relaxed);
    }

    /// The server may have no registration of this device any more (it was restored, or says so): nothing sealed goes
    /// up until the host registered it again. Returns `false`, and changes nothing, when no host registers it.
    pub fn registration_lost(&self) -> bool {
        let registers = self.registers.load(Ordering::Relaxed);
        if registers {
            self.registering.store(true, Ordering::Relaxed);
        }
        registers
    }

    /// The server answered the registration: it took it, or refused it for good (then it judges what is pushed). Returns
    /// whether changes may have waited for that.
    pub fn registration_answered(&self) -> bool {
        self.registering.swap(false, Ordering::Relaxed)
    }

    /// The generation of the account's box key this device holds (0: the one derived from the root key).
    pub fn box_generation(&self) -> u32 {
        self.read(|s| u32::try_from(s.boxes.len()).unwrap_or(u32::MAX)).unwrap_or(0)
    }

    /// The account's random box keys, oldest first (for a device link).
    pub fn boxes(&self) -> Vec<BoxKeys> {
        self.read(|s| s.boxes.clone()).unwrap_or_default()
    }

    /// Whether this device is behind on the account's box key (wraps wait for one it doesn't hold, or a log names
    /// one): fetch the account box and [`Self::add_box`].
    pub fn wants_box(&self) -> bool {
        let me = self.account.identity_public();
        self.read(|s| {
            !s.parked.is_empty()
                || s.logs.values().any(|log| {
                    log.member(&me).or_else(|| log.invitation(&me)).is_some_and(|m| !self.knows_box(s, m.boxk))
                })
        })
        .unwrap_or(false)
    }

    /// Whether `boxk` is one of this account's box keys this device holds.
    fn knows_box(&self, s: &State, boxk: BoxPublic) -> bool {
        boxk == self.account.box_public() || s.boxes.iter().any(|b| b.public() == boxk)
    }

    /// Whether a log naming `boxk` for this account is behind this device: a box key it holds, but not the newest.
    fn older_box(&self, s: &State, boxk: BoxPublic) -> bool {
        let newest = s.boxes.last().map_or_else(|| self.account.box_public(), BoxKeys::public);
        boxk != newest && self.knows_box(s, boxk)
    }

    /// Whether `log` names this account at its newest box key without the ML-KEM key that goes with it (the space
    /// was joined, or the box moved, before the account published one).
    fn unbound_pq(&self, s: &State, log: &Log) -> bool {
        let me = self.account.identity_public();
        let newest = s.boxes.last().map_or_else(|| self.account.box_public(), BoxKeys::public);
        log.member(&me).or_else(|| log.invitation(&me)).is_some_and(|m| m.boxk == newest) && log.pq(&me).is_none()
    }

    /// The identity links that move this account in `log` from the earlier identity it names to the current one:
    /// `None` when the log names the current one, or none of this account's.
    fn repin_chain(&self, s: &State, log: &Log) -> Option<Vec<IdentityLink>> {
        let named = |who: &SignPublic| log.member(who).or_else(|| log.invitation(who)).is_some();
        if named(&self.account.identity_public()) {
            return None;
        }
        let from = s.chain.iter().position(|l| named(&l.old()))?;
        Some(s.chain[from..].to_vec())
    }

    /// The identity changes of `space`'s members, as this device knows them: first the moves its log took (an
    /// account locked everything, signed by its old identity), then the fresh starts the server reported, in the
    /// order they arrived.
    pub fn identity_changes(&self, space: SpaceId) -> Vec<IdentityMove> {
        self.read(|s| {
            let mut out: Vec<IdentityMove> = s
                .logs
                .get(&space)
                .map(Log::identity_changes)
                .unwrap_or_default()
                .into_iter()
                .map(|(old, new)| IdentityMove { old, new, signed: true, card: None })
                .collect();
            for (_, b) in s.resets.iter().filter(|(sp, _)| *sp == space) {
                if let Some((n, card)) = ResetNotice::from_bytes(b).and_then(|n| n.new_card().ok().map(|c| (n, c))) {
                    out.push(IdentityMove { old: n.old, new: card.identity(), signed: false, card: Some(n.card) });
                }
            }
            out
        })
        .unwrap_or_default()
    }

    /// Whether `n` is a fresh start of a member or invitee of `space`'s log that this device doesn't hold yet.
    fn checked_reset(s: &State, space: SpaceId, n: &ResetNotice, bytes: &[u8]) -> bool {
        let Some(log) = s.logs.get(&space) else { return false };
        (log.member(&n.old).is_some() || log.invitation(&n.old).is_some())
            && n.new_card().is_ok()
            && s.resets.len() < MAX_RESETS
            && !s.resets.iter().any(|(sp, b)| *sp == space && b == bytes)
    }

    /// Keeps `new` (the root key this account is about to move to) sealed here under the current one, before the
    /// server takes the move: if this device stops part way, [`Self::pending_root`] finds it again.
    pub fn stash_pending_root(&self, store: &mut Store, new: &AccountKeys) -> Result<(), KeysError> {
        let sealed = seal_at_rest(self.account.vault(), "pending-root", &[], new.root().expose())?;
        Ok(store.set_keyring_secret(PENDING_ROOT, &sealed)?)
    }

    /// The root key [`Self::stash_pending_root`] kept, if any.
    pub fn pending_root(&self, store: &Store) -> Result<Option<AccountKeys>, KeysError> {
        let Some(sealed) = store.keyring_secret(PENDING_ROOT)? else { return Ok(None) };
        let root = Zeroizing::new(
            open_at_rest(self.account.vault(), "pending-root", &[], &sealed).map_err(|_| KeysError::OtherAccount)?,
        );
        Ok(Some(AccountKeys::from_root(secret32(&root)?)))
    }

    /// Moves this keyring to `new`, the account's new root key, along `link` (from this account's identity to
    /// `new`'s), in one store transaction: every secret is sealed again under `new`'s vault key, this root key and
    /// its box keys are kept as earlier ones (wraps made to them before a space hears of the move still open), and
    /// the link is kept for the `Repin` each space needs ([`Self::rekey_events`]). This keyring takes no more key
    /// events afterwards: open the store again with `new`.
    pub fn adopt_identity(&self, store: &mut Store, new: &AccountKeys, link: &IdentityLink) -> Result<(), KeysError> {
        link.verify()?;
        if link.old() != self.account.identity_public() || link.new_identity() != new.identity_public() {
            return Err(KeysError::Crypto(CryptoError::Chain("the link doesn't lead from this identity to the key")));
        }
        let vault = new.vault();
        // Copies of secrets, wiped when this returns.
        let (epochs, previous, previous_boxes, chain) = self
            .read(|s| {
                let epochs = s
                    .epochs
                    .values()
                    .map(|k| (k.space, k.epoch, Zeroizing::new(k.secret().expose().to_vec())))
                    .collect::<Vec<_>>();
                let mut previous = Zeroizing::new(Vec::with_capacity(32 * (s.previous.len() + 1)));
                for a in s.previous.iter().map(AccountKeys::root).chain([self.account.root()]) {
                    previous.extend_from_slice(a.expose());
                }
                let mut previous_boxes = Zeroizing::new(Vec::new());
                for b in s.previous_boxes.iter().chain(&s.boxes) {
                    previous_boxes.extend_from_slice(b.seed().expose());
                }
                let mut chain = s.chain.clone();
                chain.push(link.clone());
                (epochs, previous, previous_boxes, chain)
            })
            .ok_or(KeysError::Membership("the keyring is unavailable"))?;
        let resealed = epochs
            .iter()
            .map(|(space, epoch, k)| {
                Ok((*space, *epoch, seal_at_rest(vault, "epoch-key", &epoch_ctx(*space, *epoch), k)?))
            })
            .collect::<Result<Vec<_>, KeysError>>()?;
        let ctx = self.device_id.as_bytes().to_vec();
        let (a, b) = self.device.seeds();
        let seeds = Zeroizing::new([a.expose().as_slice(), b.expose()].concat());
        let chain = chain_to_bytes(&chain)?;
        let secrets = [
            (DEVICE_SECRET, Some(seal_at_rest(vault, "device-keys", &ctx, &seeds)?)),
            (BOXES, None),
            (BOX_PENDING, None),
            (PENDING_ROOT, None),
            (PREVIOUS_ROOTS, Some(seal_at_rest(vault, "previous-roots", &[], &previous)?)),
            (PREVIOUS_BOXES, Some(seal_at_rest(vault, "previous-boxes", &[], &previous_boxes)?)),
            (IDENTITY_CHAIN, Some(chain)),
        ];
        // Another device may have started one of these under the new root key already: what this one couldn't take then is
        // read again. (Of what it took, it takes nothing twice.)
        let started = self.read(|s| s.own_starts.keys().copied().collect::<Vec<_>>()).unwrap_or_default();
        for space in started.into_iter().filter(|space| !self.holds_any_key(*space)) {
            store.keyring_rewind(space, Seq::ZERO, None)?;
        }
        store.keyring_reseal(&resealed, &secrets)?;
        self.retired.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// The entry that binds this account's ML-KEM key to `boxk` in `log`, applied to it.
    fn bind_pq(&self, log: &mut Log, to: &Recipient) -> Result<Option<Entry>, KeysError> {
        let Some(pq) = to.pq.clone() else { return Ok(None) };
        let e =
            log.sign(&self.account, Action::BindPq { account: self.account.identity_public(), boxk: to.boxk, pq })?;
        log.apply(e.clone())?;
        Ok(Some(e))
    }

    /// The entries that move this account to the box key of `to` in `log` (`set`: the log names another), with its ML-KEM
    /// key.
    fn move_box(&self, log: &mut Log, to: &Recipient, set: bool) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut out = Vec::new();
        if set {
            let set = log.sign(&self.account, Action::SetBox { boxk: to.boxk })?;
            log.apply(set.clone())?;
            out.push(KeyPayload::Member(set).to_bytes()?);
        }
        if let Some(bind) = self.bind_pq(log, to)? {
            out.push(KeyPayload::Member(bind).to_bytes()?);
        }
        Ok(out)
    }

    /// Whether a box key made here still has to reach the server ([`Self::set_box_pending`]).
    pub fn box_pending(&self) -> bool {
        self.read(|s| s.box_pending).unwrap_or(false)
    }

    /// Notes that the box key made here is (or isn't yet) on the server. Survives a restart.
    pub fn set_box_pending(&self, store: &mut Store, pending: bool) -> Result<(), StoreError> {
        store.set_keyring_secret(BOX_PENDING, &[u8::from(pending)])?;
        self.write(|s| s.box_pending = pending);
        Ok(())
    }

    /// Whether another device of this account showed up since the last call (at open: whether the account has a
    /// random box key): check that the account box has a grant for each active device.
    pub fn take_top_up(&self) -> bool {
        let mut out = false;
        self.write(|s| out = std::mem::take(&mut s.top_up) && !s.boxes.is_empty());
        out
    }

    /// Asks for another [`Self::take_top_up`] check (the last one failed).
    pub fn want_top_up(&self) {
        self.write(|s| s.top_up = true);
    }

    /// Whether the server was restored ([`Self::restore`]) since this keyring was opened.
    pub fn was_restored(&self) -> bool {
        self.restored.load(Ordering::Relaxed)
    }

    /// This device's id.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// `boxes` sealed under the vault key, for the store.
    fn seal_boxes(&self, boxes: &[BoxKeys]) -> Result<Vec<u8>, KeysError> {
        let seeds: Zeroizing<Vec<u8>> = Zeroizing::new(boxes.iter().flat_map(|b| *b.seed().expose()).collect());
        Ok(seal_at_rest(self.account.vault(), "account-boxes", &[], &seeds)?)
    }

    /// Makes the account's next box key, keeps it here, and returns the [`AccountBox`] that hands every
    /// generation to `devices` (id and device box keys from its checked certificate; this device is added). Publish
    /// it, then post [`Self::rekey_events`] in each space. Until those land, epoch keys are still wrapped to the
    /// old box.
    pub fn rotate_box(&self, store: &mut Store, devices: &[(DeviceId, Recipient)]) -> Result<AccountBox, KeysError> {
        // In MLS spaces the devices left out lose their leaves at the next commit (`rekey_events`).
        #[cfg(feature = "mls")]
        self.mls_keep_devices(store, &devices.iter().map(|(d, _)| *d).collect::<Vec<_>>())?;
        let mut boxes = self.boxes();
        boxes.push(BoxKeys::generate()?);
        store.set_keyring_secret(BOXES, &self.seal_boxes(&boxes)?)?;
        self.write(|s| s.boxes = boxes);
        self.account_box(devices)?.ok_or(KeysError::Membership("no box key"))
    }

    /// Notes this account's devices the server lists as revoked (`GET /v1/devices`), with [`Self::rotate_box`]: in MLS
    /// spaces they go in the log ([`Action::RevokeDevices`]) and stay out of the group, also one that never announced
    /// itself in a space. Nothing without the `mls` feature.
    pub fn note_revoked(&self, store: &mut Store, devices: &[DeviceId]) -> Result<(), StoreError> {
        #[cfg(feature = "mls")]
        self.mls_note_revoked(store, devices)?;
        #[cfg(not(feature = "mls"))]
        let _ = (store, devices);
        Ok(())
    }

    /// The [`AccountBox`] of the current generation for `devices` (this device is added), to hand it to a device
    /// that has none yet. `None` while the account uses the box derived from the root key.
    pub fn account_box(&self, devices: &[(DeviceId, Recipient)]) -> Result<Option<AccountBox>, KeysError> {
        let boxes = self.boxes();
        if boxes.is_empty() {
            return Ok(None);
        }
        let mut to = devices.to_vec();
        if !to.iter().any(|(d, _)| *d == self.device_id) {
            let me = self.device.public();
            to.push((self.device_id, Recipient { boxk: me.boxk, pq: me.pq }));
        }
        Ok(Some(AccountBox::new(&self.account, &boxes, &to)?))
    }

    /// Takes the account's box keys from `ab` (this device's grant) and opens the wraps that waited for them.
    /// Skipped when it is older than what this device holds, or names the box key it has. The same generation
    /// with another key replaces this device's: two devices rotated at once, and the server kept the other's.
    /// Also skipped when the grant is classic and this device registered its ML-KEM key (a downgrade; another
    /// device re-grants it). Returns whether keys changed.
    pub fn add_box(&self, store: &mut Store, ab: &AccountBox) -> Result<bool, KeysError> {
        if ab.generation() < self.box_generation() || ab.boxk() == self.box_public() {
            return Ok(false);
        }
        let require_hybrid = self.read(|s| s.pq_registered).unwrap_or(false);
        if require_hybrid && ab.hybrid_for(self.device_id) == Some(false) {
            return Ok(false);
        }
        let boxes = ab.open(&self.account, self.device_id, &self.device, require_hybrid)?;
        let opened = self.open_with(store, &boxes, vec![(BOXES, self.seal_boxes(&boxes)?)])?;
        self.write(|s| s.boxes = boxes);
        Ok(opened)
    }

    /// Opens the keys that wait for one this device has already: wraps to one of its box keys, and the keys of spaces with a
    /// parent whose key is here. Nothing waits like that unless a write failed, or the app ended, before they were opened.
    fn open_waiting(&self, store: &mut Store) -> Result<bool, KeysError> {
        self.open_with(store, &self.boxes(), Vec::new())
    }

    /// Opens the wraps that waited for one of `boxes`, and the keys of spaces with a parent that waited for what opens.
    /// Stores it all with `secrets` (the box keys, when they just came) in one transaction, so a stop can't leave wraps
    /// waiting for a key that is here. Returns whether any key opened.
    fn open_with(
        &self,
        store: &mut Store,
        boxes: &[BoxKeys],
        mut secrets: Vec<(&'static str, Vec<u8>)>,
    ) -> Result<bool, KeysError> {
        // (Of two for one epoch the one read last counts.)
        let (waiting, opened) = self
            .read(|s| {
                let (mut waiting, mut opened) = (Vec::new(), BTreeMap::new());
                for (space, payload) in &s.parked {
                    let Ok(KeyPayload::Epoch(w)) = KeyPayload::from_bytes(payload) else { continue };
                    // (A wrap only ever waits for a box key, never for the log to reach its epoch.)
                    if s.logs.get(space).is_some_and(|log| w.epoch() > log.epoch()) {
                        continue;
                    }
                    match boxes.iter().chain(&s.previous_boxes).find(|b| b.public() == w.recipient()) {
                        None => waiting.push((*space, payload.clone())),
                        // (As for a wrap that opens when it comes.)
                        Some(_) if s.epochs.contains_key(&(*space, w.epoch())) => {}
                        Some(b) => opened.extend(w.open_box(b).ok().map(|k| ((k.space, k.epoch), k))),
                    }
                }
                ((waiting.len() < s.parked.len()).then_some(waiting), opened)
            })
            .unwrap_or_default();
        secrets.extend(waiting.as_ref().map(|w| (PARKED, parked_bytes(w))));
        let changed = self.take_opened(store, secrets, opened)?;
        if let Some(waiting) = waiting {
            self.write(|s| s.parked = waiting);
        }
        Ok(changed)
    }

    /// The events that move this account to its current box keys in `space`, or `None` when the space's log has
    /// them already: a `SetBox` when the log names an older box key, and a `BindPq` when the log has no ML-KEM key
    /// for the current one. A member also starts a new epoch, wrapped to every member and invitee at the box keys
    /// the log names (its own new one included, hybrid where an ML-KEM key is bound), so devices that hold only
    /// older box keys can't read what comes next, and the epoch whose key went out only in classic wraps ends. An
    /// invitee only moves its box.
    pub fn rekey_events(&self, space: SpaceId) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        // Events this device posted haven't come back yet (its last rekey, say): built now, the rekey would start from
        // a log behind them, and the server would refuse it.
        if self.holding(space) {
            return Ok(None);
        }
        let me = self.account.identity_public();
        let to = self.box_recipient();
        let Some(mut log) = self.log(space) else { return Ok(None) };
        let mut out = Vec::new();
        // The space names an earlier identity of this account: move there first (with the new box key).
        if let Some(chain) = self.read(|s| self.repin_chain(s, &log)).flatten() {
            let repin = log.sign(&self.account, Action::Repin { chain, boxk: to.boxk })?;
            log.apply(repin.clone())?;
            out.push(KeyPayload::Member(repin).to_bytes()?);
        }
        let member = log.member(&me);
        let current = member.or_else(|| log.invitation(&me));
        // Only forward: a log that names a box key this device doesn't hold is ahead of it.
        let older = current.is_some_and(|m| self.read(|s| self.older_box(s, m.boxk)).unwrap_or(false));
        if out.is_empty() && !older && !self.read(|s| self.unbound_pq(s, &log)).unwrap_or(false) {
            return Ok(None);
        }
        out.extend(self.move_box(&mut log, &to, older)?);
        if member.is_none() {
            return Ok(Some(out));
        }
        // In an MLS space the devices this account revoked go in the log too, so every member's device leaves them out
        // of the group (the commit of the epoch below takes them out).
        #[cfg(feature = "mls")]
        if let Some(revoke) = self.mls_revoke_entry(&mut log)? {
            out.push(KeyPayload::Member(revoke).to_bytes()?);
        }
        // Under a parent this device isn't in, the moved box leaves the log waiting for an epoch another member starts.
        out.extend(self.start_epoch(space, &mut log)?.unwrap_or_default());
        Ok(Some(out))
    }

    /// The events that start the next epoch of `space` after `log` (which takes them): the entry and the new key,
    /// wrapped to every member and invitee. Under a parent the key is also sealed once for all its members, and the
    /// wraps are left to an admin when this account is only in the parent. `None` when that needs the parent's
    /// current key and this device doesn't have it.
    fn start_epoch(&self, space: SpaceId, log: &mut Log) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        self.start_epoch_with(space, log, false)
    }

    /// [`Self::start_epoch`]; in an MLS space the epoch carries this device's commit, unless `phase1` (a scheduled
    /// post-quantum rotation, or an invitation without history, by an admin): its key is wrapped to every member and
    /// becomes the anchor of the MLS epochs after it (#186).
    pub(crate) fn start_epoch_with(
        &self,
        space: SpaceId,
        log: &mut Log,
        phase1: bool,
    ) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        let epoch = log.epoch().max(self.read(|s| current_epoch(s, space)).flatten().unwrap_or(0)) + 1;
        let under = match log.parent() {
            None => None,
            Some(p) => {
                let Some(key) = self.newest_key(p) else { return Ok(None) };
                Some(key)
            }
        };
        let action = under
            .as_ref()
            .map_or(Action::Rotate { epoch }, |parent| Action::Follow { epoch, parent_epoch: parent.epoch });
        let entry = log.sign(&self.account, action)?;
        log.apply(entry.clone())?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        let me = self.account.identity_public();
        #[cfg_attr(not(feature = "mls"), allow(unused_mut))]
        let mut key = None;
        if log.group_keys().is_mls() && under.is_none() && !phase1 {
            #[cfg(feature = "mls")]
            if let Some(c) = self.mls_epoch_events(space, log)? {
                out.extend(c.events);
                key = Some(c.key);
            }
            // Without a commit only an admin starts the epoch, as a phase-1 rotation.
            if key.is_none() && log.member(&me).is_none_or(|m| m.role != ROLE_ADMIN) {
                return Err(KeysError::Membership("this device can't commit to the space's MLS group (yet)"));
            }
        }
        let key = if let Some(k) = key {
            k
        } else {
            let key = EpochKey::generate(space, epoch)?;
            if let Some(parent) = &under {
                out.push(KeyPayload::Child(ChildWrap::new(&self.account, &key, parent)?).to_bytes()?);
            }
            if log.member(&me).is_some() {
                out.extend(self.wrap_to_all(log, &key)?);
            }
            key
        };
        // An admin signs the new epoch's rules policy with it, so the server enforces it from the start (design §7.3).
        // Only where a policy is held already: a server from before policies refuses the whole batch over one.
        let policy = self.read(|s| {
            s.policies.contains_key(&space).then(|| self.epoch_policy(s, space, log, &key, 1, true)).flatten()
        });
        if let Some(p) = policy.flatten() {
            out.push(KeyPayload::Policy(p).to_bytes()?);
        }
        Ok(Some(out))
    }

    /// The rules policy this account would sign for `key`'s epoch of `space` (by `log`), numbered `ahead` past the
    /// newest held: when it is an admin there, its schema isn't older than the space's minimum, and the epoch is owed
    /// one ([`crate::policy::owed`]; `current`: the log's newest epoch, which also carries a raised minimum).
    fn epoch_policy(
        &self,
        s: &State,
        space: SpaceId,
        log: &Log,
        key: &EpochKey,
        ahead: u64,
        current: bool,
    ) -> Option<Policy> {
        let me = self.account.identity_public();
        if log.member(&me).is_none_or(|m| m.role != ROLE_ADMIN) || log.deleted() {
            return None;
        }
        let kind = s.kinds.get(&space)?;
        let held = s.policies.get(&space).cloned().unwrap_or_default();
        let version = self.schema.version;
        if version < held.min_rules {
            return None;
        }
        let min_rules = held.min_rules.max(self.schema.min_rules(kind));
        let writes = crate::policy::writes_for(&self.schema, kind, key);
        let raise = current && min_rules > held.min_rules;
        if !crate::policy::owed(held.epochs.get(&key.epoch), &writes, version, raise) {
            return None;
        }
        let terms =
            PolicyTerms { space, version: held.version + ahead, epoch: key.epoch, rules: version, min_rules, writes };
        Policy::new(&self.account, terms).ok()
    }

    /// The rules policies this account owes `space` as one of its admins (design §7.3): one for each epoch this
    /// device holds a key of that has none, or one made from older rules than this device's, newest first and at most
    /// [`MAX_POLICY_BATCH`] at a time; the newest epoch's also raises the space's minimum to the schema's
    /// `min_rules`. `None` when nothing is owed (or this account isn't an admin, or the epoch is about to change).
    /// Another admin's device may post the same numbers first: the server keeps one, and the other's conflict needs
    /// nothing more.
    pub fn policy_events(&self, space: SpaceId) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        let policies = self
            .read(|s| {
                let log = s.logs.get(&space)?;
                if log.pending_rotation() {
                    return None;
                }
                let newest = log.epoch();
                let mut out = Vec::new();
                let keys = s.epochs.range((space, 0)..=(space, newest)).rev();
                for (_, key) in keys {
                    let ahead = out.len() as u64 + 1;
                    let current = key.epoch == newest;
                    // An older epoch with a policy needs one only when this device's rules are newer.
                    let skip = !current
                        && s.policies
                            .get(&space)
                            .and_then(|p| p.epochs.get(&key.epoch))
                            .is_some_and(|h| h.rules >= self.schema.version);
                    if !skip && let Some(p) = self.epoch_policy(s, space, log, key, ahead, current) {
                        out.push(p);
                    }
                    if out.len() >= MAX_POLICY_BATCH {
                        break;
                    }
                }
                Some(out)
            })
            .flatten()
            .unwrap_or_default();
        if policies.is_empty() {
            return Ok(None);
        }
        Ok(Some(policies.into_iter().map(|p| KeyPayload::Policy(p).to_bytes()).collect::<Result<_, _>>()?))
    }

    /// The newest rules policy this device took for `space` (design §7.3): its number and the space's minimum rules
    /// version. `None` when it took none.
    pub fn rules_policy(&self, space: SpaceId) -> Option<(u64, u32)> {
        self.read(|s| s.policies.get(&space).map(|p| (p.version, p.min_rules))).flatten()
    }

    /// Notes `space`'s kind (from the handshake's grants as the device stored them), for the rules policy an admin's
    /// device signs; the handshake tells the keyring too ([`Keyring::granted`]).
    pub fn note_kind(&self, space: SpaceId, kind: &str) {
        self.write(|s| {
            if s.kinds.get(&space).is_none_or(|k| k != kind) {
                s.kinds.insert(space, kind.to_owned());
            }
        });
    }

    /// The kind of a private space, as the keyring knows it (from the handshakes).
    pub fn kind_of(&self, space: SpaceId) -> Option<String> {
        self.read(|s| s.kinds.get(&space).cloned()).flatten()
    }

    /// The private spaces whose log names this account an admin: [`Self::policy_events`] may owe them policies.
    pub fn admin_spaces(&self) -> Vec<SpaceId> {
        let me = self.account.identity_public();
        self.read(|s| {
            s.logs
                .iter()
                .filter(|(_, l)| l.member(&me).is_some_and(|m| m.role == ROLE_ADMIN))
                .map(|(s, _)| *s)
                .collect()
        })
        .unwrap_or_default()
    }

    /// The key of `space`'s newest epoch by its log, when this account is a member of its own there and may seal with
    /// it now.
    fn newest_key(&self, space: SpaceId) -> Option<EpochKey> {
        let key = self.current(space)?;
        let me = self.account.identity_public();
        self.read(|s| s.logs.get(&space).is_some_and(|l| l.epoch() == key.epoch && l.member(&me).is_some()))
            .unwrap_or(false)
            .then_some(key)
    }

    /// Whether keys of `space` are on their way to this device: it reads the log again, the restored server's log isn't the
    /// one it has, or the key of the log's newest epoch isn't here yet. Never for a space the account isn't in.
    fn keys_behind(&self, space: SpaceId) -> bool {
        let me = self.account.identity_public();
        self.read(|s| {
            let Some(log) = s.logs.get(&space) else { return false };
            self.in_space(s, space, &me)
                && (s.resync.get(&space).is_some_and(|r| r.phase != Phase::Relaying)
                    || !s.epochs.contains_key(&(space, log.epoch())))
        })
        .unwrap_or(false)
    }

    /// The log of `space`'s parent, when it has one and this account is a member of it by that log. A log of a parent
    /// this account left stops where it left, so it says nothing about the parent now.
    fn parent_log<'a>(&self, s: &'a State, log: &Log) -> Option<&'a Log> {
        let me = self.account.identity_public();
        s.logs.get(&log.parent()?).filter(|p| p.member(&me).is_some() || self.repin_chain(s, p).is_some())
    }

    /// Whether `who` is a member of `space` now: its own, or its parent's.
    fn in_space(&self, s: &State, space: SpaceId, who: &SignPublic) -> bool {
        s.logs
            .get(&space)
            .is_some_and(|l| l.member(who).is_some() || self.parent_log(s, l).is_some_and(|p| p.member(who).is_some()))
    }

    /// Whether the epoch was started by someone who may: an epoch that isn't under a parent or that a member of the
    /// space's own started, or one whose starter was in the parent, by the parent's log here.
    fn rightly_started(s: &State, log: &Log, epoch: u32) -> bool {
        match log.starter(epoch) {
            None => true,
            Some(st) if st.own => true,
            Some(st) => st.parent.is_some_and(|(p, at)| {
                s.logs.get(&p).is_some_and(|l| l.epoch() >= at && l.held_since(&st.author, at, |_| true))
            }),
        }
    }

    /// The space's own members and invitees that aren't in its parent, by the logs here: they can't open what is
    /// sealed for the parent's members, or check who those are.
    fn outsiders(&self, s: &State, log: &Log) -> Vec<SignPublic> {
        let parent = self.parent_log(s, log);
        log.members()
            .chain(log.invited())
            .map(|(who, _)| who)
            .filter(|who| parent.is_none_or(|p| p.member(who).is_none()))
            .collect()
    }

    /// The events that put `space` under `parent`, whose members become members of it: the entry, and every epoch key
    /// this device holds for the space sealed once under the parent's current epoch key. Needs an admin of the space
    /// who is in the parent.
    pub fn attach_events(&self, space: SpaceId, parent: SpaceId) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut log = self.admin_log(space)?;
        if log.parent().is_some() {
            return Err(KeysError::Membership("the space has a parent already: detach it first"));
        }
        if self.log(parent).is_some_and(|l| l.parent().is_some()) {
            return Err(KeysError::Membership("the parent has a parent itself: parents are one level deep"));
        }
        if self.keys_behind(space) || self.keys_behind(parent) {
            return Err(KeysError::StillReading);
        }
        let under = self
            .newest_key(parent)
            .ok_or(KeysError::Membership("this device isn't in the parent space, or waits for its newest key"))?;
        if self.current(space).is_none() {
            return Err(KeysError::Membership("this device waits for the space's newest key"));
        }
        let entry = log.sign(&self.account, Action::Attach { parent, parent_epoch: under.epoch })?;
        log.apply(entry.clone())?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        let keys: Vec<EpochKey> = self
            .read(|s| s.epochs.range((space, 0)..=(space, u32::MAX)).map(|(_, k)| k.clone()).collect())
            .unwrap_or_default();
        for k in &keys {
            out.push(KeyPayload::Child(ChildWrap::new(&self.account, k, &under)?).to_bytes()?);
        }
        Ok(out)
    }

    /// The events that take `space` out of its parent: the entry, and a new epoch whose key only the space's own
    /// members get. The parent's members keep what they could read, and read nothing written after. Admins only.
    pub fn detach_events(&self, space: SpaceId) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut log = self.admin_log(space)?;
        if log.parent().is_none() {
            return Err(KeysError::Membership("the space has no parent"));
        }
        // (An admin outside the parent isn't given the parent's keys, and waits for none.)
        if self.keys_behind(space) && self.read(|s| self.parent_log(s, &log).is_some()).unwrap_or(false) {
            return Err(KeysError::StillReading);
        }
        // Its own members still lack the keys of epochs the parent's members started: nobody can hand them out later.
        let mut out = self.hand_out(space, &mut log)?.unwrap_or_default();
        let entry = log.sign(&self.account, Action::Detach)?;
        log.apply(entry.clone())?;
        out.push(KeyPayload::Member(entry).to_bytes()?);
        out.extend(self.start_epoch(space, &mut log)?.unwrap_or_default());
        Ok(out)
    }

    /// The spaces where a member of the parent started an epoch and this account, an admin, can hand its key to the
    /// space's own members that aren't in the parent: post [`Self::hand_out_events`] to each.
    pub fn pending_hand_outs(&self) -> Vec<SpaceId> {
        let me = self.account.identity_public();
        self.read(|s| {
            s.logs
                .iter()
                .filter(|(space, log)| {
                    log.member(&me).is_some_and(|m| m.role == ROLE_ADMIN)
                        && self.parent_log(s, log).is_some()
                        && !self.outsiders(s, log).is_empty()
                        && log.owed().last().is_some_and(|e| s.epochs.contains_key(&(**space, e)))
                })
                .map(|(space, _)| *space)
                .collect()
        })
        .unwrap_or_default()
    }

    /// The events of [`Self::pending_hand_outs`] for `space`: the entry, and the keys wrapped to each of the space's
    /// own members and invitees. `None` when nothing is due.
    pub fn hand_out_events(&self, space: SpaceId) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        if !self.pending_hand_outs().contains(&space) {
            return Ok(None);
        }
        let mut log = self.admin_log(space)?;
        self.hand_out(space, &mut log)
    }

    fn hand_out(&self, space: SpaceId, log: &mut Log) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        // Only keys this device holds, which it took only from epochs rightly started.
        let keys: Vec<EpochKey> =
            self.read(|s| log.owed().filter_map(|e| s.epochs.get(&(space, e)).cloned()).collect()).unwrap_or_default();
        let Some(epoch) = keys.last().map(|k| k.epoch) else { return Ok(None) };
        let entry = log.sign(&self.account, Action::HandOut { epoch })?;
        log.apply(entry.clone())?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        for k in &keys {
            out.extend(self.wrap_to_all(log, k)?);
        }
        Ok(Some(out))
    }

    /// `key` wrapped to every member and invitee of `log`, at the box keys the log names.
    fn wrap_to_all(&self, log: &Log, key: &EpochKey) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut out = Vec::new();
        for (identity, _) in log.members().chain(log.invited()) {
            let to = log.recipient(&identity).ok_or(KeysError::Membership("not a member"))?;
            out.push(KeyPayload::Epoch(SignedWrap::new(&self.account, key, identity, &to)?).to_bytes()?);
        }
        Ok(out)
    }

    /// The certificates of this account's devices (`certs`, revoked ones included) that `space`'s key log doesn't
    /// have yet, as key events. A rekey posts them first: a device revoked before it announced itself may have
    /// pushed changes the server accepted, which members can only check with its certificate.
    pub fn missing_certs(&self, space: SpaceId, certs: &[DeviceCert]) -> Result<Vec<Vec<u8>>, KeysError> {
        let me = self.account.identity_public();
        let mut out = Vec::new();
        for c in certs {
            let Ok((device, _)) = c.verify() else { continue };
            if c.account == me && self.device_public(space, device).is_none() {
                out.push(KeyPayload::Device(c.clone()).to_bytes()?);
            }
        }
        Ok(out)
    }

    /// The spaces whose log names an older box key of this account than its current one, or the current one
    /// without its ML-KEM key (see [`Self::rekey_events`]). Not those that take nothing from this device until their
    /// log is in step with a restored server's: they are stale again then.
    pub fn stale_spaces(&self) -> Vec<SpaceId> {
        self.read(|s| {
            let stale = s.logs.iter().filter(|(sp, log)| self.stale(s, log) && !self.waits_for_step(s, **sp, log));
            stale.map(|(space, _)| *space).collect()
        })
        .unwrap_or_default()
    }

    /// Whether a space this account is in, as far as this device knows, is to move to the account's current box key
    /// once its log is in step with a restored server's: one of [`Self::stale_spaces`] then. One whose log the server
    /// refused counts while the last handshake's list has it.
    ///
    /// # Errors
    /// The store's.
    pub fn stale_when_in_step(&self, store: &Store) -> Result<bool, StoreError> {
        let listed: BTreeSet<SpaceId> = store.grants()?.into_iter().map(|g| g.space).collect();
        let waits = self.read(|s| {
            s.logs.iter().any(|(space, log)| {
                self.stale(s, log)
                    && self.waits_for_step(s, *space, log)
                    && (listed.contains(space) || s.resync.get(space).is_some_and(|r| !r.refused))
            })
        });
        Ok(waits.unwrap_or(false))
    }

    fn stale(&self, s: &State, log: &Log) -> bool {
        let me = self.account.identity_public();
        log.member(&me).or_else(|| log.invitation(&me)).is_some_and(|m| self.older_box(s, m.boxk))
            || self.unbound_pq(s, log)
            || self.repin_chain(s, log).is_some()
    }

    /// Whether `space` takes no epoch from this device until its `log` is in step with a restored server's: the server's
    /// log isn't read to its head yet (the account may wait to be let back in), it forks from this one, or only a commit
    /// to the space's MLS group would start one, which this device doesn't make before.
    fn waits_for_step(&self, s: &State, space: SpaceId, log: &Log) -> bool {
        let Some(r) = s.resync.get(&space) else { return false };
        let commits = log.group_keys().is_mls()
            && log.parent().is_none()
            && log.member(&self.account.identity_public()).is_some_and(|m| m.role != ROLE_ADMIN);
        r.phase != Phase::Relaying || commits
    }

    /// A space's membership log, as this device has it.
    pub fn log(&self, space: SpaceId) -> Option<Log> {
        self.read(|s| s.logs.get(&space).cloned()).flatten()
    }

    /// Marks a space private before its first key arrives, so local writes wait for a key instead of going out
    /// plain.
    pub fn mark_private(&self, store: &mut Store, space: SpaceId) -> Result<(), KeysError> {
        store.keyring_update(space, &KeyringUpdate { private: true, ..KeyringUpdate::default() })?;
        self.write(|s| {
            s.private.insert(space);
        });
        Ok(())
    }

    /// Opens `space` as private on this device: marks it private ([`Self::mark_private`]), so writes wait for a key
    /// and never go out plain, and keeps a pending start of its key log until the log reaches this device
    /// ([`Self::pending_starts`]). Both are stored, so a restart before the first connection resumes it. Calling it
    /// again changes nothing. A space that was private here before for another reason stays so whatever the server lists
    /// it as ([`Self::start_private`]).
    pub fn open_private(&self, store: &mut Store, space: SpaceId) -> Result<(), KeysError> {
        if self.is_private(space) && !self.start_pending(space) {
            return self.start_private(store, space, false);
        }
        self.mark_private(store, space)?;
        let mut starts = self.read(|s| s.starts.clone()).unwrap_or_default();
        if starts.insert(space) {
            store.set_keyring_secret(STARTS, &spaces_bytes(&starts))?;
            self.write(|s| s.starts = starts);
        }
        Ok(())
    }

    /// [`Self::open_private`] for a space this device creates (`created`) or starts because the app says it is private: it
    /// stays private here whatever the server lists it as. The log of one it created counts only when it starts with this
    /// account's own entry. Stored in one transaction.
    pub fn start_private(&self, store: &mut Store, space: SpaceId, created: bool) -> Result<(), KeysError> {
        let (mut starts, mut own) = self.read(|s| (s.starts.clone(), s.own_starts.clone())).unwrap_or_default();
        starts.insert(space);
        *own.entry(space).or_default() |= created;
        let secrets = vec![(STARTS, spaces_bytes(&starts)), (OWN_STARTS, own_starts_bytes(&own))];
        store.keyring_update(space, &KeyringUpdate { private: true, secrets, ..KeyringUpdate::default() })?;
        self.write(|s| {
            s.private.insert(space);
            (s.starts, s.own_starts) = (starts, own);
        });
        Ok(())
    }

    /// The spaces opened private here ([`Self::open_private`]) that are still waiting for their key log, and
    /// whether this device has the log now. Once it has, [`Self::drop_start`]; until then an admin's device posts
    /// [`Self::create_events`] when the server lists the space as private.
    pub fn pending_starts(&self) -> Vec<(SpaceId, bool)> {
        self.read(|s| s.starts.iter().map(|space| (*space, s.logs.contains_key(space))).collect()).unwrap_or_default()
    }

    /// Forgets the pending start of `space` (its key log reached this device). It stays private here.
    pub fn drop_start(&self, store: &mut Store, space: SpaceId) -> Result<(), KeysError> {
        let (mut starts, mut own) = self.read(|s| (s.starts.clone(), s.own_starts.clone())).unwrap_or_default();
        if starts.remove(&space) | own.remove(&space).is_some() {
            let secrets = vec![(STARTS, spaces_bytes(&starts)), (OWN_STARTS, own_starts_bytes(&own))];
            store.keyring_update(space, &KeyringUpdate { secrets, ..KeyringUpdate::default() })?;
            self.write(|s| (s.starts, s.own_starts) = (starts, own));
        }
        Ok(())
    }

    /// Takes [`Self::start_private`] back for a space that wasn't created after all, whose id nobody was given. It stays
    /// private when this device has keys or a log of it, or writes that wait: those never go up plain.
    pub fn undo_start(&self, store: &mut Store, space: SpaceId) -> Result<(), KeysError> {
        self.drop_start(store, space)?;
        if !self.holds_any_key(space) && self.log(space).is_none() && !store.writes_wait(space)? {
            store.keyring_unmark_private(space)?;
            self.write(|s| {
                s.private.remove(&space);
            });
        }
        Ok(())
    }

    /// Whether `space` was opened private here ([`Self::open_private`]) and its key log hasn't reached this device.
    /// Kept after [`Keyring::granted`] found the server keeps it readable, as the record that it was asked for.
    pub fn start_pending(&self, space: SpaceId) -> bool {
        self.read(|s| s.starts.contains(&space)).unwrap_or(false)
    }

    /// Whether this device holds a key of any epoch of `space` (it has been private here since its first key, even
    /// while a rotation it waits for keeps it from sealing).
    pub fn holds_any_key(&self, space: SpaceId) -> bool {
        self.read(|s| s.epochs.range((space, 0)..=(space, u32::MAX)).next().is_some()).unwrap_or(false)
    }

    /// Spaces this account is a member of where this device's certificate hasn't come back yet: send
    /// [`StoreKeyring::device_event`] to each, so members can check what it seals. A space it is in only through the
    /// parent counts too. Not while this device can't tell yet whether it is there, as posting it on every pass
    /// adds an entry each time that every device has to read through, and the device may never catch up (#423):
    /// - a space reading its key log again after a restore (it seals nothing there meanwhile); its certificate goes
    ///   once the read settles ([`Self::recert_spaces`]);
    /// - a space where events this device posted are still on their way to it ([`Self::holding`]), its certificate
    ///   among them, maybe.
    pub fn unannounced(&self) -> Vec<SpaceId> {
        let me = self.account.identity_public();
        self.read(|s| {
            s.logs
                .iter()
                .filter(|(space, log)| {
                    // In it through the parent too: the space's members from outside the parent, and those it gets
                    // later (a buyer), know this device only from a certificate in the space itself.
                    let here = log.member(&me).is_some() || self.parent_log(s, log).is_some();
                    let cursor = s.cursors.get(*space).copied().unwrap_or(Seq::ZERO);
                    let holding = s.holds.get(*space).is_some_and(|&upto| cursor < upto);
                    here && !s.devices.contains_key(&(**space, self.device_id))
                        && !s.resync.contains_key(*space)
                        && !holding
                })
                .map(|(space, _)| *space)
                .collect()
        })
        .unwrap_or_default()
    }

    /// This device's certificate as a key event.
    pub fn device_event(&self, now_ms: u64) -> Result<Vec<u8>, KeysError> {
        Ok(KeyPayload::Device(self.cert(now_ms)).to_bytes()?)
    }

    /// The events that start a new private space: the membership log's genesis (this account as admin), its move to the
    /// account's newest box key when that isn't the one the root key derives (the server must have it:
    /// [`Self::box_pending`]), the binding of its ML-KEM key, this device's certificate, and a first epoch key wrapped
    /// (hybrid) to that box key.
    pub fn create_events(&self, space: SpaceId, now_ms: u64) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut log = Log::genesis(space, &self.account)?;
        let to = self.box_recipient();
        let mut out = vec![KeyPayload::Member(log.entries()[0].clone()).to_bytes()?];
        // The log starts at the box key the root key derives: the account moves on to its newest before any key is wrapped.
        out.extend(self.move_box(&mut log, &to, to.boxk != self.account.box_public())?);
        let key = EpochKey::generate(space, 0)?;
        let me = self.account.identity_public();
        out.push(self.device_event(now_ms)?);
        out.push(KeyPayload::Epoch(SignedWrap::new(&self.account, &key, me, &to)?).to_bytes()?);
        Ok(out)
    }

    fn admin_log(&self, space: SpaceId) -> Result<Log, KeysError> {
        // A space whose restored server forked from this device's log: changes are built on the server's branch
        // (an admin removing again whom it saw removed), which this device takes once that is done.
        let log = match self.branch_of(space) {
            Some(branch) => branch,
            None => self.log(space).ok_or(KeysError::Membership("this device has no membership log for the space"))?,
        };
        match log.member(&self.account.identity_public()) {
            Some(m) if m.role == ROLE_ADMIN => Ok(log),
            _ => Err(KeysError::Membership("only an admin of the space can change its members")),
        }
    }

    /// The events that add the account of `card` with `role`: the log entry, then every epoch key this device
    /// holds for the space wrapped to it (so it can read the space's history).
    pub fn add_events(&self, space: SpaceId, card: &AccountCard, role: u16) -> Result<Vec<Vec<u8>>, KeysError> {
        card.verify()?;
        let log = self.admin_log(space)?;
        if log.member(&card.identity()).is_some() {
            return Err(KeysError::Membership("already a member"));
        }
        let entry = log.sign(&self.account, Action::Add { account: card.identity(), boxk: card.boxk(), role })?;
        self.with_history(space, log, entry, card)
    }

    /// `entry` (adding or inviting the account of `card`), applied to `log`, then the entry that binds the card's
    /// ML-KEM key, if it has one, so every key wrapped to the account from then on is hybrid.
    fn entries_for(&self, log: &mut Log, entry: Entry, card: &AccountCard) -> Result<Vec<Vec<u8>>, KeysError> {
        log.apply(entry.clone())?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        if let Some(pq) = card.pq() {
            let bind = log
                .sign(&self.account, Action::BindPq { account: card.identity(), boxk: card.boxk(), pq: pq.clone() })?;
            log.apply(bind.clone())?;
            out.push(KeyPayload::Member(bind).to_bytes()?);
        }
        Ok(out)
    }

    /// The events that invite the account of `card` with `role`: the log entry, then the space's keys wrapped to
    /// it, so it can read once it accepts without an admin online. With `history` it gets every epoch key this
    /// device holds; without, a new epoch starts and it gets only that key, so it reads nothing written before.
    pub fn invite_events(
        &self,
        space: SpaceId,
        card: &AccountCard,
        role: u16,
        history: bool,
    ) -> Result<Vec<Vec<u8>>, KeysError> {
        card.verify()?;
        let log = self.admin_log(space)?;
        if log.member(&card.identity()).is_some() || log.invitation(&card.identity()).is_some() {
            return Err(KeysError::Membership("already a member or invited"));
        }
        let entry = log.sign(&self.account, Action::Invite { account: card.identity(), boxk: card.boxk(), role })?;
        if history {
            return self.with_history(space, log, entry, card);
        }
        // No history: a new epoch starts with the invitation. Everyone in the space, and the invitee, gets its key;
        // the invitee gets no earlier one, so it opens nothing written before.
        let mut log = log;
        let mut out = self.entries_for(&mut log, entry, card)?;
        // In an MLS space that is a phase-1 epoch: the invitee gets its key, which anchors the MLS epochs after it.
        let phase1 = log.group_keys().is_mls();
        out.extend(self.start_epoch_with(space, &mut log, phase1)?.ok_or(KeysError::Membership(
            "an invitation without history starts an epoch, which needs a device that is in the parent space",
        ))?);
        Ok(out)
    }

    /// `entry` (and the binding of the card's ML-KEM key), then every epoch key this device holds for the space
    /// wrapped to the account of `card`.
    fn with_history(
        &self,
        space: SpaceId,
        mut log: Log,
        entry: Entry,
        card: &AccountCard,
    ) -> Result<Vec<Vec<u8>>, KeysError> {
        // Nobody hands out later what is left out here.
        if self.keys_behind(space) {
            return Err(KeysError::StillReading);
        }
        let keys: Vec<EpochKey> = self
            .read(|s| s.epochs.range((space, 0)..=(space, u32::MAX)).map(|(_, k)| k.clone()).collect())
            .unwrap_or_default();
        if keys.is_empty() {
            return Err(KeysError::Membership("this device has no key for the space yet"));
        }
        let mut out = self.entries_for(&mut log, entry, card)?;
        let to = log.recipient(&card.identity()).ok_or(KeysError::Membership("not a member"))?;
        for k in &keys {
            out.push(KeyPayload::Epoch(SignedWrap::new(&self.account, k, card.identity(), &to)?).to_bytes()?);
        }
        Ok(out)
    }

    /// The events that answer this account's invitation to `space`: accepting also announces this device, so
    /// members can check its writes.
    pub fn answer_events(&self, space: SpaceId, accept: bool, now_ms: u64) -> Result<Vec<Vec<u8>>, KeysError> {
        let log = self.log(space).ok_or(KeysError::Membership("no invitation to this space"))?;
        if log.invitation(&self.account.identity_public()).is_none() {
            return Err(KeysError::Membership("no invitation to this space"));
        }
        let entry = log.sign(&self.account, if accept { Action::Accept } else { Action::Decline })?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        if accept {
            out.push(self.device_event(now_ms)?);
        }
        Ok(out)
    }

    /// The spaces this account is invited to and hasn't answered, with the role each offers and who invited it.
    pub fn invitations(&self) -> Vec<Invitation> {
        let me = self.account.identity_public();
        self.read(|s| {
            s.logs
                .iter()
                .filter_map(|(space, log)| {
                    let offer = log.invitation(&me)?;
                    let by = log.entries().iter().rev().find_map(|e| match e.action() {
                        Action::Invite { account, .. } if *account == me => Some(e.author()),
                        _ => None,
                    })?;
                    Some(Invitation { space: *space, role: offer.role, by })
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// The events that remove `member` and move the space to a new epoch: the removal, the rotation, and the new
    /// epoch key wrapped to every remaining member (this account included). The removed account keeps the keys it
    /// had, so it can still read what was written before, but nothing after.
    pub fn remove_events(&self, space: SpaceId, member: SignPublic) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut log = self.admin_log(space)?;
        // A member, or an invitation taken back (an invitee may hold the current key already).
        if log.member(&member).is_none() && log.invitation(&member).is_none() {
            return Err(KeysError::Membership("not a member"));
        }
        let remove = log.sign(&self.account, Action::Remove { account: member })?;
        log.apply(remove.clone())?;
        let mut out = vec![KeyPayload::Member(remove).to_bytes()?];
        // Open invitations get the new key too, so they read the space when they accept. Under a parent this device
        // isn't in, a member who is starts the epoch.
        out.extend(self.start_epoch(space, &mut log)?.unwrap_or_default());
        Ok(out)
    }

    /// The event that has this account leave `space`. It can't start the next epoch itself (it would know the key):
    /// a remaining member's device does that when the leave reaches it ([`Self::rotate_events`]). The space keeps
    /// an admin, so its last admin hands the role over first ([`Self::set_role_events`]); its last member deletes
    /// it instead ([`Self::delete_event`]).
    pub fn leave_events(&self, space: SpaceId) -> Result<Vec<Vec<u8>>, KeysError> {
        let log = self.log(space).ok_or(KeysError::Membership("this device has no membership log for the space"))?;
        let me = self.account.identity_public();
        let Some(mine) = log.member(&me) else {
            if self.read(|s| self.in_space(s, space, &me)).unwrap_or(false) {
                return Err(KeysError::Membership("in the space through its parent: leave the parent instead"));
            }
            return Err(KeysError::Membership("not a member: decline an invitation instead"));
        };
        if log.members().count() == 1 {
            return Err(KeysError::Membership("the last member deletes the space instead of leaving"));
        }
        if mine.role == ROLE_ADMIN && log.members().filter(|(_, m)| m.role == ROLE_ADMIN).count() == 1 {
            return Err(KeysError::Membership("the last admin hands the admin role to another member first"));
        }
        Ok(vec![KeyPayload::Member(log.sign(&self.account, Action::Leave)?).to_bytes()?])
    }

    /// The events that give `member` the role `role` (an admin hands the admin role over, or changes a role).
    /// Only an admin can; the space must keep an admin. A change that takes a right away (writing, by the space
    /// kind's `write_roles`, or anything a collection's or field group's table grants: [`Writers::narrows`]) also
    /// moves the space to a new epoch, wrapped to every member as after a removal: members' devices take the
    /// member's changes only under the epochs in which it still had the right (design §7.3, §14.1 Rules). It keeps
    /// reading.
    pub fn set_role_events(
        &self,
        space: SpaceId,
        member: SignPublic,
        role: u16,
        writers: &(impl Writers + ?Sized),
    ) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut log = self.admin_log(space)?;
        let Some(before) = log.member(&member) else {
            return Err(KeysError::Membership("not a member"));
        };
        let entry = log.sign(&self.account, Action::SetRole { account: member, role })?;
        log.apply(entry.clone()).map_err(|_| KeysError::Membership("the space must keep an admin"))?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        // Under a parent every new role waits for an epoch: this device may be unable to start one.
        if log.pending_rotation() || writers.narrows(before.role, role) {
            out.extend(self.start_epoch(space, &mut log)?.unwrap_or_default());
        }
        Ok(out)
    }

    /// The signed entry that deletes `space` (postcard `KeyPayload` bytes), for the server's delete call. Only an
    /// admin can.
    pub fn delete_event(&self, space: SpaceId) -> Result<Vec<u8>, KeysError> {
        let log = self.admin_log(space)?;
        Ok(KeyPayload::Member(log.sign(&self.account, Action::Delete)?).to_bytes()?)
    }

    /// A new invitation to `space` by code, offering `role` (with `history`, every epoch key this device holds;
    /// without, a new epoch starts when the invitee is invited). Admins only. The escrow is sealed under the
    /// newest epoch key this device holds, so any admin device of the space can act on a claim.
    pub fn new_invite(&self, space: SpaceId, role: u16, history: bool) -> Result<NewInvite, KeysError> {
        self.admin_log(space)?;
        if self.keys_behind(space) {
            return Err(KeysError::StillReading);
        }
        let key = self
            .read(|s| current_epoch(s, space).and_then(|e| s.epochs.get(&(space, e)).cloned()))
            .flatten()
            .ok_or(KeysError::Membership("this device has no key for the space yet"))?;
        let code = InviteCode::generate()?;
        let (id, ik) = (code.id(), code.key());
        let offer = ik.seal_offer(&id, &Offer { space, role, history })?;
        let escrow = ik.escrow(&id, &key)?;
        Ok(NewInvite { code, id, offer, escrow, epoch: key.epoch })
    }

    /// Checks a claim from the key log of `space`: this account is an admin there, this device holds the epoch
    /// key of its escrow, it verifies, and the card isn't in the space already.
    fn checked_claim(&self, space: SpaceId, claim: &InviteClaim, since: Option<usize>) -> Option<(Offer, AccountCard)> {
        let log = self.admin_log(space).ok()?;
        let key = self.epoch(space, claim.epoch)?;
        let (offer, card) = claim.check(space, &key).ok()?;
        card.verify().ok()?;
        let who = card.identity();
        // A claim acts once (#188): not when an entry since it came names the claimant (it was invited, added, or
        // removed or left since: a new device reads a used claim on its way through the log). A former member who
        // claims a new code comes back.
        let since = since.and_then(|at| log.entries().get(at..)).unwrap_or_default();
        (log.member(&who).is_none() && log.invitation(&who).is_none() && !since.iter().any(|e| e.names(&who)))
            .then_some((offer, card))
    }

    /// The accounts the app's backend removed that the log of a space this account administers still names, with
    /// the space: post [`Self::remove_events`] for each. Until then nothing new is sealed in those spaces (#188).
    pub fn removal_requests(&self) -> Vec<(SpaceId, SignPublic)> {
        let mut pending: Vec<(SpaceId, SignPublic)> = self
            .read(|s| {
                s.removals
                    .iter()
                    .flat_map(|(sp, _)| waiting_removals(s, *sp).into_iter().map(|who| (*sp, who)))
                    .collect()
            })
            .unwrap_or_default();
        // A restored server forked from this device's log: whoever this device saw go after the fork goes again on
        // the server's branch, by any admin.
        let forked: Vec<SpaceId> = self
            .read(|s| s.resync.iter().filter(|(_, r)| r.phase == Phase::Forked).map(|(sp, _)| *sp).collect())
            .unwrap_or_default();
        for space in forked {
            pending.extend(self.fork_removals(space).into_iter().map(|who| (space, who)));
        }
        pending.into_iter().filter(|(space, _)| self.admin_log(*space).is_ok()).collect()
    }

    fn save_resync(&self, store: &mut Store) -> Result<(), StoreError> {
        let (resync, recert, due) = self
            .read(|s| (crate::resync::to_bytes(&s.resync), spaces_bytes(&s.recert), parked_bytes(&s.wraps_due)))
            .unwrap_or_default();
        store.keyring_reseal(&[], &[(RESYNC, Some(resync)), (RECERT, Some(recert)), (WRAPS_DUE, Some(due))])
    }

    /// After a server restore (design §6.5, [`crate::resync`]): every private space the account is in reads its key
    /// log again from the start, and this device's certificate goes to each again. Nothing this device verified is
    /// dropped; nothing is sealed in those spaces until the server's log extends this device's again.
    pub fn restore(&self, store: &mut Store) -> Result<Vec<SpaceId>, StoreError> {
        self.restored.store(true, Ordering::Relaxed);
        // Read now: the spaces the account is in, by the last handshake or by the log as this device has it, and those
        // whose log wasn't read up to the entry that names it. One it left keeps its log here and isn't asked for;
        // should the account be let back in, that log too is read from the start, whatever its server lost.
        let granted: BTreeSet<SpaceId> = store.grants()?.into_iter().map(|g| g.space).collect();
        let me = self.account.identity_public();
        let (spaces, left): (Vec<SpaceId>, Vec<SpaceId>) = self
            .read(|s| {
                let mut all: BTreeSet<SpaceId> = s.logs.keys().copied().collect();
                all.extend(s.private.iter().copied().filter(|sp| s.cursors.contains_key(sp) && granted.contains(sp)));
                all.into_iter().partition(|sp| {
                    granted.contains(sp) || s.logs.get(sp).is_some_and(|l| !self.has_left(s, *sp, l, me))
                })
            })
            .unwrap_or_default();
        for &space in spaces.iter().chain(&left) {
            #[cfg(feature = "mls")]
            self.mls_rewound(store, space)?;
            store.keyring_rewind(space, Seq::ZERO, None)?;
        }
        self.write(|s| {
            for &space in &spaces {
                s.cursors.insert(space, Seq::ZERO);
                s.holds.remove(&space);
                s.resync.insert(space, Resync::reading());
                s.recert.insert(space);
            }
            for &space in &left {
                s.cursors.insert(space, Seq::ZERO);
                s.holds.remove(&space);
                s.resync.insert(space, Resync { refused: true, ..Resync::reading() });
            }
        });
        self.save_resync(store)?;
        Ok(spaces)
    }

    /// Whether the account was in `space` and isn't now, by the logs here: they name it (or an identity it had) and
    /// don't have it in, or it held the space's keys through a parent it isn't in any more.
    fn has_left(&self, s: &State, space: SpaceId, log: &Log, me: SignPublic) -> bool {
        self.is_out(s, log, me).unwrap_or_else(|| s.epochs.range((space, 0)..=(space, u32::MAX)).next().is_some())
    }

    /// Whether the account (or an identity it had) is out of the space of `log`; `None` when it isn't in, and the log
    /// never named it either.
    fn is_out(&self, s: &State, log: &Log, me: SignPublic) -> Option<bool> {
        let mine: Vec<SignPublic> = s.previous.iter().map(AccountKeys::identity_public).chain([me]).collect();
        if mine.iter().any(|a| log.member(a).is_some() || log.invitation(a).is_some())
            || self.parent_log(s, log).is_some()
        {
            return Some(false);
        }
        log.entries().iter().any(|e| mine.iter().any(|a| e.names(a))).then_some(true)
    }

    /// Whether the account is out of the private `space` as far as this device knows: its log says so, or it waits to
    /// be let back in after a restore. Nothing written there can be sealed until it is.
    pub fn out_of(&self, space: SpaceId) -> bool {
        let me = self.account.identity_public();
        self.read(|s| {
            let waits = s.resync.get(&space).is_some_and(|r| r.phase == Phase::Reading && r.refused);
            waits || s.logs.get(&space).is_some_and(|l| self.is_out(s, l, me) == Some(true))
        })
        .unwrap_or(false)
    }

    /// Whether a private space is still waiting for a restored server's log to extend this device's, or something
    /// is still to go back to it ([`Self::restore`]), or for the account to be let back in to a space it left before.
    pub fn settling(&self) -> bool {
        self.read(|s| !s.resync.is_empty() || !s.recert.is_empty() || !s.wraps_due.is_empty()).unwrap_or(false)
    }

    /// Whether `space`'s log isn't in step yet with a restored server's ([`Self::restore`]).
    #[cfg(feature = "mls")]
    pub(crate) fn resyncs(&self, space: SpaceId) -> bool {
        self.read(|s| s.resync.contains_key(&space)).unwrap_or(false)
    }

    /// The private spaces reading their key log again after a restore.
    pub fn resyncing(&self) -> Vec<SpaceId> {
        self.read(|s| s.resync.iter().filter(|(_, r)| r.phase == Phase::Reading).map(|(sp, _)| *sp).collect())
            .unwrap_or_default()
    }

    /// A pull of `space`'s key log reached the server's head. A space read again after a restore: the server has
    /// every entry this device has (nothing lost: sealing resumes), is behind (its members post back what it lacks,
    /// [`Self::relay_events`]), or forks from it (this device keeps its log and waits for the server's branch to
    /// remove whom it saw removed, with a newer epoch; an admin's device removes them again there).
    pub fn caught_up(&self, store: &mut Store, space: SpaceId) -> Result<CaughtUp, StoreError> {
        let Some(mut r) = self.read(|s| s.resync.get(&space).cloned()).flatten() else { return Ok(CaughtUp::Nothing) };
        if r.phase != Phase::Reading {
            return Ok(CaughtUp::Nothing);
        }
        let entries: Vec<Entry> = self.log(space).map(|l| l.entries().to_vec()).unwrap_or_default();
        let done = r.fork.is_none() && usize::try_from(r.matched).unwrap_or(usize::MAX) >= entries.len();
        if done {
            // Another member's device may have posted the entries back first: an admin's or the current epoch's
            // rotator's device wraps its key to every member again, so none whose wrap was lost goes without it.
            let mut due = self.due_back(space);
            due.extend(self.wrap_current(space).unwrap_or_default());
            self.step(store, space, &Stepped::Done(due))?;
            return Ok(CaughtUp::Changed);
        }
        if r.fork.is_some() {
            r.phase = Phase::Forked;
        } else {
            let k = usize::try_from(r.matched).unwrap_or(usize::MAX).min(entries.len());
            r.phase = Phase::Relaying;
            r.lacked_from = k as u64;
            r.server_epoch = Log::replay(space, entries[..k].iter().cloned()).map_err(|_| corrupt_log())?.epoch();
        }
        self.step(store, space, &Stepped::On(r))?;
        if self.adopt_if_safe(store, space)? {
            return Ok(CaughtUp::Reread);
        }
        Ok(CaughtUp::Changed)
    }

    /// What a key event does to `space`'s getting back in step with a restored server, if anything.
    fn resync_step(&self, space: SpaceId, payload: &[u8], applied: Option<&Applied>) -> Option<Step> {
        let e = entry_of(payload)?;
        let idx = e.index();
        self.read(|s| {
            let mut r = s.resync.get(&space)?.clone();
            // The server sends the log (again).
            r.refused = false;
            let local = s.logs.get(&space).map(|l| l.entries().to_vec()).unwrap_or_default();
            let len = local.len() as u64;
            if let Some(fork) = r.fork {
                // The server's branch, entry by entry, each checked against the branch before it.
                if idx != fork + r.branch.len() as u64 || branch_log(space, &local, fork, &r.branch, Some(&e)).is_none()
                {
                    return None;
                }
                r.branch.push(payload.to_vec());
                return Some(Step::Branch(r));
            }
            if idx < len {
                let i = usize::try_from(idx).ok()?;
                if local.get(i) == Some(&e) {
                    if idx != r.matched {
                        return None;
                    }
                    r.matched += 1;
                    if r.phase == Phase::Relaying && r.matched >= len {
                        return Some(Step::Done(r.server_epoch, r.lacked_from));
                    }
                    return Some(Step::Set(r));
                }
                // Another entry at an index this device has: the server's log forks from it here. Only one that the
                // log before it takes counts.
                branch_log(space, &local, idx, &[], Some(&e))?;
                r.fork = Some(idx);
                r.branch = vec![payload.to_vec()];
                if r.phase == Phase::Relaying {
                    r.phase = Phase::Forked;
                }
                return Some(Step::Branch(r));
            }
            // Past this device's log: it took the entry (the server is ahead of it).
            if matches!(applied, Some(Applied::Member(..))) && r.phase == Phase::Reading {
                r.matched = idx + 1;
                return Some(Step::Set(r));
            }
            None
        })
        .flatten()
    }

    /// What `step` makes of `space`. Back in step, what the server lacked goes back: certificates, the epoch keys given
    /// to this account, and an admin's or rotator's keys for the members its lost entries added.
    fn stepped(&self, space: SpaceId, step: Step) -> Stepped {
        match step {
            Step::Set(r) | Step::Branch(r) => Stepped::On(r),
            Step::Done(epoch, from) => {
                let mut due = self.due_back(space);
                due.extend(self.wrap_again(space, epoch, from).unwrap_or_default());
                Stepped::Done(due)
            }
        }
    }

    /// Stores what a step leaves of `space`, in one transaction, then holds it: a write that fails leaves the space as it
    /// was, so the step is taken again.
    fn step(&self, store: &mut Store, space: SpaceId, stepped: &Stepped) -> Result<(), StoreError> {
        let secrets = self.read(|s| stepped.secrets(space, s.resync.clone(), s.wraps_due.clone())).unwrap_or_default();
        store.keyring_update(space, &KeyringUpdate { secrets, ..KeyringUpdate::default() })?;
        self.write(|s| stepped.hold(space, s));
        Ok(())
    }

    /// A forked space whose server branch is now safe to take: it has every account this device saw removed (or
    /// leave) after the fork out of the space, or added again on the branch, and an epoch newer than any key this
    /// device holds. Then the branch becomes this device's log (its keys all stay), and the space reads the key log
    /// again from the start for the new epoch's key. Returns whether it took it.
    fn adopt_if_safe(&self, store: &mut Store, space: SpaceId) -> Result<bool, StoreError> {
        let Some(r) = self.read(|s| s.resync.get(&space).cloned()).flatten() else { return Ok(false) };
        let (Phase::Forked, Some(fork)) = (r.phase, r.fork) else { return Ok(false) };
        let local: Vec<Entry> = self.log(space).map(|l| l.entries().to_vec()).unwrap_or_default();
        let Some(branch) = branch_log(space, &local, fork, &r.branch, None) else { return Ok(false) };
        let from = usize::try_from(fork).unwrap_or(usize::MAX).min(local.len());
        // The app ended while this device took the branch: its log is the branch's, as far as that was stored.
        let taken = branch.entries().starts_with(&local);
        if !taken && !self.fork_settled(space, &local, fork, &branch) {
            return Ok(false);
        }
        // The keys of the epochs this device's own branch started after the fork are of a lineage the space left:
        // they are set aside (kept, never sealed with), so the branch's keys of those numbers count. The first entry
        // starts epoch 0.
        let lineage: BTreeSet<u32> = local[from..]
            .iter()
            .filter_map(|e| match e.action() {
                Action::Rotate { epoch } | Action::Follow { epoch, .. } => Some(*epoch),
                _ => None,
            })
            .chain((from == 0).then_some(0))
            .filter(|_| !taken)
            .collect();
        #[cfg(feature = "mls")]
        self.mls_leave_lineage(store, space, &lineage, fork, &branch)?;
        let aside: Vec<u32> = self
            .read(|s| {
                s.epochs
                    .range((space, 0)..=(space, u32::MAX))
                    .map(|((_, e), _)| *e)
                    .filter(|e| lineage.contains(e))
                    .collect()
            })
            .unwrap_or_default();
        // Their wraps aren't posted back either: the branch has its own keys of those numbers.
        let received: Vec<(SpaceId, Vec<u8>)> = self
            .read(|s| {
                s.received
                    .iter()
                    .filter(|(sp, w)| {
                        *sp != space
                            || !matches!(KeyPayload::from_bytes(w), Ok(KeyPayload::Epoch(w)) if lineage.contains(&w.epoch()))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        // Nor do those that wait for a key stay: the branch's come again when its log is read from the start.
        let (parked, children) = self
            .read(|s| {
                let left = |sp: &SpaceId, b: &[u8]| {
                    *sp == space
                        && match KeyPayload::from_bytes(b) {
                            Ok(KeyPayload::Epoch(w)) => lineage.contains(&w.epoch()),
                            Ok(KeyPayload::Child(w)) => lineage.contains(&w.epoch()),
                            _ => false,
                        }
                };
                let parked: Vec<_> = s.parked.iter().filter(|(sp, b)| !left(sp, b)).cloned().collect();
                // (A child's starts with whether an admin sealed it.)
                let waits = |(sp, b): &&(SpaceId, Vec<u8>)| !left(sp, b.get(1..).unwrap_or_default());
                (parked, s.children.iter().filter(waits).cloned().collect::<Vec<_>>())
            })
            .unwrap_or_default();
        let mut kept = self.read(|s| s.set_aside.clone()).unwrap_or_default();
        store.keyring_set_aside(space, &aside, |sealed| {
            kept.extend(sealed.into_iter().map(|(e, b)| (space, [&e.to_be_bytes()[..], &b].concat())));
            vec![
                (RECEIVED, parked_bytes(&received)),
                (SET_ASIDE, parked_bytes(&kept)),
                (PARKED, parked_bytes(&parked)),
                (CHILDREN, parked_bytes(&children)),
            ]
        })?;
        // Here too, before what can still fail: tried again, it finds them set aside.
        self.write(|s| {
            for e in &aside {
                s.epochs.remove(&(space, *e));
            }
            s.set_aside = kept;
            s.received = received;
            s.parked = parked;
            s.children = children;
        });
        store.keyring_rewind(space, Seq::ZERO, Some(fork))?;
        for e in &branch.entries()[from..] {
            let bytes = KeyPayload::Member(e.clone()).to_bytes().map_err(|_| corrupt_log())?;
            store.keyring_update(
                space,
                &KeyringUpdate { member: Some((e.index(), bytes)), ..KeyringUpdate::default() },
            )?;
        }
        self.write(|s| {
            s.logs.insert(space, branch);
            s.cursors.insert(space, Seq::ZERO);
            s.resync.insert(space, Resync::reading());
        });
        self.save_resync(store)?;
        Ok(true)
    }

    /// Whether the server's `branch` (forking from this device's `local` log at `fork`) is safe to take
    /// ([`Self::branch_standing`]): every entry on it after the fork was signed with standing this device's own log
    /// grants, and it gives no account another standing than that. Then, if this device saw anyone go, lose a role
    /// with a new epoch, or move its box key or identity (a device revoked) after the fork, the branch has those
    /// moves again (a `SetBox` or `Repin` by each such account) and an epoch started after the last of them: its key
    /// is one none of them, and no revoked device, holds.
    fn fork_settled(&self, space: SpaceId, local: &[Entry], fork: u64, branch: &Log) -> bool {
        let Some(v) = self.branch_standing(space, local, fork, branch) else { return false };
        if !v.over.is_empty() {
            return false;
        }
        let from = usize::try_from(fork).unwrap_or(usize::MAX).min(local.len());
        let after = &branch.entries()[from.min(branch.len())..];
        let mine = &local[from..];
        let gone = crate::resync::gone(mine);
        // A role change this device saw start an epoch (a right taken away).
        let narrowed: Vec<SignPublic> = mine
            .windows(2)
            .filter_map(|w| match (w[0].action(), w[1].action()) {
                (Action::SetRole { account, .. }, Action::Rotate { .. } | Action::Follow { .. }) => Some(*account),
                _ => None,
            })
            .collect();
        // An account that moved its box key or identity (a device revoked, or an identity replaced).
        let moves = |e: &Entry| matches!(e.action(), Action::SetBox { .. } | Action::Repin { .. });
        let boxes: Vec<SignPublic> = mine.iter().filter(|e| moves(e)).map(Entry::author).collect();
        let moved_again = |who: &SignPublic| after.iter().any(|e| e.author() == *who && moves(e));
        if !boxes.iter().all(moved_again) {
            return false;
        }
        if gone.is_empty() && narrowed.is_empty() && boxes.is_empty() {
            // Nothing this device saw that a key must move past.
            return true;
        }
        let fix = |e: &Entry| match e.action() {
            Action::SetRole { account, .. } => narrowed.contains(account),
            Action::SetBox { .. } | Action::Repin { .. } => boxes.contains(&e.author()),
            _ => crate::resync::gone(std::slice::from_ref(e)).iter().any(|who| gone.contains(who)),
        };
        let last = after.iter().rposition(fix).map_or(0, |i| i + 1);
        after[last..].iter().any(|e| matches!(e.action(), Action::Rotate { .. } | Action::Follow { .. }))
    }

    /// How the server's `branch` stands by this device's own verified log (`local`, at its head). Standing on the
    /// branch is followed entry by entry from what `local` grants: an account a trusted entry adds, invites, promotes
    /// or moves to a new identity (`Repin`) gets that standing, and none other; an identity this device saw move after
    /// the fork stands as the one it moved to. An entry after the fork counts only if its author's standing by that is
    /// enough for it: an entry that only touches its author's own keys or membership (`SetBox`, binding its own
    /// ML-KEM key, `Rotate`, `Leave`, `Decline`) needs none (an honest member that never saw its removal may post
    /// one), a `Follow` may come from whom this device's log of the parent space says held its epoch, and anything
    /// that changes who is in the space or with which role needs the author to be an admin by it. So an admin this
    /// device saw removed, leave or lose the role after the fork can't sign a branch that brings it, or an account it
    /// controls, back. `None` when an entry doesn't count (the space stays locked on that branch); otherwise the
    /// accounts the branch gives another standing than that (to remove, or give their role back, there).
    fn branch_standing(&self, space: SpaceId, local: &[Entry], fork: u64, branch: &Log) -> Option<BranchStanding> {
        type Trust = BTreeMap<[u8; 32], (u16, bool)>;
        let from = usize::try_from(fork).unwrap_or(usize::MAX).min(local.len());
        let head = Log::replay(space, local.iter().cloned()).ok()?;
        let parent = head.parent().and_then(|p| self.read(|s| s.logs.get(&p).cloned()).flatten());
        // What this device's log grants now: (role, whether a member rather than an invitee).
        let mut trust: Trust = head.members().map(|(a, m)| (a.0, (m.role, true))).collect();
        trust.extend(head.invited().map(|(a, m)| (a.0, (m.role, false))));
        // Identities this device saw move after the fork, to the identity they moved to.
        let mut moved: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
        for e in &local[from..] {
            if let Action::Repin { chain, .. } = e.action() {
                for link in chain {
                    moved.insert(link.old().0, e.author().0);
                }
            }
        }
        // The key `who` stands under: itself, or the identity this device saw it move to.
        let id = |t: &Trust, who: &SignPublic| {
            let mut k = who.0;
            for _ in 0..=moved.len() {
                if t.contains_key(&k) {
                    break;
                }
                match moved.get(&k) {
                    Some(n) => k = *n,
                    None => break,
                }
            }
            k
        };
        let mut on_branch = Log::replay(space, local[..from].iter().cloned()).ok()?;
        for e in branch.entries().get(from..).unwrap_or_default() {
            let author = e.author();
            let mine = trust.get(&id(&trust, &author)).copied();
            let counts = match e.action() {
                Action::SetBox { .. } | Action::Rotate { .. } | Action::Leave | Action::Decline => true,
                Action::BindPq { account, .. } if *account == author => true,
                Action::Accept => mine.is_some(),
                Action::Follow { parent_epoch, .. } => {
                    mine.is_some_and(|(_, member)| member)
                        || parent.as_ref().is_some_and(|p| {
                            p.epoch() >= *parent_epoch && p.held_since(&author, *parent_epoch, |_| true)
                        })
                }
                Action::Repin { chain, .. } => {
                    mine.is_some() || chain.first().is_some_and(|l| trust.contains_key(&id(&trust, &l.old())))
                }
                _ => mine.is_some_and(|(role, member)| member && role == ROLE_ADMIN),
            };
            if !counts {
                return None;
            }
            on_branch.apply(e.clone()).ok()?;
            match e.action() {
                Action::Add { account, role, .. } => {
                    trust.insert(id(&trust, account), (*role, true));
                }
                Action::Invite { account, role, .. } => {
                    trust.insert(id(&trust, account), (*role, false));
                }
                Action::SetRole { account, role } => {
                    if let Some(t) = trust.get_mut(&id(&trust, account)) {
                        t.0 = *role;
                    }
                }
                Action::Remove { account } => {
                    trust.remove(&id(&trust, account));
                }
                Action::Leave | Action::Decline => {
                    trust.remove(&id(&trust, &author));
                }
                Action::Accept => {
                    if let Some(t) = trust.get_mut(&id(&trust, &author)) {
                        t.1 = true;
                    }
                }
                Action::Repin { chain, .. } if !trust.contains_key(&author.0) => {
                    if let Some(t) = chain.first().and_then(|l| trust.remove(&id(&trust, &l.old()))) {
                        trust.insert(author.0, t);
                    }
                }
                _ => {}
            }
        }
        // Who the branch gives another standing than this device's log: out there, only invited there, or with
        // another role.
        let mut over = Vec::new();
        for (who, (role, member)) in on_branch
            .members()
            .map(|(a, m)| (a, (m.role, true)))
            .chain(on_branch.invited().map(|(a, m)| (a, (m.role, false))))
        {
            match trust.get(&id(&trust, &who)) {
                None => over.push((who, None)),
                Some(&(_, false)) if member => over.push((who, None)),
                Some(&(mine, true)) if member && mine != role => over.push((who, Some(mine))),
                Some(&(mine, false)) if mine != role && (mine == ROLE_ADMIN || role == ROLE_ADMIN) => {
                    over.push((who, None));
                }
                Some(_) => {}
            }
        }
        Some(BranchStanding { over })
    }

    /// The accounts a forked space's server branch puts higher than this device's log lets it: whom an admin's device
    /// removes there again ([`Self::removal_requests`]) and whom it gives back its lower role ([`Self::fork_demotions`]).
    fn fork_over(&self, space: SpaceId) -> Vec<(SignPublic, Option<u16>)> {
        let Some(r) = self.read(|s| s.resync.get(&space).cloned()).flatten() else { return Vec::new() };
        let (Phase::Forked, Some(fork)) = (r.phase, r.fork) else { return Vec::new() };
        let local: Vec<Entry> = self.log(space).map(|l| l.entries().to_vec()).unwrap_or_default();
        let Some(branch) = branch_log(space, &local, fork, &r.branch, None) else { return Vec::new() };
        self.branch_standing(space, &local, fork, &branch).map(|v| v.over).unwrap_or_default()
    }

    /// The accounts this device saw go after a fork that the server's branch still has in the space: an admin's
    /// device removes them there again ([`Self::removal_requests`]).
    fn fork_removals(&self, space: SpaceId) -> Vec<SignPublic> {
        self.fork_over(space).into_iter().filter_map(|(who, role)| role.is_none().then_some(who)).collect()
    }

    /// The spaces whose restored server's log forks from this device's.
    fn forked(&self) -> Vec<SpaceId> {
        self.read(|s| s.resync.iter().filter(|(_, r)| r.phase == Phase::Forked).map(|(sp, _)| *sp).collect())
            .unwrap_or_default()
    }

    /// The accounts a forked space's server branch gives another role than this device's log does (a role change the
    /// restore lost, such as a demotion), with the role to give back: an admin's device posts
    /// [`Self::set_role_events`] for each.
    pub fn fork_demotions(&self) -> Vec<(SpaceId, SignPublic, u16)> {
        let mut out = Vec::new();
        for space in self.forked() {
            if self.admin_log(space).is_err() {
                continue;
            }
            for (who, role) in self.fork_over(space) {
                if let Some(role) = role {
                    out.push((space, who, role));
                }
            }
        }
        out
    }

    /// The server's branch of a forked space, as a log: where this device builds changes there (an admin removing
    /// again whom it saw removed).
    fn branch_of(&self, space: SpaceId) -> Option<Log> {
        let r = self.read(|s| s.resync.get(&space).cloned()).flatten()?;
        let (Phase::Forked, Some(fork)) = (r.phase, r.fork) else { return None };
        let local: Vec<Entry> = self.log(space).map(|l| l.entries().to_vec()).unwrap_or_default();
        branch_log(space, &local, fork, &r.branch, None)
    }

    /// The server refused a pull of `space`'s key log for good: the account isn't a member there, maybe not yet. The
    /// space keeps waiting, and a handshake's list that leaves it out drops it.
    pub fn key_refused(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        let mut changed = false;
        self.write(|s| {
            if let Some(r) = s.resync.get_mut(&space).filter(|r| r.phase == Phase::Reading && !r.refused) {
                r.refused = true;
                changed = true;
            }
        });
        if changed {
            self.save_resync(store)?;
        }
        Ok(())
    }

    /// A handshake's list dropped `space`: the account is out of it. One not yet back in step with a restored server
    /// waits to be let back in, and reads its key log from the start then, as [`Self::restore`] leaves a space the
    /// account left.
    pub fn resync_dropped(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        let behind = self.read(|s| s.resync.contains_key(&space)).unwrap_or(false);
        if behind {
            store.keyring_rewind(space, Seq::ZERO, None)?;
        }
        let mut had = behind;
        self.write(|s| {
            if behind {
                s.cursors.insert(space, Seq::ZERO);
                s.holds.remove(&space);
                s.resync.insert(space, Resync { refused: true, ..Resync::reading() });
            }
            had |= s.recert.remove(&space);
            s.wraps_due.retain(|(sp, _)| *sp != space);
        });
        if had {
            self.save_resync(store)?;
        }
        Ok(())
    }

    /// The spaces reading their key log again whose pull the server hasn't refused.
    pub fn settling_spaces(&self) -> Vec<SpaceId> {
        self.read(|s| {
            s.resync.iter().filter(|(_, r)| r.phase == Phase::Reading && !r.refused).map(|(sp, _)| *sp).collect()
        })
        .unwrap_or_default()
    }

    /// The spaces whose restored server is behind this device's log: post [`Self::relay_events`] to each.
    pub fn relay_spaces(&self) -> Vec<SpaceId> {
        self.read(|s| s.resync.iter().filter(|(_, r)| r.phase == Phase::Relaying).map(|(sp, _)| *sp).collect())
            .unwrap_or_default()
    }

    /// The membership entries this device verified that the restored server lacks, in order, whoever signed them: the
    /// server checks each as it did the first time. `None` when nothing is due.
    pub fn relay_events(&self, space: SpaceId) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        let Some(r) = self.read(|s| s.resync.get(&space).cloned()).flatten() else { return Ok(None) };
        if r.phase != Phase::Relaying {
            return Ok(None);
        }
        let entries: Vec<Entry> = self.log(space).map(|l| l.entries().to_vec()).unwrap_or_default();
        let from = usize::try_from(r.matched).unwrap_or(usize::MAX).min(entries.len());
        // At most [`MAX_RELAY`] at a time (the server takes a bounded post): the next batch goes once these are back.
        let out: Vec<Vec<u8>> = entries[from..]
            .iter()
            .take(MAX_RELAY)
            .map(|e| KeyPayload::Member(e.clone()).to_bytes())
            .collect::<Result<_, _>>()?;
        Ok((!out.is_empty()).then_some(out))
    }

    /// The spaces where this device's certificate goes to the server again after a restore, once the space is back
    /// in step: post [`Self::device_event`] to each, then [`Self::recert_done`].
    pub fn recert_spaces(&self) -> Vec<SpaceId> {
        self.read(|s| s.recert.iter().copied().filter(|sp| !s.resync.contains_key(sp)).collect()).unwrap_or_default()
    }

    /// The certificate went to `space` (or the server refused it for good).
    pub fn recert_done(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        self.write(|s| {
            s.recert.remove(&space);
        });
        self.save_resync(store)
    }

    /// The spaces where epoch keys this account was given go back to a restored server that lost them: post
    /// [`Self::wrap_events`] to each, then [`Self::wraps_done`].
    pub fn wrap_spaces(&self) -> Vec<SpaceId> {
        self.read(|s| {
            let all: BTreeSet<SpaceId> =
                s.wraps_due.iter().map(|(sp, _)| *sp).filter(|sp| !s.resync.contains_key(sp)).collect();
            all.into_iter().collect()
        })
        .unwrap_or_default()
    }

    /// The epoch keys wrapped to this account that `space`'s restored server lost, as they were given (signed by
    /// their admin or rotator): the server takes each from its recipient.
    pub fn wrap_events(&self, space: SpaceId) -> Vec<Vec<u8>> {
        self.read(|s| s.wraps_due.iter().filter(|(sp, _)| *sp == space).map(|(_, w)| w.clone()).collect())
            .unwrap_or_default()
    }

    /// The epoch keys went back to `space` (or the server refused them for good).
    pub fn wraps_done(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        self.write(|s| s.wraps_due.retain(|(sp, _)| *sp != space));
        self.save_resync(store)
    }

    /// What goes back to `space`'s restored server once its log has this device's again: every member device's
    /// certificate this device verified (one whose own device is gone would be lost) and the epoch key of each
    /// epoch as wrapped to this account. Which of them the server lost isn't known (another member may have posted
    /// the entries back first), so all go; the server keeps one key per epoch, as devices do.
    fn due_back(&self, space: SpaceId) -> Vec<(SpaceId, Vec<u8>)> {
        let log = self.log(space).unwrap_or_default();
        let mut epochs = BTreeSet::new();
        let mut out: Vec<(SpaceId, Vec<u8>)> = self
            .read(|s| {
                s.received
                    .iter()
                    .rev()
                    .filter(|(sp, b)| {
                        *sp == space
                            && match KeyPayload::from_bytes(b) {
                                // Of accounts the log still names: the server takes no other.
                                Ok(KeyPayload::Device(c)) => {
                                    log.member(&c.account).is_some() || log.invitation(&c.account).is_some()
                                }
                                Ok(KeyPayload::Epoch(w)) => w.epoch() <= log.epoch() && epochs.insert(w.epoch()),
                                _ => false,
                            }
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        out.reverse();
        out
    }

    /// The keys this account may hand out (as an admin, or an epoch's rotator) for what a restored server lost from
    /// index `from` (its log epoch was `epoch` there): each epoch started since, wrapped to every member, and for
    /// the accounts those entries added with history, every key this device holds. A member whose device kept its
    /// own wrap posts that back too; this covers the members none of whose devices did.
    fn wrap_again(&self, space: SpaceId, epoch: u32, from: u64) -> Result<Vec<(SpaceId, Vec<u8>)>, KeysError> {
        let Some(log) = self.log(space) else { return Ok(Vec::new()) };
        let me = self.account.identity_public();
        if log.member(&me).is_none() {
            return Ok(Vec::new());
        }
        let lost = &log.entries()[usize::try_from(from).unwrap_or(usize::MAX).min(log.len())..];
        let mut history = Vec::new();
        for (i, e) in lost.iter().enumerate() {
            match e.action() {
                Action::Add { account, .. } => history.push(*account),
                Action::Invite { account, .. } if epoch_with_invite(e, &lost[i + 1..]).is_none() => {
                    history.push(*account);
                }
                _ => {}
            }
        }
        let held: Vec<EpochKey> = self
            .read(|s| s.epochs.range((space, 0)..=(space, log.epoch())).map(|(_, k)| k.clone()).collect())
            .unwrap_or_default();
        let mut out = Vec::new();
        for k in held.iter().filter(|k| log.may_wrap(&me, k.epoch)) {
            if k.epoch > epoch {
                out.extend(self.wrap_to_all(&log, k)?);
                continue;
            }
            for who in &history {
                if let Some(to) = log.recipient(who) {
                    out.push(KeyPayload::Epoch(SignedWrap::new(&self.account, k, *who, &to)?).to_bytes()?);
                }
            }
        }
        Ok(out.into_iter().map(|w| (space, w)).collect())
    }

    /// The current epoch's key wrapped to every member again, by an admin or the epoch's rotator.
    fn wrap_current(&self, space: SpaceId) -> Result<Vec<(SpaceId, Vec<u8>)>, KeysError> {
        let Some(log) = self.log(space) else { return Ok(Vec::new()) };
        let me = self.account.identity_public();
        let Some(key) = self.read(|s| s.epochs.get(&(space, log.epoch())).cloned()).flatten() else {
            return Ok(Vec::new());
        };
        if log.member(&me).is_none() || !log.may_wrap(&me, key.epoch) {
            return Ok(Vec::new());
        }
        Ok(self.wrap_to_all(&log, &key)?.into_iter().map(|w| (space, w)).collect())
    }

    /// Keeps a wrap to this account or a member device's certificate as it came, to post it back to a restored
    /// server that lost it: the newest [`MAX_RECEIVED`] of them.
    fn keep_received(&self, store: &mut Store, space: SpaceId, payload: &[u8]) -> Result<(), StoreError> {
        // One per epoch (an epoch has one key), so the list stays about as long as the space's devices and epochs.
        let epoch_of = |b: &[u8]| match KeyPayload::from_bytes(b) {
            Ok(KeyPayload::Epoch(w)) => Some(w.epoch()),
            _ => None,
        };
        let mut all = self.read(|s| s.received.clone()).unwrap_or_default();
        if all.iter().any(|(sp, w)| *sp == space && w == payload) {
            return Ok(());
        }
        if let Some(e) = epoch_of(payload) {
            all.retain(|(sp, w)| *sp != space || epoch_of(w) != Some(e));
        }
        all.push((space, payload.to_vec()));
        all.drain(..all.len().saturating_sub(MAX_RECEIVED));
        store.set_keyring_secret(RECEIVED, &parked_bytes(&all))?;
        self.write(|s| s.received = all);
        Ok(())
    }

    /// The key `current` seals with, before the pin.
    fn current_key(&self, space: SpaceId) -> Option<EpochKey> {
        self.read(|s| {
            // Back in step with a restored server first: an epoch it lost may not seal anything before it has it again.
            if s.resync.contains_key(&space) {
                return None;
            }
            let cursor = s.cursors.get(&space).copied().unwrap_or(Seq::ZERO);
            if s.holds.get(&space).is_some_and(|&upto| cursor < upto) {
                return None;
            }
            // Someone left and the next epoch hasn't started: they hold the current key. Writes wait for it.
            if s.logs.get(&space).is_some_and(|l| l.pending_rotation() || l.deleted()) {
                return None;
            }
            // The backend removed an account the log still names: an admin's device removes it, and writes wait for
            // the epoch that starts then (#188).
            if !waiting_removals(s, space).is_empty() {
                return None;
            }
            // The space hasn't heard this account moved to a new root key: the old one holds the current key.
            if s.logs.get(&space).is_some_and(|l| self.repin_chain(s, l).is_some()) {
                return None;
            }
            if let Some(log) = s.logs.get(&space).filter(|l| l.parents_since(0).next().is_some()) {
                // The parent moved on, or is about to: someone who left it holds the space's current key.
                if let Some(p) = self.parent_log(s, log)
                    && (p.pending_rotation()
                        || p.deleted()
                        || self.repin_chain(s, p).is_some()
                        || log.parent_epoch().is_none_or(|e| e < p.epoch()))
                {
                    return None;
                }
                // The newest key this device holds may be of an earlier epoch (the space left the parent this account is
                // in, say): the log says which one counts.
                return s.epochs.get(&(space, log.epoch())).cloned();
            }
            let newest = s.epochs.range((space, 0)..=(space, u32::MAX)).next_back().map(|(_, k)| k.clone());
            // The log started an epoch whose key hasn't reached this device yet (a removal's rotation came, its wrap
            // not yet): the newest key held is one a removed member may hold too. Writes wait for the new key.
            if let (Some(k), Some(log)) = (&newest, s.logs.get(&space))
                && k.epoch < log.epoch()
            {
                return None;
            }
            newest
        })
        .flatten()
    }

    /// The claims of invite codes this device holds and hasn't acted on, oldest first.
    pub fn claims(&self) -> Vec<(SpaceId, InviteClaim)> {
        self.read(|s| s.claims.iter().filter_map(|(space, b)| Some((*space, kept_claim(b)?.1))).collect::<Vec<_>>())
            .unwrap_or_default()
    }

    /// The events that invite the claimant of `claim` as its offer says, or `None` when there is nothing to do
    /// (it is in the space already, or the claim no longer checks out here).
    pub fn claim_events(&self, space: SpaceId, claim: &InviteClaim) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        // Only a claim this device keeps, from where it came in the log.
        let kept = self
            .read(|s| {
                s.claims
                    .iter()
                    .filter(|(sp, _)| *sp == space)
                    .filter_map(|(_, b)| kept_claim(b))
                    .find(|(_, c)| c.id == claim.id)
                    .map(|(at, _)| at)
            })
            .flatten();
        let Some(since) = kept else { return Ok(None) };
        let Some((offer, card)) = self.checked_claim(space, claim, since) else { return Ok(None) };
        self.invite_events(space, &card, offer.role, offer.history).map(Some)
    }

    /// Forgets a claim this device acted on (or that needs nothing more).
    pub fn drop_claim(&self, store: &mut Store, space: SpaceId, id: InviteId) -> Result<(), KeysError> {
        let mut claims = self.read(|s| s.claims.clone()).unwrap_or_default();
        claims.retain(|(s, b)| !(*s == space && kept_claim(b).is_some_and(|(_, c)| c.id == id)));
        store.set_keyring_secret(CLAIMS, &parked_bytes(&claims))?;
        self.write(|s| s.claims = claims);
        Ok(())
    }

    /// Sets when spaces switch to MLS and how often MLS spaces get a post-quantum rotation (#186). Nothing switches
    /// until an MLS implementation is compiled in.
    pub fn set_group_keys_policy(&self, policy: GroupKeysPolicy) {
        *self.group_keys.write().unwrap_or_else(std::sync::PoisonError::into_inner) = policy;
    }

    /// How this device's account switches spaces between phase 1 and MLS ([`Self::set_group_keys_policy`]).
    pub fn group_keys_policy(&self) -> GroupKeysPolicy {
        *self.group_keys.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The group keys this device (an admin's) should switch `space` to by its policy, if any. Always `None` while no
    /// MLS implementation is compiled in.
    pub fn group_keys_due(&self, space: SpaceId) -> Option<GroupKeys> {
        let log = self.log(space)?;
        self.group_keys_policy().switch_due(&log, &self.account.identity_public(), MLS_SUITE)
    }

    /// The spaces where a new epoch is due that this device can start: post [`Self::rotate_events`] to each. Until one
    /// lands, nothing new is sealed there. Due: a member left (or was removed), or the space is under an earlier epoch
    /// of its parent than the parent's newest. One whose log isn't in step with a restored server's may have to wait
    /// until it is.
    pub fn pending_rotations(&self) -> Vec<SpaceId> {
        let logs = self.read(|s| s.logs.keys().copied().collect::<Vec<_>>()).unwrap_or_default();
        logs.into_iter().filter(|space| self.rotation_due(*space)).collect()
    }

    fn rotation_due(&self, space: SpaceId) -> bool {
        let me = self.account.identity_public();
        let Some(log) = self.log(space) else { return false };
        if self.read(|s| self.waits_for_step(s, space, &log)).unwrap_or(false) {
            return false;
        }
        // In an MLS space a member that isn't an admin starts an epoch only with an MLS commit, which needs an MLS
        // implementation; an admin's device may rotate in phase 1 (its wraps) either way.
        let admin = log.member(&me).is_some_and(|m| m.role == ROLE_ADMIN);
        if log.group_keys().is_mls() && MLS_SUITE.is_none() && !admin {
            return false;
        }
        let Some(parent) = log.parent() else { return log.pending_rotation() && log.member(&me).is_some() };
        // Its epochs go under the parent's newest, so only a device that holds that key can start one.
        let Some(key) = self.newest_key(parent) else { return false };
        log.pending_rotation()
            || log.parent_epoch().is_none_or(|e| e < key.epoch)
            || !self.read(|s| Self::rightly_started(s, &log, log.epoch())).unwrap_or(true)
    }

    /// The events that start the epoch [`Self::pending_rotations`] waits for: the entry and its key wrapped to every
    /// member and open invitation (and, under a parent, sealed for the parent's members), so an account that left gets
    /// nothing new. `None` when none is due. Two members may post it at once: the server takes the first, and the
    /// other gets a conflict and drops it. `None` too while events this device posted are on their way back
    /// ([`Self::holding`]): a rekey comes back entry by entry, and the ones before its `Rotate` leave an epoch due that
    /// the rest of it starts.
    pub fn rotate_events(&self, space: SpaceId) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        if self.holding(space) || !self.rotation_due(space) {
            return Ok(None);
        }
        let Some(mut log) = self.log(space) else { return Ok(None) };
        self.start_epoch(space, &mut log)
    }

    /// Seals nothing in `space` until this device has applied its key events up to `upto`. A device that posts a
    /// removal and can't apply it at once (another event came first) would otherwise seal its next writes with
    /// the old epoch, which the removed member can still open.
    /// The hold is stored, so a restart before the events arrive keeps it.
    pub fn hold(&self, store: &mut Store, space: SpaceId, upto: Seq) -> Result<(), StoreError> {
        let mut held = upto;
        self.write(|s| {
            let h = s.holds.entry(space).or_insert(upto);
            *h = (*h).max(upto);
            held = *h;
        });
        store.set_key_hold(space, held)
    }

    /// Whether this account is in any private space on this device.
    pub fn in_private_space(&self) -> bool {
        self.read(|s| !s.private.is_empty()).unwrap_or(false)
    }

    /// Whether this device posted key events to `space` that it hasn't applied yet ([`Self::hold`]): until they
    /// arrive, its copy of the space's keys is behind its own change (a rotation's new epoch, say).
    pub fn holding(&self, space: SpaceId) -> bool {
        self.read(|s| {
            let cursor = s.cursors.get(&space).copied().unwrap_or(Seq::ZERO);
            s.holds.get(&space).is_some_and(|&upto| cursor < upto)
        })
        .unwrap_or(false)
    }

    /// The members of a space, by identity: its own, and its parent's (when this device is in the parent). One that is
    /// both counts once, with its own role.
    pub fn members(&self, space: SpaceId) -> Vec<(SignPublic, Member)> {
        self.read(|s| {
            let log = s.logs.get(&space)?;
            let mut all: BTreeMap<[u8; 32], (SignPublic, Member)> = BTreeMap::new();
            for (who, m) in self.parent_log(s, log).into_iter().flat_map(Log::members).chain(log.members()) {
                all.insert(who.0, (who, m));
            }
            Some(all.into_values().collect())
        })
        .flatten()
        .unwrap_or_default()
    }

    /// Seals `plaintext` for the current members of `space` under its current epoch, signed by this account
    /// ([`teisync_crypto::notice`]). `purpose` and `context` are bound as associated data: the opener must pass
    /// the same.
    ///
    /// # Errors
    /// [`KeysError::NoKey`] without a current key (or while a posted rotation waits to be applied);
    /// [`KeysError::NotMember`] once this account was removed; a malformed purpose, context or plaintext.
    pub fn seal_for_space(
        &self,
        space: SpaceId,
        purpose: &SealPurpose<'_>,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeysError> {
        let key = self.current(space).ok_or(KeysError::NoKey)?;
        let me = self.account.identity_public();
        if !self.read(|s| self.in_space(s, space, &me)).unwrap_or(false) {
            return Err(KeysError::NotMember);
        }
        Ok(seal_notice(&key, &self.account, purpose, context, plaintext)?)
    }

    /// Opens a notice sealed for `space` with [`StoreKeyring::seal_for_space`], with the same `purpose` and
    /// `context`. Its sender must be a member of the space now, by the membership log on this device.
    ///
    /// # Errors
    /// [`KeysError::NoKey`] for an epoch this device holds no key for; [`KeysError::NotMember`] when the sender
    /// isn't a member; [`KeysError::Crypto`] when it is malformed or doesn't open (another purpose, context or
    /// space, or changed on the way).
    pub fn open_sealed(
        &self,
        space: SpaceId,
        purpose: &SealPurpose<'_>,
        context: &[u8],
        sealed: &[u8],
    ) -> Result<Unsealed, KeysError> {
        let header = notice_header(sealed)?;
        let key = self.epoch(space, header.epoch).ok_or(KeysError::NoKey)?;
        let sender =
            self.notice_senders(space).into_iter().find(|m| m.kid() == header.sender).ok_or(KeysError::NotMember)?;
        let plaintext = open_notice(&key, &sender, purpose, context, sealed)?;
        Ok(Unsealed { plaintext, sender, epoch: header.epoch })
    }

    /// The account identities whose notices for `space` [`StoreKeyring::open_sealed`] accepts: its members (and
    /// its parent's, when this account is one of them) by the membership log on this device, and, to a member from
    /// outside the parent, the parent's members known by the certificate they posted here. Empty for a space this
    /// device has no log for.
    pub fn notice_senders(&self, space: SpaceId) -> Vec<SignPublic> {
        let mut all: Vec<SignPublic> = self.members(space).into_iter().map(|(m, _)| m).collect();
        let certified = self
            .read(|s| {
                s.logs.get(&space).filter(|l| l.parent().is_some() && self.parent_log(s, l).is_none())?;
                Some(s.certified_by.iter().filter(|((sp, _), _)| *sp == space).map(|(_, a)| *a).collect::<Vec<_>>())
            })
            .flatten()
            .unwrap_or_default();
        for a in certified {
            if !all.contains(&a) {
                all.push(a);
            }
        }
        all
    }

    /// The notice keys ([`NoticeKey`]) of the newest `max_epochs` epochs of `space` this device holds, newest
    /// first: what a host that opens notices without the keyring (a notification extension) needs, and nothing
    /// else of the space. Empty when this device holds no key for it.
    pub fn notice_keys(&self, space: SpaceId, max_epochs: usize) -> Vec<NoticeKey> {
        self.read(|s| {
            s.epochs.range((space, 0)..=(space, u32::MAX)).rev().take(max_epochs).map(|(_, k)| k.notice_key()).collect()
        })
        .unwrap_or_default()
    }

    /// Checks one key event against the state; returns what to store, or `None` to skip it.
    fn check(&self, st: &State, space: SpaceId, p: KeyPayload) -> Option<Applied> {
        match p {
            KeyPayload::Member(e) => {
                // The log of a space this account created starts with its own entry, whoever sends another.
                if !st.logs.contains_key(&space) && st.own_starts.get(&space) == Some(&true) {
                    let mut mine = st.previous.iter().map(AccountKeys::identity_public);
                    let by = e.author();
                    if by != self.account.identity_public() && !mine.any(|a| a == by) {
                        return None;
                    }
                }
                let mut log =
                    st.logs.get(&space).cloned().unwrap_or_else(|| Log::replay(space, []).unwrap_or_default());
                let index = e.index();
                let bytes = KeyPayload::Member(e.clone()).to_bytes().ok()?;
                log.apply(e).ok()?;
                Some(Applied::Member(index, bytes, log))
            }
            KeyPayload::Device(cert) => {
                let (device, public) = cert.verify().ok()?;
                let log = st.logs.get(&space)?;
                // Under a parent, the account may be in it through the parent, which this device may not know (yet):
                // the certificate is kept, and what its device writes is judged by the account's role then.
                if log.member(&cert.account).is_none() && log.parents_since(0).next().is_none() {
                    return None;
                }
                // A device id another account certified here stays its: a member can't put its own key on someone
                // else's device and have their changes refused, or its own taken as theirs (#188). Only the identity
                // that account moved to (`Repin`, followed from it) certifies the device again; the id is free once
                // neither it nor any identity it moved to is a member.
                if let Some(prev) = st.certified_by.get(&(space, device))
                    && *prev != cert.account
                {
                    let line = moved_from(log, *prev);
                    if !line.contains(&cert.account)
                        && (line.iter().any(|a| log.member(a).is_some()) || log.parents_since(0).next().is_some())
                    {
                        return None;
                    }
                }
                Some(Applied::Device(device, public.sign, cert.account))
            }
            KeyPayload::Child(w) => {
                // Who may hand the key out is decided now, in the log's order: by the time the parent's key comes, the
                // admin who sealed it may have stepped down.
                let admin =
                    st.logs.get(&space).and_then(|l| l.member(&w.author())).is_some_and(|m| m.role == ROLE_ADMIN);
                match self.open_child(st, &BTreeMap::new(), space, &w, admin) {
                    Child::Opens(key) => Some(Applied::Epoch(self.seal_epoch(&key)?, key)),
                    Child::Waits => {
                        let mut b = vec![u8::from(admin)];
                        b.extend(KeyPayload::Child(w).to_bytes().ok()?);
                        Some(Applied::Child(b))
                    }
                    Child::Refused => None,
                }
            }
            KeyPayload::Epoch(w) => {
                let log = st.logs.get(&space)?;
                // An invitee takes its keys before it accepts; the server sends it the space only once it does.
                let earlier = st.previous.iter().find(|a| a.identity_public() == w.to());
                // In an MLS epoch members derive the key; only an admin hands one out (history, or a phase-1 rotation
                // of the MLS space), as the server checks.
                let admin = log.member(&w.author()).is_some_and(|m| m.role == ROLE_ADMIN);
                if w.space() != space
                    || (w.to() != self.account.identity_public() && earlier.is_none())
                    || !log.may_wrap(&w.author(), w.epoch())
                    || w.epoch() > log.epoch()
                    || log.group_keys_at(w.epoch()).is_mls() && !admin
                {
                    return None;
                }
                // The log bound an ML-KEM key to the box this is wrapped to: a classic wrap is a downgrade.
                if !w.is_hybrid() && log.requires_hybrid(&w.to(), w.recipient()) {
                    return None;
                }
                let key = if w.recipient() == self.account.box_public() {
                    w.open(&self.account).ok()?
                } else if let Some(b) = st.boxes.iter().find(|b| b.public() == w.recipient()) {
                    w.open_box(b).ok()?
                } else if let Some(a) = earlier.filter(|a| a.box_public() == w.recipient()) {
                    w.open(a).ok()?
                } else if let Some(b) = st.previous_boxes.iter().find(|b| b.public() == w.recipient()) {
                    w.open_box(b).ok()?
                } else if earlier.is_some() {
                    // An earlier identity's box this device never held: nothing will open it.
                    return None;
                } else {
                    // Wrapped to a newer box key of this account: it waits for the account box.
                    return (st.parked.len() < MAX_PARKED).then(|| Applied::Parked(KeyPayload::Epoch(w)));
                };
                // An epoch has one key: the first that came stays. Another wrap of it with a different key (an
                // admin's, or its rotator's) would split who reads what, and history under it would stop opening (#188).
                if st.epochs.get(&(space, key.epoch)).is_some_and(|held| held.secret() != key.secret()) {
                    return None;
                }
                Some(Applied::Epoch(self.seal_epoch(&key)?, key))
            }
            KeyPayload::Policy(p) => {
                // Signed by an admin by the log as it stands where the policy comes, for an epoch the log has reached,
                // and never below what this device holds (design §7.3).
                let log = st.logs.get(&space)?;
                let held = st.policies.get(&space);
                if p.space() != space
                    || p.verify().is_err()
                    || log.member(&p.author()).is_none_or(|m| m.role != ROLE_ADMIN)
                    || p.epoch() > log.epoch()
                    || held.is_some_and(|h| p.version() <= h.version || p.min_rules() < h.min_rules)
                {
                    return None;
                }
                Some(Applied::Policy(p))
            }
            _ => None,
        }
    }

    /// This device's keys.
    #[cfg(feature = "mls")]
    pub(crate) fn device_keys_ref(&self) -> Arc<DeviceKeys> {
        self.device.clone()
    }

    /// The account that certified `device` in `space`, by the certificates taken.
    #[cfg(feature = "mls")]
    pub(crate) fn device_certified_by(&self, space: SpaceId, device: DeviceId) -> Option<SignPublic> {
        self.read(|s| s.certified_by.get(&(space, device)).copied()).flatten()
    }

    /// The account that certified each device of `space`, by the certificates taken.
    #[cfg(feature = "mls")]
    pub(crate) fn certified_by_of(&self, space: SpaceId) -> BTreeMap<DeviceId, SignPublic> {
        self.read(|s| {
            s.certified_by
                .range((space, DeviceId::from_bytes([0; 16]))..)
                .take_while(|((sp, _), _)| *sp == space)
                .map(|((_, d), a)| (*d, *a))
                .collect()
        })
        .unwrap_or_default()
    }

    /// The keys of `space` this device holds for epochs before `below`, oldest first.
    #[cfg(feature = "mls")]
    pub(crate) fn held_keys(&self, space: SpaceId, below: u32) -> Vec<EpochKey> {
        self.read(|s| s.epochs.range((space, 0)..(space, below)).map(|(_, k)| k.clone()).collect()).unwrap_or_default()
    }

    /// Every key of `space` this device holds, oldest epoch first: what it can open, also while
    /// [`Keyring::current`] has none to seal with (a removal or a new epoch's key it waits for).
    pub fn epoch_keys(&self, space: SpaceId) -> Vec<EpochKey> {
        self.read(|s| s.epochs.range((space, 0)..=(space, u32::MAX)).map(|(_, k)| k.clone()).collect())
            .unwrap_or_default()
    }

    /// Whether this device holds `space`'s key of `epoch`.
    #[cfg(feature = "mls")]
    pub(crate) fn epoch_key_held(&self, space: SpaceId, epoch: u32) -> bool {
        self.read(|s| s.epochs.contains_key(&(space, epoch))).unwrap_or(false)
    }

    /// Takes epoch keys of `space` that the store has now (outside the event that brought them).
    #[cfg(feature = "mls")]
    pub(crate) fn hold_epoch_keys(&self, space: SpaceId, keys: Vec<EpochKey>) {
        self.write(|s| {
            if !keys.is_empty() {
                s.private.insert(space);
            }
            s.epochs.extend(keys.into_iter().map(|k| ((space, k.epoch), k)));
        });
    }

    /// `key` sealed for the store.
    #[cfg(feature = "mls")]
    pub(crate) fn sealed_epoch(&self, key: &EpochKey) -> Option<Vec<u8>> {
        self.seal_epoch(key)
    }

    /// The membership logs of the private spaces.
    #[cfg(feature = "mls")]
    pub(crate) fn private_logs(&self) -> Vec<(SpaceId, Log)> {
        self.read(|s| s.logs.iter().map(|(k, v)| (*k, v.clone())).collect()).unwrap_or_default()
    }

    /// Whether this device's certificate is in `space`'s key log.
    #[cfg(feature = "mls")]
    pub(crate) fn device_announced(&self, space: SpaceId) -> bool {
        let me = self.account.identity_public();
        self.read(|s| s.certified_by.get(&(space, self.device_id)) == Some(&me)).unwrap_or(false)
    }

    /// `key` sealed under the vault key, for the store.
    fn seal_epoch(&self, key: &EpochKey) -> Option<Vec<u8>> {
        seal_at_rest(self.account.vault(), "epoch-key", &epoch_ctx(key.space, key.epoch), key.secret().expose()).ok()
    }

    /// Whether `account` held a role that `roles` takes in a parent the space had in `epoch` or later, by the parent's
    /// log. A member of the space's own who isn't in the parent has no such log: it takes the server's word that the
    /// account is there (design §7.3 says what that costs).
    fn may_be_parents(
        &self,
        s: &State,
        log: &Log,
        epoch: u32,
        account: &SignPublic,
        roles: impl Fn(u16) -> bool,
    ) -> bool {
        let me = self.account.identity_public();
        let own = log.member(&me).is_some() || log.invitation(&me).is_some();
        log.parents_since(epoch).any(|(p, at)| {
            // A parent this account isn't in (any more): its log here, if any, stops where it left.
            match s.logs.get(&p).filter(|l| l.member(&me).is_some()) {
                Some(l) => l.held_since(account, at, &roles),
                None => own,
            }
        })
    }

    /// Checks a key sealed under the parent's and opens it. `admin`: its author was an admin of the space when it came.
    /// `opened`: keys that just opened and aren't held yet.
    fn open_child(
        &self,
        s: &State,
        opened: &BTreeMap<(SpaceId, u32), EpochKey>,
        space: SpaceId,
        w: &ChildWrap,
        admin: bool,
    ) -> Child {
        let Some(log) = s.logs.get(&space) else { return Child::Refused };
        let ((parent, at), epoch) = (w.parent(), w.epoch());
        if w.space() != space
            || w.verify().is_err()
            || !log.was_under(epoch, parent, at)
            || s.epochs.contains_key(&(space, epoch))
            || opened.contains_key(&(space, epoch))
        {
            return Child::Refused;
        }
        // From an admin of the space, or whoever started the epoch. One who isn't in the space's own log has to have
        // been in the parent, which takes the parent's log to say: until this device's copy shows it, the key waits
        // (the member may have joined after what this device has read).
        if !admin {
            if log.starter(epoch).is_none_or(|st| st.author != w.author()) {
                return Child::Refused;
            }
            if self.parent_log(s, log).is_none() || !Self::rightly_started(s, log, epoch) {
                return Child::Waits;
            }
        }
        match opened.get(&(parent, at)).or_else(|| s.epochs.get(&(parent, at))) {
            None => Child::Waits,
            Some(key) => w.open(key).map_or(Child::Refused, Child::Opens),
        }
    }

    /// Opens the waiting keys of spaces with a parent whose parent's key is here now. Returns whether any did.
    pub(crate) fn open_children(&self, store: &mut Store) -> Result<bool, StoreError> {
        self.take_opened(store, Vec::new(), BTreeMap::new())
    }

    /// Takes the keys in `opened`, and those of spaces with a parent that waited for the parent's key and open now, and
    /// stores them with `secrets` in one transaction. Returns whether there was any key.
    fn take_opened(
        &self,
        store: &mut Store,
        mut secrets: Vec<(&'static str, Vec<u8>)>,
        mut opened: BTreeMap<(SpaceId, u32), EpochKey>,
    ) -> Result<bool, StoreError> {
        // Moved to another root key, which the store is sealed under: what waits opens when the client reopens.
        if self.retired.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let left = self
            .read(|s| {
                let mut left = Vec::new();
                for (space, payload) in &s.children {
                    let Some((&admin, bytes)) = payload.split_first() else { continue };
                    let Ok(KeyPayload::Child(w)) = KeyPayload::from_bytes(bytes) else { continue };
                    match self.open_child(s, &opened, *space, &w, admin == 1) {
                        Child::Opens(key) => drop(opened.insert((key.space, key.epoch), key)),
                        Child::Waits => left.push((*space, payload.clone())),
                        Child::Refused => {}
                    }
                }
                (left.len() < s.children.len()).then_some(left)
            })
            .flatten();
        secrets.extend(left.as_ref().map(|l| (CHILDREN, parked_bytes(l))));
        if opened.is_empty() && secrets.is_empty() {
            return Ok(false);
        }
        let seal = |k: &EpochKey| {
            let sealed = self.seal_epoch(k).ok_or_else(|| StoreError::Corrupt("epoch key".into()))?;
            Ok((k.space, k.epoch, sealed))
        };
        let epochs = opened.values().map(seal).collect::<Result<Vec<_>, StoreError>>()?;
        if !store.keyring_take(&epochs, &secrets, (DEVICE_SECRET, &self.sealed_device))? {
            self.retired.store(true, Ordering::Relaxed);
            return Ok(false);
        }
        let changed = !opened.is_empty();
        self.write(|s| {
            s.children = left.unwrap_or_else(|| std::mem::take(&mut s.children));
            s.private.extend(opened.keys().map(|(space, _)| *space));
            s.epochs.extend(opened);
        });
        Ok(changed)
    }
}

/// What a key sealed under a parent's comes to on this device.
enum Child {
    /// It opened.
    Opens(EpochKey),
    /// The parent's key, or its log up to that epoch, isn't here yet.
    Waits,
    /// Nothing to take: it doesn't check out, or the key is here already.
    Refused,
}

/// How a forked space's server branch stands by this device's own log ([`StoreKeyring::branch_standing`]).
struct BranchStanding {
    /// The accounts the branch puts higher than that log lets it: with the role to give back, or `None` to remove.
    over: Vec<(SignPublic, Option<u16>)>,
}

/// What a key event does to a space getting back in step with a restored server ([`StoreKeyring::resync_step`]).
enum Step {
    /// Its state moves on.
    Set(Resync),
    /// The server's log forks from this device's: its branch grew (it may be safe to take now).
    Branch(Resync),
    /// The server has this device's log again; it lacked it from this epoch and index on.
    Done(u32, u64),
}

/// What a [`Step`] leaves to store and to hold.
enum Stepped {
    /// The space's state now.
    On(Resync),
    /// Back in step, with what the server lacked to post back to it.
    Done(Vec<(SpaceId, Vec<u8>)>),
}

impl Stepped {
    /// The keyring secrets it changes, from every space's state and what is due back to them.
    fn secrets(
        &self,
        space: SpaceId,
        mut resync: BTreeMap<SpaceId, Resync>,
        mut due: Vec<(SpaceId, Vec<u8>)>,
    ) -> Vec<(&'static str, Vec<u8>)> {
        match self {
            Self::On(r) => {
                resync.insert(space, r.clone());
                vec![(RESYNC, crate::resync::to_bytes(&resync))]
            }
            Self::Done(back) => {
                resync.remove(&space);
                due.extend(back.iter().cloned());
                vec![(RESYNC, crate::resync::to_bytes(&resync)), (WRAPS_DUE, parked_bytes(&due))]
            }
        }
    }

    /// The same in `s`, once it is stored.
    fn hold(&self, space: SpaceId, s: &mut State) {
        match self {
            Self::On(r) => {
                s.resync.insert(space, r.clone());
            }
            Self::Done(due) => {
                s.resync.remove(&space);
                s.wraps_due.extend(due.iter().cloned());
            }
        }
    }
}

pub(crate) enum Applied {
    Member(u64, Vec<u8>, Log),
    Device(DeviceId, SignPublic, SignPublic),
    /// The key sealed for the store, and the key.
    Epoch(Vec<u8>, EpochKey),
    Parked(KeyPayload),
    /// A key under a parent's key that isn't here yet: whether its author was an admin when it came (one byte), then
    /// the key event.
    Child(Vec<u8>),
    Claim(Vec<u8>),
    Reset(Vec<u8>),
    /// A removal request with the log's length when it came.
    Removal(Vec<u8>),
    Policy(Policy),
}

/// The server's branch of a log that forks from this device's `local` at `fork`: `local` up to it, then `branch` (and
/// `next`), each entry checked by the log before it. `None` when one doesn't check.
fn branch_log(space: SpaceId, local: &[Entry], fork: u64, branch: &[Vec<u8>], next: Option<&Entry>) -> Option<Log> {
    let from = usize::try_from(fork).ok()?.min(local.len());
    let mut log = Log::replay(space, local[..from].iter().cloned()).ok()?;
    for e in branch.iter().filter_map(|b| entry_of(b)).chain(next.cloned()) {
        log.apply(e).ok()?;
    }
    Some(log)
}

fn corrupt_log() -> StoreError {
    StoreError::Corrupt("membership log".into())
}

/// A membership entry from its key event bytes.
fn entry_of(b: &[u8]) -> Option<Entry> {
    match KeyPayload::from_bytes(b) {
        Ok(KeyPayload::Member(e)) => Some(e),
        _ => None,
    }
}

/// `who`, then each identity it moved to in `log` (`Repin`), in order.
fn moved_from(log: &Log, who: SignPublic) -> Vec<SignPublic> {
    let moves = log.identity_changes();
    let mut line = vec![who];
    while line.len() <= moves.len() {
        let Some(at) = line.last().copied() else { break };
        match moves.iter().find(|(old, _)| *old == at) {
            Some((_, new)) if !line.contains(new) => line.push(*new),
            _ => break,
        }
    }
    line
}

/// The accounts the newest removal request of `space` lists that its log hasn't settled.
fn waiting_removals(s: &State, space: SpaceId) -> Vec<SignPublic> {
    let Some(log) = s.logs.get(&space) else { return Vec::new() };
    s.removals
        .iter()
        .find(|(sp, _)| *sp == space)
        .and_then(|(_, b)| RemovalRequest::from_bytes(b))
        .map(|r| r.waiting(log))
        .unwrap_or_default()
}

/// A kept claim (`claims`): the log's length when it came, and the claim. A claim kept before positions were (it
/// starts with the claim's tag) counts from the log as it is now.
fn kept_claim(b: &[u8]) -> Option<(Option<usize>, InviteClaim)> {
    if let Some(c) = InviteClaim::from_bytes(b) {
        return Some((None, c));
    }
    let (at, claim) = b.split_first_chunk::<8>()?;
    Some((usize::try_from(u64::from_be_bytes(*at)).ok(), InviteClaim::from_bytes(claim)?))
}

fn current_epoch(s: &State, space: SpaceId) -> Option<u32> {
    s.epochs.range((space, 0)..=(space, u32::MAX)).next_back().map(|((_, e), _)| *e)
}

impl Keyring for StoreKeyring {
    fn registered(&self) -> bool {
        !self.registering.load(Ordering::Relaxed)
    }

    fn is_private(&self, space: SpaceId) -> bool {
        self.read(|s| s.private.contains(&space)).unwrap_or(false)
    }

    fn current(&self, space: SpaceId) -> Option<EpochKey> {
        let key = self.current_key(space)?;
        // Never below the newest epoch this device verified a key of (design §6.5): a log that went back (a server
        // that faked a restore, say) can't make it seal under a key a removed member holds. Under a parent the log
        // says which epoch counts (the newest key held may be of another lineage), and its own checks hold.
        let (newest, under) = self
            .read(|s| {
                let under = s.logs.get(&space).is_some_and(|l| l.parents_since(0).next().is_some());
                (current_epoch(s, space), under)
            })
            .unwrap_or_default();
        (under || newest.is_none_or(|n| key.epoch >= n)).then_some(key)
    }

    fn epoch(&self, space: SpaceId, epoch: u32) -> Option<EpochKey> {
        self.read(|s| s.epochs.get(&(space, epoch)).cloned()).flatten()
    }

    fn device_keys(&self) -> Option<Arc<DeviceKeys>> {
        Some(self.device.clone())
    }

    fn device_public(&self, space: SpaceId, device: DeviceId) -> Option<SignPublic> {
        if device == self.device_id {
            return Some(self.device.sign_public());
        }
        self.read(|s| {
            s.devices.get(&(space, device)).copied().or_else(|| {
                // A member of the parent announces its device there, not in each of its children.
                s.logs.get(&space)?.parents_since(0).find_map(|(p, _)| s.devices.get(&(p, device)).copied())
            })
        })
        .flatten()
    }

    /// This device's own changes always count: [`Keyring::device_public`] answers this device's own key for its
    /// id whatever certificates name it, so nothing else signs as it. Another device's count when the
    /// account that certified it held a writing role from `epoch` on, by the log here; a device certified before
    /// this store kept accounts counts as before, on its certificate alone. Under a parent, a writing role there since
    /// the parent's epoch the key was under counts as well.
    fn may_write(&self, space: SpaceId, device: DeviceId, epoch: u32, roles: &dyn Fn(u16) -> bool) -> bool {
        if device == self.device_id {
            return true;
        }
        self.read(|s| {
            let Some(log) = s.logs.get(&space) else { return s.devices.contains_key(&(space, device)) };
            let parents = || log.parents_since(0).map(|(p, _)| p);
            let by = std::iter::once(space).chain(parents()).find_map(|at| s.certified_by.get(&(at, device)));
            match by {
                // A member of the space's own is judged by its role there, whatever it has in the parent.
                Some(account) if log.member(account).is_some() => log.held_since(account, epoch, roles),
                Some(account) => {
                    log.held_since(account, epoch, roles) || self.may_be_parents(s, log, epoch, account, roles)
                }
                None => s.devices.contains_key(&(space, device)),
            }
        })
        .unwrap_or(false)
    }

    fn min_rules(&self, space: SpaceId) -> u32 {
        self.read(|s| s.policies.get(&space).map(|p| p.min_rules)).flatten().unwrap_or(0)
    }

    fn own_role(&self, space: SpaceId) -> Option<u16> {
        let me = self.account.identity_public();
        self.read(|s| s.logs.get(&space).and_then(|l| l.member(&me)).map(|m| m.role)).flatten()
    }

    fn key_cursor(&self, space: SpaceId) -> Option<Seq> {
        Some(self.read(|s| s.cursors.get(&space).copied()).flatten().unwrap_or(Seq::ZERO))
    }

    fn restore(&self, store: &mut Store) -> Result<(), StoreError> {
        StoreKeyring::restore(self, store).map(drop)
    }

    fn resyncing(&self) -> Vec<SpaceId> {
        StoreKeyring::resyncing(self)
    }

    fn caught_up(&self, store: &mut Store, space: SpaceId) -> Result<CaughtUp, StoreError> {
        StoreKeyring::caught_up(self, store, space)
    }

    fn key_refused(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        StoreKeyring::key_refused(self, store, space)
    }

    fn settling_spaces(&self) -> Vec<SpaceId> {
        StoreKeyring::settling_spaces(self)
    }

    fn resync_dropped(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        StoreKeyring::resync_dropped(self, store, space)
    }

    fn out_of(&self, space: SpaceId) -> bool {
        StoreKeyring::out_of(self, space)
    }

    /// A space opened private ahead of time ([`Self::open_private`]) that the server keeps readable (or server mode),
    /// and of which this device has no key and no log: a space's mode is fixed, so it is plain here again, and the
    /// changes that arrive for it open. Unless writes wait in it: made while it was private here, they never go up
    /// plain, so it stays private until none waits any more: the app discarded them, or a handshake left the space out, which
    /// moves them to what couldn't sync ([`Store::couldnt_sync`]). The next handshake looks again. The pending start is kept either way, as the record that it was asked for. One this device
    /// created or started ([`Self::start_private`]) stays private whatever it is listed as.
    fn granted(&self, store: &mut Store, grants: &[SpaceGrant]) -> Result<(), StoreError> {
        self.write(|s| {
            for g in grants.iter().filter(|g| g.mode == SpaceMode::Private) {
                s.kinds.insert(g.space, g.kind.clone());
            }
        });
        if !self.moved(store)? {
            // A restored server's branch that was safe to take, when a write failed halfway: taken now, and read.
            for space in self.forked() {
                self.adopt_if_safe(store, space)?;
            }
            // The same for a key that came when what waited for it couldn't be stored: opened now.
            self.open_waiting(store).map_err(|e| match e {
                KeysError::Store(e) => e,
                _ => StoreError::Corrupt("waiting keys".into()),
            })?;
        }
        let opened: BTreeSet<SpaceId> = self
            .read(|s| s.starts.iter().filter(|space| !s.own_starts.contains_key(space)).copied().collect())
            .unwrap_or_default();
        for g in grants.iter().filter(|g| g.mode != SpaceMode::Private && opened.contains(&g.space)) {
            let space = g.space;
            let known = self
                .read(|s| {
                    s.logs.contains_key(&space) || s.epochs.range((space, 0)..=(space, u32::MAX)).next().is_some()
                })
                .unwrap_or(true);
            if known || !self.is_private(space) || store.writes_wait(space)? {
                continue;
            }
            store.keyring_unmark_private(space)?;
            self.write(|s| {
                s.private.remove(&space);
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one arm per kind of event, to store and then to hold
    fn receive(&self, store: &mut Store, space: SpaceId, seq: Seq, payload: &[u8]) -> Result<bool, StoreError> {
        // Moved to another root key: what arrives now is sealed again under the new one when the client reopens.
        if self.retired.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let applied = if payload.is_empty() {
            None
        } else if let Some(n) = ResetNotice::from_bytes(payload) {
            // A member started fresh, as the server reports it: kept to show, never acted on alone.
            self.read(|s| Self::checked_reset(s, space, &n, payload))
                .unwrap_or(false)
                .then(|| Applied::Reset(payload.to_vec()))
        } else if RemovalRequest::from_bytes(payload).is_some() {
            // The backend removed accounts the log names, as the server reports it: nothing new is sealed here until a
            // new epoch starts without them, which an admin's device starts by removing them (#188). The newest request
            // of a space lists every account still waiting: it replaces the one before.
            self.read(|s| s.logs.contains_key(&space)).unwrap_or(false).then(|| Applied::Removal(payload.to_vec()))
        } else if let Some(claim) = InviteClaim::from_bytes(payload) {
            // An invite code's claim, put in the log by the server: an admin device checks it and acts on it, once.
            // Every device remembers the ids it saw, so the same invite's claim put in the log again is dropped (#188).
            let seen = self
                .read(|s| s.claim_ids.iter().any(|(sp, id)| *sp == space && id.as_slice() == claim.id.as_slice()))
                .unwrap_or(true);
            // Only a claim whose MAC checks counts: a forged one under the same id can't use the invite up.
            let genuine = self.epoch(space, claim.epoch).is_some_and(|k| claim.check(space, &k).is_ok());
            if !seen && genuine {
                let mut ids = self.read(|s| s.claim_ids.clone()).unwrap_or_default();
                ids.push((space, claim.id.to_vec()));
                ids.drain(..ids.len().saturating_sub(MAX_CLAIM_IDS));
                store.set_keyring_secret(CLAIM_IDS, &parked_bytes(&ids))?;
                self.write(|s| s.claim_ids = ids);
            }
            let room = self.read(|s| s.claims.len() < MAX_CLAIMS).unwrap_or(false);
            let at = self.read(|s| s.logs.get(&space).map(Log::len)).flatten().unwrap_or(0);
            (!seen && room && self.checked_claim(space, &claim, Some(at)).is_some())
                .then(|| Applied::Claim([&(at as u64).to_be_bytes()[..], payload].concat()))
        } else {
            match KeyPayload::from_bytes(payload) {
                // On a restored server's branch this device hasn't taken: the keys and the group stay those of its own
                // log. Taking the branch reads it again from the start, and so does another restore.
                Ok(KeyPayload::Epoch(_) | KeyPayload::Child(_) | KeyPayload::Mls(_))
                    if self.read(|s| s.resync.get(&space).is_some_and(|r| r.fork.is_some())).unwrap_or(false) =>
                {
                    None
                }
                #[cfg(feature = "mls")]
                Ok(KeyPayload::Mls(ev)) => {
                    self.mls_receive(store, space, ev, || self.read(|s| s.logs.get(&space).cloned()).flatten())?
                }
                Ok(p) => self.read(|s| self.check(s, space, p)).flatten(),
                Err(_) => None,
            }
        };
        // A space settling with a restored server: how its log compares with this device's ([`crate::resync`]).
        let step = self.resync_step(space, payload, applied.as_ref());
        // A wrap to this account, or a member device's certificate, kept as it came: a restored server that loses it
        // gets it back from here.
        let given = match (&applied, KeyPayload::from_bytes(payload)) {
            (Some(Applied::Epoch(..)), Ok(KeyPayload::Epoch(w))) => w.to() == self.account.identity_public(),
            (Some(Applied::Device(..)), Ok(KeyPayload::Device(_))) => true,
            _ => false,
        };
        // The log moved on: it may show that the server never took a commit this device kept.
        #[cfg(feature = "mls")]
        if let Some(Applied::Member(_, _, log)) = &applied {
            self.mls_settle(store, space, log)?;
        }
        let mut u = KeyringUpdate { cursor: Some(seq), ..KeyringUpdate::default() };
        match &applied {
            Some(Applied::Member(i, bytes, _)) => {
                u.private = true;
                u.member = Some((*i, bytes.clone()));
            }
            Some(Applied::Device(d, k, a)) => u.device = Some((*d, k.0, a.0)),
            Some(Applied::Epoch(sealed, k)) => {
                u.private = true;
                u.epoch = Some((k.epoch, sealed.clone()));
            }
            Some(Applied::Claim(b)) => {
                let mut claims = self.read(|s| s.claims.clone()).unwrap_or_default();
                claims.push((space, b.clone()));
                store.set_keyring_secret(CLAIMS, &parked_bytes(&claims))?;
            }
            Some(Applied::Reset(b)) => {
                let mut resets = self.read(|s| s.resets.clone()).unwrap_or_default();
                resets.push((space, b.clone()));
                store.set_keyring_secret(RESETS, &parked_bytes(&resets))?;
            }
            Some(Applied::Removal(b)) => {
                let mut removals = self.read(|s| s.removals.clone()).unwrap_or_default();
                removals.retain(|(sp, _)| *sp != space);
                removals.push((space, b.clone()));
                store.set_keyring_secret(REMOVALS, &parked_bytes(&removals))?;
            }
            Some(Applied::Parked(p)) => {
                let mut parked = self.read(|s| s.parked.clone()).unwrap_or_default();
                wait_once(&mut parked, space, p.to_bytes().map_err(|_| StoreError::Corrupt("key event".into()))?);
                store.set_keyring_secret(PARKED, &parked_bytes(&parked))?;
            }
            Some(Applied::Policy(p)) => {
                let mut all = self.read(|s| s.policies.clone()).unwrap_or_default();
                all.entry(space).or_default().take(p);
                store.set_keyring_secret(POLICIES, &crate::policy::to_bytes(&all))?;
            }
            Some(Applied::Child(p)) => {
                let mut children = self.read(|s| s.children.clone()).unwrap_or_default();
                wait_once(&mut children, space, p.clone());
                children.drain(..children.len().saturating_sub(MAX_CHILDREN));
                store.set_keyring_secret(CHILDREN, &parked_bytes(&children))?;
                self.write(|s| s.children = children);
            }
            None => {}
        }
        // Stored with the cursor: the entry it comes from isn't read again, also after a restart.
        let stepped = step.map(|step| self.stepped(space, step));
        if let Some(st) = &stepped {
            let (resync, due) = self.read(|s| (s.resync.clone(), s.wraps_due.clone())).unwrap_or_default();
            u.secrets = st.secrets(space, resync, due);
        }
        store.keyring_update(space, &u)?;
        let own = matches!(KeyPayload::from_bytes(payload), Ok(KeyPayload::Device(c))
            if c.account == self.account.identity_public());
        let mut changed = applied.is_some();
        let opens = matches!(applied, Some(Applied::Epoch(..) | Applied::Member(..)));
        let mut lifted = false;
        self.write(|s| {
            let c = s.cursors.entry(space).or_default();
            *c = (*c).max(seq);
            // A hold lifted: writes waiting on it can be sealed now, even if this event wasn't for this device.
            if s.holds.get(&space).is_some_and(|&upto| *c >= upto) {
                s.holds.remove(&space);
                lifted = true;
            }
            match applied {
                Some(Applied::Member(_, _, log)) => {
                    s.private.insert(space);
                    s.logs.insert(space, log);
                }
                Some(Applied::Device(d, k, by)) => {
                    if d != self.device_id && own {
                        s.top_up = true;
                    }
                    s.devices.insert((space, d), k);
                    s.certified_by.insert((space, d), by);
                }
                Some(Applied::Epoch(_, k)) => {
                    s.private.insert(space);
                    s.epochs.insert((space, k.epoch), k);
                }
                Some(Applied::Parked(p)) => {
                    if let Ok(b) = p.to_bytes() {
                        wait_once(&mut s.parked, space, b);
                    }
                }
                Some(Applied::Claim(b)) => s.claims.push((space, b)),
                Some(Applied::Reset(b)) => s.resets.push((space, b)),
                Some(Applied::Removal(b)) => {
                    s.removals.retain(|(sp, _)| *sp != space);
                    s.removals.push((space, b));
                }
                Some(Applied::Policy(p)) => s.policies.entry(space).or_default().take(&p),
                // Kept above.
                Some(Applied::Child(_)) | None => {}
            }
            if let Some(st) = &stepped {
                st.hold(space, s);
            }
        });
        // Back in step, or relaying: the next batch may be due.
        changed |= match &stepped {
            None => false,
            Some(Stepped::On(r)) => r.phase == Phase::Relaying,
            Some(Stepped::Done(_)) => true,
        };
        if matches!(&stepped, Some(Stepped::On(r)) if r.fork.is_some()) {
            // The engine reads the log again when the space is back to reading (`resyncing`).
            changed |= self.adopt_if_safe(store, space)?;
        }
        if given {
            self.keep_received(store, space, payload)?;
        }
        // The key or the log of a parent: what waited for it may open now.
        if opens && self.read(|s| !s.children.is_empty()).unwrap_or(false) {
            changed |= self.open_children(store)?;
        }
        if lifted {
            store.clear_key_hold(space)?;
            changed = true;
        }
        // The welcome or the group info this device can join the MLS group from: the key task fetches its tree now.
        #[cfg(feature = "mls")]
        if !changed && KeyPayload::is_mls_bytes(payload) {
            changed = self.mls_waits_for_tree(space);
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_foundation::SystemClock;
    use teisync_schema::Schema;

    use super::*;

    fn store() -> Store {
        Store::open_in_memory(Arc::new(Schema::from_toml("version = 1").unwrap()), Arc::new(SystemClock)).unwrap()
    }

    /// Feeds a keyring the events of `log` (seq = index + 1) it hasn't seen yet.
    fn catch_up(k: &StoreKeyring, store: &mut Store, space: SpaceId, log: &[Vec<u8>]) {
        let at = k.key_cursor(space).unwrap().0;
        feed(k, store, space, &log[at as usize..], at);
    }

    /// Feeds events to a keyring as the server would relay them.
    fn feed(k: &StoreKeyring, store: &mut Store, space: SpaceId, events: &[Vec<u8>], from: u64) -> u64 {
        let mut seq = from;
        for e in events {
            seq += 1;
            k.receive(store, space, Seq(seq), e).unwrap();
        }
        seq
    }

    /// The last handshake listed `space` (private) to the device of `st`.
    fn grant_private(st: &mut Store, space: SpaceId) {
        let g = SpaceGrant {
            space,
            kind: "notes".into(),
            mode: SpaceMode::Private,
            status: teisync_foundation::SpaceStatus::Active,
            role: 1,
            parent: None,
        };
        st.set_grants(teisync_foundation::AccountId::from_bytes([1; 16]), &[g]).unwrap();
    }

    /// A device whose first registration is on the way holds back what it seals, and pushes it once the server answered;
    /// one that registered before doesn't wait.
    #[test]
    fn sealed_changes_wait_for_the_first_registration() {
        use crate::{Action as Do, Event, Incoming, Outgoing, SyncEngine};
        let account = Arc::new(AccountKeys::generate().unwrap());
        for before in [false, true] {
            let schema = "version = 1\n[collections.note]\nid = 1\nfields = { body = { tag = 1, type = \"text\" } }";
            let schema = Arc::new(Schema::from_toml(schema).unwrap());
            let mut st = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
            let ring = Arc::new(StoreKeyring::open(&mut st, account.clone()).unwrap());
            let space = SpaceId::new_v7(1);
            feed(&ring, &mut st, space, &ring.create_events(space, 1).unwrap(), 0);
            if before {
                ring.set_pq_registered(&mut st).unwrap();
            }
            ring.await_registration();
            let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
            grant_private(&mut st, space);
            let welcome = Incoming::Welcome {
                server_ms: 1,
                account: teisync_foundation::AccountId::from_bytes([1; 16]),
                spaces: st.grants().unwrap(),
                feed: None,
                backend_epoch: [0; 16],
            };
            for ev in [Event::Start, Event::Connected, Event::Received(welcome)] {
                engine.handle(&mut st, 1, ev).unwrap();
            }
            let pushes = |out: Vec<Do>| out.iter().filter(|a| matches!(a, Do::Send(Outgoing::Push { .. }))).count();
            st.write(space, |w| w.create("note", [("body", "x".into())])).unwrap();
            let out = engine.handle(&mut st, 2, Event::LocalWrite(space)).unwrap();
            assert_eq!(pushes(out), usize::from(before), "registered before: {before}");
            assert_eq!(ring.registration_answered(), !before);
            let out = engine.handle(&mut st, 3, Event::KeysChanged).unwrap();
            assert_eq!(pushes(out), usize::from(!before), "registered before: {before}");
        }
    }

    /// Alice (admin) and Bob and Carol in a space; then Alice removes Bob, which starts epoch 1. Returns the log as
    /// the server had it before the removal, then the removal's events.
    fn with_removal(
        alice: &StoreKeyring,
        sa: &mut Store,
        bob: &StoreKeyring,
        carol: &StoreKeyring,
        space: SpaceId,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut log: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
        feed(alice, sa, space, &log, 0);
        for card in [bob.card().unwrap(), carol.card().unwrap()] {
            let add = alice.add_events(space, &card, 2).unwrap();
            feed(alice, sa, space, &add, log.len() as u64);
            log.extend(add);
        }
        let remove = alice.remove_events(space, bob.account.identity_public()).unwrap();
        feed(alice, sa, space, &remove, log.len() as u64);
        (log, remove)
    }

    /// A server that fakes a restore (a new backend epoch) and serves the log from before a removal can't make a
    /// device seal under a key the removed member holds: the device keeps what it verified and seals nothing there
    /// until the server's log has it again.
    #[test]
    fn a_faked_restore_seals_nothing_the_removed_member_holds() {
        let (mut sa, mut sb, mut sc) = (store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let (before, remove) = with_removal(&alice, &mut sa, &bob, &carol, space);
        let mut after = before.clone();
        after.extend(remove);
        catch_up(&carol, &mut sc, space, &after);
        assert_eq!(carol.current(space).unwrap().epoch, 1);

        // The fake: a new epoch, and the log before the removal, again and again.
        for _ in 0..2 {
            grant_private(&mut sc, space);
            carol.restore(&mut sc).unwrap();
            feed(&carol, &mut sc, space, &before, 0);
            assert_eq!(carol.caught_up(&mut sc, space).unwrap(), CaughtUp::Changed);
            assert_eq!(carol.relay_spaces(), vec![space], "it posts back what the server lacks");
            assert!(carol.current(space).is_none(), "nothing sealed, under epoch 0 least of all");
            assert!(carol.epoch(space, 1).is_some(), "the key it verified stays");
            assert!(carol.log(space).unwrap().member(&bob.account.identity_public()).is_none(), "Bob stays out");
        }
        // Even if the server took the relay and then lost the epoch's wraps: the pin holds.
        let relayed = carol.relay_events(space).unwrap().unwrap();
        assert_eq!(relayed.len(), 2, "the removal and the rotation, as Alice signed them");
    }

    /// A real restore lost Alice's removal of Bob and the new epoch. Carol's device (which didn't sign them) posts
    /// them back, then the key it was given; sealing resumes under epoch 1, and a new device of Carol's gets that key
    /// from the server alone. Bob gets nothing of it.
    #[test]
    fn a_lost_removal_heals_by_relay() {
        let (mut sa, mut sb, mut sc, mut sc2) = (store(), store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol_keys = Arc::new(AccountKeys::generate().unwrap());
        let carol = StoreKeyring::open(&mut sc, carol_keys.clone()).unwrap();
        let space = SpaceId::new_v7(2);
        let (before, remove) = with_removal(&alice, &mut sa, &bob, &carol, space);
        let mut after = before.clone();
        after.extend(remove);
        catch_up(&carol, &mut sc, space, &after);

        grant_private(&mut sc, space);
        carol.restore(&mut sc).unwrap();
        feed(&carol, &mut sc, space, &before, 0);
        assert_eq!(carol.caught_up(&mut sc, space).unwrap(), CaughtUp::Changed);
        let relayed = carol.relay_events(space).unwrap().unwrap();
        let mut server = before.clone();
        server.extend(relayed);
        catch_up(&carol, &mut sc, space, &server);
        assert_eq!(carol.relay_spaces(), vec![]);
        assert_eq!(carol.wrap_spaces(), vec![space], "its key for epoch 1 goes back");
        let wraps = carol.wrap_events(space);
        let kinds: Vec<_> = wraps
            .iter()
            .map(|w| match KeyPayload::from_bytes(w).unwrap() {
                KeyPayload::Epoch(w) => format!("key {}", w.epoch()),
                KeyPayload::Device(_) => "certificate".into(),
                _ => "other".into(),
            })
            .collect();
        assert_eq!(
            kinds,
            ["certificate", "key 0", "key 1"],
            "Alice's device certificate it verified, and its key of each epoch"
        );
        server.extend(wraps);
        carol.wraps_done(&mut sc, space).unwrap();
        catch_up(&carol, &mut sc, space, &server);
        assert_eq!(carol.current(space).unwrap().epoch, 1, "sealing again, under the epoch Bob doesn't hold");

        // A new device of Carol's, and Bob's, read the server's log alone.
        let carol2 = StoreKeyring::open(&mut sc2, carol_keys).unwrap();
        catch_up(&carol2, &mut sc2, space, &server);
        assert_eq!(carol2.current(space).unwrap().epoch, 1);
        catch_up(&bob, &mut sb, space, &server);
        assert!(
            bob.epoch(space, 1).is_none() && bob.log(space).unwrap().member(&bob.account.identity_public()).is_none()
        );
    }

    /// Reads the server's log as the engine does after a restore: up to its head, and once more when it asks to.
    fn read_again(k: &StoreKeyring, store: &mut Store, space: SpaceId, log: &[Vec<u8>]) {
        grant_private(store, space);
        k.restore(store).unwrap();
        for _ in 0..3 {
            while let Some(e) = log.get(usize::try_from(k.key_cursor(space).unwrap().0).unwrap()) {
                let at = k.key_cursor(space).unwrap().0;
                k.receive(store, space, Seq(at + 1), e).unwrap();
            }
            k.caught_up(store, space).unwrap();
        }
    }

    fn same_key(a: &StoreKeyring, b: &StoreKeyring, space: SpaceId) -> bool {
        let (a, b) = (a.current(space).unwrap(), b.current(space).unwrap());
        a.epoch == b.epoch && a.secret() == b.secret()
    }

    /// Alice's phone started an epoch (`start` false) or the space itself, which has a fixed id (`start` true), and
    /// Carol read it. A restore lost it, and Alice's laptop started it again with a key of its own. The phone and Carol's
    /// device see that the server has the other start, and take its key; the lost one is kept, never sealed with.
    #[test]
    fn an_epoch_started_again_after_a_restore_has_one_key() {
        for start in [false, true] {
            let alice = Arc::new(AccountKeys::generate().unwrap());
            let (mut s1, mut s2, mut sc) = (store(), store(), store());
            let phone = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
            let laptop = StoreKeyring::open(&mut s2, alice.clone()).unwrap();
            let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
            let space = SpaceId::new_v7(3);
            let begin = |k: &StoreKeyring, s: &mut Store| {
                let mut log = k.create_events(space, 1).unwrap();
                catch_up(k, s, space, &log);
                log.extend(k.add_events(space, &carol.card().unwrap(), 2).unwrap());
                catch_up(k, s, space, &log);
                log
            };
            let rotate = |k: &StoreKeyring| k.start_epoch(space, &mut k.log(space).unwrap()).unwrap().unwrap();
            let mut log = begin(&phone, &mut s1);
            let server = if start {
                begin(&laptop, &mut s2)
            } else {
                catch_up(&laptop, &mut s2, space, &log);
                let mut server = log.clone();
                log.extend(rotate(&phone));
                catch_up(&phone, &mut s1, space, &log);
                server.extend(rotate(&laptop));
                catch_up(&laptop, &mut s2, space, &server);
                server
            };
            catch_up(&carol, &mut sc, space, &log);
            assert!(same_key(&phone, &carol, space) && !same_key(&phone, &laptop, space));
            read_again(&phone, &mut s1, space, &server);
            read_again(&carol, &mut sc, space, &server);
            let epoch = u32::from(!start);
            for (k, s, account) in [(&phone, &mut s1, alice.clone()), (&carol, &mut sc, carol.account.clone())] {
                assert!(same_key(k, &laptop, space), "start: {start}");
                assert_eq!(k.read(|s| s.set_aside.len()).unwrap(), 1, "the lost key is kept");
                let again = StoreKeyring::open(s, account).unwrap();
                assert!(same_key(&again, &laptop, space), "also after a restart");
                assert_eq!(again.current(space).unwrap().epoch, epoch);
            }
        }
    }

    /// Entries a restored server lost go back as they were signed, the one that starts an epoch among them: nothing
    /// signs it again, so the devices that have it see no fork.
    #[test]
    fn an_entry_posted_back_after_a_restore_is_the_one_that_was_lost() {
        let (mut sa, mut sb) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(3);
        let mut log = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &log);
        log.extend(alice.add_events(space, &bob.card().unwrap(), 2).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        let mut server = log.clone();
        let rotate = alice.start_epoch(space, &mut alice.log(space).unwrap()).unwrap().unwrap();
        log.extend(rotate.clone());
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&bob, &mut sb, space, &log);

        read_again(&bob, &mut sb, space, &server);
        let back = bob.relay_events(space).unwrap().unwrap();
        assert_eq!(back, rotate[..1], "Alice's `Rotate`, byte for byte");
        server.extend(back);
        catch_up(&bob, &mut sb, space, &server);
        server.extend(bob.wrap_events(space));
        read_again(&alice, &mut sa, space, &server);
        assert!(same_key(&alice, &bob, space));
        assert!(alice.read(|s| s.set_aside.is_empty()).unwrap() && bob.read(|s| s.set_aside.is_empty()).unwrap());
    }

    /// After a restore the server's log forks from the device's where Alice had removed Bob: Dan got there first
    /// (adding Erin). The device keeps its log and seals nothing until the branch has Bob out, with an epoch started
    /// after; Alice's device (an admin) removes him there again, and then both take the branch.
    #[test]
    fn a_fork_seals_nothing_until_the_branch_removes_again() {
        let (mut sa, mut sb, mut sc, mut sd) = (store(), store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let dan = StoreKeyring::open(&mut sd, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(3);
        // Bob, Carol and Dan (an admin) are in before the backup.
        let mut before: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
        feed(&alice, &mut sa, space, &before, 0);
        for (card, role) in [(bob.card().unwrap(), 2), (carol.card().unwrap(), 2), (dan.card().unwrap(), ROLE_ADMIN)] {
            let add = alice.add_events(space, &card, role).unwrap();
            feed(&alice, &mut sa, space, &add, before.len() as u64);
            before.extend(add);
        }
        let remove = alice.remove_events(space, bob.account.identity_public()).unwrap();
        feed(&alice, &mut sa, space, &remove, before.len() as u64);
        let mut after = before.clone();
        after.extend(remove);
        for (k, st) in [(&carol, &mut sc), (&dan, &mut sd)] {
            catch_up(k, st, space, &after);
        }
        assert_eq!(carol.current(space).unwrap().epoch, 1);

        // The restored server: the backup, then Dan's rotation at the removal's place (Dan's device never saw it).
        let (mut sd2, dan_keys) = (store(), dan.account.clone());
        let dan2 = StoreKeyring::open(&mut sd2, dan_keys).unwrap();
        catch_up(&dan2, &mut sd2, space, &before);
        let erin = AccountKeys::generate().unwrap();
        let rotate = dan2.add_events(space, &AccountCard::new(&erin).unwrap(), 2).unwrap();
        let mut server = before.clone();
        server.extend(rotate);
        for (k, st) in [(&alice, &mut sa), (&carol, &mut sc)] {
            grant_private(st, space);
            k.restore(st).unwrap();
            feed(k, st, space, &server, 0);
            assert_eq!(k.caught_up(st, space).unwrap(), CaughtUp::Changed, "forked: it waits");
            assert!(k.current(space).is_none(), "nothing sealed");
            assert!(k.log(space).unwrap().member(&bob.account.identity_public()).is_none(), "its log stays");
        }
        assert_eq!(carol.removal_requests(), vec![], "Carol isn't an admin");
        assert_eq!(alice.removal_requests(), vec![(space, bob.account.identity_public())], "Alice removes him again");

        // Alice's removal on the branch, with an epoch newer than any key the devices hold: both take the branch, and
        // read the log again for the new key.
        let again = alice.remove_events(space, bob.account.identity_public()).unwrap();
        let from = server.len() as u64;
        server.extend(again.clone());
        for (k, st) in [(&alice, &mut sa), (&carol, &mut sc)] {
            feed(k, st, space, &again, from);
            assert_eq!(k.resyncing(), vec![space], "took the branch: reading it again");
            feed(k, st, space, &server, 0);
            assert_eq!(k.caught_up(st, space).unwrap(), CaughtUp::Changed);
            let epoch = k.current(space).unwrap().epoch;
            assert_eq!(epoch, 2, "the epoch the branch started after removing Bob again");
            assert!(k.epoch(space, 1).is_none(), "the left lineage's key is set aside, never sealed with");
            assert!(k.epoch(space, 0).is_some());
            assert!(k.log(space).unwrap().member(&bob.account.identity_public()).is_none());
        }
    }

    /// Signs `action` by `who` on top of `log`, applies it, and returns it as a key event.
    fn signed(log: &mut Log, who: &AccountKeys, action: Action) -> Vec<u8> {
        let e = log.sign(who, action).unwrap();
        log.apply(e.clone()).unwrap();
        KeyPayload::Member(e).to_bytes().unwrap()
    }

    /// A removed or demoted admin, working with the server, signs a branch from before its removal: it adds an
    /// account it controls as an admin, leaves, and that account starts an epoch. Carol's device never takes it and
    /// never seals under its epochs; the same shape signed by Alice, still an admin by Carol's log, is taken.
    #[test]
    fn a_fork_signed_by_whom_the_device_saw_lose_rights_is_never_taken() {
        for demote in [false, true] {
            let (mut sa, mut sc) = (store(), store());
            let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
            let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
            let bob = AccountKeys::generate().unwrap();
            let puppet = AccountKeys::generate().unwrap();
            let space = SpaceId::new_v7(4);
            // Bob (an admin) and Carol are in before the backup.
            let mut before: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
            feed(&alice, &mut sa, space, &before, 0);
            for (card, role) in [(AccountCard::new(&bob).unwrap(), ROLE_ADMIN), (carol.card().unwrap(), 2)] {
                let add = alice.add_events(space, &card, role).unwrap();
                feed(&alice, &mut sa, space, &add, before.len() as u64);
                before.extend(add);
            }
            // After it, lost by the restore: Alice removes Bob (with a new epoch), or demotes him to a writer.
            let lost = if demote {
                alice.set_role_events(space, bob.identity_public(), 2, &[1, 2]).unwrap()
            } else {
                alice.remove_events(space, bob.identity_public()).unwrap()
            };
            let mut after = before.clone();
            after.extend(lost);
            catch_up(&carol, &mut sc, space, &after);

            // The server's branch, by Bob: his puppet as an admin, his leave, the puppet's new epoch.
            let mut branch =
                Log::replay(space, carol.log(space).unwrap().entries()[..before_len(&before)].to_vec()).unwrap();
            let mut server = before.clone();
            server.push(signed(
                &mut branch,
                &bob,
                Action::Add { account: puppet.identity_public(), boxk: puppet.box_public(), role: ROLE_ADMIN },
            ));
            server.push(signed(&mut branch, &bob, Action::Leave));
            let next = branch.epoch() + 5;
            server.push(signed(&mut branch, &puppet, Action::Rotate { epoch: next }));
            grant_private(&mut sc, space);
            carol.restore(&mut sc).unwrap();
            feed(&carol, &mut sc, space, &server, 0);
            assert_eq!(carol.caught_up(&mut sc, space).unwrap(), CaughtUp::Changed, "forked, and it stays so");
            assert!(carol.current(space).is_none(), "nothing sealed (demoted: {demote})");
            assert!(carol.resyncing().is_empty(), "the branch isn't taken");
            assert_eq!(carol.relay_spaces(), vec![], "a fork, not a server behind");
            assert!(carol.settling());
            assert_eq!(carol.log(space).unwrap().len(), before_len(&after), "its own log stays");

            // The same shape by Alice, an admin by Carol's log, removing Bob again: taken.
            let mut branch =
                Log::replay(space, carol.log(space).unwrap().entries()[..before_len(&before)].to_vec()).unwrap();
            let mut server = before.clone();
            server.push(signed(
                &mut branch,
                &alice.account,
                Action::Add { account: puppet.identity_public(), boxk: puppet.box_public(), role: ROLE_ADMIN },
            ));
            server.push(signed(&mut branch, &alice.account, Action::Remove { account: bob.identity_public() }));
            let next = branch.epoch() + 5;
            server.push(signed(&mut branch, &alice.account, Action::Rotate { epoch: next }));
            let (mut sc2, carol2_keys) = (store(), carol.account.clone());
            let carol2 = StoreKeyring::open(&mut sc2, carol2_keys).unwrap();
            catch_up(&carol2, &mut sc2, space, &after);
            grant_private(&mut sc2, space);
            carol2.restore(&mut sc2).unwrap();
            feed(&carol2, &mut sc2, space, &server, 0);
            assert_eq!(carol2.caught_up(&mut sc2, space).unwrap(), CaughtUp::Reread, "taken (demoted: {demote})");
            assert!(carol2.log(space).unwrap().member(&bob.identity_public()).is_none());
        }
    }

    /// A branch that keeps an admin this device saw demoted (who signs nothing on it) stays locked until an admin
    /// demotes it there again; an honest entry by a removed admin that never saw its removal (its own rotation) doesn't
    /// lock the space for good once an admin removes it again with a newer epoch.
    #[test]
    fn a_fork_keeps_a_lost_demotion_and_takes_honest_entries_of_the_removed() {
        for demote in [true, false] {
            let (mut sa, mut sc) = (store(), store());
            let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
            let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
            let (bob, dan) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
            let space = SpaceId::new_v7(5);
            let mut before: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
            feed(&alice, &mut sa, space, &before, 0);
            for (card, role) in [(AccountCard::new(&bob).unwrap(), ROLE_ADMIN), (carol.card().unwrap(), 2)] {
                let add = alice.add_events(space, &card, role).unwrap();
                feed(&alice, &mut sa, space, &add, before.len() as u64);
                before.extend(add);
            }
            let lost = if demote {
                alice.set_role_events(space, bob.identity_public(), 2, &[1, 2]).unwrap()
            } else {
                alice.remove_events(space, bob.identity_public()).unwrap()
            };
            let mut after = before.clone();
            after.extend(lost);
            catch_up(&carol, &mut sc, space, &after);
            let mut branch =
                Log::replay(space, carol.log(space).unwrap().entries()[..before_len(&before)].to_vec()).unwrap();
            let mut server = before.clone();
            if demote {
                // Alice adds Dan; Bob, still an admin there, signs nothing.
                server.push(signed(
                    &mut branch,
                    &alice.account,
                    Action::Add { account: dan.identity_public(), boxk: dan.box_public(), role: 2 },
                ));
            } else {
                // Bob, who never saw his removal, starts an epoch.
                let next = branch.epoch() + 1;
                server.push(signed(&mut branch, &bob, Action::Rotate { epoch: next }));
            }
            let open = |server: &[Vec<u8>]| {
                let mut st = store();
                let k = StoreKeyring::open(&mut st, carol.account.clone()).unwrap();
                catch_up(&k, &mut st, space, &after);
                grant_private(&mut st, space);
                k.restore(&mut st).unwrap();
                feed(&k, &mut st, space, server, 0);
                let caught = k.caught_up(&mut st, space).unwrap();
                (k, caught)
            };
            let (k, caught) = open(&server);
            assert_eq!(caught, CaughtUp::Changed, "locked (demoted: {demote})");
            assert!(k.current(space).is_none());
            let want =
                if demote { vec![(bob.identity_public(), Some(2))] } else { vec![(bob.identity_public(), None)] };
            assert_eq!(k.fork_over(space), want, "what an admin puts right there");

            // Alice puts it right on the branch: demotes Bob again, or removes him with a newer epoch.
            if demote {
                server.push(signed(
                    &mut branch,
                    &alice.account,
                    Action::SetRole { account: bob.identity_public(), role: 2 },
                ));
            } else {
                server.push(signed(&mut branch, &alice.account, Action::Remove { account: bob.identity_public() }));
                let next = branch.epoch() + 1;
                server.push(signed(&mut branch, &alice.account, Action::Rotate { epoch: next }));
            }
            let (k, caught) = open(&server);
            assert_eq!(caught, CaughtUp::Reread, "taken (demoted: {demote})");
            assert!(k.log(space).unwrap().member(&bob.identity_public()).is_none_or(|m| m.role == 2));
        }
    }

    /// A lost demotion of a writer to a reader, with the epoch it started: the branch is taken only once an admin
    /// gives the role back there and an epoch starts after it.
    #[test]
    fn a_fork_waits_for_a_lost_narrowing_and_its_epoch() {
        let (mut sa, mut sc) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let (dan, erin) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let space = SpaceId::new_v7(6);
        let mut before: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
        feed(&alice, &mut sa, space, &before, 0);
        for (card, role) in [(AccountCard::new(&dan).unwrap(), 2), (carol.card().unwrap(), 2)] {
            let add = alice.add_events(space, &card, role).unwrap();
            feed(&alice, &mut sa, space, &add, before.len() as u64);
            before.extend(add);
        }
        // Dan goes from writer to reader (role 3 doesn't write): a new epoch, lost by the restore.
        let lost = alice.set_role_events(space, dan.identity_public(), 3, &[1, 2]).unwrap();
        assert_eq!(before_len(&lost), 2, "the role change and its epoch");
        let mut after = before.clone();
        after.extend(lost);
        catch_up(&carol, &mut sc, space, &after);
        let mut branch =
            Log::replay(space, carol.log(space).unwrap().entries()[..before_len(&before)].to_vec()).unwrap();
        let mut server = before.clone();
        server.push(signed(
            &mut branch,
            &alice.account,
            Action::Add { account: erin.identity_public(), boxk: erin.box_public(), role: 2 },
        ));
        let open = |server: &[Vec<u8>]| {
            let mut st = store();
            let k = StoreKeyring::open(&mut st, carol.account.clone()).unwrap();
            catch_up(&k, &mut st, space, &after);
            grant_private(&mut st, space);
            k.restore(&mut st).unwrap();
            feed(&k, &mut st, space, server, 0);
            let caught = k.caught_up(&mut st, space).unwrap();
            (k, caught)
        };
        let (k, caught) = open(&server);
        assert_eq!(caught, CaughtUp::Changed, "locked");
        assert_eq!(k.fork_over(space), vec![(dan.identity_public(), Some(3))]);
        server.push(signed(&mut branch, &alice.account, Action::SetRole { account: dan.identity_public(), role: 3 }));
        let (k, caught) = open(&server);
        assert_eq!(caught, CaughtUp::Changed, "the role is back, but no epoch after it yet");
        assert_eq!(k.fork_over(space), vec![]);
        let next = branch.epoch() + 1;
        server.push(signed(&mut branch, &alice.account, Action::Rotate { epoch: next }));
        let (k, caught) = open(&server);
        assert_eq!(caught, CaughtUp::Reread, "taken");
        assert_eq!(k.log(space).unwrap().member(&dan.identity_public()).unwrap().role, 3);
    }

    /// The number of membership entries in a list of key events.
    fn before_len(events: &[Vec<u8>]) -> usize {
        events.iter().filter(|e| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Member(_)))).count()
    }

    /// Only spaces the last handshake listed read again; one whose key log the server refuses (the account isn't in
    /// it there) keeps reading for when it is let back in, but no longer keeps its place in the grants.
    #[test]
    fn a_restore_reads_listed_spaces_and_a_refusal_lets_go_of_the_grant() {
        let (mut sa, mut sb) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let (space, gone) = (SpaceId::new_v7(3), SpaceId::new_v7(4));
        let events = alice.create_events(space, 1).unwrap();
        feed(&alice, &mut sa, space, &events, 0);
        // Bob's space, which Alice was in and was removed from.
        let mut log = bob.create_events(gone, 1).unwrap();
        feed(&bob, &mut sb, gone, &log, 0);
        let add = bob.add_events(gone, &alice.card().unwrap(), 2).unwrap();
        feed(&bob, &mut sb, gone, &add, log.len() as u64);
        log.extend(add);
        let out = bob.remove_events(gone, alice.account.identity_public()).unwrap();
        feed(&bob, &mut sb, gone, &out, log.len() as u64);
        log.extend(out);
        catch_up(&alice, &mut sa, gone, &log);
        assert!(alice.log(gone).is_some());
        assert_eq!(alice.restore(&mut sa).unwrap(), vec![space], "a space it left keeps its log, and isn't read");
        assert_eq!(alice.settling_spaces(), vec![space]);
        alice.key_refused(&mut sa, space).unwrap();
        assert_eq!((alice.settling_spaces(), alice.resyncing()), (vec![], vec![space, gone]));
        assert!(alice.current(space).is_none());
    }

    /// A device was reading the key log of a space its account had just been added to when the server was restored: the
    /// entry that names the account hadn't come yet, nor a handshake that lists the space. The log is read again from
    /// the start too: the restored server may have other events at the seqs the device is past.
    #[test]
    fn a_restore_reads_a_log_again_that_doesnt_name_the_account_yet() {
        let (mut sa, mut sb) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(3);
        let mut log = alice.create_events(space, 1).unwrap();
        feed(&alice, &mut sa, space, &log, 0);
        let lost = alice.device_event(1).unwrap();
        feed(&bob, &mut sb, space, &[&log[..], &[lost]].concat(), 0);
        assert!(bob.log(space).unwrap().member(&bob.account.identity_public()).is_none());

        // The server lost the certificate, and has the entry that adds Bob in its place.
        log.extend(alice.add_events(space, &bob.card().unwrap(), 2).unwrap());
        assert_eq!(bob.restore(&mut sb).unwrap(), vec![space]);
        catch_up(&bob, &mut sb, space, &log);
        bob.caught_up(&mut sb, space).unwrap();
        assert!(bob.log(space).unwrap().member(&bob.account.identity_public()).is_some());
        assert!(bob.current(space).is_some() && !bob.resyncing().contains(&space));
    }

    /// Bob left a space; then the server was restored to before that, and an admin's device removed him again and added
    /// him back, all below the seq his device had read to. It asks for nothing after a restore, however many there are,
    /// and once he is let back in it reads the log from the start.
    #[test]
    fn a_restore_leaves_a_space_the_account_left_until_it_is_let_back_in() {
        for reopened in [false, true] {
            let (mut sa, mut sb) = (store(), store());
            let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
            let account = Arc::new(AccountKeys::generate().unwrap());
            let bob = StoreKeyring::open(&mut sb, account.clone()).unwrap();
            let space = SpaceId::new_v7(3);
            let mut log = alice.create_events(space, 1).unwrap();
            catch_up(&alice, &mut sa, space, &log);
            log.extend(alice.add_events(space, &bob.card().unwrap(), 2).unwrap());
            catch_up(&alice, &mut sa, space, &log);
            let out = alice.remove_events(space, bob.account.identity_public()).unwrap();
            // The server lost these certificates; the removal came back before Bob's device was here again.
            let lost: Vec<_> = (0..8).map(|_| alice.device_event(1).unwrap()).collect();
            let head = feed(&bob, &mut sb, space, &[&log[..], &lost, &out].concat(), 0);
            bob.hold(&mut sb, space, Seq(head)).unwrap(); // for the seq its own last post got
            assert!(bob.log(space).unwrap().member(&bob.account.identity_public()).is_none());
            for _ in 0..2 {
                assert_eq!(bob.restore(&mut sb).unwrap(), []);
                assert_eq!(bob.settling_spaces(), [], "nothing is asked of the server");
                assert_eq!(bob.recert_spaces(), []);
            }
            let bob = if reopened { StoreKeyring::open(&mut sb, account).unwrap() } else { bob };
            assert_eq!(bob.settling_spaces(), []);

            log.extend(out);
            catch_up(&alice, &mut sa, space, &log);
            log.extend(alice.add_events(space, &bob.card().unwrap(), 2).unwrap());
            catch_up(&alice, &mut sa, space, &log);
            catch_up(&bob, &mut sb, space, &log);
            bob.caught_up(&mut sb, space).unwrap();
            let (a, b) = (alice.current(space).unwrap(), bob.current(space).unwrap());
            assert!(a.epoch == b.epoch && a.secret() == b.secret());
        }
    }

    /// A restore lost Bob's addition, a list dropped the space, and the admin added Carol before he let Bob in again: the
    /// server's log forks from the one Bob's device kept. It reads that log from the start and follows it.
    #[test]
    fn a_space_dropped_while_it_settled_follows_the_log_the_account_is_let_back_in_on() {
        let [mut sa, mut sr, mut sb] = [(); 3].map(|()| store());
        let account = Arc::new(AccountKeys::generate().unwrap());
        let alice = StoreKeyring::open(&mut sa, account.clone()).unwrap();
        let restored = StoreKeyring::open(&mut sr, account).unwrap();
        let bob_keys = Arc::new(AccountKeys::generate().unwrap());
        let bob = StoreKeyring::open(&mut sb, bob_keys.clone()).unwrap();
        let carol = AccountKeys::generate().unwrap();
        let space = SpaceId::new_v7(3);
        let mut server = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &server);
        catch_up(&restored, &mut sr, space, &server);
        let lost = alice.add_events(space, &bob.card().unwrap(), 2).unwrap();
        catch_up(&bob, &mut sb, space, &[&server[..], &lost].concat());
        assert_eq!(bob.current(space).unwrap().epoch, 0);

        assert_eq!(bob.restore(&mut sb).unwrap(), vec![space]);
        assert!(!bob.out_of(space));
        bob.key_refused(&mut sb, space).unwrap();
        bob.resync_dropped(&mut sb, space).unwrap();
        assert!(bob.out_of(space) && bob.settling_spaces().is_empty() && bob.recert_spaces().is_empty());
        drop(bob);
        let bob = StoreKeyring::open(&mut sb, bob_keys).unwrap();
        assert!(bob.out_of(space), "also after a restart");

        for card in [AccountCard::new(&carol).unwrap(), bob.card().unwrap()] {
            server.extend(restored.add_events(space, &card, 2).unwrap());
            catch_up(&restored, &mut sr, space, &server);
        }
        server.extend(restored.remove_events(space, carol.identity_public()).unwrap());
        catch_up(&restored, &mut sr, space, &server);
        catch_up(&bob, &mut sb, space, &server);
        assert_eq!(bob.caught_up(&mut sb, space).unwrap(), CaughtUp::Reread, "it took the server's branch");
        catch_up(&bob, &mut sb, space, &server);
        bob.caught_up(&mut sb, space).unwrap();
        let (a, b) = (restored.current(space).unwrap(), bob.current(space).unwrap());
        assert!(a.epoch == 1 && b.epoch == 1 && a.secret() == b.secret());
        assert!(!bob.out_of(space));
    }

    /// A member of a family reads its bikes' logs without being named there. Out of the family, its device doesn't ask
    /// for them after a restore; in it, it does.
    #[test]
    fn a_restore_leaves_the_children_of_a_parent_the_account_left() {
        let [mut alice, mut bob] = [(); 2].map(|()| Dev::new());
        let (family, bike) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let both = [family, bike];
        let mut logs = Logs::default();
        for s in both {
            logs.post(s, alice.ring.create_events(s, 1).unwrap());
        }
        alice.sync(&logs, &both);
        logs.post(bike, alice.ring.attach_events(bike, family).unwrap());
        alice.sync(&logs, &both);
        logs.post(family, alice.ring.add_events(family, &bob.ring.card().unwrap(), 2).unwrap());
        alice.sync(&logs, &both);
        bob.sync(&logs, &both);
        assert!(bob.key(bike).is_some());
        assert!(!bob.ring.log(bike).unwrap().entries().iter().any(|e| e.names(&bob.id())));
        logs.post(family, alice.ring.remove_events(family, bob.id()).unwrap());
        bob.sync(&logs, &[family]);
        assert_eq!(bob.ring.restore(&mut bob.store).unwrap(), []);
        assert_eq!(bob.ring.settling_spaces(), []);
        assert!(both.iter().all(|s| bob.ring.out_of(*s)));
        assert_eq!(alice.ring.restore(&mut alice.store).unwrap(), both);
        assert!(both.iter().all(|s| !alice.ring.out_of(*s)));
    }

    #[test]
    fn a_space_opened_private_stays_pending_across_a_restart_until_its_log_arrives() {
        let (mut s1, mut s2) = (store(), store());
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let (space, other) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let d1 = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
        assert!(!d1.is_private(space) && d1.pending_starts().is_empty());
        d1.open_private(&mut s1, space).unwrap();
        d1.open_private(&mut s1, space).unwrap();
        d1.open_private(&mut s1, other).unwrap();
        assert!(d1.is_private(space) && d1.current(space).is_none(), "writes wait for a key, never go out plain");
        assert_eq!(d1.pending_starts(), [(space, false), (other, false)], "once each, however often it's opened");

        // A restart before the first connection: still private, still pending.
        drop(d1);
        let d1 = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
        assert!(d1.is_private(space) && d1.start_pending(space));
        assert_eq!(d1.pending_starts(), [(space, false), (other, false)]);

        // Another device of the account started the log: it arrives here, and the start is done.
        let d2 = StoreKeyring::open(&mut s2, alice.clone()).unwrap();
        let events = d2.create_events(space, 1).unwrap();
        feed(&d1, &mut s1, space, &events, 0);
        assert!(d1.holds_any_key(space) && d1.current(space).is_some());
        assert_eq!(d1.pending_starts(), [(space, true), (other, false)]);
        d1.drop_start(&mut s1, space).unwrap();
        assert_eq!(d1.pending_starts(), [(other, false)]);
        assert!(!d1.holds_any_key(other));

        // Stored: a restart keeps only what is still pending.
        drop(d1);
        let d1 = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
        assert_eq!(d1.pending_starts(), [(other, false)]);
        assert!(d1.is_private(other) && !d1.start_pending(space));

        // A handshake lists `other` as readable: with no key, no log and nothing waiting, it is plain here again (for
        // good), and the start stays as the record that it was asked for. A private grant changes nothing.
        let grant = |space, mode| SpaceGrant {
            space,
            kind: "notes".into(),
            mode,
            status: teisync_foundation::SpaceStatus::Active,
            role: 1,
            parent: None,
        };
        d1.granted(&mut s1, &[grant(other, SpaceMode::Private)]).unwrap();
        assert!(d1.is_private(other));
        d1.granted(&mut s1, &[grant(other, SpaceMode::Readable)]).unwrap();
        assert!(!d1.is_private(other) && d1.start_pending(other));
        drop(d1);
        let d1 = StoreKeyring::open(&mut s1, alice).unwrap();
        assert!(!d1.is_private(other) && d1.start_pending(other));
    }

    /// A space this device created or started stays private whatever it is listed as, also after a restart, when the app
    /// opens it too, and once its start is dropped.
    #[test]
    fn a_space_started_here_stays_private_whatever_it_is_listed_as() {
        let alice = Arc::new(AccountKeys::generate().unwrap());
        for created in [true, false] {
            for mode in [SpaceMode::Readable, SpaceMode::Server] {
                let mut s = store();
                let mut d = StoreKeyring::open(&mut s, alice.clone()).unwrap();
                let space = SpaceId::new_v7(1);
                let status = teisync_foundation::SpaceStatus::Active;
                let grant = SpaceGrant { space, kind: "notes".into(), mode, status, role: 1, parent: None };
                d.start_private(&mut s, space, created).unwrap();
                for step in 0..3 {
                    d.granted(&mut s, std::slice::from_ref(&grant)).unwrap();
                    assert!(d.is_private(space) && d.current(space).is_none(), "{created} {mode:?} {step}");
                    assert_eq!(d.pending_starts(), [(space, false)]);
                    match step {
                        0 => d.open_private(&mut s, space).unwrap(),
                        1 => d.start_private(&mut s, space, false).unwrap(),
                        _ => d.drop_start(&mut s, space).unwrap(),
                    }
                    d = StoreKeyring::open(&mut s, alice.clone()).unwrap();
                }
                d.granted(&mut s, std::slice::from_ref(&grant)).unwrap();
                assert!(d.is_private(space) && d.pending_starts().is_empty());
            }
        }
    }

    /// The log of a space this account created starts with the account's own entry: another's log for it, with a key for
    /// this account, counts for nothing. One that another device of the account started does.
    #[test]
    fn a_created_space_takes_no_log_that_another_account_started() {
        let (mut sa, mut s2, mut sm) = (store(), store(), store());
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let d1 = StoreKeyring::open(&mut sa, alice.clone()).unwrap();
        let mallory = StoreKeyring::open(&mut sm, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let mut other = mallory.create_events(space, 1).unwrap();
        feed(&mallory, &mut sm, space, &other, 0);
        other.extend(mallory.add_events(space, &d1.card().unwrap(), 2).unwrap());
        d1.start_private(&mut sa, space, true).unwrap();
        let d1 = StoreKeyring::open(&mut sa, alice.clone()).unwrap();
        feed(&d1, &mut sa, space, &other, 0);
        assert!(d1.log(space).is_none() && d1.current(space).is_none() && !d1.holds_any_key(space));
        assert_eq!(d1.pending_starts(), [(space, false)]);
        let d2 = StoreKeyring::open(&mut s2, alice).unwrap();
        feed(&d1, &mut sa, space, &d2.create_events(space, 1).unwrap(), other.len() as u64);
        assert!(d1.current(space).is_some());
        assert_eq!(d1.pending_starts(), [(space, true)]);
    }

    /// Another device of the account moved to a new root key and started the space under it. This device read that log before
    /// it heard of the move: it takes it once it moved too.
    #[test]
    fn a_log_started_under_the_accounts_new_root_key_is_read_again_after_the_move() {
        use teisync_crypto::identity::IdentityChange;
        for created in [true, false] {
            let (mut s1, mut s2) = (store(), store());
            let alice = Arc::new(AccountKeys::generate().unwrap());
            let d1 = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
            let space = SpaceId::new_v7(1);
            d1.start_private(&mut s1, space, created).unwrap();
            let new = AccountKeys::generate().unwrap();
            let p1 = d1.device.public();
            let to = [(s1.device_id(), Recipient { boxk: p1.boxk, pq: p1.pq })];
            let change = IdentityChange::new(&alice, &new, &to, 7).unwrap();
            let moved = Arc::new(AccountKeys::from_root(new.root().clone()));
            let d2 = StoreKeyring::open(&mut s2, moved).unwrap();
            let log = d2.create_events(space, 1).unwrap();
            feed(&d2, &mut s2, space, &log, 0);
            feed(&d1, &mut s1, space, &log, 0);
            assert!(d1.current(space).is_none());
            d1.adopt_identity(&mut s1, &new, change.link()).unwrap();
            let d1 = StoreKeyring::open(&mut s1, Arc::new(new)).unwrap();
            catch_up(&d1, &mut s1, space, &log);
            assert!(d1.current(space).is_some_and(|k| k.secret() == d2.current(space).unwrap().secret()), "{created}");
        }
    }

    /// A space that was private here before the app opens it (an earlier version created it, say) stays so whatever it is
    /// listed as. One that was never created is as if it had never been started, unless writes wait in it.
    #[test]
    fn a_private_space_the_app_opens_stays_private_and_one_never_created_leaves_nothing() {
        let schema = r#"
            version = 1
            [collections.note]
            id = 1
            fields = { body = { tag = 1, type = "text" } }
        "#;
        let schema = Arc::new(Schema::from_toml(schema).unwrap());
        let (mut s, space) = (Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap(), SpaceId::new_v7(1));
        let d = StoreKeyring::open(&mut s, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let (mode, status) = (SpaceMode::Readable, teisync_foundation::SpaceStatus::Active);
        let grant = SpaceGrant { space, kind: "notes".into(), mode, status, role: 1, parent: None };
        d.mark_private(&mut s, space).unwrap();
        d.open_private(&mut s, space).unwrap();
        d.granted(&mut s, &[grant]).unwrap();
        assert!(d.is_private(space) && d.start_pending(space));

        let other = SpaceId::new_v7(2);
        d.start_private(&mut s, other, true).unwrap();
        d.undo_start(&mut s, other).unwrap();
        let again = StoreKeyring::open(&mut s, d.account.clone()).unwrap();
        for d in [&d, &again] {
            assert!(!d.is_private(other) && !d.start_pending(other) && d.is_private(space));
        }

        let written = SpaceId::new_v7(3);
        d.start_private(&mut s, written, true).unwrap();
        let (_, waits) = s.write(written, |w| w.create("note", [("body", "waits".into())])).unwrap();
        d.undo_start(&mut s, written).unwrap();
        assert!(d.is_private(written) && !d.start_pending(written));
        s.discard_pending(&[waits.unwrap()]).unwrap();
        d.start_private(&mut s, written, true).unwrap();
        d.undo_start(&mut s, written).unwrap();
        assert!(!d.is_private(written));
    }

    #[test]
    fn a_new_root_key_moves_the_account_and_the_old_one_reads_nothing_new() {
        use teisync_crypto::identity::IdentityChange;
        // Bob's space; Alice is a writer with two devices (d1, d2) and a lost one (d3) that keeps the old root.
        let (mut sb, mut s1, mut s2, mut s3) = (store(), store(), store(), store());
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let d1 = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
        let d2 = StoreKeyring::open(&mut s2, alice.clone()).unwrap();
        let d3 = StoreKeyring::open(&mut s3, alice.clone()).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log: Vec<Vec<u8>> = bob.create_events(space, 1).unwrap();
        feed(&bob, &mut sb, space, &log, 0);
        let add = bob.add_events(space, &d1.card().unwrap(), 2).unwrap();
        feed(&bob, &mut sb, space, &add, log.len() as u64);
        log.extend(add);
        for (k, st) in [(&d1, &mut s1), (&d2, &mut s2), (&d3, &mut s3)] {
            catch_up(k, st, space, &log);
            assert_eq!(k.current(space).unwrap().epoch, 0);
        }
        let old_identity = alice.identity_public();

        // d1 locks everything: a new root, kept for d2 only.
        let new = AccountKeys::generate().unwrap();
        let p2 = d2.device.public();
        let change =
            IdentityChange::new(&alice, &new, &[(s2.device_id(), Recipient { boxk: p2.boxk, pq: p2.pq })], 7).unwrap();
        d1.stash_pending_root(&mut s1, &new).unwrap();
        assert_eq!(d1.pending_root(&s1).unwrap().unwrap().identity_public(), new.identity_public());
        let bad = IdentityChange::new(&new, &alice, &[], 7).unwrap();
        assert!(d1.adopt_identity(&mut s1, &new, bad.link()).is_err(), "a link that doesn't start here");
        d1.adopt_identity(&mut s1, &new, change.link()).unwrap();
        assert!(!d1.receive(&mut s1, space, Seq(99), &log[0]).unwrap(), "retired: takes nothing more");
        assert!(StoreKeyring::open(&mut s1, alice.clone()).is_err(), "sealed under the new vault now");
        let new = Arc::new(new);
        let d1 = StoreKeyring::open(&mut s1, new.clone()).unwrap();
        assert!(d1.pending_root(&s1).unwrap().is_none());
        assert_eq!(d1.epoch(space, 0).unwrap().secret(), d2.epoch(space, 0).unwrap().secret(), "history stays");
        assert!(d1.current(space).is_none(), "no sealing while the space names the old identity");
        assert_eq!(d1.stale_spaces(), vec![space]);

        // d2 takes the new root from the change and moves too.
        let got = change.open(&alice, s2.device_id(), &d2.device).unwrap();
        d2.adopt_identity(&mut s2, &got, change.link()).unwrap();
        let d2 = StoreKeyring::open(&mut s2, Arc::new(got)).unwrap();
        assert!(change.open(&alice, s3.device_id(), &d3.device).is_err(), "nothing for the lost device");

        // In the space: Repin, BindPq, Rotate, and the new epoch's keys.
        let rekey = d1.rekey_events(space).unwrap().unwrap();
        let from = log.len() as u64;
        log.extend(rekey.iter().cloned());
        for (k, st) in [(&bob, &mut sb), (&d1, &mut s1), (&d2, &mut s2), (&d3, &mut s3)] {
            feed(k, st, space, &rekey, from);
        }
        let moved: Vec<_> = bob.identity_changes(space).into_iter().map(|m| (m.old, m.new, m.signed, m.card)).collect();
        assert_eq!(moved, vec![(old_identity, new.identity_public(), true, None)]);
        assert!(d1.rekey_events(space).unwrap().is_none() && d1.stale_spaces().is_empty(), "done");
        assert!(d2.rekey_events(space).unwrap().is_none(), "the move was d1's; d2 has nothing to do");
        assert_eq!(d1.current(space).unwrap().epoch, 1);
        assert_eq!(bob.current(space).unwrap().secret(), d1.current(space).unwrap().secret());
        assert_eq!(d2.current(space).unwrap().secret(), d1.current(space).unwrap().secret());
        assert!(d3.epoch(space, 1).is_none(), "the old root opens nothing new");
        let m = bob.log(space).unwrap().member(&new.identity_public()).unwrap();
        assert_eq!(m.role, 2);

        // Device certificates (#188): the new identity certifies Alice's device again, and can't take Bob's.
        let certified = |id| bob.read(|s| s.certified_by.get(&(space, id)).copied()).flatten();
        let bob_cert = bob.device_event(8).unwrap();
        log.push(bob_cert);
        catch_up(&bob, &mut sb, space, &log);
        let again = d1.device_event(8).unwrap();
        let taken = KeyPayload::Device(new.certify(sb.device_id(), &d1.device.public(), 8)).to_bytes().unwrap();
        log.extend([again, taken]);
        catch_up(&bob, &mut sb, space, &log);
        assert_eq!(certified(s1.device_id()), Some(new.identity_public()), "the moved identity certifies its device");
        assert_eq!(certified(sb.device_id()), Some(bob.account().identity_public()), "and takes no one else's");
        assert_eq!(bob.device_public(space, sb.device_id()), Some(bob.device.public().sign));
    }

    /// Once the account's box key moved, a new space's log names the newest one, and its first key goes to that.
    #[test]
    fn a_new_space_starts_at_the_newest_box_key() {
        let mut sa = store();
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let me = alice.account.identity_public();
        for moves in 0..3u32 {
            if moves > 0 {
                alice.rotate_box(&mut sa, &[]).unwrap();
            }
            let newest = alice.box_recipient();
            assert_eq!(newest.boxk == alice.account.box_public(), moves == 0);
            let space = SpaceId::new_v7(u64::from(moves) + 1);
            let created = alice.create_events(space, 1).unwrap();
            feed(&alice, &mut sa, space, &created, 0);
            let wraps = created.iter().filter_map(|e| match KeyPayload::from_bytes(e).unwrap() {
                KeyPayload::Epoch(w) => Some((w.to(), w.recipient())),
                _ => None,
            });
            assert_eq!(wraps.collect::<Vec<_>>(), [(me, newest.boxk)]);
            let log = alice.log(space).unwrap();
            assert_eq!((log.member(&me).unwrap().boxk, log.epoch()), (newest.boxk, 0));
            assert_eq!(log.recipient(&me), Some(newest));
            assert_eq!(alice.current(space).unwrap().epoch, 0);
            assert!(!alice.stale_spaces().contains(&space), "nothing is left to move there");
        }
    }

    #[test]
    fn a_revoked_device_gets_no_key_of_the_next_epoch() {
        // Bob's space; Alice is a writer with three devices, and revokes the third.
        let (mut sb, mut s1, mut s2, mut s3) = (store(), store(), store(), store());
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let d1 = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
        let d2 = StoreKeyring::open(&mut s2, alice.clone()).unwrap();
        let d3 = StoreKeyring::open(&mut s3, alice.clone()).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log: Vec<Vec<u8>> = bob.create_events(space, 1).unwrap();
        feed(&bob, &mut sb, space, &log, 0);
        let add = bob.add_events(space, &d1.card().unwrap(), 2).unwrap();
        feed(&bob, &mut sb, space, &add, log.len() as u64);
        log.extend(add);
        for (k, st) in [(&d1, &mut s1), (&d2, &mut s2), (&d3, &mut s3)] {
            feed(k, st, space, &log, 0);
            assert_eq!(k.current(space).unwrap().epoch, 0);
        }
        let old = d1.current(space).unwrap();

        // Alice isn't an admin: she moves her box and starts epoch 1 herself.
        let p2 = d2.device.public();
        let ab = d1.rotate_box(&mut s1, &[(s2.device_id(), Recipient { boxk: p2.boxk, pq: p2.pq })]).unwrap();
        assert_eq!(ab.hybrid_for(s2.device_id()), Some(true), "d2's certificate has an ML-KEM key");
        assert_eq!((ab.generation(), d1.box_generation()), (1, 1));
        assert_eq!(d1.card().unwrap().boxk(), ab.boxk());
        assert_eq!(d1.stale_spaces(), vec![space]);
        let rekey = d1.rekey_events(space).unwrap().unwrap();
        let from = log.len() as u64;
        log.extend(rekey.iter().cloned());
        for (k, st) in [(&bob, &mut sb), (&d1, &mut s1), (&d2, &mut s2), (&d3, &mut s3)] {
            feed(k, st, space, &rekey, from);
        }
        assert!(d1.rekey_events(space).unwrap().is_none(), "done");
        assert_eq!(d1.current(space).unwrap().epoch, 1);
        assert_eq!(bob.current(space).unwrap().secret(), d1.current(space).unwrap().secret(), "bob gets it");

        // The device Alice kept waits for her box, then opens the new epoch; the revoked one never does.
        // Meanwhile it seals nothing: the key it holds, epoch 0's, is the revoked device's too (#188).
        assert!(d2.wants_box() && d2.current(space).is_none() && d2.epoch(space, 0).is_some());
        assert!(d2.stale_spaces().is_empty() && d2.rekey_events(space).unwrap().is_none(), "behind, not stale");
        assert!(d2.add_box(&mut s2, &ab).unwrap());
        assert!(!d2.wants_box());
        assert_eq!(d2.current(space).unwrap().secret(), d1.current(space).unwrap().secret());
        assert!(d3.add_box(&mut s3, &ab).is_err(), "no grant for the revoked device");
        assert!(d3.current(space).is_none(), "the revoked device seals nothing: its key is behind the log");
        assert!(d3.epoch(space, 0).is_some() && d3.epoch(space, 1).is_none());
        // Old history stays readable on the devices that remain.
        assert_eq!(d2.epoch(space, 0).unwrap().secret(), old.secret());

        // Bob rotates later (he removes nobody but invites without history): his wrap goes to Alice's new box.
        let carol = AccountKeys::generate().unwrap();
        let inv = bob.invite_events(space, &AccountCard::new(&carol).unwrap(), 2, false).unwrap();
        let from = log.len() as u64;
        for (k, st) in [(&bob, &mut sb), (&d2, &mut s2), (&d3, &mut s3)] {
            feed(k, st, space, &inv, from);
        }
        assert_eq!(d2.current(space).unwrap().epoch, 2);
        assert!(d3.epoch(space, 2).is_none(), "the revoked device can't open it either");

        // A restart keeps the box keys; a wrap waiting for a box survives one too.
        let again = StoreKeyring::open(&mut s2, alice.clone()).unwrap();
        assert_eq!((again.box_generation(), again.box_public()), (1, ab.boxk()));
        assert_eq!(again.current(space).unwrap().epoch, 2);
        let reopened = StoreKeyring::open(&mut s3, alice).unwrap();
        assert!(reopened.wants_box(), "the parked wraps are stored");
    }

    fn wraps_in(events: &[Vec<u8>]) -> Vec<SignedWrap> {
        events
            .iter()
            .filter_map(|e| match KeyPayload::from_bytes(e) {
                Ok(KeyPayload::Epoch(w)) => Some(w),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn mixed_spaces_wrap_hybrid_where_they_can_and_refuse_downgrades() {
        // Alice (admin) and Bob publish ML-KEM keys; Carol's card is format 1 (no ML-KEM key yet).
        let (mut sa, mut sb, mut sc) = (store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol_keys = Arc::new(AccountKeys::generate().unwrap());
        let carol = StoreKeyring::open(&mut sc, carol_keys.clone()).unwrap();
        let carol_card = AccountCard::with_box(&carol_keys, &Recipient::classic(carol_keys.box_public())).unwrap();
        assert_eq!(carol_card.version(), 1);
        let (b, c) = (bob.account().identity_public(), carol_keys.identity_public());
        let space = SpaceId::new_v7(1);

        let mut all = alice.create_events(space, 1).unwrap();
        assert!(wraps_in(&all).iter().all(SignedWrap::is_hybrid), "the creator's own wrap is hybrid");
        let mut at = feed(&alice, &mut sa, space, &all, 0);
        for card in [bob.card().unwrap(), carol_card] {
            let add = alice.add_events(space, &card, 2).unwrap();
            at = feed(&alice, &mut sa, space, &add, at);
            all.extend(add);
        }
        let ws = wraps_in(&all);
        assert!(ws.iter().find(|w| w.to() == b).unwrap().is_hybrid());
        assert!(!ws.iter().find(|w| w.to() == c).unwrap().is_hybrid(), "classic until Carol publishes one");
        let mut seq = at;
        for (k, st) in [(&bob, &mut sb), (&carol, &mut sc)] {
            feed(k, st, space, &all, 0);
        }
        for k in [&alice, &bob, &carol] {
            assert_eq!(k.current(space).unwrap().epoch, 0, "everyone reads, old and new");
        }
        let log = alice.log(space).unwrap();
        assert!(log.requires_hybrid(&b, bob.box_public()) && !log.requires_hybrid(&c, carol.box_public()));

        // Carol's device upgrades: it binds her ML-KEM key and starts an epoch whose key goes out hybrid to all.
        assert_eq!((alice.stale_spaces(), bob.stale_spaces(), carol.stale_spaces()), (vec![], vec![], vec![space]));
        let up = carol.rekey_events(space).unwrap().unwrap();
        assert!(wraps_in(&up).iter().all(SignedWrap::is_hybrid) && wraps_in(&up).len() == 3);
        for (k, st) in [(&alice, &mut sa), (&bob, &mut sb), (&carol, &mut sc)] {
            feed(k, st, space, &up, seq);
            assert_eq!(k.current(space).unwrap().epoch, 1);
        }
        seq += up.len() as u64;
        assert!(carol.stale_spaces().is_empty() && carol.rekey_events(space).unwrap().is_none());
        assert_eq!(carol.current(space).unwrap().secret(), alice.current(space).unwrap().secret());
        // Carol still opens the epoch whose key reached her classic.
        assert!(carol.epoch(space, 0).is_some());

        // A classic wrap to a box with a bound ML-KEM key is a downgrade: skipped, though it would open.
        let key = EpochKey::generate(space, 1).unwrap();
        let classic = SignedWrap::new(alice.account(), &key, c, &Recipient::classic(carol.box_public())).unwrap();
        let before = carol.current(space).unwrap();
        assert!(!carol.receive(&mut sc, space, Seq(seq + 1), &KeyPayload::Epoch(classic).to_bytes().unwrap()).unwrap());
        assert_eq!(carol.current(space).unwrap().secret(), before.secret());
        // A hybrid wrap to someone else (the wrong recipient) is skipped too.
        let to_bob = SignedWrap::new(alice.account(), &key, b, &log.recipient(&b).unwrap()).unwrap();
        assert!(!carol.receive(&mut sc, space, Seq(seq + 2), &KeyPayload::Epoch(to_bob).to_bytes().unwrap()).unwrap());
    }

    #[test]
    fn a_device_that_registered_its_ml_kem_key_refuses_a_classic_grant() {
        let (mut s1, mut s2) = (store(), store());
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let d1 = StoreKeyring::open(&mut s1, alice.clone()).unwrap();
        let d2 = StoreKeyring::open(&mut s2, alice).unwrap();
        let p2 = d2.device.public();
        // A box made from a stale (format-1) certificate of d2: classic grant.
        let ab = d1.rotate_box(&mut s1, &[(s2.device_id(), Recipient::classic(p2.boxk))]).unwrap();
        d2.set_pq_registered(&mut s2).unwrap();
        d2.add_box(&mut s2, &ab).unwrap();
        assert_eq!(d2.box_generation(), 0, "refused");
        let again = StoreKeyring::open(&mut s2, Arc::new(AccountKeys::from_root(d2.account().root().clone()))).unwrap();
        again.add_box(&mut s2, &ab).unwrap();
        assert_eq!(again.box_generation(), 0, "the flag survives a restart");
        // Re-granted from its current certificate: hybrid, and taken.
        let ab = d1.account_box(&[(s2.device_id(), Recipient { boxk: p2.boxk, pq: p2.pq })]).unwrap().unwrap();
        d2.add_box(&mut s2, &ab).unwrap();
        assert_eq!((d2.box_generation(), d2.box_public()), (1, d1.box_public()));
    }

    /// The entry that starts an epoch comes before its key. In between a device hands out no history, which would lack that
    /// key for good: not to a new member or invitee, for a code, or under a parent. What needs no older key goes on.
    #[test]
    fn history_is_handed_out_once_the_newest_key_is_here() {
        let (mut s1, mut s2) = (store(), store());
        let account = Arc::new(AccountKeys::generate().unwrap());
        let d1 = StoreKeyring::open(&mut s1, account.clone()).unwrap();
        let d2 = StoreKeyring::open(&mut s2, account).unwrap();
        let card = || AccountCard::new(&AccountKeys::generate().unwrap()).unwrap();
        let [space, parent, other] = [1, 2, 3].map(SpaceId::new_v7);
        let mut logs = [space, parent, other].map(|sp| (sp, d1.create_events(sp, 1).unwrap()));
        let all = |logs: &[(SpaceId, Vec<Vec<u8>>)], s1: &mut Store, s2: &mut Store| {
            for (sp, log) in logs {
                catch_up(&d1, s1, *sp, log);
                catch_up(&d2, s2, *sp, log);
            }
        };
        all(&logs, &mut s1, &mut s2);
        let bob = card();
        logs[0].1.extend(d1.add_events(space, &bob, 2).unwrap());
        logs[2].1.extend(d1.attach_events(other, parent).unwrap());
        all(&logs, &mut s1, &mut s2);
        // The other device starts an epoch in the first space, and in the last one, under its parent. The entry comes alone.
        let next = d2.invite_events(space, &card(), 2, false).unwrap();
        let entry = |e: &Vec<u8>| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Member(_)));
        let entries = next.iter().take_while(|e| entry(e)).count();
        logs[0].1.extend_from_slice(&next[..entries]);
        let under = d2.invite_events(other, &card(), 2, false).unwrap();
        let under_entries = under.iter().take_while(|e| entry(e)).count();
        logs[2].1.extend_from_slice(&under[..under_entries]);
        all(&logs, &mut s1, &mut s2);
        assert!(d1.epoch(space, 1).is_none() && d1.epoch(other, 1).is_none());
        let waits = |r: Result<(), KeysError>| matches!(r, Err(KeysError::StillReading));
        let history = || {
            [
                d1.add_events(space, &card(), 2).map(drop),
                d1.invite_events(space, &card(), 2, true).map(drop),
                d1.new_invite(space, 2, true).map(drop),
                d1.attach_events(space, parent).map(drop),
                d1.detach_events(other).map(drop),
            ]
        };
        for (i, r) in history().into_iter().enumerate() {
            assert!(waits(r), "{i}");
        }
        assert!(d1.invite_events(space, &card(), 2, false).is_ok());
        assert!(d1.remove_events(space, bob.identity()).is_ok());
        logs[0].1.extend_from_slice(&next[entries..]);
        logs[2].1.extend_from_slice(&under[under_entries..]);
        all(&logs, &mut s1, &mut s2);
        for (i, r) in history().into_iter().enumerate() {
            assert!(r.is_ok(), "{i}: {r:?}");
        }

        // The server was restored: once its log is read again. One that goes another way than this device's has epochs
        // whose keys this device doesn't take yet.
        let mut branch = logs[0].1.clone();
        let more = d2.invite_events(space, &card(), 2, false).unwrap();
        feed(&d2, &mut s2, space, &more, branch.len() as u64);
        branch.extend(more);
        let remove = d1.remove_events(space, bob.identity()).unwrap();
        for (goes_on, log) in [(true, logs[0].1.clone()), (false, branch)] {
            if !goes_on {
                feed(&d1, &mut s1, space, &remove, logs[0].1.len() as u64);
            }
            d1.restore(&mut s1).unwrap();
            assert!(waits(d1.add_events(space, &card(), 2).map(drop)));
            catch_up(&d1, &mut s1, space, &log);
            d1.caught_up(&mut s1, space).unwrap();
            let add = d1.add_events(space, &card(), 2).map(drop);
            assert!(if goes_on { add.is_ok() } else { waits(add) }, "{goes_on}");
        }
    }

    #[test]
    fn an_admin_device_invites_whoever_claims_a_code() {
        let (mut sa, mut sa2, mut sb, mut sc, mut sd) = (store(), store(), store(), store(), store());
        let alice_keys = Arc::new(AccountKeys::generate().unwrap());
        let alice = StoreKeyring::open(&mut sa, alice_keys.clone()).unwrap();
        let alice2 = StoreKeyring::open(&mut sa2, alice_keys.clone()).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let dave = StoreKeyring::open(&mut sd, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &log);
        log.extend(alice.add_events(space, &carol.card().unwrap(), 2).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        // A rotation first: a code works in any epoch.
        let someone = AccountCard::new(&AccountKeys::generate().unwrap()).unwrap();
        log.extend(alice.invite_events(space, &someone, 2, false).unwrap());
        for (k, st) in [(&alice, &mut sa), (&alice2, &mut sa2), (&carol, &mut sc)] {
            catch_up(k, st, space, &log);
        }
        assert!(carol.new_invite(space, 2, false).is_err(), "admins only");
        let inv = alice.new_invite(space, 2, false).unwrap();
        assert_eq!(inv.epoch, alice.current(space).unwrap().epoch);

        // Bob types the code: he claims with his card and the MAC; the server puts the claim in the log.
        let typed = InviteCode::parse(&inv.code.display()).unwrap();
        assert_eq!(typed.id(), inv.id);
        let card = bob.card().unwrap().to_bytes().unwrap();
        let mac = typed.key().mac(&inv.id, &card);
        let offer = typed.key().open_offer(&inv.id, &inv.offer).unwrap();
        assert_eq!((offer.space, offer.role, offer.history), (space, 2, false));
        let claim = |card: Vec<u8>, mac: [u8; 16]| InviteClaim {
            id: inv.id,
            offer: inv.offer.clone(),
            escrow: inv.escrow.clone(),
            epoch: inv.epoch,
            card,
            mac,
        };
        // A server that swaps in another card (Dave's) under Bob's MAC gets nowhere.
        log.push(claim(dave.card().unwrap().to_bytes().unwrap(), mac).to_bytes().unwrap());
        log.push(claim(card, mac).to_bytes().unwrap());
        for (k, st) in [(&alice, &mut sa), (&alice2, &mut sa2), (&carol, &mut sc)] {
            catch_up(k, st, space, &log);
        }
        assert!(carol.claims().is_empty(), "not an admin: nothing to act on");
        assert_eq!(alice2.claims().len(), 1, "the swapped card failed the MAC");
        // Kept across a restart.
        let alice = StoreKeyring::open(&mut sa, alice_keys.clone()).unwrap();
        let claims = alice.claims();
        assert_eq!(claims.len(), 1);
        let (at, c) = &claims[0];
        assert_eq!(*at, space);

        // Both of Alice's devices would invite Bob; the first post wins, the other finds nothing left to do.
        let first = alice.claim_events(space, c).unwrap().unwrap();
        assert!(alice2.claim_events(space, c).unwrap().is_some());
        log.extend(first);
        for (k, st) in [(&alice, &mut sa), (&alice2, &mut sa2), (&bob, &mut sb)] {
            catch_up(k, st, space, &log);
        }
        assert!(alice2.claim_events(space, c).unwrap().is_none(), "Bob is invited already");
        alice2.drop_claim(&mut sa2, space, c.id).unwrap();
        assert_eq!(alice2.claims().len(), 0, "dropped");
        alice.drop_claim(&mut sa, space, c.id).unwrap();
        let alice_keys_again = alice_keys.clone();
        assert_eq!(StoreKeyring::open(&mut sa, alice_keys).unwrap().claims().len(), 0, "dropped for good");

        // Bob sees the invitation and accepts it; he reads the new epoch only (no history).
        assert_eq!(bob.invitations().iter().map(|i| (i.space, i.role)).collect::<Vec<_>>(), vec![(space, 2)]);
        log.extend(bob.answer_events(space, true, 2).unwrap());
        catch_up(&bob, &mut sb, space, &log);
        let me = bob.account().identity_public();
        assert!(bob.members(space).iter().any(|(id, _)| *id == me));
        let epoch = bob.current(space).unwrap().epoch;
        assert_eq!(epoch, inv.epoch + 1);
        assert!(bob.epoch(space, inv.epoch).is_none(), "nothing from before the invitation");

        // Alice removes Bob. His claim was used: neither the server putting it in the log again nor a new admin
        // device reading the log from the start gets him invited back, or any key wrapped to him (#188).
        catch_up(&alice, &mut sa, space, &log);
        log.extend(alice.remove_events(space, me).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        let bob_card = bob.card().unwrap().to_bytes().unwrap();
        let used = log.iter().find(|e| InviteClaim::from_bytes(e).is_some_and(|c| c.card == bob_card)).unwrap();
        log.push(used.clone());
        catch_up(&alice, &mut sa, space, &log);
        assert!(alice.claims().is_empty(), "a claim put in the log again isn't kept");
        assert!(alice.claim_events(space, c).unwrap().is_none(), "nor acted on");
        let mut sa3 = store();
        let alice3 = StoreKeyring::open(&mut sa3, alice_keys_again.clone()).unwrap();
        feed(&alice3, &mut sa3, space, &log, 0);
        assert_eq!(alice3.claims().len(), 1, "the first one, kept on the way through the log");
        for (_, claim) in alice3.claims() {
            assert!(alice3.claim_events(space, &claim).unwrap().is_none(), "a new device doesn't re-invite Bob");
        }

        // A new code Bob claims after his removal brings him back: a former member may come back by code.
        let again = alice.new_invite(space, 2, false).unwrap();
        let typed = InviteCode::parse(&again.code.display()).unwrap();
        let mac = typed.key().mac(&again.id, &bob_card);
        let fresh = InviteClaim {
            id: again.id,
            offer: again.offer.clone(),
            escrow: again.escrow.clone(),
            epoch: again.epoch,
            card: bob_card.clone(),
            mac,
        };
        log.push(fresh.to_bytes().unwrap());
        catch_up(&alice, &mut sa, space, &log);
        let claims = alice.claims();
        assert_eq!(claims.len(), 1);
        assert!(alice.claim_events(space, &claims[0].1).unwrap().is_some(), "bob is invited again");
    }

    /// An MLS space on a device without an MLS implementation (#186): the switch replays, MLS events are skipped, a
    /// member that isn't an admin starts no epoch (it would need a commit), and only an admin's wraps count; an
    /// admin's phase-1 rotation still moves the space on after a leave.
    #[cfg(not(feature = "mls"))]
    #[test]
    fn an_mls_space_without_an_mls_implementation_changes_nothing_else() {
        use teisync_crypto::mls::{MlsEvent, MlsKind};
        let (mut sa, mut sb, mut sc) = (store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &log);
        for who in [&bob, &carol] {
            log.extend(alice.add_events(space, &who.card().unwrap(), 2).unwrap());
            catch_up(&alice, &mut sa, space, &log);
        }
        // Even an eager policy switches nothing without an implementation.
        alice.set_group_keys_policy(crate::group_keys::GroupKeysPolicy::default().with_mls_threshold(0));
        assert_eq!(alice.group_keys_due(space), None);

        // Alice switches (as a device with MLS would): the entry, its rotation and the group's commit.
        let mut l = alice.log(space).unwrap();
        let mls = GroupKeys::Mls { suite: 3 };
        for a in [Action::SetGroupKeys { keys: mls }, Action::Rotate { epoch: l.epoch() + 1 }] {
            let e = l.sign(&alice.account, a).unwrap();
            l.apply(e.clone()).unwrap();
            log.push(KeyPayload::Member(e).to_bytes().unwrap());
        }
        let kind = MlsKind::Commit { external: false, prev: None };
        let commit = MlsEvent::new(&alice.account, space, l.epoch(), kind, vec![1]).unwrap();
        log.push(KeyPayload::Mls(commit).to_bytes().unwrap());
        for (k, st) in [(&alice, &mut sa), (&bob, &mut sb), (&carol, &mut sc)] {
            catch_up(k, st, space, &log);
            assert_eq!(k.log(space).unwrap().group_keys(), mls);
            assert_eq!(k.key_cursor(space).unwrap().0, log.len() as u64, "the commit is skipped, not stuck on");
        }
        let mls_epoch = alice.log(space).unwrap().epoch();
        assert!(alice.epoch(space, mls_epoch).is_none(), "no implementation: no MLS epoch key");

        // Carol leaves. Bob, not an admin, would need a commit to start the next epoch: he doesn't try.
        log.extend(carol.leave_events(space).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&bob, &mut sb, space, &log);
        assert_eq!(bob.pending_rotations(), Vec::<SpaceId>::new());
        // A wrap a member that isn't an admin makes for an MLS epoch doesn't count.
        let mut sneaky = bob.log(space).unwrap();
        let e = sneaky.sign(&bob.account, Action::Rotate { epoch: sneaky.epoch() + 1 }).unwrap();
        sneaky.apply(e.clone()).unwrap();
        let key = EpochKey::generate(space, sneaky.epoch()).unwrap();
        let to = sneaky.recipient(&alice.account.identity_public()).unwrap();
        let wrap = SignedWrap::new(&bob.account, &key, alice.account.identity_public(), &to).unwrap();
        let mut forked = log.clone();
        forked.extend([KeyPayload::Member(e).to_bytes().unwrap(), KeyPayload::Epoch(wrap).to_bytes().unwrap()]);
        let mut sx = store();
        let other = StoreKeyring::open(&mut sx, alice.account.clone()).unwrap();
        catch_up(&other, &mut sx, space, &forked);
        assert_eq!(other.log(space).unwrap().epoch(), sneaky.epoch(), "his rotation applies");
        assert!(other.epoch(space, sneaky.epoch()).is_none(), "only an admin hands out keys in an MLS space");

        // Alice, an admin, moves the space on in phase 1: her wraps reach Bob, not Carol.
        assert_eq!(alice.pending_rotations(), vec![space]);
        log.extend(alice.rotate_events(space).unwrap().unwrap());
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&bob, &mut sb, space, &log);
        let next = bob.log(space).unwrap().epoch();
        assert!(next > mls_epoch);
        assert_eq!(bob.epoch(space, next).unwrap().secret(), alice.epoch(space, next).unwrap().secret());
        assert!(bob.log(space).unwrap().group_keys().is_mls(), "still an MLS space");
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one story: rotate, leave, complete twice at once, hand over, delete
    fn a_member_leaves_and_a_remaining_one_moves_the_space_on() {
        let (mut sa, mut sb, mut sc) = (store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        // The server's view: every event in order. `post` appends what the server would accept (the first post
        // built on the current log; a stale one is a conflict) and returns whether it went in.
        let mut log: Vec<Vec<u8>> = alice.create_events(space, 1).unwrap();
        let mut server = Log::replay(space, []).unwrap();
        let post = |log: &mut Vec<Vec<u8>>, server: &mut Log, events: Vec<Vec<u8>>| {
            let mut next = server.clone();
            for e in &events {
                if let Ok(KeyPayload::Member(m)) = KeyPayload::from_bytes(e)
                    && next.apply(m).is_err()
                {
                    return false;
                }
            }
            *server = next;
            log.extend(events);
            true
        };
        let created = std::mem::take(&mut log);
        assert!(post(&mut log, &mut server, created));
        catch_up(&alice, &mut sa, space, &log);
        for who in [&bob, &carol] {
            let add = alice.add_events(space, &who.card().unwrap(), 2).unwrap();
            assert!(post(&mut log, &mut server, add));
            catch_up(&alice, &mut sa, space, &log);
        }
        // Two rotations first (invitations without history start new epochs): leaving works in any epoch.
        for _ in 0..2 {
            let card = AccountCard::new(&AccountKeys::generate().unwrap()).unwrap();
            let inv = alice.invite_events(space, &card, 3, false).unwrap();
            assert!(post(&mut log, &mut server, inv));
            catch_up(&alice, &mut sa, space, &log);
        }
        for (k, st) in [(&bob, &mut sb), (&carol, &mut sc)] {
            catch_up(k, st, space, &log);
        }
        assert_eq!(bob.current(space).unwrap().epoch, 2);

        // Bob can't leave as an outsider would, and the last admin can't leave while others remain.
        assert!(alice.leave_events(space).is_err(), "alice is the only admin");
        let leave = bob.leave_events(space).unwrap();
        assert!(post(&mut log, &mut server, leave));
        // Everyone sees the leave; nobody seals with epoch 2 any more (Bob holds it).
        for (k, st) in [(&alice, &mut sa), (&bob, &mut sb)] {
            catch_up(k, st, space, &log);
        }
        assert!(alice.current(space).is_none(), "writes wait for the next epoch");
        assert_eq!(alice.pending_rotations(), vec![space]);
        assert!(bob.pending_rotations().is_empty() && bob.rotate_events(space).unwrap().is_none(), "not his to do");
        assert!(bob.leave_events(space).is_err(), "gone already");

        // Alice and Carol (who was offline and catches up now) both complete it at once: the first one wins, the
        // other is a conflict. Carol isn't an admin.
        catch_up(&carol, &mut sc, space, &log);
        let by_carol = carol.rotate_events(space).unwrap().unwrap();
        let by_alice = alice.rotate_events(space).unwrap().unwrap();
        assert!(post(&mut log, &mut server, by_carol));
        assert!(!post(&mut log, &mut server, by_alice), "a conflict: the log moved on");
        for (k, st) in [(&alice, &mut sa), (&bob, &mut sb), (&carol, &mut sc)] {
            catch_up(k, st, space, &log);
        }
        assert_eq!(alice.current(space).unwrap().epoch, 3);
        assert_eq!(alice.current(space).unwrap().secret(), carol.current(space).unwrap().secret());
        assert!(alice.pending_rotations().is_empty() && alice.rotate_events(space).unwrap().is_none());
        assert!(bob.epoch(space, 3).is_none(), "the leaver gets nothing after it left");
        assert!(bob.epoch(space, 2).is_some(), "and keeps what it had");

        // Alice hands the admin role to Carol, then leaves; Carol completes; then Carol deletes the space.
        assert!(alice.set_role_events(space, alice.account().identity_public(), 2, &[1, 2]).is_err(), "keeps an admin");
        assert!(carol.set_role_events(space, alice.account().identity_public(), 2, &[1, 2]).is_err(), "only admins");
        let hand = alice.set_role_events(space, carol.account().identity_public(), ROLE_ADMIN, &[1, 2]).unwrap();
        assert!(post(&mut log, &mut server, hand));
        catch_up(&alice, &mut sa, space, &log);
        let leave = alice.leave_events(space).unwrap();
        assert!(post(&mut log, &mut server, leave));
        catch_up(&carol, &mut sc, space, &log);
        assert_eq!(carol.members(space).len(), 1);
        let rot = carol.rotate_events(space).unwrap().unwrap();
        assert!(post(&mut log, &mut server, rot));
        catch_up(&carol, &mut sc, space, &log);
        assert_eq!(carol.current(space).unwrap().epoch, 4);
        assert!(carol.leave_events(space).is_err(), "the last member deletes instead");

        let del = carol.delete_event(space).unwrap();
        assert!(post(&mut log, &mut server, vec![del]));
        catch_up(&carol, &mut sc, space, &log);
        assert!(carol.log(space).unwrap().deleted());
        assert!(carol.current(space).is_none(), "nothing is sealed in a deleted space");
    }

    /// A device posts its certificate once and waits for it: not again while what it posted is on its way, nor while
    /// a restore has it read the key log again (each post is an entry every device reads through, #423).
    #[test]
    fn a_device_posts_its_certificate_again_only_once_it_can_tell_it_is_missing() {
        let (mut sa, mut sb) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log = alice.create_events(space, 1).unwrap();
        let at = feed(&alice, &mut sa, space, &log, 0);
        let add = alice.add_events(space, &bob.card().unwrap(), 2).unwrap();
        feed(&alice, &mut sa, space, &add, at);
        log.extend(add);
        let seq = feed(&bob, &mut sb, space, &log, 0);
        assert_eq!(bob.unannounced(), vec![space]);

        // Posted; another event came first, so it arrives through the sync connection.
        bob.hold(&mut sb, space, Seq(seq + 2)).unwrap();
        assert_eq!(bob.unannounced(), Vec::<SpaceId>::new());
        // The log went past it without it (refused, say): it is missing.
        let other = alice.device_event(1).unwrap();
        feed(&bob, &mut sb, space, &[other.clone(), other], seq);
        assert_eq!(bob.unannounced(), vec![space]);

        // A restore: the space reads its key log again, and the certificate goes once that settles.
        assert_eq!(bob.restore(&mut sb).unwrap(), vec![space]);
        assert_eq!(bob.unannounced(), Vec::<SpaceId>::new());
    }

    #[test]
    fn members_join_get_keys_and_lose_new_ones_when_removed() {
        let (mut sa, mut sb) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob_keys = Arc::new(AccountKeys::generate().unwrap());
        let bob = StoreKeyring::open(&mut sb, bob_keys.clone()).unwrap();
        let space = SpaceId::new_v7(1);

        let created = alice.create_events(space, 1).unwrap();
        let mut seq = feed(&alice, &mut sa, space, &created, 0);
        assert!(alice.is_private(space));
        assert_eq!(alice.current(space).unwrap().epoch, 0);
        assert_eq!(alice.unannounced(), Vec::<SpaceId>::new(), "its certificate came back");

        let add = alice.add_events(space, &bob.card().unwrap(), 2).unwrap();
        let all: Vec<Vec<u8>> = created.iter().chain(&add).cloned().collect();
        seq = feed(&alice, &mut sa, space, &add, seq);
        // Bob sees everything for him (here: all of it; the wrap to Alice doesn't open for him and is skipped).
        feed(&bob, &mut sb, space, &all, 0);
        assert_eq!(bob.current(space).unwrap().secret(), alice.current(space).unwrap().secret());
        assert_eq!(bob.unannounced(), vec![space]);
        let cert = bob.device_event(2).unwrap();
        seq = feed(&alice, &mut sa, space, std::slice::from_ref(&cert), seq);
        feed(&bob, &mut sb, space, &[cert], seq - 1);
        assert_eq!(bob.unannounced(), Vec::<SpaceId>::new());
        assert_eq!(alice.device_public(space, sb.device_id()), Some(bob.device.public().sign));
        assert!(bob.add_events(space, &alice.card().unwrap(), 2).is_err(), "only admins add");

        let remove = alice.remove_events(space, bob_keys.identity_public()).unwrap();
        let before = seq;
        // Posted but not applied yet (another event came first): nothing is sealed with the old epoch meanwhile.
        alice.hold(&mut sa, space, Seq(seq + remove.len() as u64)).unwrap();
        assert!(alice.current(space).is_none(), "held until the removal is applied");
        let reopened =
            StoreKeyring::open(&mut sa, Arc::new(AccountKeys::from_root(alice.account().root().clone()))).unwrap();
        assert!(reopened.current(space).is_none(), "the hold survives a restart");
        seq = feed(&alice, &mut sa, space, &remove, seq);
        feed(&bob, &mut sb, space, &remove, before);
        assert_eq!(alice.current(space).unwrap().epoch, 1);
        assert!(sa.key_holds().unwrap().is_empty(), "the hold is lifted and forgotten");
        assert!(bob.epoch(space, 0).is_some() && bob.epoch(space, 1).is_none(), "bob never gets the new key");
        assert!(bob.current(space).is_none(), "and seals nothing under the old one: the log is past it");
        assert_eq!(alice.members(space).len(), 1);

        // A forged wrap (sealed to Alice but signed by a non-admin) is skipped; the cursor still moves.
        let mallory = AccountKeys::generate().unwrap();
        let forged = KeyPayload::Epoch(
            SignedWrap::new(
                &mallory,
                &EpochKey::generate(space, 1).unwrap(),
                alice.account().identity_public(),
                &alice.box_recipient(),
            )
            .unwrap(),
        );
        assert!(!alice.receive(&mut sa, space, Seq(seq + 1), &forged.to_bytes().unwrap()).unwrap());
        assert_eq!(alice.key_cursor(space), Some(Seq(seq + 1)));

        // Reopened from the database with the same root key: the same state.
        let again =
            StoreKeyring::open(&mut sa, Arc::new(AccountKeys::from_root(alice.account().root().clone()))).unwrap();
        assert_eq!(again.current(space).unwrap().secret(), alice.current(space).unwrap().secret());
        assert_eq!(again.members(space).len(), 1);
        assert_eq!(again.device.public(), alice.device.public());
        assert_eq!(again.key_cursor(space), Some(Seq(seq + 1)));
        assert!(matches!(
            StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())),
            Err(KeysError::OtherAccount)
        ));

        // A second wrap of an epoch the device holds, with another key, changes nothing, even from an admin (#188).
        let held = alice.current(space).unwrap();
        let other = KeyPayload::Epoch(
            SignedWrap::new(
                alice.account(),
                &EpochKey::generate(space, held.epoch).unwrap(),
                alice.account().identity_public(),
                &alice.box_recipient(),
            )
            .unwrap(),
        );
        assert!(!alice.receive(&mut sa, space, Seq(seq + 2), &other.to_bytes().unwrap()).unwrap());
        assert_eq!(alice.current(space).unwrap().secret(), held.secret(), "the first key of the epoch stays");
    }

    #[test]
    fn a_remaining_member_seals_nothing_between_a_removals_new_epoch_and_its_key() {
        let (mut sa, mut sb, mut sc) = (store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol_keys = Arc::new(AccountKeys::generate().unwrap());
        let carol = StoreKeyring::open(&mut sc, carol_keys.clone()).unwrap();
        let space = SpaceId::new_v7(1);

        let mut log = alice.create_events(space, 1).unwrap();
        let mut seq = feed(&alice, &mut sa, space, &log, 0);
        for card in [bob.card().unwrap(), carol.card().unwrap()] {
            let add = alice.add_events(space, &card, 2).unwrap();
            seq = feed(&alice, &mut sa, space, &add, seq);
            log.extend(add);
        }
        let bob_seq = feed(&bob, &mut sb, space, &log, 0);
        assert_eq!(bob.current(space).unwrap().epoch, 0);

        // Alice removes Carol: the removal, the new epoch, then its wraps. Bob's device takes the entries first.
        let remove = alice.remove_events(space, carol_keys.identity_public()).unwrap();
        feed(&alice, &mut sa, space, &remove, seq);
        let is_entry = |e: &Vec<u8>| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Member(_)));
        let entries: Vec<_> = remove.iter().filter(|e| is_entry(e)).cloned().collect();
        let wraps: Vec<_> = remove.iter().filter(|e| !is_entry(e)).cloned().collect();
        assert_ne!(wraps.len(), 0, "the removal wraps the new epoch key");
        let after = feed(&bob, &mut sb, space, &entries, bob_seq);
        // The log is at epoch 1 and Bob holds only epoch 0's key, which Carol holds too: nothing is sealed with it.
        assert!(bob.current(space).is_none(), "no sealing under the key the removed member holds");
        feed(&bob, &mut sb, space, &wraps, after);
        assert_eq!(bob.current(space).unwrap().epoch, 1, "the new epoch's key came: writes go on under it");
        assert_eq!(bob.current(space).unwrap().secret(), alice.current(space).unwrap().secret());
    }

    #[test]
    fn a_member_cannot_put_its_key_on_another_accounts_device() {
        let (mut sa, mut sm) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let mallory = StoreKeyring::open(&mut sm, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &log);
        log.extend(alice.add_events(space, &mallory.card().unwrap(), 2).unwrap());
        log.push(mallory.device_event(2).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&mallory, &mut sm, space, &log);
        let alice_device = sa.device_id();
        assert_eq!(mallory.device_public(space, alice_device), Some(alice.device.public().sign));

        // Mallory certifies Alice's device id with her own device key.
        let forged = mallory.account().certify(alice_device, &mallory.device.public(), 3);
        log.push(KeyPayload::Device(forged).to_bytes().unwrap());
        catch_up(&mallory, &mut sm, space, &log);
        assert_eq!(
            mallory.device_public(space, alice_device),
            Some(alice.device.public().sign),
            "the device stays Alice's"
        );
    }

    #[test]
    fn a_backend_removal_holds_writes_until_an_admin_device_removes_the_account() {
        let (mut sa, mut sb, mut sc) = (store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol_keys = Arc::new(AccountKeys::generate().unwrap());
        let carol = StoreKeyring::open(&mut sc, carol_keys.clone()).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &log);
        for card in [bob.card().unwrap(), carol.card().unwrap()] {
            log.extend(alice.add_events(space, &card, 2).unwrap());
            catch_up(&alice, &mut sa, space, &log);
        }
        catch_up(&bob, &mut sb, space, &log);
        assert_eq!(bob.current(space).unwrap().epoch, 0);

        let at = |k: &StoreKeyring| k.log(space).unwrap().len() as u64;
        // A request about someone the log doesn't name, or about an admin (only another admin removes one), changes
        // nothing.
        let stranger = AccountKeys::generate().unwrap().identity_public();
        let admin = alice.account().identity_public();
        let odd = RemovalRequest { accounts: vec![stranger, admin], at: at(&alice), created_ms: 1 }.to_bytes().unwrap();
        log.push(odd);
        catch_up(&bob, &mut sb, space, &log);
        catch_up(&alice, &mut sa, space, &log);
        assert!(bob.current(space).is_some());
        assert_eq!(alice.removal_requests(), Vec::new());

        // The backend removed Carol: the server puts its request in the log. Nobody seals with epoch 0 any more.
        let request = RemovalRequest { accounts: vec![carol_keys.identity_public()], at: at(&alice), created_ms: 2 }
            .to_bytes()
            .unwrap();
        log.push(request.clone());
        catch_up(&bob, &mut sb, space, &log);
        catch_up(&alice, &mut sa, space, &log);
        assert!(bob.current(space).is_none(), "bob's writes wait");
        assert!(alice.current(space).is_none(), "alice's too");
        assert_eq!(bob.removal_requests(), Vec::new(), "bob is no admin: nothing to act on");
        assert_eq!(alice.removal_requests(), vec![(space, carol_keys.identity_public())]);
        let reopened =
            StoreKeyring::open(&mut sb, Arc::new(AccountKeys::from_root(bob.account().root().clone()))).unwrap();
        assert!(reopened.current(space).is_none(), "kept across a restart");

        // Alice's device removes Carol: a new epoch without her, and writes go on under it.
        log.extend(alice.remove_events(space, carol_keys.identity_public()).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&bob, &mut sb, space, &log);
        assert_eq!(bob.current(space).unwrap().epoch, 1);
        assert_eq!(alice.current(space).unwrap().epoch, 1);
        assert_eq!(alice.removal_requests(), Vec::new(), "done");

        // The same request put in the log again asks for nothing: Carol is out.
        log.push(request.clone());
        catch_up(&bob, &mut sb, space, &log);
        catch_up(&alice, &mut sa, space, &log);
        assert_eq!(bob.current(space).unwrap().epoch, 1);
        assert_eq!(alice.removal_requests(), Vec::new());

        // Alice adds Carol back: the old request, put in the log again, is settled by the entries since it was made.
        log.extend(alice.add_events(space, &carol.card().unwrap(), 2).unwrap());
        log.push(request);
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&bob, &mut sb, space, &log);
        assert!(bob.current(space).is_some(), "writes go on");
        assert_eq!(alice.removal_requests(), Vec::new());
    }

    /// An empty change set written by the device of `store` in `space`.
    fn change_by(store: &Store, space: SpaceId, n: u64) -> teisync_merge::ChangeSet {
        teisync_merge::ChangeSet {
            change_id: teisync_foundation::ChangeId::new_random(),
            space_id: space,
            device_id: store.device_id(),
            device_seq: teisync_foundation::DeviceSeq(n),
            base_seq: Seq::ZERO,
            hlc: teisync_foundation::Hlc::new(1_000 + n, 0),
            schema: 1,
            mutation: None,
            ops: Vec::new(),
        }
    }

    #[test]
    fn devices_take_sealed_changes_only_from_accounts_that_could_write_in_their_epoch() {
        use crate::seal::{Envelope, MemoryKeyring, SealError, open, seal};
        const WRITERS: &[u16] = &[ROLE_ADMIN, 2];
        let schema = Schema::from_toml("version = 1").unwrap();
        let [mut sa, mut sa2, mut sb, mut sr, mut sw] = std::array::from_fn(|_| store());
        let alice_keys = Arc::new(AccountKeys::generate().unwrap());
        let alice = StoreKeyring::open(&mut sa, alice_keys.clone()).unwrap();
        let ring = |s: &mut Store| StoreKeyring::open(s, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let (bob, rita, wes) = (ring(&mut sb), ring(&mut sr), ring(&mut sw));
        let space = SpaceId::new_v7(1);

        // The key log as the server relays it; Alice applies each batch she posts before she builds the next.
        let mut log = Vec::new();
        let post = |log: &mut Vec<Vec<u8>>, sa: &mut Store, events: Vec<Vec<u8>>| {
            log.extend(events);
            catch_up(&alice, sa, space, log);
        };
        post(&mut log, &mut sa, alice.create_events(space, 1).unwrap());
        post(&mut log, &mut sa, alice.add_events(space, &bob.card().unwrap(), 2).unwrap());
        post(&mut log, &mut sa, alice.add_events(space, &rita.card().unwrap(), 3).unwrap());
        post(&mut log, &mut sa, alice.add_events(space, &wes.card().unwrap(), 2).unwrap());
        for (k, s) in [(&bob, &mut sb), (&rita, &mut sr), (&wes, &mut sw)] {
            catch_up(k, s, space, &log);
            assert_eq!(k.current(space).unwrap().epoch, 0);
            post(&mut log, &mut sa, vec![k.device_event(2).unwrap()]);
        }
        for (k, s) in [(&bob, &mut sb), (&rita, &mut sr), (&wes, &mut sw)] {
            catch_up(k, s, space, &log);
        }
        let opens = |env: &Envelope| open(space, env, &alice, WRITERS);

        // A reader holds the key and a device certificate, and a server delivers her change anyway: refused.
        let by_rita = seal(change_by(&sr, space, 1), &rita, &schema).unwrap();
        assert_eq!(opens(&by_rita), Err(SealError::NotWriter));
        // Writers' changes open.
        let bob_0 = seal(change_by(&sb, space, 1), &bob, &schema).unwrap();
        let wes_0 = seal(change_by(&sw, space, 1), &wes, &schema).unwrap();
        assert!(opens(&bob_0).is_ok() && opens(&wes_0).is_ok());

        // Bob is demoted to reader: the space moves to epoch 1, which he gets (he still reads).
        let demote = alice.set_role_events(space, bob.account().identity_public(), 3, WRITERS).unwrap();
        assert!(demote.len() > 2, "the role change, a rotation and its wraps");
        post(&mut log, &mut sa, demote);
        for (k, s) in [(&bob, &mut sb), (&rita, &mut sr), (&wes, &mut sw)] {
            catch_up(k, s, space, &log);
        }
        assert_eq!((alice.current(space).unwrap().epoch, bob.current(space).unwrap().epoch), (1, 1));
        let bob_1 = seal(change_by(&sb, space, 2), &bob, &schema).unwrap();
        assert_eq!(opens(&bob_1), Err(SealError::NotWriter), "nothing he seals from his demotion's epoch on");
        assert!(opens(&bob_0).is_ok(), "what he wrote while he could stays valid");
        // A promotion takes nothing away: no rotation.
        assert_eq!(alice.set_role_events(space, rita.account().identity_public(), 2, WRITERS).unwrap().len(), 1);
        assert_eq!(
            alice.set_role_events(space, bob.account().identity_public(), ROLE_ADMIN, WRITERS).unwrap().len(),
            1
        );

        // Wes writes in epoch 1, then is removed: epoch 2, which he never gets.
        let wes_1 = seal(change_by(&sw, space, 2), &wes, &schema).unwrap();
        post(&mut log, &mut sa, alice.remove_events(space, wes.account().identity_public()).unwrap());
        catch_up(&wes, &mut sw, space, &log);
        assert_eq!(alice.current(space).unwrap().epoch, 2);
        assert!(opens(&wes_1).is_ok(), "sealed under an epoch he legitimately held");
        // Say the epoch 2 key leaks to him: what he seals with it is refused, his device certificate notwithstanding.
        let leaked = MemoryKeyring::new(wes.device_keys());
        leaked.add_epoch(alice.current(space).unwrap());
        let wes_2 = seal(change_by(&sw, space, 3), &leaked, &schema).unwrap();
        assert_eq!(opens(&wes_2), Err(SealError::NotWriter));

        // A new device of Alice's account catches up on the whole log and replays the history: the same answers.
        let alice2 = StoreKeyring::open(&mut sa2, alice_keys).unwrap();
        catch_up(&alice2, &mut sa2, space, &log);
        for (env, ok) in [(&bob_0, true), (&wes_0, true), (&wes_1, true), (&by_rita, false), (&bob_1, false)] {
            assert_eq!(open(space, env, &alice2, WRITERS).is_ok(), ok);
        }
        assert_eq!(open(space, &wes_2, &alice2, WRITERS), Err(SealError::NotWriter));
        // Reopened from its database (the certifying accounts are stored): still the same.
        let again =
            StoreKeyring::open(&mut sa2, Arc::new(AccountKeys::from_root(alice.account().root().clone()))).unwrap();
        assert_eq!(open(space, &bob_1, &again, WRITERS), Err(SealError::NotWriter));
        assert!(open(space, &bob_0, &again, WRITERS).is_ok());
        // The space kind decides who writes: where readers write too, Rita's change opens.
        assert!(open(space, &by_rita, &again, &[ROLE_ADMIN, 2, 3]).is_ok());
    }

    /// A private space's rules policy (design §7.3): only an admin's is taken, never a lower number or minimum; a
    /// rotation by a member who isn't an admin leaves the new epoch without one until an admin's device signs it; an
    /// admin's own rotation brings it; a newer schema's minimum keeps older devices from sealing and opening.
    #[test]
    #[allow(clippy::too_many_lines)] // one story
    fn a_rules_policy_comes_from_admins_follows_rotations_and_never_goes_down() {
        use teisync_crypto::policy::{PolicyWrite, writes_digest};

        use crate::seal::{SealError, open, seal};
        const V1: &str = r#"
version = 1
[spaces.workshop]
write_roles = ["admin", "mechanic", "learner"]
roles = { mechanic = 4, learner = 5 }
[collections.service]
id = 1
access = { create = ["mechanic"], update = [], delete = [] }
[collections.service.fields]
work = { tag = 1, type = "text" }
[collections.note]
id = 2
[collections.note.fields]
title = { tag = 1, type = "text" }
"#;
        let v2 = V1.replace("version = 1", "version = 2").replace("write_roles", "min_rules = 2\nwrite_roles");
        let open_store = |text: &str| {
            Store::open_in_memory(Arc::new(Schema::from_toml(text).unwrap()), Arc::new(SystemClock)).unwrap()
        };
        let [mut sa, mut sb, mut sc, mut sd] = [V1, V1, V1, v2.as_str()].map(open_store);
        let ring = |s: &mut Store| StoreKeyring::open(s, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        // Alice and Dave are admins (Dave's app has the newer schema), Bob a mechanic, Carol a learner.
        let (alice, bob, carol, dave) = (ring(&mut sa), ring(&mut sb), ring(&mut sc), ring(&mut sd));
        let space = SpaceId::new_v7(1);
        let mut log = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &log);
        for (k, role) in [(&bob, 4), (&carol, 5), (&dave, ROLE_ADMIN)] {
            log.extend(alice.add_events(space, &k.card().unwrap(), role).unwrap());
            catch_up(&alice, &mut sa, space, &log);
        }
        let grant = SpaceGrant {
            space,
            kind: "workshop".into(),
            mode: SpaceMode::Private,
            status: teisync_foundation::SpaceStatus::Active,
            role: 1,
            parent: None,
        };
        let dev_a = sa.device_id();
        let mut all = [(&alice, &mut sa), (&bob, &mut sb), (&carol, &mut sc), (&dave, &mut sd)];
        let sync = |log: &mut Vec<Vec<u8>>, events: Vec<Vec<u8>>, all: &mut [(&StoreKeyring, &mut Store)]| {
            log.extend(events);
            for (k, s) in all.iter_mut() {
                catch_up(k, s, space, log);
            }
        };
        for (k, s) in &mut all {
            k.granted(s, std::slice::from_ref(&grant)).unwrap();
        }
        sync(&mut log, vec![], &mut all);
        let certs = [&alice, &bob, &carol, &dave].map(|k| k.device_event(2).unwrap()).to_vec();
        sync(&mut log, certs, &mut all);

        // Before any policy: nothing restricts the server; Alice owes epoch 0 one, Bob (no admin) none.
        assert_eq!(alice.rules_policy(space), None);
        assert!(bob.policy_events(space).unwrap().is_none());
        let first = alice.policy_events(space).unwrap().unwrap();
        assert_eq!(first.len(), 1);
        let KeyPayload::Policy(p) = KeyPayload::from_bytes(&first[0]).unwrap() else { panic!("a policy") };
        let ek0 = alice.epoch(space, 0).unwrap();
        assert_eq!((p.version(), p.epoch(), p.rules(), p.min_rules()), (1, 0, 1, 0));
        assert_eq!(p.roles_for(&ek0.blind("service")), Some([4].as_slice()));
        assert_eq!(p.roles_for(&ek0.blind("note")), None, "every writing role: write_roles decide");
        sync(&mut log, first, &mut all);
        assert_eq!(bob.rules_policy(space), Some((1, 0)));
        assert!(alice.policy_events(space).unwrap().is_none(), "nothing owed");

        // Not from a member who isn't an admin, and never a lower or equal number.
        let terms =
            |version, epoch, min_rules, writes| PolicyTerms { space, version, epoch, rules: 1, min_rules, writes };
        let forged = Policy::new(bob.account(), terms(9, 0, 0, vec![])).unwrap();
        let again = Policy::new(alice.account(), terms(1, 0, 0, vec![])).unwrap();
        sync(&mut log, [forged, again].map(|p| KeyPayload::Policy(p).to_bytes().unwrap()).to_vec(), &mut all);
        assert_eq!(carol.rules_policy(space), Some((1, 0)), "neither was taken");

        // Carol leaves; Bob, who isn't an admin, starts the next epoch: it has no policy until an admin signs one.
        sync(&mut log, carol.leave_events(space).unwrap(), &mut all);
        let rotate = bob.rotate_events(space).unwrap().unwrap();
        assert!(rotate.iter().all(|e| !matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Policy(_)))));
        sync(&mut log, rotate, &mut all);
        assert_eq!(alice.current(space).unwrap().epoch, 1);
        let resign = alice.policy_events(space).unwrap().unwrap();
        let KeyPayload::Policy(p) = KeyPayload::from_bytes(&resign[0]).unwrap() else { panic!("a policy") };
        let ek1 = alice.epoch(space, 1).unwrap();
        assert_eq!((resign.len(), p.version(), p.epoch()), (1, 2, 1), "the new epoch only");
        assert_eq!(p.roles_for(&ek1.blind("service")), Some([4].as_slice()));
        // Dave's device may race Alice's to it: the same number, which the server takes once.
        let raced = dave.policy_events(space).unwrap().unwrap();
        let KeyPayload::Policy(r) = KeyPayload::from_bytes(&raced[0]).unwrap() else { panic!("a policy") };
        assert_eq!((r.version(), r.epoch()), (2, 1));
        sync(&mut log, resign, &mut all);
        assert_eq!(bob.rules_policy(space).unwrap().0, 2);

        // An admin's own rotation brings the new epoch's policy in the same batch.
        let removal = alice.remove_events(space, bob.account().identity_public()).unwrap();
        let policies: Vec<_> = removal
            .iter()
            .filter_map(|e| match KeyPayload::from_bytes(e) {
                Ok(KeyPayload::Policy(p)) => Some(p),
                _ => None,
            })
            .collect();
        assert_eq!(policies.len(), 1, "the rotation and its policy together");
        assert_eq!((policies[0].epoch(), policies[0].version()), (2, 3));
        sync(&mut log, removal, &mut all);
        assert_eq!(alice.rules_policy(space), Some((3, 0)));
        assert!(alice.policy_events(space).unwrap().is_none());

        // Dave's app is newer and its kind says min_rules = 2: it signs the raise into the current epoch.
        let raise = dave.policy_events(space).unwrap().unwrap();
        let KeyPayload::Policy(p) = KeyPayload::from_bytes(&raise[0]).unwrap() else { panic!("a policy") };
        let ek2 = dave.epoch(space, 2).unwrap();
        assert_eq!((raise.len(), p.version(), p.epoch(), p.rules(), p.min_rules()), (1, 4, 2, 2, 2));
        assert_eq!(
            p.writes_digest(),
            writes_digest(&[PolicyWrite { collection: ek2.blind("service"), roles: vec![4] }])
        );
        let note = |n| {
            let op = teisync_merge::Op::Create {
                coll: teisync_foundation::CollectionId(2),
                rec: teisync_foundation::RecordId::new_v7(n),
                fields: vec![],
            };
            teisync_merge::ChangeSet {
                change_id: teisync_foundation::ChangeId::new_random(),
                space_id: space,
                device_id: dev_a,
                device_seq: teisync_foundation::DeviceSeq(n),
                base_seq: Seq::ZERO,
                hlc: teisync_foundation::Hlc::new(1_000 + n, 0),
                schema: 1,
                mutation: None,
                ops: vec![op],
            }
        };
        let schema_a = Schema::from_toml(V1).unwrap();
        let by_alice = seal(note(1), &alice, &schema_a).unwrap();
        sync(&mut log, raise, &mut all);
        assert_eq!(alice.rules_policy(space), Some((4, 2)));
        // Alice's app is older now: she neither seals nor opens there, and signs nothing.
        assert_eq!(seal(note(2), &alice, &schema_a), Err(SealError::Outdated(2)));
        let rules_a = schema_a.kind_rules(Some("workshop"));
        assert_eq!(open(space, &by_alice, &alice, &rules_a), Err(SealError::Outdated(2)));
        assert!(alice.policy_events(space).unwrap().is_none());
        // A header that names another collection than the body's first op: the server would check the wrong one, so
        // no member opens it.
        let mut disguised = note(3);
        disguised.ops = vec![teisync_merge::Op::Create {
            coll: teisync_foundation::CollectionId(1),
            rec: teisync_foundation::RecordId::new_v7(3),
            fields: vec![],
        }];
        let body =
            prost::Message::encode_to_vec(&teisync_proto::pb::ChangeSetMsg::try_from(disguised.clone()).unwrap());
        let input = teisync_crypto::sealed::SealInput {
            change_id: disguised.change_id,
            device: disguised.device_id,
            device_seq: 3,
            hlc: disguised.hlc,
            collection: "note",
            prev_hash: [0; 32],
            exposed: BTreeMap::new(),
            ext: BTreeMap::new(),
            body: &body,
        };
        let key = dave.epoch(space, 2).unwrap();
        let sealed = teisync_crypto::sealed::SealedChange::seal(&key, &alice.device_keys().unwrap(), &input).unwrap();
        let schema_d = Schema::from_toml(&v2).unwrap();
        let rules_d = schema_d.kind_rules(Some("workshop"));
        assert_eq!(
            open(space, &crate::seal::Envelope::Sealed(sealed), &dave, &rules_d),
            Err(SealError::Mismatch("the sealed body disagrees with its blinded collection"))
        );
        // Dave's newer app opens what she sealed before.
        assert!(open(space, &by_alice, &dave, &rules_d).is_ok());
        // A later policy with a lower minimum is a downgrade: not taken.
        let lower = Policy::new(dave.account(), PolicyTerms { rules: 2, ..terms(5, 2, 1, vec![]) }).unwrap();
        sync(&mut log, vec![KeyPayload::Policy(lower).to_bytes().unwrap()], &mut all);
        assert_eq!(dave.rules_policy(space), Some((4, 2)));

        // Held across a restart.
        let again =
            StoreKeyring::open(&mut sd, Arc::new(AccountKeys::from_root(dave.account().root().clone()))).unwrap();
        assert_eq!(again.rules_policy(space), Some((4, 2)));
        assert_eq!(again.min_rules(space), 2);
    }

    /// The rule cases (design §14.1 Rules) in a private space: the server can't read a sealed change's ops, so each
    /// member's device checks every op against a role its author held in the change's epoch or later.
    #[test]
    fn devices_check_each_sealed_op_against_the_role_its_author_held() {
        use teisync_schema::conformance::{Suite, record_id};

        use crate::seal::{HeldRules, SealError, open, seal};
        let suite = Suite::rules().unwrap();
        let schema = &suite.schema;
        let [mut sa, mut s1, mut s2, mut s3, mut s4, mut s5] = std::array::from_fn(|_| store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let ring = |s: &mut Store| StoreKeyring::open(s, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        // One member per role: admin, writer, reader, mechanic, learner.
        let members = [ring(&mut s1), ring(&mut s2), ring(&mut s3), ring(&mut s4), ring(&mut s5)];
        let mut stores = [&mut s1, &mut s2, &mut s3, &mut s4, &mut s5];
        let space = SpaceId::new_v7(1);
        let mut log = Vec::new();
        let post = |log: &mut Vec<Vec<u8>>, sa: &mut Store, events: Vec<Vec<u8>>| {
            log.extend(events);
            catch_up(&alice, sa, space, log);
        };
        post(&mut log, &mut sa, alice.create_events(space, 1).unwrap());
        for (role, k) in (1..=5).zip(&members) {
            post(&mut log, &mut sa, alice.add_events(space, &k.card().unwrap(), role).unwrap());
        }
        for (k, s) in members.iter().zip(stores.iter_mut()) {
            catch_up(k, s, space, &log);
            post(&mut log, &mut sa, vec![k.device_event(2).unwrap()]);
        }
        for (k, s) in members.iter().zip(stores.iter_mut()) {
            catch_up(k, s, space, &log);
        }
        let sealed = |i: usize, s: &Store, n: u64, ops: Vec<teisync_merge::Op>| {
            seal(teisync_merge::ChangeSet { ops, ..change_by(s, space, n) }, &members[i], schema).unwrap()
        };
        for (n, case) in (1..).zip(&suite.cases) {
            let i = usize::from(case.role) - 1;
            let ops = case.ops.iter().map(|o| o.op(schema).unwrap()).collect();
            let env = sealed(i, stores[i], n, ops);
            // The records the case changes are there on Alice's device.
            let seeded: Vec<_> = case.ops.iter().filter_map(|o| o.existing()).map(record_id).collect();
            let held = |_, r, _: &teisync_store::Contents<'_>, made| made || seeded.contains(&r);
            let got = open(space, &env, &alice, &HeldRules::new(schema.kind_rules(Some(&case.kind)), &held));
            assert_eq!(got.as_ref().err(), (!case.allowed).then_some(&SealError::NotWriter), "{}", case.name);
            // The policy an admin's device signs for the case's kind, as the server applies it to the sealed header
            // (design §7.3): the case's `sealed` answer.
            let key = alice.current(space).unwrap();
            let writes = crate::policy::writes_for(schema, &case.kind, &key);
            let terms = PolicyTerms { space, version: n, epoch: key.epoch, rules: 1, min_rules: 0, writes };
            let policy = Policy::new(alice.account(), terms).unwrap();
            let teisync_crypto::sealed::SealedChange { header, .. } = match &env {
                crate::seal::Envelope::Sealed(s) => s.clone(),
                crate::seal::Envelope::Plain(_) => panic!("sealed"),
            };
            let server = schema.kind_rules(Some(&case.kind)).writes(case.role)
                && policy.roles_for(&header.collection).is_none_or(|r| r.contains(&case.role));
            assert_eq!(server, case.sealed, "{}: as the server sees it sealed", case.name);
        }

        // The mechanic becomes a learner, which can't append service entries: a new epoch starts with it.
        let workshop = schema.kind_rules(Some("workshop"));
        let entry = || {
            let op = teisync_schema::conformance::CaseOp::Create {
                coll: "service".into(),
                rec: "s9".into(),
                fields: vec!["work".into(), "signature".into()],
                existing: false,
            };
            vec![op.op(schema).unwrap()]
        };
        let before = sealed(3, stores[3], 100, entry());
        let mechanic = members[3].account().identity_public();
        let demote = alice.set_role_events(space, mechanic, 5, &workshop).unwrap();
        assert!(demote.len() > 2, "the role change, a rotation and its wraps");
        post(&mut log, &mut sa, demote);
        catch_up(&members[3], stores[3], space, &log);
        assert_eq!(members[3].current(space).unwrap().epoch, 1);
        let after = sealed(3, stores[3], 101, entry());
        assert!(open(space, &before, &alice, &workshop).is_ok(), "appended while a mechanic: stays valid");
        assert_eq!(open(space, &after, &alice, &workshop), Err(SealError::NotWriter));
        // Back to mechanic takes nothing away: no rotation.
        assert_eq!(alice.set_role_events(space, mechanic, 4, &workshop).unwrap().len(), 1);
    }

    #[test]
    fn an_admin_steps_down_to_reader_and_starts_the_epoch_it_can_no_longer_write_in() {
        let [mut sa, mut sc] = std::array::from_fn(|_| store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log = alice.create_events(space, 1).unwrap();
        catch_up(&alice, &mut sa, space, &log);
        log.extend(alice.add_events(space, &carol.card().unwrap(), ROLE_ADMIN).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&carol, &mut sc, space, &log);
        // Alice is no admin once her own step-down applies, yet she starts the next epoch and hands out its key.
        let me = alice.account().identity_public();
        log.extend(alice.set_role_events(space, me, 3, &[ROLE_ADMIN, 2]).unwrap());
        catch_up(&alice, &mut sa, space, &log);
        catch_up(&carol, &mut sc, space, &log);
        assert_eq!(carol.members(space).into_iter().find(|(m, _)| *m == me).unwrap().1.role, 3);
        assert_eq!(carol.current(space).unwrap().epoch, 1, "carol took the new epoch's key from its rotator");
        assert!(!carol.log(space).unwrap().held_since(&me, 1, |r| r == ROLE_ADMIN || r == 2));
    }

    #[test]
    fn a_change_refused_while_the_log_lags_opens_once_it_catches_up() {
        use crate::seal::{SealError, open, seal};
        let schema = Schema::from_toml("version = 1").unwrap();
        let [mut sa, mut sb, mut sr] = std::array::from_fn(|_| store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob = StoreKeyring::open(&mut sb, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let rita = StoreKeyring::open(&mut sr, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let mut log = Vec::new();
        let post = |log: &mut Vec<Vec<u8>>, sa: &mut Store, events: Vec<Vec<u8>>| {
            log.extend(events);
            catch_up(&alice, sa, space, log);
        };
        post(&mut log, &mut sa, alice.create_events(space, 1).unwrap());
        post(&mut log, &mut sa, alice.add_events(space, &bob.card().unwrap(), 2).unwrap());
        post(&mut log, &mut sa, alice.add_events(space, &rita.card().unwrap(), 3).unwrap());
        catch_up(&rita, &mut sr, space, &log);
        post(&mut log, &mut sa, vec![rita.device_event(2).unwrap()]);
        catch_up(&bob, &mut sb, space, &log);
        // Rita is promoted (no new epoch), and writes at once; Bob's device hasn't seen the promotion yet.
        post(&mut log, &mut sa, alice.set_role_events(space, rita.account().identity_public(), 2, &[1, 2]).unwrap());
        catch_up(&rita, &mut sr, space, &log);
        let by_rita = seal(change_by(&sr, space, 1), &rita, &schema).unwrap();
        assert_eq!(open(space, &by_rita, &bob, &[1, 2]), Err(SealError::NotWriter), "quarantined for now");
        // The promotion arrives (keys changed: the quarantine is tried again), and the change opens.
        catch_up(&bob, &mut sb, space, &log);
        assert!(open(space, &by_rita, &bob, &[1, 2]).is_ok());
    }

    #[test]
    fn notices_open_for_current_members_only() {
        let alert = SealPurpose::new("app/v1/alert");
        let (mut sa, mut sb, mut sc) = (store(), store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob_keys = Arc::new(AccountKeys::generate().unwrap());
        let bob = StoreKeyring::open(&mut sb, bob_keys.clone()).unwrap();
        let carol = StoreKeyring::open(&mut sc, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let space = SpaceId::new_v7(1);
        let created = alice.create_events(space, 1).unwrap();
        let seq = feed(&alice, &mut sa, space, &created, 0);
        let add = alice.add_events(space, &bob.card().unwrap(), 2).unwrap();
        let mut seq = feed(&alice, &mut sa, space, &add, seq);
        let all: Vec<Vec<u8>> = created.iter().chain(&add).cloned().collect();
        feed(&bob, &mut sb, space, &all, 0);
        // Carol sees the log (a relay could show it to her) but holds no key of the space.
        feed(&carol, &mut sc, space, &all, 0);

        // Round trip, both ways, with the sender and epoch reported.
        let s = alice.seal_for_space(space, &alert, b"sos\0r1", b"27.7,85.3").unwrap();
        let o = bob.open_sealed(space, &alert, b"sos\0r1", &s).unwrap();
        assert_eq!(
            (o.plaintext.as_slice(), o.sender, o.epoch),
            (&b"27.7,85.3"[..], alice.account().identity_public(), 0)
        );
        let back = bob.seal_for_space(space, &alert, b"", b"ok").unwrap();
        assert_eq!(alice.open_sealed(space, &alert, b"", &back).unwrap().sender, bob_keys.identity_public());

        // The wrong associated data: another context or purpose.
        assert!(matches!(bob.open_sealed(space, &alert, b"sos\0r2", &s), Err(KeysError::Crypto(_))));
        let other = SealPurpose::new("app/v1/other");
        assert!(matches!(bob.open_sealed(space, &other, b"sos\0r1", &s), Err(KeysError::Crypto(_))));
        assert!(matches!(bob.open_sealed(SpaceId::new_v7(2), &alert, b"sos\0r1", &s), Err(KeysError::NoKey)));
        // Tampered: every byte.
        for i in 0..s.len() {
            let mut bent = s.clone();
            bent[i] ^= 0x80;
            assert!(bob.open_sealed(space, &alert, b"sos\0r1", &bent).is_err(), "byte {i}");
        }
        // A non-member: no key to seal or open with.
        assert!(matches!(carol.open_sealed(space, &alert, b"sos\0r1", &s), Err(KeysError::NoKey)));
        assert!(matches!(carol.seal_for_space(space, &alert, b"", b"x"), Err(KeysError::NoKey)));
        // An outsider who got hold of the key still isn't a member: her notices don't open.
        let mallory = AccountKeys::generate().unwrap();
        let forged =
            teisync_crypto::notice::seal_notice(&alice.current(space).unwrap(), &mallory, &alert, b"", b"x").unwrap();
        assert!(matches!(bob.open_sealed(space, &alert, b"", &forged), Err(KeysError::NotMember)));

        // Bob is removed: the space moves to epoch 1, which he never gets.
        let remove = alice.remove_events(space, bob_keys.identity_public()).unwrap();
        let before = seq;
        seq = feed(&alice, &mut sa, space, &remove, seq);
        feed(&bob, &mut sb, space, &remove, before);
        assert_eq!(alice.current(space).unwrap().epoch, 1);
        assert!(bob.current(space).is_none() && bob.epoch(space, 1).is_none(), "bob holds epoch 0's key only");
        let after = alice.seal_for_space(space, &alert, b"", b"new place").unwrap();
        assert!(matches!(bob.open_sealed(space, &alert, b"", &after), Err(KeysError::NoKey)));
        // He seals nothing (his key is behind the log); one sealed with the old epoch's key doesn't open for Alice.
        assert!(matches!(bob.seal_for_space(space, &alert, b"", b"x"), Err(KeysError::NoKey)));
        let old =
            teisync_crypto::notice::seal_notice(&bob.epoch(space, 0).unwrap(), &bob_keys, &alert, b"", b"x").unwrap();
        assert!(matches!(alice.open_sealed(space, &alert, b"", &old), Err(KeysError::NotMember)));
        // Alice still opens her own notices from before, under the epoch she keeps.
        assert_eq!(alice.open_sealed(space, &alert, b"sos\0r1", &s).unwrap().epoch, 0);
        // Her notice keys: the newest epochs first, as many as asked; they open what the space sealed.
        let nks = alice.notice_keys(space, 4);
        assert_eq!(nks.iter().map(|k| (k.space, k.epoch)).collect::<Vec<_>>(), [(space, 1), (space, 0)]);
        assert_eq!(alice.notice_keys(space, 1).len(), 1);
        let me = alice.account().identity_public();
        let opened = teisync_crypto::notice::open_notice_with(&nks[0], &me, &alert, b"", &after).unwrap();
        assert_eq!(opened, b"new place");
        assert_eq!(
            teisync_crypto::notice::open_notice_with(&nks[1], &me, &alert, b"sos\0r1", &s).unwrap(),
            b"27.7,85.3"
        );
        assert_eq!(bob.notice_keys(space, 4).iter().map(|k| k.epoch).collect::<Vec<_>>(), [0], "never epoch 1");
        assert_eq!(carol.notice_keys(space, 4).iter().map(|k| k.epoch).collect::<Vec<_>>(), [0u32; 0]);

        // While a posted rotation waits to be applied, nothing is sealed under the epoch it replaces.
        alice.hold(&mut sa, space, Seq(seq + 2)).unwrap();
        assert!(matches!(alice.seal_for_space(space, &alert, b"", b"x"), Err(KeysError::NoKey)));
    }

    /// The spaces of one server, and what a member's device does with them.
    #[derive(Default)]
    struct Logs(BTreeMap<SpaceId, Vec<Vec<u8>>>);

    impl Logs {
        fn post(&mut self, space: SpaceId, events: Vec<Vec<u8>>) {
            self.0.entry(space).or_default().extend(events);
        }

        /// Brings `k` up to date with each of `spaces`, in that order.
        fn sync(&self, k: &StoreKeyring, store: &mut Store, spaces: &[SpaceId]) {
            for s in spaces {
                catch_up(k, store, *s, &self.0[s]);
            }
        }

        fn wraps(&self, space: SpaceId, from: usize) -> (usize, usize) {
            let kinds = self.0[&space][from..].iter().map(|e| KeyPayload::from_bytes(e).unwrap());
            kinds.fold((0, 0), |(one, all), p| match p {
                KeyPayload::Epoch(_) => (one + 1, all),
                KeyPayload::Child(_) => (one, all + 1),
                _ => (one, all),
            })
        }
    }

    struct Dev {
        ring: StoreKeyring,
        store: Store,
    }

    impl Dev {
        fn new() -> Self {
            let mut store = store();
            let ring = StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap();
            Self { ring, store }
        }

        fn sync(&mut self, logs: &Logs, spaces: &[SpaceId]) {
            logs.sync(&self.ring, &mut self.store, spaces);
        }

        fn key(&self, space: SpaceId) -> Option<[u8; 32]> {
            self.ring.current(space).map(|k| *k.secret().expose())
        }

        fn id(&self) -> SignPublic {
            self.ring.account.identity_public()
        }

        /// What the SDK's key task posts after a change: due epochs, hand-outs and this device's certificate.
        fn work(&mut self, logs: &mut Logs, spaces: &[SpaceId]) {
            for space in self.ring.pending_rotations() {
                logs.post(space, self.ring.rotate_events(space).unwrap().unwrap());
            }
            self.sync(logs, spaces);
            for space in self.ring.pending_hand_outs() {
                logs.post(space, self.ring.hand_out_events(space).unwrap().unwrap());
            }
            for space in self.ring.unannounced() {
                logs.post(space, vec![self.ring.device_event(1).unwrap()]);
            }
            self.sync(logs, spaces);
        }
    }

    /// The acceptance of #165: one wrap lets an account into a family and, with it, every bike; selling a bike gives
    /// it a key the family doesn't have.
    #[test]
    fn joining_a_family_opens_every_bike_and_a_sold_one_closes() {
        let (mut alice, mut bob) = (Dev::new(), Dev::new());
        let family = SpaceId::new_v7(1);
        let bikes: Vec<SpaceId> = (2..7).map(SpaceId::new_v7).collect();
        let mut logs = Logs::default();
        let all: Vec<SpaceId> = std::iter::once(family).chain(bikes.iter().copied()).collect();
        for s in &all {
            logs.post(*s, alice.ring.create_events(*s, 1).unwrap());
        }
        alice.sync(&logs, &all);
        assert!(alice.ring.attach_events(bikes[0], bikes[0]).is_err() && alice.ring.detach_events(bikes[0]).is_err());
        for bike in &bikes {
            logs.post(*bike, alice.ring.attach_events(*bike, family).unwrap());
        }
        alice.sync(&logs, &all);
        assert!(alice.ring.pending_rotations().is_empty(), "attaching alone needs no new key");
        assert!(alice.ring.attach_events(family, SpaceId::new_v7(99)).is_err());

        // Bob joins the family: one wrap in all, and nothing at all in the bikes' logs.
        let before: Vec<usize> = bikes.iter().map(|b| logs.0[b].len()).collect();
        let add = alice.ring.add_events(family, &bob.ring.card().unwrap(), 2).unwrap();
        let from = logs.0[&family].len();
        logs.post(family, add);
        assert_eq!(logs.wraps(family, from), (1, 0));
        alice.sync(&logs, &all);
        // His device hears of the bikes first: their keys wait for the family's, across a restart too.
        bob.sync(&logs, &bikes);
        assert!(bikes.iter().all(|b| bob.key(*b).is_none() && bob.ring.is_private(*b)));
        let account = bob.ring.account.clone();
        bob.ring = StoreKeyring::open(&mut bob.store, account).unwrap();
        bob.sync(&logs, &[family]);
        for bike in &bikes {
            assert!(bob.key(*bike).is_some() && bob.key(*bike) == alice.key(*bike));
            assert_eq!(bob.ring.members(*bike).len(), 2, "the family's members are the bike's");
        }
        bob.work(&mut logs, &all);
        alice.sync(&logs, &all);
        // Only his device's certificate, which a buyer will need to check what he wrote; no key.
        let after: Vec<usize> = before.iter().map(|n| n + 1).collect();
        assert_eq!(bikes.iter().map(|b| logs.0[b].len()).collect::<Vec<_>>(), after);
        assert!(bikes.iter().all(|b| logs.wraps(*b, logs.0[b].len() - 1) == (0, 0)));
        // Alice checks what he seals in a bike by the family's log and certificates.
        let device = bob.ring.device_id();
        assert!(alice.ring.device_public(bikes[0], device).is_some());
        assert!(
            alice.ring.may_write(bikes[0], device, 0, &|r| [1, 2].contains(&r))
                && !alice.ring.may_write(bikes[0], device, 0, &|r| [1].contains(&r))
        );

        // She sells a bike: it leaves the family with a key Bob never gets.
        let sold = bikes[0];
        let old = alice.key(sold);
        logs.post(sold, alice.ring.detach_events(sold).unwrap());
        alice.sync(&logs, &all);
        bob.sync(&logs, &all);
        assert!(alice.key(sold).is_some() && alice.key(sold) != old);
        assert!(bob.key(sold).is_none() && bob.ring.pending_rotations().is_empty());
        assert!(bob.ring.epoch(sold, 0).is_some() && bob.ring.epoch(sold, 1).is_none(), "he keeps only what he had");
        assert!(
            !alice.ring.may_write(sold, device, 1, &|r| [1, 2].contains(&r)),
            "and writes nothing under the new key"
        );
        assert!(alice.ring.may_write(sold, device, 0, &|r| [1, 2].contains(&r)), "what he wrote before stays valid");
        assert_eq!(alice.ring.members(sold).len(), 1);
        assert_eq!(bob.key(bikes[1]), alice.key(bikes[1]), "the others stay in the family");

        // The buyer gets the bike's history and checks what Bob wrote in it, without the family's log.
        let mut buyer = Dev::new();
        logs.post(sold, alice.ring.add_events(sold, &buyer.ring.card().unwrap(), 2).unwrap());
        buyer.sync(&logs, &[sold]);
        assert!(buyer.ring.epoch(sold, 0).is_some() && buyer.key(sold) == alice.key(sold));
        assert!(
            buyer.ring.device_public(sold, device).is_some()
                && buyer.ring.may_write(sold, device, 0, &|r| [1, 2].contains(&r))
        );
        assert!(!buyer.ring.may_write(sold, device, 1, &|r| [1, 2].contains(&r)));
    }

    /// Someone leaves the family: nobody seals in its bikes until they follow it to a new epoch, which any member of
    /// the family may start. A workshop that is only in one bike gets that key from the bike's admin alone.
    #[test]
    fn bikes_follow_their_family_when_someone_leaves_it() {
        let [mut alice, mut bob, mut carol, mut shop] = [(); 4].map(|()| Dev::new());
        let (family, bike) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let both = [family, bike];
        let mut logs = Logs::default();
        for s in both {
            logs.post(s, alice.ring.create_events(s, 1).unwrap());
        }
        alice.sync(&logs, &both);
        logs.post(bike, alice.ring.attach_events(bike, family).unwrap());
        alice.sync(&logs, &both);
        for (space, who) in [(family, &bob), (family, &carol), (bike, &shop)] {
            logs.post(space, alice.ring.add_events(space, &who.ring.card().unwrap(), 2).unwrap());
            alice.sync(&logs, &both);
        }
        for d in [&mut bob, &mut carol] {
            d.sync(&logs, &both);
            d.work(&mut logs, &both);
        }
        shop.sync(&logs, &[bike]);
        alice.work(&mut logs, &both);
        shop.work(&mut logs, &[bike]);
        assert!(shop.key(bike).is_some() && shop.key(bike) == carol.key(bike));
        // The shop isn't in the family: it knows its devices from the bike's log, where they announced themselves.
        assert!(shop.ring.may_write(bike, bob.ring.device_id(), 0, &|r| [2].contains(&r)));
        assert_eq!(shop.ring.members(bike).len(), 2);
        assert!(bob.ring.leave_events(bike).is_err(), "he is in it through the family");

        // Alice removes Carol from the family. Until the bike follows, nobody in the family seals in it.
        logs.post(family, alice.ring.remove_events(family, carol.id()).unwrap());
        bob.sync(&logs, &both);
        assert!(bob.key(bike).is_none() && bob.key(family).is_some());
        assert_eq!(bob.ring.pending_rotations(), [bike]);
        // Bob's device does it: one key for the family, and none to the shop, which couldn't tell who he is.
        let from = logs.0[&bike].len();
        bob.work(&mut logs, &both);
        assert_eq!(logs.wraps(bike, from), (0, 1));
        shop.sync(&logs, &[bike]);
        assert!(shop.key(bike).is_none(), "it waits rather than seal with a key Carol holds");
        carol.sync(&logs, &both);
        assert!(carol.key(bike).is_none() && carol.ring.epoch(bike, 1).is_none());
        assert_eq!(carol.ring.pending_rotations(), []);
        // Alice's device, the bike's admin, hands it on, once.
        alice.sync(&logs, &both);
        assert_eq!((alice.ring.pending_rotations(), alice.ring.pending_hand_outs()), (vec![], vec![bike]));
        alice.work(&mut logs, &both);
        assert_eq!(alice.ring.pending_hand_outs(), []);
        shop.sync(&logs, &[bike]);
        bob.sync(&logs, &both);
        assert!(shop.key(bike).is_some() && shop.key(bike) == bob.key(bike) && shop.key(bike) == alice.key(bike));

        // The shop moves its box (it revoked a device). It can't start an epoch under the family; Bob's device does.
        shop.ring.rotate_box(&mut shop.store, &[]).unwrap();
        logs.post(bike, shop.ring.rekey_events(bike).unwrap().unwrap());
        for d in [&mut alice, &mut bob] {
            d.sync(&logs, &both);
            assert!(d.key(bike).is_none());
        }
        bob.work(&mut logs, &both);
        alice.sync(&logs, &both);
        alice.work(&mut logs, &both);
        shop.sync(&logs, &[bike]);
        assert!(shop.key(bike).is_some() && shop.key(bike) == alice.key(bike));
    }

    /// A server that lets a stranger into a space's log under a parent wins nothing: the family takes no key from it,
    /// seals nothing until one of its own started an epoch, and starts one.
    #[test]
    fn a_stranger_cannot_start_an_epoch_under_a_parent() {
        let (mut alice, mallory) = (Dev::new(), Dev::new());
        let both = [SpaceId::new_v7(1), SpaceId::new_v7(2)];
        let [family, bike] = both;
        let mut logs = Logs::default();
        for s in both {
            logs.post(s, alice.ring.create_events(s, 1).unwrap());
        }
        alice.sync(&logs, &both);
        logs.post(bike, alice.ring.attach_events(bike, family).unwrap());
        alice.sync(&logs, &both);
        // Mallory was given the family's key once, and the server helps: the entry is well formed, the key opens.
        let stolen = alice.ring.current(family).unwrap();
        let mut log = alice.ring.log(bike).unwrap();
        let entry = log.sign(&mallory.ring.account, Action::Follow { epoch: 1, parent_epoch: 0 }).unwrap();
        log.apply(entry.clone()).unwrap();
        let hers = EpochKey::generate(bike, 1).unwrap();
        let wrap = ChildWrap::new(&mallory.ring.account, &hers, &stolen).unwrap();
        logs.post(
            bike,
            vec![KeyPayload::Member(entry).to_bytes().unwrap(), KeyPayload::Child(wrap).to_bytes().unwrap()],
        );
        alice.sync(&logs, &both);
        assert!(alice.key(bike).is_none() && alice.ring.epoch(bike, 1).is_none());
        assert_eq!(alice.ring.pending_rotations(), [bike]);
        alice.work(&mut logs, &both);
        let now = alice.key(bike).unwrap();
        assert!(now != *hers.secret().expose() && alice.ring.current(bike).unwrap().epoch == 2);
    }

    /// Someone in a bike's own log and in the family leaves the family: it stays in the bike, as one from outside
    /// the family, and its copy of the family's log (stopped where it left) no longer counts.
    #[test]
    fn a_member_of_both_who_leaves_the_family_keeps_the_bike() {
        let [mut alice, mut bob, mut dave] = [(); 3].map(|()| Dev::new());
        let (family, bike) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let both = [family, bike];
        let mut logs = Logs::default();
        for s in both {
            logs.post(s, alice.ring.create_events(s, 1).unwrap());
        }
        alice.sync(&logs, &both);
        logs.post(bike, alice.ring.attach_events(bike, family).unwrap());
        alice.sync(&logs, &both);
        for (space, who) in [(family, &bob), (family, &dave), (bike, &dave)] {
            logs.post(space, alice.ring.add_events(space, &who.ring.card().unwrap(), 2).unwrap());
            alice.sync(&logs, &both);
        }
        for d in [&mut bob, &mut dave] {
            d.sync(&logs, &both);
            d.work(&mut logs, &both);
        }
        alice.sync(&logs, &both);
        // Dave leaves the family; what follows there, his device no longer hears.
        logs.post(family, dave.ring.leave_events(family).unwrap());
        dave.sync(&logs, &both);
        let heard = logs.0[&family].len();
        for d in [&mut alice, &mut bob] {
            d.sync(&logs, &both);
            d.work(&mut logs, &both);
        }
        alice.sync(&logs, &both);
        alice.work(&mut logs, &both);
        catch_up(&dave.ring, &mut dave.store, family, &logs.0[&family][..heard]);
        dave.sync(&logs, &[bike]);
        assert!(dave.key(bike).is_some() && dave.key(bike) == alice.key(bike), "handed to him as one from outside");
        let epoch = dave.ring.current(bike).unwrap().epoch;
        assert!(
            dave.ring.may_write(bike, bob.ring.device_id(), epoch, &|r| [2].contains(&r)),
            "he takes the family's writes on trust"
        );
        assert_eq!(dave.ring.members(bike).len(), 2, "the family's members aren't his to list any more");
    }

    /// The same for a space under a parent: the epoch its `Follow` starts, lost and started again. Bob is in the bike
    /// only through the family, and takes the key sealed for its members.
    #[test]
    fn a_childs_epoch_started_again_after_a_restore_has_one_key() {
        let keys = Arc::new(AccountKeys::generate().unwrap());
        let [mut phone, mut laptop] = [(); 2].map(|()| {
            let mut store = store();
            Dev { ring: StoreKeyring::open(&mut store, keys.clone()).unwrap(), store }
        });
        let [mut bob, carol] = [(); 2].map(|()| Dev::new());
        let (family, bike) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let both = [family, bike];
        let mut logs = Logs::default();
        for s in both {
            logs.post(s, phone.ring.create_events(s, 1).unwrap());
        }
        phone.sync(&logs, &both);
        logs.post(bike, phone.ring.attach_events(bike, family).unwrap());
        phone.sync(&logs, &both);
        for who in [&bob, &carol] {
            logs.post(family, phone.ring.add_events(family, &who.ring.card().unwrap(), 2).unwrap());
            phone.sync(&logs, &both);
        }
        // Carol goes; the bike owes an epoch under the family's new one.
        logs.post(family, phone.ring.remove_events(family, carol.id()).unwrap());
        for d in [&mut phone, &mut laptop, &mut bob] {
            d.sync(&logs, &both);
        }
        let mut lost = Logs::default();
        lost.post(bike, [&logs.0[&bike][..], &phone.ring.rotate_events(bike).unwrap().unwrap()].concat());
        phone.sync(&lost, &[bike]);
        bob.sync(&lost, &[bike]);
        assert!(same_key(&phone.ring, &bob.ring, bike));
        logs.post(bike, laptop.ring.rotate_events(bike).unwrap().unwrap());
        laptop.sync(&logs, &both);
        assert!(!same_key(&phone.ring, &laptop.ring, bike));
        for d in [&mut phone, &mut bob] {
            read_again(&d.ring, &mut d.store, bike, &logs.0[&bike]);
            assert!(same_key(&d.ring, &laptop.ring, bike));
        }
    }
}
