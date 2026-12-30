//! Large private groups: epoch keys from an MLS group (phase 2, `docs/research/mls-phase2.md`, #186).
//!
//! This module is the part of phase 2 that doesn't depend on an MLS library. The library plugs in through
//! [`MlsGroup`]; nothing here reads MLS messages itself.
//!
//! - **Switching.** A space is in phase 1 (HPKE wraps) until an admin signs `SetGroupKeys { Mls }` followed by a
//!   `Rotate` ([`crate::membership::GroupKeys`]); the epoch that `Rotate` starts is the first whose key comes from the
//!   group. Switching back is the same with `Hpke`, and that epoch's key is wrapped as in phase 1.
//! - **Key events.** MLS messages travel in the space's key log as [`MlsEvent`]s (`KeyPayload::Mls`): a
//!   [`MlsKind::Commit`] goes with the `Rotate` whose epoch it starts, a [`MlsKind::Welcome`] brings a joiner in, and
//!   a [`MlsKind::GroupInfo`], signed by the epoch's committer, lets a device join by an external commit. Each is
//!   signed by the account identity that posts it, under its own purpose; the MLS bytes inside are opaque here and to
//!   the server.
//! - **The log leads, MLS follows** ([`check_commit`]). A commit counts only when its signer started its epoch, its
//!   sender is a device of a member account, every leaf it adds is a certified device of a member, every leaf it
//!   removes is one the log let go (its account left, or the device is no longer certified or revoked in the log, or it
//!   is the committer's own account's), and after it every leaf belongs to a member and none is revoked in the log
//!   (`Action::RevokeDevices`). An external commit joins only a device of an
//!   account the log already names as a member (an accepted invitation or a membership), so a server that publishes
//!   a group info can't add anyone.
//! - **Epoch keys** ([`epoch_key`]): `EK[n]` comes from the MLS exporter of the epoch that the commit naming `n`
//!   starts, mixed with the space's newest phase-1 epoch key (the **anchor**): the key of the last epoch before the
//!   switch, or of a later phase-1 rotation in the MLS space. A scheduled phase-1 rotation with hybrid wraps then
//!   caps how long MLS epochs rest on a classic-only ciphersuite: someone who later breaks the suite's KEM learns the
//!   exporter but not the anchor.
//! - **History** ([`ChainLink`]): MLS keeps no old epoch secrets, so a commit carries the previous epoch's key sealed
//!   under the new one's `prev` subkey. A member who joins at epoch `n` walks the links back; a commit that adds an
//!   account without history (or an external commit whose author doesn't hold the previous key) carries none.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use teisync_foundation::{DeviceId, SpaceId};

use crate::CryptoError;
use crate::keys::{AccountKeys, EpochKey, SignPublic, sig_serde, verify};
use crate::membership::Log;
use crate::prim::{Secret32, open_framed, seal_framed};

/// The MLS exporter label for epoch keys (RFC 9420 §8.5); the context is `space_id ‖ epoch` (16 + 4 bytes, BE).
pub const EXPORTER_LABEL: &str = "teisync/v1/epoch";

/// The largest MLS key event, in bytes. A commit's update path at 12,500 leaves is about 2 KB with a classic suite
/// and about 30 KB with a post-quantum hybrid one, far above the 3 KiB other key events are held to.
pub const MAX_MLS_EVENT_BYTES: usize = 64 * 1024;

/// The most bytes of MLS key events in one batch (a commit, its welcomes and its group info).
pub const MAX_MLS_BATCH_BYTES: usize = 256 * 1024;

/// The largest ratchet tree the server keeps for joiners (`PUT /v1/spaces/{space}/mls/tree`). A tree of 12,500 device
/// leaves is about 2.4 MB with the classic suite (17 MB with a post-quantum one), far over a key event's 64 KiB, so it
/// travels on its own channel.
pub const MAX_MLS_TREE_BYTES: usize = 24 * 1024 * 1024;

/// How many of a space's newest epochs' ratchet trees the server keeps: a device welcomed at an older epoch joins by
/// an external commit from the newest group info and tree instead.
pub const MLS_TREES_KEPT: u32 = 16;

/// One leaf of a space's MLS group: a device of a member account (leaves are devices, research §3.2). The
/// leaf's credential is the device's certificate; the [`MlsGroup`] implementation reads it into this.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Leaf {
    /// The account that certified the device.
    pub account: SignPublic,
    /// The device.
    pub device: DeviceId,
}

/// What a commit does, as the [`MlsGroup`] implementation read it from the MLS message (its framing and signature
/// checked against the group).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CommitInfo {
    /// The leaf that sent it. For an external commit, the device that joins.
    pub committer: Leaf,
    /// Whether it is an external commit (the sender joins by it, from a group info).
    pub external: bool,
    /// The leaves it adds (an external commit lists its committer).
    pub adds: Vec<Leaf>,
    /// The leaves it removes.
    pub removes: Vec<Leaf>,
}

/// A space's MLS group on this device, as the chosen MLS library keeps it. teisync drives it from the key log:
/// it reads a commit ([`MlsGroup::inspect_commit`]), checks it against the membership log ([`check_commit`]), and
/// only then applies it.
pub trait MlsGroup {
    /// The leaves of the group's current epoch.
    fn leaves(&self) -> Vec<Leaf>;

    /// Reads a commit (an MLS `PublicMessage` or `PrivateMessage` holding a `Commit`, with its proposals by value)
    /// without applying it: its framing and signature are checked against the current epoch, and the leaves it
    /// names are read from their credentials.
    fn inspect_commit(&self, commit: &[u8]) -> Result<CommitInfo, CryptoError>;

    /// Applies a commit [`check_commit`] accepted: the group moves to its next epoch.
    fn apply_commit(&mut self, commit: &[u8]) -> Result<(), CryptoError>;

    /// The MLS exporter of the current epoch (RFC 9420 §8.5), 32 bytes.
    fn export_secret(&self, label: &str, context: &[u8]) -> Result<Secret32, CryptoError>;
}

/// What an [`MlsEvent`] carries.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MlsKind {
    /// A commit that starts the space epoch the event names, posted with the `Rotate` that starts it.
    Commit {
        /// An external commit: its author's device joins by it.
        external: bool,
        /// The previous epoch's key, sealed under this one's (history for members who join here).
        prev: Option<ChainLink>,
    },
    /// A welcome for joining devices: to one account's devices, or to every member (`None`: the switch's first
    /// commit adds everyone).
    Welcome {
        /// The account whose devices it welcomes.
        to: Option<SignPublic>,
    },
    /// The group info of the epoch, signed by its committer, for external joins.
    GroupInfo,
    /// A key package of one of the author's devices (`message` is the MLS `KeyPackage`; its credential is the
    /// device's certificate), so that any member can add the device to the group. Posted by a member or invitee in
    /// a phase-1 space about to switch or in an MLS space the device isn't in yet; `epoch` is the log's newest when it
    /// was posted. Not tied to an epoch's committer.
    KeyPackage,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Body {
    space: SpaceId,
    epoch: u32,
    kind: MlsKind,
    message: Vec<u8>,
    author: SignPublic,
}

/// An MLS message in a space's key log, signed by the account identity that posts it (purpose `mls-event`).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MlsEvent {
    body: Body,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

fn body_bytes(b: &Body) -> Result<Vec<u8>, CryptoError> {
    postcard::to_stdvec(b).map_err(|_| CryptoError::Malformed("MLS event"))
}

impl MlsEvent {
    /// Signs `message` (MLS bytes, opaque here) as `author`, for epoch `epoch` of `space`.
    pub fn new(
        author: &AccountKeys,
        space: SpaceId,
        epoch: u32,
        kind: MlsKind,
        message: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        let body = Body { space, epoch, kind, message, author: author.identity_public() };
        Ok(Self { sig: author.sign("mls-event", &body_bytes(&body)?), body })
    }

    /// Checks the author's signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        verify(&self.body.author, "mls-event", &body_bytes(&self.body)?, &self.sig)
    }

    /// The space.
    pub fn space(&self) -> SpaceId {
        self.body.space
    }

    /// The space epoch: the one a commit starts, or the one a welcome or group info belongs to.
    pub fn epoch(&self) -> u32 {
        self.body.epoch
    }

    /// What it carries.
    pub fn kind(&self) -> &MlsKind {
        &self.body.kind
    }

    /// The MLS bytes.
    pub fn message(&self) -> &[u8] {
        &self.body.message
    }

    /// The account identity that signed it.
    pub fn author(&self) -> SignPublic {
        self.body.author
    }
}

/// One step of the backward chain: epoch `epoch`'s key, sealed under the `prev` subkey of the next epoch's key.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChainLink {
    epoch: u32,
    sealed: Vec<u8>,
}

fn link_aad(space: SpaceId, epoch: u32, prev: u32) -> Vec<u8> {
    [b"teisync/v1/prev".as_slice(), space.as_bytes(), &epoch.to_be_bytes(), &prev.to_be_bytes()].concat()
}

impl ChainLink {
    /// Seals `prev` (an earlier epoch of the same space) under `key`.
    pub fn seal(key: &EpochKey, prev: &EpochKey) -> Result<Self, CryptoError> {
        if prev.space != key.space || prev.epoch >= key.epoch {
            return Err(CryptoError::Chain("a link goes back to an earlier epoch of the same space"));
        }
        let aad = link_aad(key.space, key.epoch, prev.epoch);
        Ok(Self { epoch: prev.epoch, sealed: seal_framed(&key.subkey("prev"), &aad, prev.secret().expose())? })
    }

    /// The earlier epoch it holds the key of.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Opens it with the key it was sealed under.
    pub fn open(&self, key: &EpochKey) -> Result<EpochKey, CryptoError> {
        if self.epoch >= key.epoch {
            return Err(CryptoError::Chain("a link goes back to an earlier epoch"));
        }
        let aad = link_aad(key.space, key.epoch, self.epoch);
        let plain = open_framed(&key.subkey("prev"), &aad, &self.sealed, "chain link")?;
        let bytes: [u8; 32] = plain.as_slice().try_into().map_err(|_| CryptoError::Malformed("chain link"))?;
        Ok(EpochKey::from_bytes(key.space, self.epoch, Secret32(bytes)))
    }
}

/// `EK[epoch]` of an MLS space, from the group's exporter in the epoch its commit started and the space's newest
/// phase-1 epoch key at or before it (`anchor`):
/// `HKDF-SHA256(salt = anchor.subkey("mls"), ikm = MLS-Exporter("teisync/v1/epoch", space ‖ epoch, 32),
/// info = "teisync/v1/epoch" ‖ space ‖ epoch)`.
pub fn epoch_key(group: &dyn MlsGroup, space: SpaceId, epoch: u32, anchor: &EpochKey) -> Result<EpochKey, CryptoError> {
    if anchor.space != space || anchor.epoch >= epoch {
        return Err(CryptoError::Chain("the anchor is an earlier epoch of the same space"));
    }
    let ctx = [space.as_bytes().as_slice(), &epoch.to_be_bytes()].concat();
    let exported = group.export_secret(EXPORTER_LABEL, &ctx)?;
    let salt = anchor.subkey("mls");
    let hk = Hkdf::<Sha256>::new(Some(salt.expose()), exported.expose());
    let info = [EXPORTER_LABEL.as_bytes(), &ctx].concat();
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).map_err(|_| CryptoError::Malformed("epoch key"))?;
    Ok(EpochKey::from_bytes(space, epoch, Secret32(out)))
}

/// Checks a commit against the membership log before the group applies it (research §3.4). `log` is the log as it
/// stands where the commit comes in the key log (after the entries of its batch); `before` is the group's leaves;
/// `info` is what [`MlsGroup::inspect_commit`] read; `certified` says whether a device is certified by its account
/// (by the certificates in the key log). A device its account revoked in the log ([`Log::device_revoked`]) counts as
/// not certified, for every member alike: it neither commits nor stays, so every commit must take out the devices
/// revoked since the last one.
pub fn check_commit(
    log: &Log,
    before: &[Leaf],
    event: &MlsEvent,
    info: &CommitInfo,
    certified: impl Fn(&Leaf) -> bool,
) -> Result<(), CryptoError> {
    let refuse = |why| Err(CryptoError::Chain(why));
    // A device its account revoked in the log is no device of the group, for every member alike.
    let certified = |l: &Leaf| certified(l) && !log.device_revoked(&l.account, l.device);
    let MlsKind::Commit { external, .. } = event.kind() else { return refuse("not a commit") };
    if Some(event.space()) != log.space() {
        return refuse("a commit for another space");
    }
    if !log.group_keys_at(event.epoch()).is_mls() || event.epoch() != log.epoch() {
        return refuse("a commit must start the log's newest epoch, in an MLS space");
    }
    if log.rotator(event.epoch()) != Some(event.author()) {
        return refuse("the commit's signer didn't start its epoch");
    }
    let committer = info.committer;
    if committer.account != event.author() || info.external != *external {
        return refuse("the MLS commit doesn't match its key event");
    }
    if log.member(&committer.account).is_none() {
        return refuse(if info.external {
            "an external join for an account the log doesn't name"
        } else {
            "a commit from a non-member"
        });
    }
    if info.external {
        // The joining device adds itself, and may take only its own stale leaf out (a device that lost its state).
        if info.adds != [committer] || info.removes.iter().any(|l| *l != committer) || !certified(&committer) {
            return refuse("an external commit adds its own certified device only");
        }
    } else if !before.contains(&committer) {
        return refuse("the committer isn't in the group");
    } else if !certified(&committer) {
        return refuse("a commit from a revoked device");
    }
    let mut after: Vec<Leaf> = before.to_vec();
    for leaf in &info.removes {
        let Some(at) = after.iter().position(|l| l == leaf) else { return refuse("a removed leaf isn't in the group") };
        let gone = log.member(&leaf.account).is_none() || !certified(leaf) || leaf.account == committer.account;
        if !gone {
            return refuse("the commit removes a device the log keeps");
        }
        after.swap_remove(at);
    }
    for leaf in &info.adds {
        if log.member(&leaf.account).is_none() || !certified(leaf) {
            return refuse("the commit adds a device the log doesn't name");
        }
        if after.contains(leaf) {
            return refuse("the commit adds a device twice");
        }
        after.push(*leaf);
    }
    check_leaves(log, &after, certified)
}

/// Checks that every leaf of a group is a certified, not revoked, device of a member of the log: after a commit
/// (so each commit takes out the devices of accounts that left and the devices revoked since), and when a device
/// joins from a welcome.
pub fn check_leaves(log: &Log, leaves: &[Leaf], certified: impl Fn(&Leaf) -> bool) -> Result<(), CryptoError> {
    let certified = |l: &Leaf| certified(l) && !log.device_revoked(&l.account, l.device);
    if leaves.iter().any(|l| log.member(&l.account).is_none()) {
        return Err(CryptoError::Chain("the group has a device of an account the log doesn't list"));
    }
    if !leaves.iter().all(&certified) {
        return Err(CryptoError::Chain("the group keeps a revoked device"));
    }
    Ok(())
}

/// Applies the next commit of a space's key log to its group: checks the event and the commit against the log
/// ([`check_commit`]), applies it, and returns the new epoch's key ([`epoch_key`], under `anchor`).
pub fn apply_commit(
    group: &mut dyn MlsGroup,
    log: &Log,
    event: &MlsEvent,
    certified: impl Fn(&Leaf) -> bool,
    anchor: &EpochKey,
) -> Result<EpochKey, CryptoError> {
    apply_commit_from(group, log, event, certified, |_| true, anchor)
}

/// [`apply_commit`], taking only a commit `accept` accepts: a device takes no commit from one of its own account's
/// devices it knows revoked, though the log doesn't name it yet, that takes others of the account's devices out (which
/// leaves a commit may keep still goes by `certified` and the log alone, the same for every member).
pub fn apply_commit_from(
    group: &mut dyn MlsGroup,
    log: &Log,
    event: &MlsEvent,
    certified: impl Fn(&Leaf) -> bool,
    accept: impl Fn(&CommitInfo) -> bool,
    anchor: &EpochKey,
) -> Result<EpochKey, CryptoError> {
    event.verify()?;
    let info = group.inspect_commit(event.message())?;
    if !accept(&info) {
        return Err(CryptoError::Chain("a commit from a device its account revoked takes the account's devices out"));
    }
    check_commit(log, &group.leaves(), event, &info, certified)?;
    group.apply_commit(event.message())?;
    epoch_key(group, event.space(), event.epoch(), anchor)
}

/// An [`MlsGroup`] that only does what the checks need, for tests: a commit is the postcard of a [`CommitInfo`]-like
/// record, and the exporter is a hash of every commit applied. Not MLS.
#[cfg(test)]
pub(crate) mod double {
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::prim::sha256;

    #[derive(Serialize, Deserialize)]
    struct Wire {
        committer: ([u8; 32], DeviceId),
        external: bool,
        adds: Vec<([u8; 32], DeviceId)>,
        removes: Vec<([u8; 32], DeviceId)>,
    }

    fn wire(l: &Leaf) -> ([u8; 32], DeviceId) {
        (l.account.0, l.device)
    }

    fn leaf(w: &([u8; 32], DeviceId)) -> Leaf {
        Leaf { account: SignPublic(w.0), device: w.1 }
    }

    /// The commit bytes for `info`.
    pub(crate) fn commit(info: &CommitInfo) -> Vec<u8> {
        let w = Wire {
            committer: wire(&info.committer),
            external: info.external,
            adds: info.adds.iter().map(wire).collect(),
            removes: info.removes.iter().map(wire).collect(),
        };
        postcard::to_stdvec(&w).unwrap_or_default()
    }

    /// A group as one device holds it.
    #[derive(Clone, Debug)]
    pub(crate) struct FakeGroup {
        pub(crate) leaves: Vec<Leaf>,
        secret: [u8; 32],
    }

    impl FakeGroup {
        /// A new group with one leaf, its creator.
        pub(crate) fn create(creator: Leaf) -> Self {
            Self { leaves: vec![creator], secret: sha256(&[b"fake-mls", &creator.account.0]) }
        }
    }

    impl MlsGroup for FakeGroup {
        fn leaves(&self) -> Vec<Leaf> {
            self.leaves.clone()
        }

        fn inspect_commit(&self, commit: &[u8]) -> Result<CommitInfo, CryptoError> {
            let w: Wire = postcard::from_bytes(commit).map_err(|_| CryptoError::Malformed("commit"))?;
            Ok(CommitInfo {
                committer: leaf(&w.committer),
                external: w.external,
                adds: w.adds.iter().map(leaf).collect(),
                removes: w.removes.iter().map(leaf).collect(),
            })
        }

        fn apply_commit(&mut self, commit: &[u8]) -> Result<(), CryptoError> {
            let info = self.inspect_commit(commit)?;
            self.leaves.retain(|l| !info.removes.contains(l) && !info.adds.contains(l));
            self.leaves.extend(info.adds);
            self.secret = sha256(&[&self.secret, commit]);
            Ok(())
        }

        fn export_secret(&self, label: &str, context: &[u8]) -> Result<Secret32, CryptoError> {
            Ok(Secret32(sha256(&[&self.secret, label.as_bytes(), context])))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::double::{FakeGroup, commit};
    use super::*;
    use crate::delivery::KeyPayload;
    use crate::membership::{Action, GroupKeys, MAX_REVOKED_DEVICES};

    const SUITE: u16 = 0x0003;

    struct World {
        space: SpaceId,
        alice: AccountKeys,
        bob: AccountKeys,
        log: Log,
    }

    fn leaf(a: &AccountKeys, n: u8) -> Leaf {
        Leaf { account: a.identity_public(), device: DeviceId::from_bytes([n; 16]) }
    }

    /// Alice (admin) and Bob (member) in a phase-1 space at epoch 1.
    fn world() -> World {
        let space = SpaceId::new_v7(7);
        let alice = AccountKeys::generate().unwrap();
        let bob = AccountKeys::generate().unwrap();
        let mut log = Log::genesis(space, &alice).unwrap();
        let add = log.sign(&alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 });
        log.apply(add.unwrap()).unwrap();
        log.apply(log.sign(&alice, Action::Rotate { epoch: 1 }).unwrap()).unwrap();
        World { space, alice, bob, log }
    }

    fn sign(log: &mut Log, who: &AccountKeys, action: Action) {
        let e = log.sign(who, action).unwrap();
        log.apply(e).unwrap();
    }

    fn commit_event(w: &World, who: &AccountKeys, info: &CommitInfo, prev: Option<ChainLink>) -> MlsEvent {
        let kind = MlsKind::Commit { external: info.external, prev };
        MlsEvent::new(who, w.space, w.log.epoch(), kind, commit(info)).unwrap()
    }

    #[test]
    fn events_round_trip_as_key_payloads_and_are_signed() {
        let w = world();
        let ev = MlsEvent::new(&w.alice, w.space, 1, MlsKind::GroupInfo, vec![1, 2, 3]).unwrap();
        ev.verify().unwrap();
        let bytes = KeyPayload::Mls(ev.clone()).to_bytes().unwrap();
        assert_eq!(KeyPayload::from_bytes(&bytes).unwrap(), KeyPayload::Mls(ev.clone()));
        assert_eq!(KeyPayload::Mls(ev.clone()).epoch(), 1);
        // The wire tags: additive, after the earlier kinds (key payload 7; membership action 16).
        assert_eq!(bytes[0], 7);
        assert!(KeyPayload::is_mls_bytes(&bytes));
        let wrap = KeyPayload::Member(w.log.entries()[0].clone()).to_bytes().unwrap();
        assert!(!KeyPayload::is_mls_bytes(&wrap) && !KeyPayload::is_mls_bytes(&[]));
        let switch = postcard::to_stdvec(&Action::SetGroupKeys { keys: GroupKeys::Mls { suite: SUITE } }).unwrap();
        assert_eq!(switch, [16, 1, 3]);
        // The kind is signed: a group info can't be passed off as a welcome.
        let mut forged = ev;
        forged.body.kind = MlsKind::Welcome { to: None };
        assert_eq!(forged.verify(), Err(CryptoError::Signature));
    }

    /// Switches the world to MLS at epoch 2: Alice creates the group and adds Bob's device. Returns both devices'
    /// groups and the epoch key, with the epoch-1 key as the anchor.
    fn switch(w: &mut World, anchor: &EpochKey) -> (FakeGroup, FakeGroup, EpochKey) {
        sign(&mut w.log, &w.alice, Action::SetGroupKeys { keys: GroupKeys::Mls { suite: SUITE } });
        sign(&mut w.log, &w.alice, Action::Rotate { epoch: 2 });
        let a1 = leaf(&w.alice, 1);
        let b1 = leaf(&w.bob, 1);
        let mut ga = FakeGroup::create(a1);
        let info = CommitInfo { committer: a1, external: false, adds: vec![b1], removes: vec![] };
        let ev = commit_event(w, &w.alice, &info, None);
        let before = ga.clone();
        let key = apply_commit(&mut ga, &w.log, &ev, |_| true, anchor).unwrap();
        // Bob's device joins by the welcome: the same group as Alice's after the commit.
        let mut gb = before;
        gb.apply_commit(ev.message()).unwrap();
        check_leaves(&w.log, &gb.leaves(), |_| true).unwrap();
        (ga, gb, key)
    }

    #[test]
    fn switching_uses_the_exporter_and_links_back_to_the_last_phase_one_epoch() {
        let mut w = world();
        let anchor = EpochKey::generate(w.space, 1).unwrap();
        let (ga, gb, key) = switch(&mut w, &anchor);
        assert_eq!(key.epoch, 2);
        assert_eq!(w.log.group_keys(), GroupKeys::Mls { suite: SUITE });
        assert_eq!(w.log.group_keys_at(1), GroupKeys::Hpke);
        // Every device in the group derives the same key; it depends on the anchor too.
        assert_eq!(epoch_key(&gb, w.space, 2, &anchor).unwrap().secret(), key.secret());
        let other = EpochKey::generate(w.space, 1).unwrap();
        assert_ne!(epoch_key(&ga, w.space, 2, &other).unwrap().secret(), key.secret());
        assert!(epoch_key(&ga, w.space, 2, &key).is_err(), "the anchor is an earlier epoch");
        // The backward chain: the first MLS epoch's key opens the last phase-1 epoch's.
        let link = ChainLink::seal(&key, &anchor).unwrap();
        assert_eq!(link.epoch(), 1);
        assert_eq!(link.open(&key).unwrap().secret(), anchor.secret());
        assert!(link.open(&anchor).is_err());
        assert_eq!(link.open(&EpochKey::generate(w.space, 2).unwrap()).err(), Some(CryptoError::Decrypt));
    }

    #[test]
    fn a_removed_members_devices_go_and_it_cant_follow() {
        let mut w = world();
        let anchor = EpochKey::generate(w.space, 1).unwrap();
        let (mut ga, gb, key2) = switch(&mut w, &anchor);
        let (a1, b1) = (leaf(&w.alice, 1), leaf(&w.bob, 1));
        sign(&mut w.log, &w.alice, Action::Remove { account: w.bob.identity_public() });
        sign(&mut w.log, &w.alice, Action::Rotate { epoch: 3 });
        // A commit that keeps Bob's device disagrees with the log.
        let keeps = CommitInfo { committer: a1, external: false, adds: vec![], removes: vec![] };
        let ev = commit_event(&w, &w.alice, &keeps, None);
        assert_eq!(
            apply_commit(&mut ga.clone(), &w.log, &ev, |_| true, &anchor).err(),
            Some(CryptoError::Chain("the group has a device of an account the log doesn't list"))
        );
        let removes = CommitInfo { committer: a1, external: false, adds: vec![], removes: vec![b1] };
        let link = ChainLink::seal(&EpochKey::generate(w.space, 3).unwrap(), &key2).unwrap();
        let ev = commit_event(&w, &w.alice, &removes, Some(link));
        let key3 = apply_commit(&mut ga, &w.log, &ev, |_| true, &anchor).unwrap();
        assert_eq!(ga.leaves(), vec![a1]);
        // Bob's device kept its group from epoch 2: what it exports isn't the new key.
        assert_ne!(epoch_key(&gb, w.space, 3, &anchor).unwrap().secret(), key3.secret());
    }

    #[test]
    fn commits_from_non_members_or_against_the_log_are_refused() {
        let mut w = world();
        let anchor = EpochKey::generate(w.space, 1).unwrap();
        let (ga, _, _) = switch(&mut w, &anchor);
        let (a1, b1) = (leaf(&w.alice, 1), leaf(&w.bob, 1));
        let carol = AccountKeys::generate().unwrap();
        let c1 = leaf(&carol, 1);
        // Bob, a member, starts epoch 3 (any member may in an MLS space).
        sign(&mut w.log, &w.bob, Action::Rotate { epoch: 3 });
        let check = |ev: &MlsEvent, info: &CommitInfo| check_commit(&w.log, &ga.leaves(), ev, info, |_| true);
        // Adding a device of an account the log doesn't name.
        let info = CommitInfo { committer: b1, external: false, adds: vec![c1], removes: vec![] };
        let ev = commit_event(&w, &w.bob, &info, None);
        assert_eq!(check(&ev, &info), Err(CryptoError::Chain("the commit adds a device the log doesn't name")));
        // Removing a device the log keeps.
        let info = CommitInfo { committer: b1, external: false, adds: vec![], removes: vec![a1] };
        let ev = commit_event(&w, &w.bob, &info, None);
        assert_eq!(check(&ev, &info), Err(CryptoError::Chain("the commit removes a device the log keeps")));
        // Signed by someone other than the epoch's rotator.
        let info = CommitInfo { committer: a1, external: false, adds: vec![], removes: vec![] };
        let ev = commit_event(&w, &w.alice, &info, None);
        assert_eq!(check(&ev, &info), Err(CryptoError::Chain("the commit's signer didn't start its epoch")));
        // A sender that isn't the signer's device.
        let ev = commit_event(&w, &w.bob, &info, None);
        assert_eq!(check(&ev, &info), Err(CryptoError::Chain("the MLS commit doesn't match its key event")));
        // From an account that is no longer a member: Bob started the epoch, then left before his commit came.
        let mut left = w.log.clone();
        sign(&mut left, &w.bob, Action::Leave);
        let info = CommitInfo { committer: b1, external: false, adds: vec![], removes: vec![] };
        let ev = commit_event(&w, &w.bob, &info, None);
        assert_eq!(
            check_commit(&left, &ga.leaves(), &ev, &info, |_| true),
            Err(CryptoError::Chain("a commit from a non-member"))
        );
        // A non-member can't start an epoch for its commit in the first place.
        let mut fake = w.log.clone();
        assert!(fake.apply(fake.sign(&carol, Action::Rotate { epoch: 4 }).unwrap()).is_err());
        // An uncertified (revoked) device of a member isn't added.
        let b2 = leaf(&w.bob, 2);
        let info = CommitInfo { committer: b1, external: false, adds: vec![b2], removes: vec![] };
        let ev = commit_event(&w, &w.bob, &info, None);
        assert!(check_commit(&w.log, &ga.leaves(), &ev, &info, |l| *l != b2).is_err());
        // Bob's own new device is.
        assert_eq!(check(&ev, &info), Ok(()));
    }

    #[test]
    fn a_revoked_device_neither_stays_nor_commits() {
        let mut w = world();
        let anchor = EpochKey::generate(w.space, 1).unwrap();
        let (mut ga, _, _) = switch(&mut w, &anchor);
        let (a1, b1, phone) = (leaf(&w.alice, 1), leaf(&w.bob, 1), leaf(&w.bob, 2));
        // Bob's phone joins (Bob's laptop adds it), then Bob revokes it.
        sign(&mut w.log, &w.bob, Action::Rotate { epoch: 3 });
        let add = CommitInfo { committer: b1, external: false, adds: vec![phone], removes: vec![] };
        apply_commit(&mut ga, &w.log, &commit_event(&w, &w.bob, &add, None), |_| true, &anchor).unwrap();
        let revoked = |l: &Leaf| *l != phone;
        sign(&mut w.log, &w.alice, Action::Rotate { epoch: 4 });
        // A commit that keeps the phone is refused, though Bob is still a member.
        let keeps = CommitInfo { committer: a1, external: false, adds: vec![], removes: vec![] };
        let ev = commit_event(&w, &w.alice, &keeps, None);
        assert_eq!(
            check_commit(&w.log, &ga.leaves(), &ev, &keeps, revoked),
            Err(CryptoError::Chain("the group keeps a revoked device"))
        );
        // A commit the phone sends is refused (here it removes itself, to look harmless; Bob's rotation).
        let mut log = w.log.clone();
        log.apply(log.sign(&w.bob, Action::Rotate { epoch: 5 }).unwrap()).unwrap();
        let from_phone = CommitInfo { committer: phone, external: false, adds: vec![], removes: vec![phone] };
        let kind = MlsKind::Commit { external: false, prev: None };
        let ev = MlsEvent::new(&w.bob, w.space, 5, kind, commit(&from_phone)).unwrap();
        assert_eq!(
            check_commit(&log, &ga.leaves(), &ev, &from_phone, revoked),
            Err(CryptoError::Chain("a commit from a revoked device"))
        );
        // Alice's commit that takes the phone out goes through.
        let removes = CommitInfo { committer: a1, external: false, adds: vec![], removes: vec![phone] };
        apply_commit(&mut ga, &w.log, &commit_event(&w, &w.alice, &removes, None), revoked, &anchor).unwrap();
        assert!(!ga.leaves().contains(&phone) && ga.leaves().contains(&b1));
    }

    #[test]
    fn a_device_revoked_in_the_log_is_out_for_every_member() {
        let mut w = world();
        let anchor = EpochKey::generate(w.space, 1).unwrap();
        // Revocations go in an MLS space's log only.
        let mut phase1 = w.log.clone();
        let revoke = Action::RevokeDevices { devices: vec![DeviceId::from_bytes([2; 16])] };
        assert!(phase1.apply(phase1.sign(&w.bob, revoke.clone()).unwrap()).is_err());
        let (mut ga, _, _) = switch(&mut w, &anchor);
        let (a1, b1, phone) = (leaf(&w.alice, 1), leaf(&w.bob, 1), leaf(&w.bob, 2));
        sign(&mut w.log, &w.bob, Action::Rotate { epoch: 3 });
        let add = CommitInfo { committer: b1, external: false, adds: vec![phone], removes: vec![] };
        apply_commit(&mut ga, &w.log, &commit_event(&w, &w.bob, &add, None), |_| true, &anchor).unwrap();
        // Bob publishes the phone's revocation. Alice's device has no view of Bob's devices of its own (everything is
        // certified to it), yet the log alone settles it: the space owes an epoch, and its commit takes the phone out.
        sign(&mut w.log, &w.bob, revoke.clone());
        assert!(w.log.device_revoked(&w.bob.identity_public(), phone.device));
        assert!(!w.log.device_revoked(&w.alice.identity_public(), phone.device), "only Bob's device of that id");
        assert!(w.log.pending_rotation());
        // Not twice, not empty, not too many, and only by a member about its own account.
        let mut again = w.log.clone();
        assert!(again.apply(again.sign(&w.bob, revoke).unwrap()).is_err());
        assert!(again.apply(again.sign(&w.bob, Action::RevokeDevices { devices: vec![] }).unwrap()).is_err());
        let many: Vec<DeviceId> =
            (0..=MAX_REVOKED_DEVICES as u8).map(|i| DeviceId::from_bytes([100 + i; 16])).collect();
        assert!(again.apply(again.sign(&w.bob, Action::RevokeDevices { devices: many }).unwrap()).is_err());
        let carol = AccountKeys::generate().unwrap();
        let stranger = Action::RevokeDevices { devices: vec![DeviceId::from_bytes([9; 16])] };
        assert!(again.apply(again.sign(&carol, stranger).unwrap()).is_err());
        sign(&mut w.log, &w.alice, Action::Rotate { epoch: 4 });
        let all = |_: &Leaf| true;
        let keeps = CommitInfo { committer: a1, external: false, adds: vec![], removes: vec![] };
        assert_eq!(
            check_commit(&w.log, &ga.leaves(), &commit_event(&w, &w.alice, &keeps, None), &keeps, all),
            Err(CryptoError::Chain("the group keeps a revoked device"))
        );
        // Alice (not Bob) takes it out: allowed by the log, though the phone's account stays.
        let removes = CommitInfo { committer: a1, external: false, adds: vec![], removes: vec![phone] };
        apply_commit(&mut ga, &w.log, &commit_event(&w, &w.alice, &removes, None), all, &anchor).unwrap();
        // It can't come back: not by an add, not by its own external commit (it still holds Bob's root key).
        let mut log = w.log.clone();
        log.apply(log.sign(&w.bob, Action::Rotate { epoch: 5 }).unwrap()).unwrap();
        let ev = |info: &CommitInfo| {
            let kind = MlsKind::Commit { external: info.external, prev: None };
            MlsEvent::new(&w.bob, w.space, 5, kind, commit(info)).unwrap()
        };
        let readd = CommitInfo { committer: b1, external: false, adds: vec![phone], removes: vec![] };
        assert_eq!(
            check_commit(&log, &ga.leaves(), &ev(&readd), &readd, all),
            Err(CryptoError::Chain("the commit adds a device the log doesn't name"))
        );
        let join = CommitInfo { committer: phone, external: true, adds: vec![phone], removes: vec![] };
        assert_eq!(
            check_commit(&log, &ga.leaves(), &ev(&join), &join, all),
            Err(CryptoError::Chain("an external commit adds its own certified device only"))
        );
        // A welcome into a group that still has it doesn't check out either.
        assert!(check_leaves(&log, &[a1, b1, phone], all).is_err());
        // The entry's wire tag: additive, after `SetGroupKeys` (16).
        let bytes = postcard::to_stdvec(&Action::RevokeDevices { devices: vec![phone.device] }).unwrap();
        assert_eq!(bytes[..2], [17, 1]);
    }

    #[test]
    fn a_revoked_devices_commit_that_takes_its_accounts_devices_out_is_refused_before_the_log_says_so() {
        let mut w = world();
        let anchor = EpochKey::generate(w.space, 1).unwrap();
        let (mut ga, _, _) = switch(&mut w, &anchor);
        let (a1, b1, phone) = (leaf(&w.alice, 1), leaf(&w.bob, 1), leaf(&w.bob, 2));
        sign(&mut w.log, &w.bob, Action::Rotate { epoch: 3 });
        let add = CommitInfo { committer: b1, external: false, adds: vec![phone], removes: vec![] };
        apply_commit(&mut ga, &w.log, &commit_event(&w, &w.bob, &add, None), |_| true, &anchor).unwrap();
        // Bob revoked his phone; before his entry lands, the phone (it holds Bob's root key) commits Bob's laptop out.
        sign(&mut w.log, &w.bob, Action::Rotate { epoch: 4 });
        let out = CommitInfo { committer: phone, external: false, adds: vec![], removes: vec![b1] };
        let ev = commit_event(&w, &w.bob, &out, None);
        // Bob's own devices refuse it; others, who can't tell yet, take it.
        let mine = |c: &CommitInfo| c.committer != phone || !c.removes.contains(&b1);
        assert_eq!(
            apply_commit_from(&mut ga.clone(), &w.log, &ev, |_| true, mine, &anchor).err(),
            Some(CryptoError::Chain("a commit from a device its account revoked takes the account's devices out"))
        );
        apply_commit_from(&mut ga, &w.log, &ev, |_| true, |_| true, &anchor).unwrap();
        assert!(ga.leaves().contains(&a1));
    }

    #[test]
    fn external_joins_only_for_accounts_the_log_names() {
        let mut w = world();
        let anchor = EpochKey::generate(w.space, 1).unwrap();
        let (ga, _, _) = switch(&mut w, &anchor);
        let carol = AccountKeys::generate().unwrap();
        let c1 = leaf(&carol, 1);
        let join = CommitInfo { committer: c1, external: true, adds: vec![c1], removes: vec![] };
        // Invited, not yet accepted: the log doesn't let her start an epoch, and the commit is refused.
        let invite = Action::Invite { account: carol.identity_public(), boxk: carol.box_public(), role: 2 };
        sign(&mut w.log, &w.alice, invite);
        let mut log = w.log.clone();
        assert!(log.apply(log.sign(&carol, Action::Rotate { epoch: 3 }).unwrap()).is_err());
        sign(&mut log, &w.alice, Action::Rotate { epoch: 3 });
        let ev = MlsEvent::new(&carol, w.space, 3, MlsKind::Commit { external: true, prev: None }, commit(&join));
        assert!(check_commit(&log, &ga.leaves(), &ev.unwrap(), &join, |_| true).is_err());
        // Once she accepted, her device joins by itself.
        sign(&mut w.log, &carol, Action::Accept);
        sign(&mut w.log, &carol, Action::Rotate { epoch: 3 });
        let ev =
            MlsEvent::new(&carol, w.space, 3, MlsKind::Commit { external: true, prev: None }, commit(&join)).unwrap();
        let mut gc = ga.clone();
        apply_commit(&mut gc, &w.log, &ev, |_| true, &anchor).unwrap();
        assert!(gc.leaves().contains(&c1));
        // An external commit that adds anyone else, or a stranger's, is refused.
        let more = CommitInfo { adds: vec![c1, leaf(&carol, 2)], ..join.clone() };
        let ev2 = MlsEvent::new(&carol, w.space, 3, MlsKind::Commit { external: true, prev: None }, commit(&more));
        assert!(check_commit(&w.log, &ga.leaves(), &ev2.unwrap(), &more, |_| true).is_err());
        let dave = AccountKeys::generate().unwrap();
        let d1 = leaf(&dave, 1);
        let stranger = CommitInfo { committer: d1, external: true, adds: vec![d1], removes: vec![] };
        let ev3 = MlsEvent::new(&dave, w.space, 3, MlsKind::Commit { external: true, prev: None }, commit(&stranger));
        assert_eq!(
            check_commit(&w.log, &ga.leaves(), &ev3.unwrap(), &stranger, |_| true),
            Err(CryptoError::Chain("the commit's signer didn't start its epoch"))
        );
    }
}
