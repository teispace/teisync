//! A space's membership log (design §7.3): a signed, hash-chained list of entries. The server stores and
//! enforces it but can't write it: every entry is signed by an admin's account identity, and every member
//! replays the log to know who is in the space and with what role.
//!
//! The log also carries each member's ML-KEM key ([`Action::BindPq`]), bound to the box key it goes with. Once
//! a member's box has one, epoch keys are wrapped to it with the hybrid KEM, and a classic wrap to that box is a
//! downgrade that members and the server refuse ([`Log::requires_hybrid`]). A server can't take the binding out:
//! entries are hash-chained and signed.
//!
//! **Leaving.** A member leaves with a `Leave` entry it signs itself. It can't start the next epoch (it would know
//! its key), so the log then waits for a rotation: any remaining member may post the next `Rotate` and hand out its
//! key ([`Log::pending_rotation`]), much like an MLS member proposes its own removal and another member commits it.
//! The leaver keeps the keys it had and gets none after. An admin's `Remove` leaves the same wait until its
//! rotation (which the admin normally posts with it).
//!
//! **Changing identity.** An account that made a new root key ("lock everything", [`crate::identity`]) moves its
//! place in the log to its new identity with a `Repin` entry it signs with the new one. The entry carries the
//! [`IdentityLink`]s from the identity the log names to the new one, and the new box key; the account keeps its
//! role, loses the ML-KEM binding of its old box, and, as a member, starts the next epoch, which the old root key
//! never gets. Members see the change in the log ([`Log::identity_changes`]).
//!
//! **Parents.** An admin puts the space under a parent space with an `Attach` entry: the parent's members are then
//! members here too (the log doesn't list them), and each epoch key is also wrapped once under the parent's epoch
//! key ([`crate::child::ChildWrap`]). From then on epochs start with `Follow`, which names the parent's epoch the new
//! key goes under. A member the space has through its parent may author one, so this log alone can't say whether its
//! author was allowed: whoever holds the parent's log checks that ([`Log::starter`]), and nobody seals with an epoch
//! whose key didn't arrive. Such a member isn't known to members that aren't in the parent, so its key goes to them
//! only from an admin (`HandOut`). `Detach` takes the space out again, and waits for a rotation as a `Leave` does:
//! the parent's members hold the current key.
//!
//! **Group keys.** A space's epoch keys reach its members one of two ways ([`GroupKeys`]): HPKE wraps to every member
//! account (phase 1, the default), or an MLS group whose leaves are the members' devices (phase 2,
//! [`crate::mls`]). An admin switches with `SetGroupKeys`, which takes effect at the `Rotate` that must follow it, so a
//! space changes how keys travel only at a new epoch. In an MLS space any member may start an epoch: its key comes
//! from the MLS commit that goes with the `Rotate`, so nobody wraps anything.
//!
//! **Revoked devices.** In an MLS space an account names the devices it revoked with `RevokeDevices`: from there on no
//! member's device takes them as leaves of the group ([`Log::device_revoked`]; [`crate::mls::check_commit`]), and the
//! log owes a new epoch.
//!
//! **Deleting.** An admin closes the log with a `Delete` entry: nothing applies after it. The server erases the
//! space when it takes one; members that see it know the delete was an admin's, not the server's.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use teisync_foundation::{DeviceId, SpaceId};

use crate::CryptoError;
use crate::identity::{IdentityLink, check_chain};
use crate::keys::{AccountKeys, BoxPublic, SignPublic, sig_serde, verify};
use crate::pq::PqPublic;
use crate::prim::sha256;
use crate::wrap::Recipient;

/// The role that may change membership. Other role numbers are declared per space kind by the app.
pub const ROLE_ADMIN: u16 = 1;

/// How a space's epoch keys reach its members (design §7.3; `docs/research/mls-phase2.md` §3.7).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub enum GroupKeys {
    /// Phase 1: each epoch key is HPKE-wrapped (hybrid once the recipient published an ML-KEM key) to every member
    /// account. Every space starts here.
    #[default]
    Hpke,
    /// Phase 2: an MLS group (RFC 9420) whose leaves are the members' devices; each epoch's key comes from the MLS
    /// exporter ([`crate::mls::epoch_key`]).
    Mls {
        /// The MLS ciphersuite (RFC 9420 §17.1), such as `0x0003`.
        suite: u16,
    },
}

impl GroupKeys {
    /// Whether keys come from an MLS group.
    pub fn is_mls(self) -> bool {
        matches!(self, Self::Mls { .. })
    }
}

/// One membership change.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Action {
    /// Adds an account with a role.
    Add {
        /// Its identity key.
        account: SignPublic,
        /// Its box key (epoch keys are wrapped to it).
        boxk: BoxPublic,
        /// Its role.
        role: u16,
    },
    /// Changes a member's role.
    SetRole {
        /// The member.
        account: SignPublic,
        /// The new role.
        role: u16,
    },
    /// Removes a member (a key rotation follows).
    Remove {
        /// The member.
        account: SignPublic,
    },
    /// Starts a new key epoch.
    Rotate {
        /// The new epoch number.
        epoch: u32,
    },
    /// Invites an account with a role: it joins only when it accepts. Keys wrapped to it may follow at once, so
    /// no admin has to be online when it accepts.
    Invite {
        /// Its identity key.
        account: SignPublic,
        /// Its box key.
        boxk: BoxPublic,
        /// The role it gets when it accepts.
        role: u16,
    },
    /// The author accepts its invitation and becomes a member.
    Accept,
    /// The author declines its invitation.
    Decline,
    /// The author (a member or an invitee) moves to a new account box key: epoch keys from now on are wrapped to
    /// it. An account does this when it revokes one of its devices, which holds the old one (design §7.3). A
    /// member that isn't an admin may follow it with one `Rotate`, so the space leaves the epoch the revoked
    /// device holds.
    SetBox {
        /// The new box key.
        boxk: BoxPublic,
    },
    /// Publishes the ML-KEM-768 key that goes with a member's or invitee's current box key: epoch keys wrapped to
    /// that box from now on are hybrid, and classic wraps to it are refused. Signed by the account itself (a
    /// member that isn't an admin may follow it with one `Rotate`, as after `SetBox`), or by an admin from the
    /// account's checked card when it adds or invites it. A box key's binding can't be replaced.
    BindPq {
        /// The member or invitee.
        account: SignPublic,
        /// Its current box key.
        boxk: BoxPublic,
        /// The ML-KEM key that goes with it.
        pq: PqPublic,
    },
    /// The author leaves the space. A remaining member starts the next epoch, which the author doesn't get. A space
    /// keeps an admin: its last admin hands the role over first (`SetRole`), and its last member deletes it instead.
    Leave,
    /// An admin deletes the space: the log closes, and the server erases the space's data.
    Delete,
    /// The author (a member or an invitee under its old identity) moves to a new identity: `chain` links the
    /// identity the log names to the author, which signs the entry. It keeps its role and moves to `boxk`; a
    /// member then starts the next epoch (as after `SetBox`).
    Repin {
        /// The identity links, oldest first: the first starts at the identity the log names, the last ends at the
        /// author.
        chain: Vec<IdentityLink>,
        /// The new identity's box key.
        boxk: BoxPublic,
    },
    /// An admin puts the space under a parent space, whose members become members here. The space's epoch keys follow,
    /// wrapped under the parent's epoch `parent_epoch`.
    Attach {
        /// The parent.
        parent: SpaceId,
        /// The parent's epoch when it was attached.
        parent_epoch: u32,
    },
    /// An admin takes the space out of its parent; only its own members are left. A new epoch follows.
    Detach,
    /// Starts a new epoch of a space that has a parent, wrapped under the parent's epoch `parent_epoch`: after the
    /// parent started a new epoch, or whenever a space without one would `Rotate`.
    Follow {
        /// The new epoch number.
        epoch: u32,
        /// The parent's epoch its key is wrapped under.
        parent_epoch: u32,
    },
    /// An admin gives the space's own members the keys of every epoch up to `epoch` that a member of the parent
    /// started: those members can't check such a member, so they take these keys only from an admin.
    HandOut {
        /// The newest epoch handed out.
        epoch: u32,
    },
    /// An admin changes how the space's epoch keys reach its members, from the next epoch on: the next entry must be
    /// the same admin's `Rotate`, whose epoch is the first under `keys`. Switching to MLS needs a space without a
    /// parent; switching back is a phase-1 rotation.
    SetGroupKeys {
        /// How keys travel from the next epoch on.
        keys: GroupKeys,
    },
    /// The author (a member) publishes devices of its own account that it revoked (#186), in a space whose keys come
    /// from an MLS group: from here on no member's device takes them as leaves of the group, so every commit after
    /// it removes them and none adds them back (by an add or an external commit). A device revoked here stays revoked
    /// (the server doesn't register a revoked device again); the space owes a new epoch, as after a leave.
    RevokeDevices {
        /// The devices, at most [`MAX_REVOKED_DEVICES`], none revoked here before.
        devices: Vec<DeviceId>,
    },
}

/// The most devices one [`Action::RevokeDevices`] names (16 bytes each: the entry stays well under a key event's
/// 3 KiB). An account that revoked more posts several.
pub const MAX_REVOKED_DEVICES: usize = 32;

/// Who started an epoch, and under which epoch of which parent ([`Log::starter`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Starter {
    /// The account that signed the entry.
    pub author: SignPublic,
    /// Whether it was a member of the space itself then. If not, it may only have acted as a member of the parent,
    /// which the parent's log says.
    pub own: bool,
    /// The parent and its epoch, when the space had one.
    pub parent: Option<(SpaceId, u32)>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Body {
    space: SpaceId,
    index: u64,
    prev: [u8; 32],
    action: Action,
    author: SignPublic,
}

/// One signed entry.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Entry {
    body: Body,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

impl Entry {
    /// The change it makes.
    pub fn action(&self) -> &Action {
        &self.body.action
    }

    /// Its place in the log (0 is the genesis entry).
    pub fn index(&self) -> u64 {
        self.body.index
    }

    /// The account identity that signed it.
    pub fn author(&self) -> SignPublic {
        self.body.author
    }

    /// Whether the entry names `who`: as its author, or as the account its action is about.
    pub fn names(&self, who: &SignPublic) -> bool {
        self.body.author == *who
            || match &self.body.action {
                Action::Add { account, .. }
                | Action::Invite { account, .. }
                | Action::Remove { account }
                | Action::SetRole { account, .. }
                | Action::BindPq { account, .. } => account == who,
                _ => false,
            }
    }

    /// The space.
    pub fn space(&self) -> SpaceId {
        self.body.space
    }

    fn hash(&self) -> [u8; 32] {
        sha256(&[b"teisync/v1/member", &self.sig])
    }
}

/// A member's current state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Member {
    /// Their box key.
    pub boxk: BoxPublic,
    /// Their role.
    pub role: u16,
}

/// A verified membership log.
#[derive(Clone, Debug, Default)]
pub struct Log {
    space: Option<SpaceId>,
    entries: Vec<Entry>,
    members: BTreeMap<[u8; 32], Member>,
    invited: BTreeMap<[u8; 32], Member>,
    epoch: u32,
    /// Who started each epoch (an admin, or a member right after its own `SetBox`): wraps for an epoch count only
    /// from an admin or from its rotator.
    rotators: BTreeMap<u32, SignPublic>,
    /// ML-KEM keys bound to box keys, by account: the box key the binding is for, and the key.
    pq: BTreeMap<[u8; 32], (BoxPublic, PqPublic)>,
    /// A member left or was removed and no `Rotate` followed yet: any remaining member may start the next epoch.
    pending: bool,
    /// A `Delete` closed the log.
    deleted: bool,
    /// The newest epoch in which each account held each role, as a member: what bounds the epochs whose changes
    /// a member's devices take from it ([`Log::held_since`]).
    held: BTreeMap<([u8; 32], u16), u32>,
    /// Where `Repin` moved each identity.
    moved: BTreeMap<[u8; 32], SignPublic>,
    /// The parent space now.
    parent: Option<SpaceId>,
    /// Each parent epoch the space was under, oldest first: the space's epoch at the time, the parent and its epoch.
    under: Vec<(u32, SpaceId, u32)>,
    /// Who started each epoch while the space had a parent.
    starters: BTreeMap<u32, Starter>,
    /// Epochs a member of the parent started and no admin handed out to the space's own members yet.
    owed: BTreeSet<u32>,
    /// How keys travel, by the first epoch each applies from, oldest first (empty: phase 1 throughout).
    group_keys: Vec<(u32, GroupKeys)>,
    /// A `SetGroupKeys` waiting for its `Rotate`, and the admin that signed it.
    switch: Option<(GroupKeys, SignPublic)>,
    /// Devices each account revoked (`RevokeDevices`), by identity: never leaves of the space's MLS group again.
    revoked: BTreeMap<[u8; 32], BTreeSet<DeviceId>>,
}

impl Log {
    /// Starts a space's log: the creator adds themselves as admin.
    pub fn genesis(space: SpaceId, creator: &AccountKeys) -> Result<Self, CryptoError> {
        let mut log = Self { space: Some(space), ..Self::default() };
        let e = log.sign(
            creator,
            Action::Add { account: creator.identity_public(), boxk: creator.box_public(), role: ROLE_ADMIN },
        )?;
        log.apply(e)?;
        Ok(log)
    }

    /// Replays received entries, checking every signature, link and permission.
    pub fn replay(space: SpaceId, entries: impl IntoIterator<Item = Entry>) -> Result<Self, CryptoError> {
        let mut log = Self { space: Some(space), ..Self::default() };
        for e in entries {
            log.apply(e)?;
        }
        Ok(log)
    }

    /// Makes and signs the next entry as `author` (it must be applied, or sent to the server, to take effect).
    pub fn sign(&self, author: &AccountKeys, action: Action) -> Result<Entry, CryptoError> {
        let body = Body {
            space: self.space.ok_or(CryptoError::Chain("no space"))?,
            index: self.entries.len() as u64,
            prev: self.entries.last().map_or([0; 32], Entry::hash),
            action,
            author: author.identity_public(),
        };
        let bytes = postcard::to_stdvec(&body).map_err(|_| CryptoError::Malformed("entry"))?;
        // Two devices of an account may start the same epoch, or the same space, when a restored server lost the first
        // start; each makes a key of its own. Signed anew the second start is another entry, so the log shows a fork.
        let starts = body.index == 0 || matches!(body.action, Action::Rotate { .. } | Action::Follow { .. });
        let sig = if starts { author.sign_fresh("member", &bytes)? } else { author.sign("member", &bytes) };
        Ok(Entry { body, sig })
    }

    /// Whether the entry's author may take its action, given the log so far.
    fn may_author(&self, b: &Body) -> bool {
        let genesis = self.entries.is_empty();
        let author_is_admin = self.members.get(&b.author.0).is_some_and(|m| m.role == ROLE_ADMIN);
        let self_add =
            matches!(&b.action, Action::Add { account, role, .. } if *account == b.author && *role == ROLE_ADMIN);
        let answer = matches!(b.action, Action::Accept | Action::Decline);
        let own_box = matches!(b.action, Action::SetBox { .. });
        let revoke = matches!(b.action, Action::RevokeDevices { .. });
        let own_pq = matches!(&b.action, Action::BindPq { account, .. } if *account == b.author);
        // Checked in `apply`: the chain names who moves.
        let repin = matches!(b.action, Action::Repin { .. });
        // A member that isn't an admin rotates only right after moving its own box (it revoked a device),
        // publishing its ML-KEM key (so the epoch other devices might have recorded classic wraps of ends), or
        // stepping down from admin itself (so the epochs it may write in end, as for any demotion).
        let after_own_box = self.members.contains_key(&b.author.0)
            && self.entries.last().is_some_and(|l| {
                l.body.author == b.author
                    && match &l.body.action {
                        Action::SetBox { .. } | Action::Repin { .. } => true,
                        Action::BindPq { account, .. } | Action::SetRole { account, .. } => *account == b.author,
                        _ => false,
                    }
            });
        let author_is_member = self.members.contains_key(&b.author.0);
        if repin {
            true
        } else if answer {
            self.invited.contains_key(&b.author.0)
        } else if own_box || own_pq {
            author_is_member || self.invited.contains_key(&b.author.0)
        } else if revoke {
            author_is_member
        } else if matches!(b.action, Action::Rotate { .. }) {
            if let Some((_, by)) = self.switch {
                // A switch of group keys takes effect at its own admin's rotation.
                return by == b.author;
            }
            // After a leave or a removal any remaining member may start the next epoch. In an MLS space any member
            // may: the epoch's key comes from its MLS commit, not from wraps it hands out.
            author_is_admin || after_own_box || author_is_member && (self.pending || self.group_keys().is_mls())
        } else if matches!(b.action, Action::Follow { .. }) {
            // A member of the parent may start one too, and only the parent's log says who is ([`Log::starter`]).
            true
        } else if matches!(b.action, Action::Leave) {
            author_is_member
        } else {
            author_is_admin || genesis && self_add
        }
    }

    /// Whether the members still include an admin once `b` applies: the one account `b` changes counts with the
    /// role it ends with (none when it leaves or is removed).
    fn keeps_an_admin(&self, b: &Body) -> bool {
        let (changed, role_after) = match &b.action {
            Action::Add { account, role, .. } | Action::SetRole { account, role } => (Some(account.0), Some(*role)),
            Action::Accept => (Some(b.author.0), self.invited.get(&b.author.0).map(|m| m.role)),
            Action::Remove { account } => (Some(account.0), None),
            Action::Leave => (Some(b.author.0), None),
            _ => (None, None),
        };
        role_after == Some(ROLE_ADMIN) || self.members.iter().any(|(k, m)| Some(*k) != changed && m.role == ROLE_ADMIN)
    }

    /// Checks and applies the next entry. A refused entry changes nothing.
    #[allow(clippy::too_many_lines)] // one arm per action
    pub fn apply(&mut self, e: Entry) -> Result<(), CryptoError> {
        let b = &e.body;
        if Some(b.space) != self.space || b.index != self.entries.len() as u64 {
            return Err(CryptoError::Chain("wrong space or index"));
        }
        if b.prev != self.entries.last().map_or([0; 32], Entry::hash) {
            return Err(CryptoError::Chain("wrong previous hash"));
        }
        let bytes = postcard::to_stdvec(b).map_err(|_| CryptoError::Malformed("entry"))?;
        verify(&b.author, "member", &bytes, &e.sig)?;
        if self.deleted {
            return Err(CryptoError::Chain("the space was deleted"));
        }
        if !self.may_author(b) {
            return Err(CryptoError::Chain("author may not change membership"));
        }
        // Everything that can refuse the entry is checked before anything changes: a refused entry leaves the log
        // as it was.
        if matches!(b.action, Action::Leave) && self.members.keys().all(|k| *k == b.author.0) {
            return Err(CryptoError::Chain("the last member deletes the space instead of leaving"));
        }
        if !self.keeps_an_admin(b) {
            return Err(CryptoError::Chain("a space needs an admin"));
        }
        if self.switch.is_some() && !matches!(b.action, Action::Rotate { .. }) {
            return Err(CryptoError::Chain("a switch of group keys comes with its rotation"));
        }
        self.check_parent(&b.action)?;
        if let Action::SetGroupKeys { keys } = &b.action {
            self.check_group_keys(*keys)?;
        }
        if let Action::RevokeDevices { devices } = &b.action {
            self.check_revoke(&b.author, devices)?;
        }
        match &b.action {
            Action::Add { account, boxk, role } => {
                self.invited.remove(&account.0);
                self.members.insert(account.0, Member { boxk: *boxk, role: *role });
            }
            Action::Invite { account, boxk, role } => {
                if self.members.contains_key(&account.0) {
                    return Err(CryptoError::Chain("already a member"));
                }
                self.invited.insert(account.0, Member { boxk: *boxk, role: *role });
            }
            Action::Accept => {
                let m = self.invited.remove(&b.author.0).ok_or(CryptoError::Chain("not invited"))?;
                self.members.insert(b.author.0, m);
            }
            Action::Decline => {
                self.invited.remove(&b.author.0);
                self.pq.remove(&b.author.0);
            }
            Action::SetRole { account, role } => {
                let m = self.members.get_mut(&account.0).ok_or(CryptoError::Chain("not a member"))?;
                m.role = *role;
                // As for a moved box: the author may not be able to start the epoch a demotion needs.
                self.pending |= self.parent.is_some();
            }
            Action::Remove { account } => {
                // A member, or an invitation an admin takes back.
                let member = self.members.remove(&account.0);
                let invite = self.invited.remove(&account.0);
                if member.is_none() && invite.is_none() {
                    return Err(CryptoError::Chain("not a member"));
                }
                self.pq.remove(&account.0);
                self.pending |= member.is_some();
            }
            Action::Leave => {
                self.members.remove(&b.author.0);
                self.pq.remove(&b.author.0);
                self.pending = true;
            }
            Action::Delete => self.deleted = true,
            Action::Rotate { epoch } => {
                if *epoch <= self.epoch {
                    return Err(CryptoError::Chain("epoch must increase"));
                }
                self.epoch = *epoch;
                self.rotators.insert(*epoch, b.author);
                self.pending = false;
                if let Some((keys, _)) = self.switch.take() {
                    self.group_keys.push((*epoch, keys));
                }
            }
            Action::SetGroupKeys { keys } => self.switch = Some((*keys, b.author)),
            Action::RevokeDevices { devices } => {
                self.revoked.entry(b.author.0).or_default().extend(devices.iter().copied());
                // The revoked devices hold the current epoch's key (their leaves are in the group): the next epoch,
                // which any member may start, leaves them out.
                self.pending = true;
            }
            Action::SetBox { boxk } => {
                if let Some(m) = self.members.get_mut(&b.author.0) {
                    m.boxk = *boxk;
                    // The author may be unable to start the next epoch itself (it isn't in the parent): another
                    // member does, as after a leave.
                    self.pending |= self.parent.is_some();
                } else if let Some(m) = self.invited.get_mut(&b.author.0) {
                    m.boxk = *boxk;
                }
            }
            Action::BindPq { account, boxk, pq } => {
                let current = self.member(account).or_else(|| self.invitation(account));
                if current.is_none_or(|m| m.boxk != *boxk) {
                    return Err(CryptoError::Chain("not the account's current box key"));
                }
                if self.pq.get(&account.0).is_some_and(|(b, _)| b == boxk) {
                    return Err(CryptoError::Chain("the box key has an ML-KEM key already"));
                }
                self.pq.insert(account.0, (*boxk, pq.clone()));
            }
            Action::Repin { chain, boxk } => self.repin(b.author, chain, *boxk)?,
            a @ (Action::Attach { .. } | Action::Detach | Action::Follow { .. } | Action::HandOut { .. }) => {
                self.apply_parent(b.author, a);
            }
        }
        // What each member holds from here on: a new epoch for everyone, or one member's new role or place.
        match &b.action {
            Action::Rotate { .. } | Action::Follow { .. } => {
                let members: Vec<_> = self.members.iter().map(|(k, m)| (*k, m.role)).collect();
                for (k, role) in members {
                    self.note_held(k, role);
                }
            }
            Action::Add { account, .. } | Action::SetRole { account, .. } => self.note_member(account.0),
            Action::Accept | Action::Repin { .. } => self.note_member(b.author.0),
            _ => {}
        }
        self.entries.push(e);
        Ok(())
    }

    /// Applies an action about the space's parent ([`Log::check_parent`] took it).
    fn apply_parent(&mut self, author: SignPublic, action: &Action) {
        match action {
            Action::Attach { parent, parent_epoch } => {
                self.parent = Some(*parent);
                self.under.push((self.epoch, *parent, *parent_epoch));
            }
            Action::Detach => {
                self.parent = None;
                self.pending = true;
            }
            Action::Follow { epoch, parent_epoch } => {
                let own = self.members.contains_key(&author.0);
                let parent = self.parent.map(|p| (p, *parent_epoch));
                self.epoch = *epoch;
                self.under.extend(parent.map(|(p, e)| (*epoch, p, e)));
                self.starters.insert(*epoch, Starter { author, own, parent });
                if own {
                    self.rotators.insert(*epoch, author);
                } else {
                    self.owed.insert(*epoch);
                }
                self.pending = false;
            }
            Action::HandOut { epoch } => self.owed.retain(|e| e > epoch),
            _ => {}
        }
    }

    /// Whether the space may switch to `keys` at its next epoch ([`Action::SetGroupKeys`]).
    fn check_group_keys(&self, keys: GroupKeys) -> Result<(), CryptoError> {
        if keys == self.group_keys() {
            return Err(CryptoError::Chain("the space uses those group keys already"));
        }
        if keys.is_mls() && self.parent.is_some() {
            return Err(CryptoError::Chain("a space under a parent takes its keys through the parent"));
        }
        Ok(())
    }

    /// Whether `author` may revoke `devices` ([`Action::RevokeDevices`]): only in an MLS space (a phase-1 space leaves a
    /// revoked device out by the account's new box key, and builds without MLS can't read the entry), between 1 and
    /// [`MAX_REVOKED_DEVICES`] devices, each once and none revoked before.
    fn check_revoke(&self, author: &SignPublic, devices: &[DeviceId]) -> Result<(), CryptoError> {
        if !self.group_keys().is_mls() {
            return Err(CryptoError::Chain("devices are revoked in the log of an MLS space only"));
        }
        if devices.is_empty() || devices.len() > MAX_REVOKED_DEVICES {
            return Err(CryptoError::Chain("a revocation names 1 to 32 devices"));
        }
        let held = self.revoked.get(&author.0);
        let mut seen = BTreeSet::new();
        if devices.iter().any(|d| !seen.insert(*d) || held.is_some_and(|h| h.contains(d))) {
            return Err(CryptoError::Chain("a device named twice, or revoked already"));
        }
        Ok(())
    }

    /// What an action needs of the space's parent.
    fn check_parent(&self, action: &Action) -> Result<(), CryptoError> {
        let refuse = |why| Err(CryptoError::Chain(why));
        let newest = self.under.last().map_or(0, |(_, _, e)| *e);
        match (action, self.parent) {
            (Action::Attach { .. }, Some(_)) => refuse("the space has a parent already"),
            (Action::Attach { parent, .. }, None) if Some(*parent) == self.space => {
                refuse("a space can't be its own parent")
            }
            (Action::Attach { .. }, None) if self.pending => refuse("a new epoch is due first"),
            (Action::Attach { .. }, None) if self.group_keys().is_mls() => {
                refuse("an MLS space switches back to phase 1 before it goes under a parent")
            }
            (Action::Detach | Action::Follow { .. }, None) => refuse("the space has no parent"),
            (Action::Rotate { .. }, Some(_)) => refuse("a space with a parent starts epochs under the parent's"),
            (Action::Follow { epoch, .. }, _) if *epoch <= self.epoch => refuse("epoch must increase"),
            (Action::Follow { parent_epoch, .. }, _) if *parent_epoch < newest => {
                refuse("the space is under a later epoch of its parent already")
            }
            (Action::HandOut { epoch }, _) if *epoch > self.epoch => refuse("no such epoch yet"),
            _ => Ok(()),
        }
    }

    fn note_member(&mut self, account: [u8; 32]) {
        if let Some(m) = self.members.get(&account) {
            let role = m.role;
            self.note_held(account, role);
        }
    }

    fn note_held(&mut self, account: [u8; 32], role: u16) {
        let e = self.held.entry((account, role)).or_insert(self.epoch);
        *e = (*e).max(self.epoch);
    }

    /// Moves the member or invitee the first of `chain` names to `author`, where the chain ends, at `boxk`.
    fn repin(&mut self, author: SignPublic, chain: &[IdentityLink], boxk: BoxPublic) -> Result<(), CryptoError> {
        let (from, to) = check_chain(chain)?;
        if to != author {
            return Err(CryptoError::Chain("the identity links don't end at the author"));
        }
        if self.members.contains_key(&to.0) || self.invited.contains_key(&to.0) {
            return Err(CryptoError::Chain("the new identity is in the space already"));
        }
        if let Some(mut m) = self.members.remove(&from.0) {
            m.boxk = boxk;
            self.members.insert(to.0, m);
            self.moved.insert(from.0, to);
            // The old root key holds the current epoch's key: the next one leaves it out.
            self.pending = true;
        } else if let Some(mut m) = self.invited.remove(&from.0) {
            m.boxk = boxk;
            self.invited.insert(to.0, m);
        } else {
            return Err(CryptoError::Chain("the identity links don't start at a member"));
        }
        self.pq.remove(&from.0);
        // The account's devices keep their ids under the new identity: what it revoked stays revoked.
        if let Some(r) = self.revoked.remove(&from.0) {
            self.revoked.entry(to.0).or_default().extend(r);
        }
        Ok(())
    }

    /// Whether `account` revoked `device` in this log ([`Action::RevokeDevices`]): it is no leaf of the space's MLS
    /// group from there on.
    pub fn device_revoked(&self, account: &SignPublic, device: DeviceId) -> bool {
        self.revoked.get(&account.0).is_some_and(|r| r.contains(&device))
    }

    /// The devices `account` revoked in this log.
    pub fn revoked_devices(&self, account: &SignPublic) -> impl Iterator<Item = DeviceId> + '_ {
        self.revoked.get(&account.0).into_iter().flatten().copied()
    }

    /// The space (`None` for a log that was never started).
    pub fn space(&self) -> Option<SpaceId> {
        self.space
    }

    /// Current members by identity key.
    pub fn members(&self) -> impl Iterator<Item = (SignPublic, Member)> + '_ {
        self.members.iter().map(|(k, m)| (SignPublic(*k), *m))
    }

    /// Whether an account is a member.
    pub fn member(&self, account: &SignPublic) -> Option<Member> {
        self.members.get(&account.0).copied()
    }

    /// Accounts invited and not yet answered, by identity key.
    pub fn invited(&self) -> impl Iterator<Item = (SignPublic, Member)> + '_ {
        self.invited.iter().map(|(k, m)| (SignPublic(*k), *m))
    }

    /// An open invitation of `account`.
    pub fn invitation(&self, account: &SignPublic) -> Option<Member> {
        self.invited.get(&account.0).copied()
    }

    /// The current key epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Whether a member left or was removed and no new epoch started yet: the current epoch's key is held by an
    /// account that is gone, so nothing new should be sealed with it. Any remaining member may rotate.
    pub fn pending_rotation(&self) -> bool {
        self.pending
    }

    /// Whether an admin deleted the space (the log takes no more entries).
    pub fn deleted(&self) -> bool {
        self.deleted
    }

    /// Whether `account` held a role `roles` accepts, as a member, at some point of the log from the start of
    /// `epoch` on (epoch 0 starts at the genesis entry), under that identity or one it moved to (`Repin`).
    ///
    /// This is how members' devices bound a sealed change's author (design §7.3): a server that took the change
    /// while its author could write did so in that epoch or a later one, so this never refuses valid history. An
    /// account that lost the role (removed, left, or given another role) holds it only in the epochs up to the
    /// next `Rotate`, which is why a removal or a demotion comes with one.
    pub fn held_since(&self, account: &SignPublic, epoch: u32, roles: impl Fn(u16) -> bool) -> bool {
        let mut who = account.0;
        // Each step follows one recorded move; a chain can't be longer than the moves there are.
        for _ in 0..=self.moved.len() {
            if self.held.range((who, 0)..=(who, u16::MAX)).any(|((_, role), held)| *held >= epoch && roles(*role)) {
                return true;
            }
            match self.moved.get(&who) {
                Some(next) => who = next.0,
                None => break,
            }
        }
        false
    }

    /// The parent space now, if any.
    pub fn parent(&self) -> Option<SpaceId> {
        self.parent
    }

    /// The epoch of the parent that the space's current epoch is under (`None` without a parent).
    pub fn parent_epoch(&self) -> Option<u32> {
        self.parent.and_then(|_| self.under.last()).map(|(_, _, e)| *e)
    }

    /// Whether the keys of `epoch` were ever to be wrapped under epoch `parent_epoch` of `parent`: an `Attach` there
    /// covers every epoch so far, a `Follow` the one it starts.
    pub fn was_under(&self, epoch: u32, parent: SpaceId, parent_epoch: u32) -> bool {
        self.under.iter().any(|(e, p, pe)| {
            (*p, *pe) == (parent, parent_epoch) && if self.starters.contains_key(e) { *e == epoch } else { *e >= epoch }
        })
    }

    /// The parents the space had in `epoch` or later, each with the epoch it was in: the ones whose members may have
    /// sealed with the key of `epoch`.
    pub fn parents_since(&self, epoch: u32) -> impl Iterator<Item = (SpaceId, u32)> + '_ {
        self.under.iter().filter(move |(e, _, _)| *e >= epoch).map(|(_, p, pe)| (*p, *pe))
    }

    /// Who started `epoch` with a `Follow` (`None` for an epoch the space had no parent in).
    pub fn starter(&self, epoch: u32) -> Option<Starter> {
        self.starters.get(&epoch).copied()
    }

    /// The epochs a member of the parent started whose keys no admin handed to the space's own members yet
    /// (`HandOut`), oldest first.
    pub fn owed(&self) -> impl Iterator<Item = u32> + '_ {
        self.owed.iter().copied()
    }

    /// How the current epoch's key reached the members (and every later one's will, until a switch).
    pub fn group_keys(&self) -> GroupKeys {
        self.group_keys.last().map_or(GroupKeys::Hpke, |(_, k)| *k)
    }

    /// How the key of `epoch` reached the members.
    pub fn group_keys_at(&self, epoch: u32) -> GroupKeys {
        self.group_keys.iter().rev().find(|(from, _)| *from <= epoch).map_or(GroupKeys::Hpke, |(_, k)| *k)
    }

    /// The group keys a `SetGroupKeys` switches to at the next `Rotate`, while that rotation hasn't come.
    pub fn switching(&self) -> Option<GroupKeys> {
        self.switch.map(|(k, _)| k)
    }

    /// The first epoch of each switch of group keys, oldest first, with what it switched to.
    pub fn group_keys_switches(&self) -> &[(u32, GroupKeys)] {
        &self.group_keys
    }

    /// Who started `epoch` with a `Rotate` (`None` for epoch 0, or an epoch the log hasn't reached).
    pub fn rotator(&self, epoch: u32) -> Option<SignPublic> {
        self.rotators.get(&epoch).copied()
    }

    /// Whether `author` may hand out keys for `epoch`: an admin, or the member that started the epoch.
    pub fn may_wrap(&self, author: &SignPublic, epoch: u32) -> bool {
        self.members.get(&author.0).is_some_and(|m| m.role == ROLE_ADMIN)
            || self.members.contains_key(&author.0) && self.rotator(epoch) == Some(*author)
    }

    /// The ML-KEM key bound to `account`'s current box key (a member's or an invitee's), if it published one.
    pub fn pq(&self, account: &SignPublic) -> Option<&PqPublic> {
        let boxk = self.member(account).or_else(|| self.invitation(account))?.boxk;
        self.pq.get(&account.0).filter(|(b, _)| *b == boxk).map(|(_, pq)| pq)
    }

    /// Where epoch keys for `account` go: its current box key and the ML-KEM key bound to it, if any.
    pub fn recipient(&self, account: &SignPublic) -> Option<Recipient> {
        let boxk = self.member(account).or_else(|| self.invitation(account))?.boxk;
        Some(Recipient { boxk, pq: self.pq(account).cloned() })
    }

    /// Whether a wrap to `account` at box key `boxk` must be hybrid: the log bound an ML-KEM key to that box, so a
    /// classic wrap to it is a downgrade.
    pub fn requires_hybrid(&self, account: &SignPublic, boxk: BoxPublic) -> bool {
        self.pq.get(&account.0).is_some_and(|(b, _)| *b == boxk)
    }

    /// The identity changes the log took (`Repin` entries), oldest first: the identity it named before, and the one
    /// after.
    pub fn identity_changes(&self) -> Vec<(SignPublic, SignPublic)> {
        self.entries
            .iter()
            .filter_map(|e| match &e.body.action {
                Action::Repin { chain, .. } => Some((chain.first()?.old(), chain.last()?.new_identity())),
                _ => None,
            })
            .collect()
    }

    /// How many entries it holds (the next entry's index).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it has no entries yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries, for storage and sending.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admins_change_membership_and_others_cannot() {
        let space = SpaceId::new_v7(1);
        let alice = AccountKeys::generate().unwrap();
        let bob = AccountKeys::generate().unwrap();
        let mut log = Log::genesis(space, &alice).unwrap();
        let add =
            log.sign(&alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 }).unwrap();
        log.apply(add).unwrap();
        assert_eq!(log.member(&bob.identity_public()).unwrap().role, 2);

        let sneaky = log.sign(&bob, Action::SetRole { account: bob.identity_public(), role: ROLE_ADMIN }).unwrap();
        assert!(log.clone().apply(sneaky).is_err());

        let rm = log.sign(&alice, Action::Remove { account: bob.identity_public() }).unwrap();
        log.apply(rm).unwrap();
        let rot = log.sign(&alice, Action::Rotate { epoch: 1 }).unwrap();
        log.apply(rot).unwrap();
        assert_eq!(log.epoch(), 1);

        let replayed = Log::replay(space, log.entries().to_vec()).unwrap();
        assert_eq!(replayed.members().count(), 1);
        let mut dropped = log.entries().to_vec();
        dropped.remove(1);
        assert!(Log::replay(space, dropped).is_err());
        let last_admin_leaves = log.sign(&alice, Action::Remove { account: alice.identity_public() }).unwrap();
        assert!(log.apply(last_admin_leaves).is_err());
    }

    #[test]
    fn an_entry_that_starts_an_epoch_is_another_each_time() {
        let space = SpaceId::new_v7(1);
        let alice = AccountKeys::generate().unwrap();
        let (one, two) = (Log::genesis(space, &alice).unwrap(), Log::genesis(space, &alice).unwrap());
        assert_ne!(one.entries()[0], two.entries()[0]);
        assert_eq!(one.entries()[0].body, two.entries()[0].body, "only the signature differs");
        let twice = |a: Action| (one.sign(&alice, a.clone()).unwrap(), one.sign(&alice, a).unwrap());
        for start in [Action::Rotate { epoch: 1 }, Action::Follow { epoch: 1, parent_epoch: 0 }] {
            let (a, b) = twice(start);
            assert!(a != b && a.hash() != b.hash());
        }
        let bob = AccountKeys::generate().unwrap().identity_public();
        for other in [
            Action::Add { account: bob, boxk: alice.box_public(), role: 2 },
            Action::Remove { account: bob },
            Action::SetBox { boxk: alice.box_public() },
            Action::Leave,
        ] {
            let (a, b) = twice(other);
            assert_eq!(a, b);
        }
        // Each goes on in its own log only.
        let (a, b) = twice(Action::Rotate { epoch: 1 });
        let mut log = one.clone();
        log.apply(a).unwrap();
        let next = log.sign(&alice, Action::Rotate { epoch: 2 }).unwrap();
        log.apply(next.clone()).unwrap();
        let mut other = one.clone();
        other.apply(b).unwrap();
        assert!(other.apply(next).is_err());
    }

    #[test]
    fn ml_kem_keys_bind_to_the_current_box_and_stay() {
        let space = SpaceId::new_v7(1);
        let (alice, bob, carol) =
            (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        let (a, b, c) = (alice.identity_public(), bob.identity_public(), carol.identity_public());
        for who in [&bob, &carol] {
            let e = log.sign(&alice, Action::Add { account: who.identity_public(), boxk: who.box_public(), role: 2 });
            log.apply(e.unwrap()).unwrap();
        }
        let bind = |k: &AccountKeys, boxk: BoxPublic, pq: &PqPublic| Action::BindPq {
            account: k.identity_public(),
            boxk,
            pq: pq.clone(),
        };
        // Bob binds his own; an admin binds Alice's own and Carol's (from her card); nobody else may.
        assert_eq!(log.recipient(&b).unwrap(), Recipient::classic(bob.box_public()), "classic until bound");
        assert!(!log.requires_hybrid(&b, bob.box_public()));
        let e = log.sign(&carol, bind(&bob, bob.box_public(), bob.pq_public())).unwrap();
        assert!(log.clone().apply(e).is_err(), "a member can't bind another's key");
        let e = log.sign(&bob, bind(&bob, alice.box_public(), bob.pq_public())).unwrap();
        assert!(log.clone().apply(e).is_err(), "only the current box key");
        for (author, k) in [(&alice, &alice), (&alice, &carol), (&bob, &bob)] {
            let e = log.sign(author, bind(k, k.box_public(), k.pq_public())).unwrap();
            log.apply(e).unwrap();
        }
        assert_eq!(log.pq(&b), Some(bob.pq_public()));
        assert_eq!(log.recipient(&c).unwrap(), Recipient::hybrid(carol.box_public(), carol.pq_public().clone()));
        assert!(log.requires_hybrid(&a, alice.box_public()));
        // A bound key can't be swapped for another, by anyone.
        let other = AccountKeys::generate().unwrap();
        for author in [&alice, &bob] {
            let e = log.sign(author, bind(&bob, bob.box_public(), other.pq_public())).unwrap();
            assert!(log.clone().apply(e).is_err());
        }
        // Bob may start an epoch right after binding his own key, as after moving his box.
        let e = log.sign(&bob, Action::Rotate { epoch: 1 }).unwrap();
        log.apply(e).unwrap();
        assert_eq!(log.rotator(1), Some(b));
        // A new box key starts classic until its own key is bound; the old box stays hybrid-only.
        let fresh = crate::keys::BoxKeys::generate().unwrap();
        let e = log.sign(&bob, Action::SetBox { boxk: fresh.public() }).unwrap();
        log.apply(e).unwrap();
        assert_eq!(log.pq(&b), None);
        assert!(log.requires_hybrid(&b, bob.box_public()) && !log.requires_hybrid(&b, fresh.public()));
        let e = log.sign(&bob, bind(&bob, fresh.public(), fresh.pq_public())).unwrap();
        log.apply(e).unwrap();
        assert_eq!(log.pq(&b), Some(fresh.pq_public()));
        let replayed = Log::replay(space, log.entries().to_vec()).unwrap();
        assert_eq!(replayed.recipient(&b), log.recipient(&b));
        // Removing a member drops its binding.
        let e = log.sign(&alice, Action::Remove { account: c }).unwrap();
        log.apply(e).unwrap();
        assert!(log.pq(&c).is_none() && !log.requires_hybrid(&c, carol.box_public()));
    }

    #[test]
    fn members_move_their_box_and_then_may_rotate_once() {
        let space = SpaceId::new_v7(1);
        let (alice, bob, carol) =
            (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        for (who, role) in [(&bob, 2), (&carol, 2)] {
            let e =
                log.sign(&alice, Action::Add { account: who.identity_public(), boxk: who.box_public(), role }).unwrap();
            log.apply(e).unwrap();
        }
        let fresh = crate::keys::BoxKeys::generate().unwrap().public();

        // Bob isn't an admin: he can't rotate on his own, nor move someone else's box.
        assert!(log.clone().apply(log.sign(&bob, Action::Rotate { epoch: 1 }).unwrap()).is_err());
        let set = log.sign(&bob, Action::SetBox { boxk: fresh }).unwrap();
        log.apply(set).unwrap();
        assert_eq!(log.member(&bob.identity_public()).unwrap().boxk, fresh, "only his own box moves");
        assert_eq!(log.member(&carol.identity_public()).unwrap().boxk, carol.box_public());

        // Right after his own SetBox he may start one epoch, and hand out its key; Carol may not.
        assert!(log.clone().apply(log.sign(&carol, Action::Rotate { epoch: 1 }).unwrap()).is_err());
        let rot = log.sign(&bob, Action::Rotate { epoch: 1 }).unwrap();
        log.apply(rot).unwrap();
        assert_eq!((log.epoch(), log.rotator(1)), (1, Some(bob.identity_public())));
        assert!(log.may_wrap(&bob.identity_public(), 1) && log.may_wrap(&alice.identity_public(), 1));
        assert!(!log.may_wrap(&carol.identity_public(), 1) && !log.may_wrap(&bob.identity_public(), 0));
        assert!(log.clone().apply(log.sign(&bob, Action::Rotate { epoch: 2 }).unwrap()).is_err(), "only once");

        // An invitee moves its box too; an outsider can't.
        let dave = AccountKeys::generate().unwrap();
        let e = log
            .sign(&alice, Action::Invite { account: dave.identity_public(), boxk: dave.box_public(), role: 2 })
            .unwrap();
        log.apply(e).unwrap();
        let e = log.sign(&dave, Action::SetBox { boxk: fresh }).unwrap();
        log.apply(e).unwrap();
        assert_eq!(log.invitation(&dave.identity_public()).unwrap().boxk, fresh);
        let outsider = AccountKeys::generate().unwrap();
        assert!(log.clone().apply(log.sign(&outsider, Action::SetBox { boxk: fresh }).unwrap()).is_err());
        assert_eq!(Log::replay(space, log.entries().to_vec()).unwrap().rotator(1), Some(bob.identity_public()));
    }

    #[test]
    fn members_leave_and_any_remaining_member_starts_the_next_epoch() {
        let space = SpaceId::new_v7(1);
        let (alice, bob, carol) =
            (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        for who in [&bob, &carol] {
            let e = log
                .sign(&alice, Action::Add { account: who.identity_public(), boxk: who.box_public(), role: 2 })
                .unwrap();
            log.apply(e).unwrap();
        }
        // A few rotations first: leaving works the same in any epoch.
        for epoch in 1..=3 {
            let e = log.sign(&alice, Action::Rotate { epoch }).unwrap();
            log.apply(e).unwrap();
        }
        assert!(!log.pending_rotation());
        assert!(log.clone().apply(log.sign(&carol, Action::Rotate { epoch: 4 }).unwrap()).is_err(), "not yet");

        let leave = log.sign(&bob, Action::Leave).unwrap();
        log.apply(leave).unwrap();
        assert!(log.member(&bob.identity_public()).is_none() && log.pending_rotation());
        // The leaver can't start the next epoch, nor leave twice; an outsider can't leave.
        assert!(log.clone().apply(log.sign(&bob, Action::Rotate { epoch: 4 }).unwrap()).is_err());
        assert!(log.clone().apply(log.sign(&bob, Action::Leave).unwrap()).is_err());
        let outsider = AccountKeys::generate().unwrap();
        assert!(log.clone().apply(log.sign(&outsider, Action::Leave).unwrap()).is_err());

        // Carol isn't an admin, and completes it: she starts epoch 4 and may hand out its key, once.
        let rot = log.sign(&carol, Action::Rotate { epoch: 4 }).unwrap();
        log.apply(rot).unwrap();
        assert!(!log.pending_rotation());
        assert_eq!(log.rotator(4), Some(carol.identity_public()));
        assert!(log.may_wrap(&carol.identity_public(), 4) && !log.may_wrap(&bob.identity_public(), 4));
        assert!(log.clone().apply(log.sign(&carol, Action::Rotate { epoch: 5 }).unwrap()).is_err(), "only once");

        // A removal leaves the same wait until its rotation.
        let rm = log.sign(&alice, Action::Remove { account: carol.identity_public() }).unwrap();
        log.apply(rm).unwrap();
        assert!(log.pending_rotation());
        let rot = log.sign(&alice, Action::Rotate { epoch: 5 }).unwrap();
        log.apply(rot).unwrap();
        assert!(!log.pending_rotation());

        // The last member can't leave: it deletes the space.
        assert!(log.clone().apply(log.sign(&alice, Action::Leave).unwrap()).is_err());
        let replayed = Log::replay(space, log.entries().to_vec()).unwrap();
        assert_eq!((replayed.members().count(), replayed.epoch(), replayed.pending_rotation()), (1, 5, false));
    }

    #[test]
    fn the_last_admin_hands_over_before_leaving() {
        let space = SpaceId::new_v7(1);
        let (alice, bob) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        let e =
            log.sign(&alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 }).unwrap();
        log.apply(e).unwrap();
        assert!(log.clone().apply(log.sign(&alice, Action::Leave).unwrap()).is_err(), "the space needs an admin");
        let demote = log.sign(&alice, Action::SetRole { account: alice.identity_public(), role: 2 }).unwrap();
        assert!(log.clone().apply(demote).is_err(), "nor can she step down first");

        let hand_over = log.sign(&alice, Action::SetRole { account: bob.identity_public(), role: ROLE_ADMIN }).unwrap();
        log.apply(hand_over).unwrap();
        let leave = log.sign(&alice, Action::Leave).unwrap();
        log.apply(leave).unwrap();
        assert_eq!(log.member(&bob.identity_public()).unwrap().role, ROLE_ADMIN);
        assert!(log.member(&alice.identity_public()).is_none());
        // A former admin signs nothing that counts any more.
        let sneaky = log.sign(&alice, Action::SetRole { account: alice.identity_public(), role: ROLE_ADMIN }).unwrap();
        assert!(log.clone().apply(sneaky).is_err());
    }

    #[test]
    fn a_refused_entry_changes_nothing() {
        let space = SpaceId::new_v7(1);
        let (alice, bob) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        let add =
            log.sign(&alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 }).unwrap();
        log.apply(add).unwrap();
        let state = |l: &Log| {
            let mut m: Vec<_> = l.members().map(|(a, m)| (a.0, m.role)).collect();
            m.sort_unstable();
            (m, l.len(), l.epoch(), l.pending_rotation())
        };
        let before = state(&log);
        // Each of these would leave no admin, or no member: refused, and the log is untouched.
        let refused = [
            log.sign(&alice, Action::Leave).unwrap(),
            log.sign(&alice, Action::SetRole { account: alice.identity_public(), role: 2 }).unwrap(),
            log.sign(&alice, Action::Remove { account: alice.identity_public() }).unwrap(),
            log.sign(&alice, Action::Add { account: alice.identity_public(), boxk: alice.box_public(), role: 3 })
                .unwrap(),
        ];
        for e in refused {
            assert!(log.apply(e).is_err());
            assert_eq!(state(&log), before, "a refused entry changes nothing");
        }
        // The same log still takes the next valid entry at the same index.
        let hand_over = log.sign(&alice, Action::SetRole { account: bob.identity_public(), role: ROLE_ADMIN }).unwrap();
        log.apply(hand_over).unwrap();

        let solo = Log::genesis(SpaceId::new_v7(2), &alice).unwrap();
        let mut copy = solo.clone();
        assert!(copy.apply(solo.sign(&alice, Action::Leave).unwrap()).is_err());
        assert_eq!(copy.members().count(), 1, "the last member stays: it deletes the space instead");
    }

    #[test]
    fn only_an_admin_deletes_and_the_log_closes() {
        let space = SpaceId::new_v7(1);
        let (alice, bob) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        let e =
            log.sign(&alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 }).unwrap();
        log.apply(e).unwrap();
        let e = log.sign(&alice, Action::Rotate { epoch: 1 }).unwrap();
        log.apply(e).unwrap();
        assert!(log.clone().apply(log.sign(&bob, Action::Delete).unwrap()).is_err(), "bob isn't an admin");
        let del = log.sign(&alice, Action::Delete).unwrap();
        log.apply(del).unwrap();
        assert!(log.deleted());
        for action in [Action::Rotate { epoch: 2 }, Action::Leave, Action::Delete] {
            assert!(log.clone().apply(log.sign(&alice, action).unwrap()).is_err(), "closed");
        }
        assert!(Log::replay(space, log.entries().to_vec()).unwrap().deleted());
    }

    #[test]
    fn invitees_accept_or_decline_and_only_they_can() {
        let space = SpaceId::new_v7(1);
        let (alice, bob, carol) =
            (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        let invite = |log: &Log, who: &AccountKeys| {
            log.sign(&alice, Action::Invite { account: who.identity_public(), boxk: who.box_public(), role: 2 })
                .unwrap()
        };
        let e = invite(&log, &bob);
        log.apply(e).unwrap();
        assert_eq!(log.invitation(&bob.identity_public()).unwrap().role, 2);
        assert!(log.member(&bob.identity_public()).is_none(), "not a member until bob accepts");
        assert!(log.clone().apply(log.sign(&carol, Action::Accept).unwrap()).is_err(), "carol wasn't invited");
        assert!(
            log.clone()
                .apply(
                    log.sign(
                        &bob,
                        Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: ROLE_ADMIN }
                    )
                    .unwrap()
                )
                .is_err(),
            "an invitee can't add itself"
        );

        let accept = log.sign(&bob, Action::Accept).unwrap();
        log.apply(accept).unwrap();
        assert_eq!(log.member(&bob.identity_public()).unwrap().role, 2);
        assert_eq!(log.invited().count(), 0);
        assert!(log.clone().apply(log.sign(&bob, Action::Accept).unwrap()).is_err(), "only once");
        let again = invite(&log, &bob);
        assert!(log.clone().apply(again).is_err(), "already a member");

        let e = invite(&log, &carol);
        log.apply(e).unwrap();
        let decline = log.sign(&carol, Action::Decline).unwrap();
        log.apply(decline).unwrap();
        assert!(log.invitation(&carol.identity_public()).is_none() && log.member(&carol.identity_public()).is_none());

        // An admin takes an invitation back.
        let e = invite(&log, &carol);
        log.apply(e).unwrap();
        let take_back = log.sign(&alice, Action::Remove { account: carol.identity_public() }).unwrap();
        log.apply(take_back).unwrap();
        assert!(log.clone().apply(log.sign(&carol, Action::Accept).unwrap()).is_err());

        let replayed = Log::replay(space, log.entries().to_vec()).unwrap();
        assert_eq!(replayed.members().count(), 2);
    }

    #[test]
    fn write_rights_hold_from_an_epoch_on_and_end_with_the_next_rotation() {
        let space = SpaceId::new_v7(1);
        let [alice, bob, rita, wes] = std::array::from_fn(|_| AccountKeys::generate().unwrap());
        let (b, r, w) = (bob.identity_public(), rita.identity_public(), wes.identity_public());
        let writes = |role: u16| matches!(role, ROLE_ADMIN | 2);
        let mut log = Log::genesis(space, &alice).unwrap();
        let step = |log: &mut Log, action| {
            let e = log.sign(&alice, action).unwrap();
            log.apply(e).unwrap();
        };
        step(&mut log, Action::Add { account: b, boxk: bob.box_public(), role: 2 });
        step(&mut log, Action::Add { account: r, boxk: rita.box_public(), role: 3 });
        assert!(log.held_since(&alice.identity_public(), 0, writes));
        assert!(log.held_since(&b, 0, writes));
        assert!(!log.held_since(&r, 0, writes), "a reader never writes");
        assert!(log.held_since(&r, 0, |role| role == 3));

        // Epoch 1: Bob is demoted, and the demotion comes with a rotation.
        step(&mut log, Action::Rotate { epoch: 1 });
        step(&mut log, Action::SetRole { account: b, role: 3 });
        step(&mut log, Action::Rotate { epoch: 2 });
        assert!(log.held_since(&b, 1, writes), "he wrote in epoch 1: its history stays valid");
        assert!(!log.held_since(&b, 2, writes), "not from the epoch after his demotion on");

        // Wes joins late, in epoch 2: a change he seals under an older epoch's key still counts.
        step(&mut log, Action::Add { account: w, boxk: wes.box_public(), role: 2 });
        assert!(log.held_since(&w, 0, writes) && log.held_since(&w, 2, writes));

        // Rita is promoted (no rotation needed), and later removed with one.
        step(&mut log, Action::SetRole { account: r, role: 2 });
        assert!(log.held_since(&r, 2, writes));
        step(&mut log, Action::Remove { account: r });
        assert!(log.held_since(&r, 2, writes), "removed, but the epoch she wrote in hasn't ended");
        step(&mut log, Action::Rotate { epoch: 5 });
        assert!(log.held_since(&r, 2, writes) && !log.held_since(&r, 3, writes) && !log.held_since(&r, 5, writes));
        assert!(log.held_since(&w, 5, writes) && !log.held_since(&w, 6, writes));

        // Replaying the log gives the same answers.
        let again = Log::replay(space, log.entries().to_vec()).unwrap();
        for (who, epoch) in [(b, 1), (b, 2), (r, 2), (r, 5), (w, 0), (w, 5)] {
            assert_eq!(again.held_since(&who, epoch, writes), log.held_since(&who, epoch, writes));
        }
    }

    #[test]
    fn an_account_moves_to_its_new_identity_with_its_role() {
        let space = SpaceId::new_v7(1);
        let (alice, bob, carol) =
            (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        let e = log.sign(&alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 });
        log.apply(e.unwrap()).unwrap();
        let e = log.sign(
            &bob,
            Action::BindPq { account: bob.identity_public(), boxk: bob.box_public(), pq: bob.pq_public().clone() },
        );
        log.apply(e.unwrap()).unwrap();
        let e =
            log.sign(&alice, Action::Invite { account: carol.identity_public(), boxk: carol.box_public(), role: 2 });
        log.apply(e.unwrap()).unwrap();

        // Bob locks everything: bob -> bob2 -> bob3 before the space hears of it.
        let bob2 = AccountKeys::generate().unwrap();
        let bob3 = AccountKeys::generate().unwrap();
        let chain = vec![IdentityLink::new(&bob, &bob2, 1).unwrap(), IdentityLink::new(&bob2, &bob3, 2).unwrap()];
        let repin = |log: &Log, author: &AccountKeys, chain: Vec<IdentityLink>| {
            log.sign(author, Action::Repin { chain, boxk: author.box_public() }).unwrap()
        };
        assert!(
            log.clone().apply(repin(&log, &bob2, chain.clone())).is_err(),
            "signed by an identity the chain doesn't end at"
        );
        assert!(log.clone().apply(repin(&log, &bob3, chain[1..].to_vec())).is_err(), "bob2 isn't in the space");
        assert!(
            log.clone().apply(repin(&log, &bob3, vec![chain[1].clone(), chain[0].clone()])).is_err(),
            "out of order"
        );
        let stolen = IdentityLink::new(&bob, &alice, 3).unwrap();
        assert!(log.clone().apply(repin(&log, &alice, vec![stolen])).is_err(), "onto a member's identity");
        log.apply(repin(&log, &bob3, chain.clone())).unwrap();

        let (b, b3) = (bob.identity_public(), bob3.identity_public());
        assert!(log.member(&b).is_none());
        assert_eq!(log.member(&b3).unwrap(), Member { boxk: bob3.box_public(), role: 2 });
        assert!(log.pending_rotation(), "the old root key holds the current epoch's key");
        assert_eq!(log.pq(&b3), None, "the old box's ML-KEM binding stays behind");
        assert_eq!(log.identity_changes(), vec![(b, b3)]);
        // As after `SetBox`: bob3 binds its key and starts the next epoch.
        let e = log.sign(&bob3, Action::BindPq { account: b3, boxk: bob3.box_public(), pq: bob3.pq_public().clone() });
        log.apply(e.unwrap()).unwrap();
        let e = log.sign(&bob3, Action::Rotate { epoch: 1 }).unwrap();
        log.apply(e).unwrap();
        assert!(!log.pending_rotation());
        // A device certified under the old identity writes on as the account: its role follows the move.
        let writes = |r: u16| r == 2;
        assert!(log.held_since(&b, 1, writes) && log.held_since(&b3, 1, writes));
        assert!(!log.held_since(&b3, 2, writes), "an epoch the log hasn't reached");
        // The old identity can't act any more, nor move again.
        let e = log.sign(&bob, Action::Leave).unwrap();
        assert!(log.clone().apply(e).is_err());
        assert!(log.clone().apply(repin(&log, &bob3, chain)).is_err(), "bob3 is in the space already");

        // An invitee moves too, and accepts under its new identity.
        let carol2 = AccountKeys::generate().unwrap();
        log.apply(repin(&log, &carol2, vec![IdentityLink::new(&carol, &carol2, 4).unwrap()])).unwrap();
        assert!(log.invitation(&carol.identity_public()).is_none());
        let e = log.sign(&carol2, Action::Accept).unwrap();
        log.apply(e).unwrap();
        assert_eq!(log.member(&carol2.identity_public()).unwrap().role, 2);
        let replayed = Log::replay(space, log.entries().to_vec()).unwrap();
        assert_eq!(replayed.identity_changes(), log.identity_changes());
        assert_eq!(replayed.members().count(), 3);
    }

    #[test]
    fn a_space_under_a_parent_starts_epochs_under_the_parents() {
        let (space, family) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let [alice, shop, bob] = [(); 3].map(|()| AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        let step = |log: &mut Log, who: &AccountKeys, a: Action| log.apply(log.sign(who, a).unwrap());
        let add = Action::Add { account: shop.identity_public(), boxk: shop.box_public(), role: 2 };
        step(&mut log, &alice, add).unwrap();

        // Only an admin attaches, once, and not to itself. Nothing about a parent is taken without one.
        let attach = |parent, parent_epoch| Action::Attach { parent, parent_epoch };
        let follow = |epoch, parent_epoch| Action::Follow { epoch, parent_epoch };
        assert!(step(&mut log, &shop, attach(family, 4)).is_err());
        assert!(step(&mut log, &alice, attach(space, 4)).is_err());
        assert!(step(&mut log, &alice, follow(1, 4)).is_err() && step(&mut log, &alice, Action::Detach).is_err());
        step(&mut log, &alice, attach(family, 4)).unwrap();
        assert!(step(&mut log, &alice, attach(SpaceId::new_v7(3), 1)).is_err());
        assert_eq!((log.parent(), log.parent_epoch()), (Some(family), Some(4)));
        assert!(log.was_under(0, family, 4) && !log.was_under(1, family, 4) && !log.was_under(0, family, 5));

        // Epochs go under the parent's now, never back to an earlier one. Bob isn't in this log: it can't tell
        // whether he was in the family, so it says who he is and owes the shop the key.
        assert!(step(&mut log, &alice, Action::Rotate { epoch: 1 }).is_err());
        assert!(step(&mut log, &bob, follow(1, 3)).is_err() && step(&mut log, &bob, follow(0, 5)).is_err());
        step(&mut log, &bob, follow(1, 5)).unwrap();
        let b = bob.identity_public();
        assert_eq!(log.starter(1), Some(Starter { author: b, own: false, parent: Some((family, 5)) }));
        assert_eq!((log.epoch(), log.rotator(1), log.may_wrap(&b, 1)), (1, None, false));
        assert_eq!(log.owed().collect::<Vec<_>>(), [1]);
        assert!(log.was_under(1, family, 5) && !log.was_under(0, family, 5));
        assert_eq!(log.parents_since(0).collect::<Vec<_>>(), [(family, 4), (family, 5)]);
        assert_eq!(log.parents_since(1).collect::<Vec<_>>(), [(family, 5)]);
        // An admin hands it out.
        assert!(step(&mut log, &shop, Action::HandOut { epoch: 1 }).is_err());
        assert!(step(&mut log, &alice, Action::HandOut { epoch: 2 }).is_err());
        step(&mut log, &alice, Action::HandOut { epoch: 1 }).unwrap();
        assert_eq!(log.owed().count(), 0);

        // A moved box or a new role waits for an epoch that someone under the parent can start.
        step(&mut log, &shop, Action::SetBox { boxk: BoxPublic([7; 32]) }).unwrap();
        assert!(log.pending_rotation());
        step(&mut log, &alice, follow(2, 5)).unwrap();
        assert!(!log.pending_rotation() && log.may_wrap(&alice.identity_public(), 2) && log.owed().count() == 0);

        // Out of the parent: a new epoch is due, an ordinary one, and only then another parent.
        step(&mut log, &alice, Action::Detach).unwrap();
        assert!(log.pending_rotation() && log.parent().is_none() && log.parent_epoch().is_none());
        assert!(step(&mut log, &alice, attach(family, 6)).is_err());
        assert!(step(&mut log, &bob, Action::Rotate { epoch: 3 }).is_err(), "the parent's members are out");
        step(&mut log, &shop, Action::Rotate { epoch: 3 }).unwrap();
        assert!(!log.was_under(3, family, 5) && log.parents_since(3).count() == 0);
        assert_eq!(Log::replay(space, log.entries().to_vec()).unwrap().under, log.under);
    }

    #[test]
    fn group_keys_switch_at_a_rotation_both_ways() {
        let space = SpaceId::new_v7(9);
        let alice = AccountKeys::generate().unwrap();
        let bob = AccountKeys::generate().unwrap();
        let mls = GroupKeys::Mls { suite: 3 };
        let mut log = Log::genesis(space, &alice).unwrap();
        let step = |log: &mut Log, who: &AccountKeys, a: Action| log.apply(log.sign(who, a).unwrap());
        let add = Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 };
        step(&mut log, &alice, add).unwrap();
        assert_eq!((log.group_keys(), log.switching()), (GroupKeys::Hpke, None));
        // Only an admin switches; switching to what the space uses already is refused.
        assert!(step(&mut log, &bob, Action::SetGroupKeys { keys: mls }).is_err());
        assert!(step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Hpke }).is_err());
        // A member that isn't an admin can't start a phase-1 epoch.
        assert!(step(&mut log, &bob, Action::Rotate { epoch: 1 }).is_err());
        step(&mut log, &alice, Action::SetGroupKeys { keys: mls }).unwrap();
        assert_eq!((log.group_keys(), log.switching()), (GroupKeys::Hpke, Some(mls)));
        // Nothing but the switching admin's rotation comes next.
        let set_role = Action::SetRole { account: bob.identity_public(), role: 3 };
        assert_eq!(
            step(&mut log, &alice, set_role),
            Err(CryptoError::Chain("a switch of group keys comes with its rotation"))
        );
        assert!(step(&mut log, &bob, Action::Rotate { epoch: 1 }).is_err());
        step(&mut log, &alice, Action::Rotate { epoch: 1 }).unwrap();
        assert_eq!((log.group_keys(), log.group_keys_at(0), log.group_keys_at(1)), (mls, GroupKeys::Hpke, mls));
        // In an MLS space any member starts an epoch (its key comes from its commit), and it can't go under a parent.
        step(&mut log, &bob, Action::Rotate { epoch: 2 }).unwrap();
        let attach = Action::Attach { parent: SpaceId::new_v7(10), parent_epoch: 0 };
        assert!(step(&mut log, &alice, attach.clone()).is_err());
        // Switching back is a phase-1 rotation.
        step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Hpke }).unwrap();
        step(&mut log, &alice, Action::Rotate { epoch: 3 }).unwrap();
        assert_eq!(
            (log.group_keys(), log.group_keys_at(2), log.group_keys_at(3)),
            (GroupKeys::Hpke, mls, GroupKeys::Hpke)
        );
        assert_eq!(log.group_keys_switches(), &[(1, mls), (3, GroupKeys::Hpke)]);
        assert!(step(&mut log, &bob, Action::Rotate { epoch: 4 }).is_err(), "phase 1 again: admins rotate");
        step(&mut log, &alice, attach).unwrap();
        // A space under a parent doesn't switch to MLS.
        assert!(step(&mut log, &alice, Action::SetGroupKeys { keys: mls }).is_err());
        // A replay gives the same answers.
        let again = Log::replay(space, log.entries().to_vec()).unwrap();
        assert_eq!(again.group_keys_switches(), log.group_keys_switches());
    }
}
