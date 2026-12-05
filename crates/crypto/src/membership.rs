//! A space's membership log (design §7.3): a signed, hash-chained list of entries. The server stores and
//! enforces it but can't write it: every entry is signed by an admin's account identity, and every member
//! replays the log to know who is in the space and with what role.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use teisync_foundation::SpaceId;

use crate::CryptoError;
use crate::keys::{AccountKeys, BoxPublic, SignPublic, sig_serde, verify};
use crate::prim::sha256;

/// The role that may change membership. Other role numbers are declared per space kind by the app.
pub const ROLE_ADMIN: u16 = 1;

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
    epoch: u32,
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
        Ok(Entry { sig: author.sign("member", &bytes), body })
    }

    /// Checks and applies the next entry.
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
        let genesis = self.entries.is_empty();
        let author_is_admin = self.members.get(&b.author.0).is_some_and(|m| m.role == ROLE_ADMIN);
        let self_add =
            matches!(&b.action, Action::Add { account, role, .. } if *account == b.author && *role == ROLE_ADMIN);
        if !(author_is_admin || genesis && self_add) {
            return Err(CryptoError::Chain("author may not change membership"));
        }
        match &b.action {
            Action::Add { account, boxk, role } => {
                self.members.insert(account.0, Member { boxk: *boxk, role: *role });
            }
            Action::SetRole { account, role } => {
                let m = self.members.get_mut(&account.0).ok_or(CryptoError::Chain("not a member"))?;
                m.role = *role;
            }
            Action::Remove { account } => {
                self.members.remove(&account.0).ok_or(CryptoError::Chain("not a member"))?;
            }
            Action::Rotate { epoch } => {
                if *epoch <= self.epoch {
                    return Err(CryptoError::Chain("epoch must increase"));
                }
                self.epoch = *epoch;
            }
        }
        if !self.members.values().any(|m| m.role == ROLE_ADMIN) {
            return Err(CryptoError::Chain("a space needs an admin"));
        }
        self.entries.push(e);
        Ok(())
    }

    /// Current members by identity key.
    pub fn members(&self) -> impl Iterator<Item = (SignPublic, Member)> + '_ {
        self.members.iter().map(|(k, m)| (SignPublic(*k), *m))
    }

    /// Whether an account is a member.
    pub fn member(&self, account: &SignPublic) -> Option<Member> {
        self.members.get(&account.0).copied()
    }

    /// The current key epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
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
}
