//! A private space's key log after a server restore (design §7.3, §6.5): the state a device keeps until the server's
//! log extends the one it verified again.
//!
//! A restored server has lost the key events appended after its restore point: membership entries, epoch keys
//! wrapped to members, device certificates and rules policies. Only the server says it was restored (its backend
//! epoch), so nothing here trusts that: **a device never drops a membership entry or an epoch key it verified**, and
//! never seals under an epoch below the newest it holds. A restore only means the server may be behind. On a new
//! backend epoch the device reads each private space's key log again from the start ([`Phase::Reading`]),
//! comparing every membership entry with its own copy, and seals nothing in the space meanwhile:
//!
//! - **The server has every entry the device has** (and perhaps more): nothing was lost; sealing resumes.
//! - **The server is behind** ([`Phase::Relaying`]): it has the start of the device's log and not the rest. Every
//!   member's device posts back the entries it holds past the server's, in order, whoever signed them: they are
//!   signed and hash-chained, so the server checks each as it did the first time. When the server has them all, each
//!   device posts back the epoch keys it was given for the epochs they start (wrapped to it, signed by their admin or
//!   rotator), and its own certificate; sealing resumes.
//! - **The server's log forks from the device's** ([`Phase::Forked`]): at some index it has another entry. The
//!   device keeps its own log and seals nothing in the space until the server's branch has every account the device
//!   saw removed (or leave) after the fork out of the space (or added again on the branch), and an epoch started on
//!   it after the last of those removals. An admin's device makes those removals again on the branch, whoever made
//!   them first. Then the device takes the branch as its log and reads it again for the new epoch's key; the keys of
//!   the epochs its own branch started after the fork (epoch 0 among them when the logs differ from the first entry) are
//!   set aside (kept, never sealed with), and an MLS group that took one of those epochs is joined again.
//!
//! A server that fakes a restore and serves an older log gains nothing: the device keeps sealing nothing until that
//! log has the removals it saw, with a new epoch.

use teisync_crypto::keys::SignPublic;
use teisync_foundation::SpaceId;

/// Where a space is in getting the server's key log back to the device's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Phase {
    /// Reading the server's key log again from the start, comparing.
    Reading,
    /// The server is behind: posting back the entries it lacks.
    Relaying,
    /// The server's log forks from the device's: waiting for its branch to be safe to take.
    Forked,
}

/// One space's state ([`crate::keys::StoreKeyring`] keeps one per space being brought back in step).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Resync {
    pub(crate) phase: Phase,
    /// How many membership entries from the first the server has the same as this device.
    pub(crate) matched: u64,
    /// The first index where the server's entry differs from this device's.
    pub(crate) fork: Option<u64>,
    /// The server's entries from the fork on, each checked against the branch before it (`KeyPayload::Member`
    /// bytes).
    pub(crate) branch: Vec<Vec<u8>>,
    /// The server's log epoch where it stopped having this device's entries: the epoch keys this device was given for
    /// later epochs go back to it once it has the entries.
    pub(crate) server_epoch: u32,
    /// The index from which the server lacked this device's entries.
    pub(crate) lacked_from: u64,
    /// The server refused to send the log (the account isn't a member there, maybe not yet).
    pub(crate) refused: bool,
}

impl Resync {
    /// A space starting to read again.
    pub(crate) fn reading() -> Self {
        Self {
            phase: Phase::Reading,
            matched: 0,
            fork: None,
            branch: Vec::new(),
            server_epoch: 0,
            lacked_from: 0,
            refused: false,
        }
    }
}

/// Every space's state, as stored.
pub(crate) fn to_bytes(all: &std::collections::BTreeMap<SpaceId, Resync>) -> Vec<u8> {
    let mut out = Vec::new();
    for (space, r) in all {
        out.extend_from_slice(space.as_bytes());
        out.push(match r.phase {
            Phase::Reading => 0,
            Phase::Relaying => 1,
            Phase::Forked => 2,
        });
        out.push(u8::from(r.refused));
        out.extend_from_slice(&r.matched.to_be_bytes());
        out.extend_from_slice(&r.fork.unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(&r.server_epoch.to_be_bytes());
        out.extend_from_slice(&r.lacked_from.to_be_bytes());
        out.extend_from_slice(&u32::try_from(r.branch.len()).unwrap_or(u32::MAX).to_be_bytes());
        for e in &r.branch {
            out.extend_from_slice(&u32::try_from(e.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(e);
        }
    }
    out
}

/// [`to_bytes`] read back; `None` when it doesn't read.
pub(crate) fn from_bytes(mut b: &[u8]) -> Option<std::collections::BTreeMap<SpaceId, Resync>> {
    fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
        let (head, rest) = b.split_first_chunk::<N>()?;
        *b = rest;
        Some(*head)
    }
    let mut out = std::collections::BTreeMap::new();
    while !b.is_empty() {
        let space = SpaceId::from_bytes(take::<16>(&mut b)?);
        let phase = match take::<1>(&mut b)?[0] {
            0 => Phase::Reading,
            1 => Phase::Relaying,
            2 => Phase::Forked,
            _ => return None,
        };
        let refused = take::<1>(&mut b)?[0] != 0;
        let matched = u64::from_be_bytes(take(&mut b)?);
        let fork = Some(u64::from_be_bytes(take(&mut b)?)).filter(|f| *f != u64::MAX);
        let server_epoch = u32::from_be_bytes(take(&mut b)?);
        let lacked_from = u64::from_be_bytes(take(&mut b)?);
        let n = u32::from_be_bytes(take(&mut b)?);
        let mut branch = Vec::new();
        for _ in 0..n {
            let len = u32::from_be_bytes(take(&mut b)?) as usize;
            if b.len() < len {
                return None;
            }
            let (head, rest) = b.split_at(len);
            branch.push(head.to_vec());
            b = rest;
        }
        out.insert(space, Resync { phase, matched, fork, branch, server_epoch, lacked_from, refused });
    }
    Some(out)
}

/// What [`crate::keys::StoreKeyring::caught_up`] asks of the engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CaughtUp {
    /// Nothing (the space isn't being read again).
    Nothing,
    /// The keyring changed: writes waiting for a key may go now, and the key task has posts to make.
    Changed,
    /// Read the space's key log again from the start (the device took the server's branch, and needs its keys).
    Reread,
}

/// The accounts a log's entries remove, or that leave, in order and without repeats: those a device saw go out.
pub(crate) fn gone(entries: &[teisync_crypto::membership::Entry]) -> Vec<SignPublic> {
    use teisync_crypto::membership::Action;
    let mut out = Vec::new();
    for e in entries {
        let who = match e.action() {
            Action::Remove { account } => *account,
            Action::Leave | Action::Decline => e.author(),
            _ => continue,
        };
        if !out.contains(&who) {
            out.push(who);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_state_round_trips() {
        let mut all = std::collections::BTreeMap::new();
        all.insert(SpaceId::new_v7(1), Resync::reading());
        all.insert(
            SpaceId::new_v7(2),
            Resync {
                phase: Phase::Forked,
                matched: 4,
                fork: Some(3),
                branch: vec![vec![1, 2, 3], vec![]],
                server_epoch: 7,
                lacked_from: 3,
                refused: true,
            },
        );
        assert_eq!(from_bytes(&to_bytes(&all)).unwrap(), all);
        assert_eq!(from_bytes(&[1, 2]), None);
    }
}
