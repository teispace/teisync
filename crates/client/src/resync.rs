//! A private space's key log after a server restore (design §7.3, §6.5): the state a device keeps while it brings its
//! copy of the membership log and the server's back in step.
//!
//! A restored server has lost the key events appended after its restore point: membership entries, epoch keys
//! wrapped to members, device certificates and rules policies. Devices that saw them are ahead of it. On the new
//! backend epoch each device:
//!
//! 1. **Reads** the space's key log again from the start ([`Phase::Reading`]). Membership entries it holds already
//!    are compared with its own copy: `matched` counts the server's entries that are the same as its own from the
//!    first, and `fork` notes the first index where the server has another entry than this device.
//! 2. **Settles** once the read reaches the server's head: the device's log goes back to what the server has (the
//!    common start, or up to the fork), and the entries this device's own account signed right after it are queued
//!    to be posted again, exactly as they were ([`Phase::Posting`]). They are signed and hash-chained, so the server
//!    checks them as it checked them the first time. Entries after another account's lost entry can't follow it
//!    (that account posts its own again, or nobody does); removals among them, and among entries the server's fork
//!    replaced, are done again as new entries ([`Phase::Redo`]), so an account removed after the restore point
//!    stays removed. On a fork the read starts over from the start to take the server's entries.
//! 3. **Posts** the queue when the server's log reaches it, with the keys of the epochs it starts wrapped to every
//!    member again, and this device's certificate; each entry leaves the queue when the server relays it back.
//!
//! Until then nothing is sealed in the space: an epoch the server lost may not be used before it is posted again.

use teisync_crypto::keys::SignPublic;
use teisync_foundation::SpaceId;

/// Where a space is in bringing its key log back in step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Phase {
    /// Reading the server's key log again from the start.
    Reading,
    /// Posting this account's lost entries again (`queue`).
    Posting,
    /// Done with the log; removing again the accounts in `redo`.
    Redo,
}

/// One space's state ([`crate::keys::StoreKeyring`] keeps one per space being resynced).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Resync {
    pub(crate) phase: Phase,
    /// How many membership entries from the first the server has the same as this device (while reading).
    pub(crate) matched: u64,
    /// The first index where the server's entry differs from this device's (while reading).
    pub(crate) fork: Option<u64>,
    /// This account's entries to post again, in index order (`KeyPayload::Member` bytes).
    pub(crate) queue: Vec<Vec<u8>>,
    /// Accounts this account had removed after the restore point that the server's log still names.
    pub(crate) redo: Vec<SignPublic>,
    /// The server refused to send the log (the account isn't a member there, maybe not yet).
    pub(crate) refused: bool,
}

impl Resync {
    /// A space starting to read again.
    pub(crate) fn reading() -> Self {
        Self { phase: Phase::Reading, matched: 0, fork: None, queue: Vec::new(), redo: Vec::new(), refused: false }
    }
}

/// Every space's state, as stored: per space its id, phase, `matched`, `fork`, then the queue and `redo`.
pub(crate) fn to_bytes(all: &std::collections::BTreeMap<SpaceId, Resync>) -> Vec<u8> {
    let mut out = Vec::new();
    for (space, r) in all {
        out.extend_from_slice(space.as_bytes());
        out.push(match r.phase {
            Phase::Reading => 0,
            Phase::Posting => 1,
            Phase::Redo => 2,
        });
        out.push(u8::from(r.refused));
        out.extend_from_slice(&r.matched.to_be_bytes());
        out.extend_from_slice(&r.fork.unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(&u32::try_from(r.queue.len()).unwrap_or(u32::MAX).to_be_bytes());
        for e in &r.queue {
            out.extend_from_slice(&u32::try_from(e.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(e);
        }
        out.extend_from_slice(&u32::try_from(r.redo.len()).unwrap_or(u32::MAX).to_be_bytes());
        for who in &r.redo {
            out.extend_from_slice(&who.0);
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
    fn bytes(b: &mut &[u8], n: usize) -> Option<Vec<u8>> {
        if b.len() < n {
            return None;
        }
        let (head, rest) = b.split_at(n);
        *b = rest;
        Some(head.to_vec())
    }
    let mut out = std::collections::BTreeMap::new();
    while !b.is_empty() {
        let space = SpaceId::from_bytes(take::<16>(&mut b)?);
        let phase = match take::<1>(&mut b)?[0] {
            0 => Phase::Reading,
            1 => Phase::Posting,
            2 => Phase::Redo,
            _ => return None,
        };
        let refused = take::<1>(&mut b)?[0] != 0;
        let matched = u64::from_be_bytes(take(&mut b)?);
        let fork = Some(u64::from_be_bytes(take(&mut b)?)).filter(|f| *f != u64::MAX);
        let n = u32::from_be_bytes(take(&mut b)?);
        let mut queue = Vec::new();
        for _ in 0..n {
            let len = u32::from_be_bytes(take(&mut b)?) as usize;
            queue.push(bytes(&mut b, len)?);
        }
        let n = u32::from_be_bytes(take(&mut b)?);
        let mut redo = Vec::new();
        for _ in 0..n {
            redo.push(SignPublic(take::<32>(&mut b)?));
        }
        out.insert(space, Resync { phase, matched, fork, queue, redo, refused });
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
    /// The server's log forks from this device's: read it again from the start.
    Reread,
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
                phase: Phase::Posting,
                matched: 4,
                fork: Some(3),
                queue: vec![vec![1, 2, 3], vec![]],
                redo: vec![SignPublic([7; 32])],
                refused: true,
            },
        );
        assert_eq!(from_bytes(&to_bytes(&all)).unwrap(), all);
        assert_eq!(from_bytes(&[1, 2]), None);
    }
}
