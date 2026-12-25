//! MLS library spike (#186): OpenMLS and mls-rs side by side, measured on the same scenario.
//!
//! Not part of the crate's API and not used by any other code: it exists so that the numbers in
//! `docs/research/mls-spike.md` can be reproduced. Each candidate sits behind its own feature:
//!
//! | Feature | Library | Crypto provider |
//! |---|---|---|
//! | `mls-spike-openmls` | OpenMLS | RustCrypto (`openmls_rust_crypto`) |
//! | `mls-spike-openmls-libcrux` | OpenMLS | libcrux (`openmls_libcrux_crypto`) |
//! | `mls-spike-mlsrs-awslc` | mls-rs | aws-lc-rs (`mls-rs-crypto-awslc`) |
//! | `mls-spike-mlsrs-rustcrypto` | mls-rs | RustCrypto (`mls-rs-crypto-rustcrypto`) |
//!
//! The scenario (`measure` in each library module): a space of `leaves` devices (5,000 accounts of 2.5 devices on
//! average give the 12,500 of [`Params::target`]; leaves are devices, as #186 decided) is built by one bulk add
//! from leaf 0. Then leaf 0 removes
//! one account of [`Params::removed`] devices (leaves 1..=removed) and another member processes that commit.
//!
//! The tree is built in one of two states ([`Tree`]):
//!
//! - **Cold**: straight after the bulk add, every parent node off leaf 0's path is blank. A commit then encrypts
//!   its path secrets to about every leaf: O(n) HPKE encryptions, the worst case a large group can be in.
//! - **Warm**: one member in each subtree hanging off leaf 0's direct path has committed an update, so every node
//!   on leaf 0's copath is filled. The commit encrypts to one node per level: O(log n), the steady state once
//!   members have committed.
//!
//! Real groups sit between the two; how fast they move from cold to warm depends on how often devices commit.

#[cfg(any(feature = "mls-spike-mlsrs-awslc", feature = "mls-spike-mlsrs-rustcrypto"))]
pub mod mlsrs;
#[cfg(any(feature = "mls-spike-openmls", feature = "mls-spike-openmls-libcrux"))]
pub mod openmls;

use std::fmt;
use std::time::Duration;

/// The exporter label of a space's epoch key (`docs/research/mls-phase2.md` §3.1).
pub const EPOCH_LABEL: &str = "teisync/v1/epoch";

/// Which ciphersuite a measurement runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (0x0003, RFC 9420).
    Classic,
    /// The X25519 + ML-KEM-768 hybrid suite the library ships: OpenMLS's
    /// `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (0x0010, draft-ietf-mls-pq-ciphersuites), mls-rs's
    /// `ML_KEM_768_X25519` (65100, a private-use code point).
    PostQuantum,
}

/// The state of the tree when the measured commit is made (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
    /// Straight after the bulk add: blank parents, O(n) encryptions per commit.
    Cold,
    /// Every node on the committer's copath filled: O(log n) encryptions per commit.
    Warm,
}

/// What to measure.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Leaves (devices) in the group, the committer included.
    pub leaves: usize,
    /// Leaves the measured commit removes (one account's devices).
    pub removed: usize,
    /// Devices of the account added after the remove (the measured Welcome).
    pub added: usize,
    /// Cold or warm tree.
    pub tree: Tree,
    /// Ciphersuite.
    pub suite: Suite,
    /// How many times the commit is made (and discarded) to take a median; the last one is kept.
    pub samples: usize,
}

impl Params {
    /// The #186 target: 5,000 members with 2.5 devices each, removing an account of 3 devices.
    pub fn target(suite: Suite, tree: Tree) -> Self {
        Self { leaves: 12_500, removed: 3, added: 3, tree, suite, samples: 5 }
    }
}

/// One run of the scenario.
#[derive(Clone, Debug)]
pub struct Measurement {
    /// Library and crypto provider.
    pub library: &'static str,
    /// The ciphersuite's code point.
    pub suite_id: u16,
    /// What was measured.
    pub params: Params,
    /// Building the group: key packages for every leaf, the bulk-add commit, and (warm) the warm-up commits.
    pub build: Duration,
    /// The committer making the remove commit (median of `samples`), merge excluded.
    pub commit: Duration,
    /// The committer merging its own commit.
    pub merge: Duration,
    /// Another member processing and merging the remove commit.
    pub process: Duration,
    /// The remove commit as sent (an `MLSMessage`).
    pub commit_bytes: usize,
    /// The add commit for a new account of `added` devices.
    pub add_commit_bytes: usize,
    /// The Welcome for that account, without the ratchet tree.
    pub welcome_bytes: usize,
    /// A signed GroupInfo for an external join, without the ratchet tree.
    pub group_info_bytes: usize,
    /// The public ratchet tree, which a joiner needs next to a Welcome or GroupInfo.
    pub tree_bytes: usize,
    /// One key package.
    pub key_package_bytes: usize,
    /// The committer's persisted group state after the remove (what the library writes to its storage).
    pub state_bytes: usize,
    /// Bytes the library writes to storage when the committer merges the remove commit.
    pub state_write_bytes: usize,
    /// The same state with the ratchet tree kept outside the library, where the library allows it (mls-rs's
    /// `write_to_storage_without_ratchet_tree`; OpenMLS has no such option).
    pub state_without_tree_bytes: Option<usize>,
}

impl Measurement {
    /// The header of [`Measurement`]'s table rows.
    pub const HEADER: &'static str = "| library | suite | leaves | tree | build s | commit ms | merge ms | process ms | \
commit B | add commit B | welcome B | group info B | tree B | key package B | state B | state write B | \
state w/o tree B |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|";
}

impl fmt::Display for Measurement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "| {} | 0x{:04x} | {} | {:?} | {:.1} | {:.1} | {:.1} | {:.1} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            self.library,
            self.suite_id,
            self.params.leaves,
            self.params.tree,
            self.build.as_secs_f64(),
            ms(self.commit),
            ms(self.merge),
            ms(self.process),
            self.commit_bytes,
            self.add_commit_bytes,
            self.welcome_bytes,
            self.group_info_bytes,
            self.tree_bytes,
            self.key_package_bytes,
            self.state_bytes,
            self.state_write_bytes,
            self.state_without_tree_bytes.map_or_else(|| "n/a".to_owned(), |b| b.to_string()),
        )
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// What [`exercise`](openmls::exercise) proves on a small group: every member derives the same epoch key from the
/// exporter, and a member's state survives a round trip through opaque bytes.
#[derive(Clone, Debug)]
pub struct Exercise {
    /// The epoch key every remaining member exported after the remove.
    pub epoch_key: [u8; 32],
    /// The MLS epoch after the remove.
    pub epoch: u64,
    /// Bytes of a member's state, saved and loaded back.
    pub state_bytes: usize,
}

/// A spike failure: the library's error, as text.
#[derive(Debug)]
pub struct SpikeError(pub String);

impl fmt::Display for SpikeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mls spike: {}", self.0)
    }
}

impl std::error::Error for SpikeError {}

/// Turns any library error into a [`SpikeError`].
pub(crate) fn err<E: fmt::Debug>(e: E) -> SpikeError {
    SpikeError(format!("{e:?}"))
}

/// The median of some timings.
pub(crate) fn median(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or_default()
}

/// The exporter context for space epoch `n`: the space id (a fixed one in the spike) and `n`, big-endian.
pub(crate) fn epoch_context(space_epoch: u64) -> Vec<u8> {
    let mut c = Vec::with_capacity(16 + 8);
    c.extend_from_slice(&[0x5a; 16]);
    c.extend_from_slice(&space_epoch.to_be_bytes());
    c
}

/// The first leaf of each subtree on leaf 0's copath that the warm-up commits from, smallest first. Subtrees that
/// the removed account fills (`1..=removed`) are left out: the remove blanks them anyway.
pub(crate) fn warm_committers(leaves: usize, removed: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut k = 1usize;
    while k < leaves {
        if k > removed {
            out.push(k);
        }
        k *= 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_committers_skip_the_removed_account() {
        assert_eq!(warm_committers(12_500, 3), vec![4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]);
        assert_eq!(warm_committers(8, 3), vec![4]);
    }
}
