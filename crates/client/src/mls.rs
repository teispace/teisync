//! A device's MLS groups (#186, `docs/research/mls-phase2.md` §7): the key log drives one [`RsGroup`] per MLS space.
//!
//! - **Key packages.** A device posts one key package ([`MlsKind::KeyPackage`]) in each space it should be in the
//!   group of and isn't yet: an MLS space, or a phase-1 space big enough to switch. Every device keeps the key
//!   packages of member devices not in the group yet, so whoever commits next can add them.
//! - **Commits.** A device in the group applies each commit through [`mls::apply_commit`] (checked against the
//!   membership log as it stood there), and the epoch key comes from the exporter mixed with the anchor, the newest
//!   phase-1 epoch's key ([`mls::epoch_key`]). Every new epoch of an MLS space this device starts carries a commit
//!   ([`StoreKeyring::mls_epoch_events`]): it removes the leaves of accounts that left, of devices no longer certified
//!   and of this account's own revoked devices, and adds the member devices whose key packages wait (as many as fit
//!   a key event), with a welcome and the new epoch's group info. A scheduled phase-1 rotation (post-quantum) or an
//!   invitation without history starts a phase-1 epoch instead, whose key becomes the next anchor.
//! - **Joining.** A welcome to this device waits for the ratchet tree of its epoch, which the server keeps apart (the
//!   SDK fetches it: [`StoreKeyring::mls_trees_wanted`], [`StoreKeyring::mls_tree`]); the commits that come
//!   meanwhile queue with the log they were checked against. A device whose welcome's tree is gone, or whose group
//!   fell out of step, joins again by an external commit from the newest group info.
//! - **History.** Each commit's chain link (the previous epoch's key under the new one, or the last MLS epoch's when
//!   phase-1 rotations came between) is kept, so a device that joins at epoch `n` walks back to every earlier epoch
//!   its account may read.
//! - **Storage.** The group's state goes to the key store sealed, its ratchet tree in pages of which a commit rewrites
//!   only those it changed ([`RsGroup::tree_pages`]). It is never ahead here of what is stored: a change that fails is
//!   read back from the store ([`StoreKeyring::mls_change`]), so what comes again finds what it found the first time.
//! - **Commits on their way.** The group takes a commit this device built only when the key log brings it back. Until
//!   the log settles its epoch, the device keeps the group as that commit leaves it ([`StoreKeyring::mls_keep`]), so
//!   a restart or an answer that got lost doesn't lose the one the log took: nobody else could upload its epoch's
//!   tree. The server refuses any other commit for that epoch once it took one, so tries whose outcome isn't
//!   known pile up only while it doesn't answer: another goes out only when it does ([`StoreKeyring::mls_unsettled`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use teisync_crypto::CryptoError;
use teisync_crypto::delivery::{KeyPayload, open_at_rest, seal_at_rest};
use teisync_crypto::keys::{DevicePublic, EpochKey, SignPublic};
use teisync_crypto::membership::{Action, Entry, GroupKeys, Log, MAX_REVOKED_DEVICES, ROLE_ADMIN};
use teisync_crypto::mls::{
    self, ChainLink, CommitInfo, Leaf, MAX_MLS_BATCH_BYTES, MAX_MLS_EVENT_BYTES, MAX_MLS_TREE_BYTES, MLS_TREES_KEPT,
    MlsEvent, MlsGroup, MlsKind,
};
use teisync_crypto::mls_rs::{
    MlsDevice, RsGroup, check_key_package, join_tree_pages, key_package_leaf, page_hash as sha256_page, welcome_for,
};
use teisync_foundation::{DeviceId, SpaceId};
use teisync_store::{MlsWrite, Store, StoreError};
use zeroize::Zeroizing;

use crate::keys::{Applied, KeysError, StoreKeyring, invited_without_history};
use crate::seal::Keyring;

/// How much later the next devices take their turn to take leaves out ([`turn_after`]).
const TURN_MS: u64 = 5_000;

const STATE: u8 = 1;
const PAGE: u8 = 2;
const PACKAGE: u8 = 3;
const OWN: u8 = 4;
const META: u8 = 5;
const LINK: u8 = 6;
const QUEUE: u8 = 7;
const WELCOME: u8 = 8;
const INFO: u8 = 9;
const UPLOAD: u8 = 10;
/// A commit this device posts (by its hash): [`MadeRow`], and the group it leads to, sealed.
const MADE: u8 = 11;
/// The tree pages of that group that differ from the stored `PAGE`s, by the commit's hash and the page.
const MADE_PAGE: u8 = 12;
/// The tree of an epoch another device of this account committed, until the server has it ([`KeptTree`]), by the epoch.
const COPY: u8 = 16;

/// The keyring secret listing the devices this account revoked (16 bytes each): their leaves go at the next commit of
/// each MLS space, and they don't come back in by themselves.
const REVOKED: &str = "mls-revoked-devices";

/// The most devices one commit adds (fewer when the commit or its welcome would pass a key event's size).
pub(crate) const MAX_ADDS: usize = 100;

/// How many epochs a device waits for a commit to take its key package before it joins by an external commit.
const PACKAGE_WAIT: u32 = 16;

/// How long a device waits for its welcome's tree (the committer uploads it after its commit) before it joins by an
/// external commit instead, and for a group info's tree before it waits for the next group info.
const WELCOME_WAIT_MS: u64 = 10 * 60 * 1000;

/// How long after a commit by another device of this account the first of its devices asks the server whether it has
/// the epoch's tree: the committer uploads it right after its commit. The next ones ask [`TURN_MS`] later each, all of
/// them long before a joining device gives up ([`WELCOME_WAIT_MS`]).
const TREE_CHECK_MS: u64 = 30_000;

/// How many devices of an account keep the trees of its other devices' commits: the first in the group. (Once a
/// committer is revoked, any that is still at its epoch does: [`SpaceMls::keep_left`].)
const TREE_KEEPERS: usize = 16;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The most posted commits kept per space: the first, the likeliest that the server took (it refuses the others for
/// its epoch then), and the newest ones.
const MAX_KEPT: usize = 8;

/// The most commits built and not posted yet that a space holds in memory.
const MAX_BUILT: usize = 8;

/// The most commits kept waiting for this device's join.
const MAX_QUEUE: usize = 256;

/// What a device keeps about a space's group besides the group itself.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Meta {
    /// The space epoch the group's current MLS epoch gives the key of.
    group_epoch: u32,
    /// The space epochs started by an MLS commit (the others are phase-1 epochs: anchors).
    committed: Vec<u32>,
    /// The newest phase-1 epoch of the MLS space seen here, and when it was first seen (Unix ms).
    phase1: Option<(u32, u64)>,
    /// This device posted its key package (the secret is kept as `OWN`).
    posted: bool,
    /// The group fell out of step with the key log (or its welcome's tree is gone): join again by an external
    /// commit.
    stale: bool,
    /// A commit removed this device while its account stayed a member (its account revoked it): it never joins this
    /// group again by itself.
    removed: bool,
    /// Leaves removed while their account stayed a member (revoked devices, as far as this device can tell): they
    /// don't come back by an external commit, nor by anyone's add.
    barred: Vec<([u8; 32], [u8; 16])>,
    /// The epoch of the group info an external join from it failed here: not tried again until a newer one comes.
    tried: Option<u32>,
    /// The log's newest epoch when this device posted its key package: after [`PACKAGE_WAIT`] more with no welcome,
    /// it joins by an external commit instead.
    posted_at: Option<u32>,
    /// When the tree of the waiting welcome was first missing (Unix ms): after [`WELCOME_WAIT_MS`] the device joins by
    /// an external commit instead.
    welcome_missing_ms: Option<u64>,
    /// The epoch whose group info isn't here, or whose tree the server didn't have, and since when (Unix ms). Stored
    /// after the rest ([`Meta::to_row`]): rows from before it don't have it.
    #[serde(skip)]
    info_missing: Option<(u32, u64)>,
    /// The commits of the newest [`MLS_TREES_KEPT`] epochs, by epoch. Stored after `info_missing`, as that is.
    #[serde(skip)]
    commits: BTreeMap<u32, LoggedCommit>,
}

/// A commit of the key log: the one the tree kept for its epoch ([`KeptTree`]) belongs to.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LoggedCommit {
    /// The hash of its MLS bytes.
    hash: [u8; 32],
    /// The log has it. Not known while the log is read again after a server restore, which may have lost it: another
    /// one may have taken its epoch then.
    in_log: bool,
    /// The device of this account that made it, when another one did.
    committer: Option<[u8; 16]>,
    /// The server has the epoch's tree.
    there: bool,
}

impl Meta {
    fn to_row(&self) -> Result<Vec<u8>, StoreError> {
        let mut row = postcard::to_stdvec(self).map_err(|_| corrupt("meta"))?;
        row.extend(postcard::to_stdvec(&self.info_missing).map_err(|_| corrupt("meta"))?);
        row.extend(postcard::to_stdvec(&self.commits).map_err(|_| corrupt("meta"))?);
        Ok(row)
    }

    fn from_row(row: &[u8]) -> Result<Self, StoreError> {
        let (mut meta, rest) = postcard::take_from_bytes::<Self>(row).map_err(|_| corrupt("meta"))?;
        if !rest.is_empty() {
            let (info_missing, rest) = postcard::take_from_bytes(rest).map_err(|_| corrupt("meta"))?;
            meta.info_missing = info_missing;
            if !rest.is_empty() {
                meta.commits = postcard::from_bytes(rest).map_err(|_| corrupt("meta"))?;
            }
        }
        Ok(meta)
    }

    /// Whether the tree kept for `epoch` is the one of the log's commit. (One kept by a build that didn't note the
    /// commit counts as such.)
    fn tree_in_log(&self, epoch: u32) -> bool {
        self.commits.get(&epoch).is_none_or(|c| c.in_log)
    }

    /// Whether `epoch` was committed by another device of this account, `me`, that `log` names revoked.
    fn committer_revoked(&self, epoch: u32, log: &Log, me: &SignPublic) -> bool {
        let by = self.commits.get(&epoch).and_then(|c| c.committer);
        by.is_some_and(|d| log.device_revoked(me, DeviceId::from_bytes(d)))
    }

    /// The group has taken every commit this device saw: it can commit the next epoch.
    fn current(&self) -> bool {
        !self.stale && self.committed.iter().all(|e| *e <= self.group_epoch)
    }
}

/// A key package's key: its device's account and id.
type PackageKey = ([u8; 32], [u8; 16]);

fn package_key(l: &Leaf) -> PackageKey {
    (l.account.0, *l.device.as_bytes())
}

fn package_leaf(k: &PackageKey) -> Leaf {
    Leaf { account: SignPublic(k.0), device: DeviceId::from_bytes(k.1) }
}

fn package_id(k: &PackageKey) -> Vec<u8> {
    [k.0.as_slice(), &k.1].concat()
}

/// A commit this device built and hasn't posted yet.
struct Made {
    epoch: u32,
    /// The hash of the commit's MLS bytes.
    hash: [u8; 32],
    external: bool,
    /// The leaves before it, and those it adds and removes (what the log's checks need; empty for an external one,
    /// whose join is checked by its leaves).
    before: Vec<Leaf>,
    adds: Vec<Leaf>,
    removes: Vec<Leaf>,
    /// The group once the commit is applied.
    group: RsGroup,
}

/// A commit this device posted, stored until the key log settles its epoch.
#[derive(Clone)]
struct Kept {
    /// Counts up, so the oldest goes first.
    n: u64,
    epoch: u32,
    hash: [u8; 32],
    external: bool,
    /// The first membership entry posted with it: another one in its place in the log means the server never took it.
    entry: Entry,
    /// The pages stored for it ([`MADE_PAGE`]).
    pages: Vec<u32>,
    /// The server answered a conflict: it most likely didn't take it (a proxy may have posted it twice), and the log
    /// shows soon.
    conflict: bool,
}

impl Kept {
    /// Whether `log` has the entry it was posted with, so that the server took it.
    fn in_log(&self, log: &Log) -> bool {
        self.at_its_place(log) == Some(&self.entry)
    }

    /// The entry `log` has where this one's goes, if it got that far.
    fn at_its_place<'a>(&self, log: &'a Log) -> Option<&'a Entry> {
        usize::try_from(self.entry.index()).ok().and_then(|i| log.entries().get(i))
    }

    /// Whether it was posted on a restored server's `branch`, which leaves this device's log at `fork`: the branch
    /// has the entry it was posted with, or takes it next.
    fn on_branch(&self, fork: u64, branch: &Log) -> bool {
        self.entry.index() >= fork
            && (self.in_log(branch)
                || (self.entry.index() == branch.len() as u64 && branch.clone().apply(self.entry.clone()).is_ok()))
    }

    /// The writes that delete its rows.
    fn gone(&self) -> impl Iterator<Item = MlsWrite> + '_ {
        let pages = self.pages.iter().map(|i| (MADE_PAGE, made_page_id(&self.hash, *i), None));
        std::iter::once((MADE, self.hash.to_vec(), None)).chain(pages)
    }
}

/// How a posted commit is stored, before its group's sealed state.
#[derive(Serialize, Deserialize)]
struct MadeRow {
    n: u64,
    epoch: u32,
    external: bool,
    before: Vec<PackageKey>,
    adds: Vec<PackageKey>,
    removes: Vec<PackageKey>,
    /// The hashes of the pages of the group's tree.
    hashes: Vec<[u8; 32]>,
    /// The pages stored with it: the others are the group's own.
    pages: Vec<u32>,
    entry: Entry,
}

/// What goes to the store together with a group that moved, in one transaction ([`StoreKeyring::save_group`]).
#[derive(Default)]
struct Moved {
    /// The kinds of rows to delete.
    clear: Vec<u8>,
    rows: Vec<MlsWrite>,
    /// The keys of the epoch it moved to and of those before it that open now.
    keys: Vec<EpochKey>,
}

/// A tree kept until the server has it. This device's own commit's is owed to it, stored as an `UPLOAD` row. One of
/// another device of this account is a `COPY` row: that device may go away before it uploads the tree, and a device
/// waiting with the epoch's welcome gets in, and gets the epoch's key, by that tree only. The server takes it from any
/// device of the account, so this one asks whether it has the tree, and owes it if not.
#[derive(Clone, Copy)]
struct KeptTree {
    size: usize,
    owed: bool,
    /// How many of the account's devices are before this one in the group.
    place: usize,
    /// The commit came since the last restart: its device may still be uploading.
    fresh: bool,
    /// When this device asks the server whether it has the tree (Unix ms); `None` until the first look at it.
    at: Option<u64>,
}

impl KeptTree {
    fn kind(&self) -> u8 {
        if self.owed { UPLOAD } else { COPY }
    }

    /// How long this device waits before it asks the server. With the committer `revoked` not at all (devices past the
    /// [`TREE_KEEPERS`]th a little, as many at a time). After a restart the committer has had its time, so only the
    /// turns count (an app that is open for moments at a time would never ask otherwise), and never none: the log may
    /// be behind until then.
    fn wait(&self, revoked: bool) -> u64 {
        let turns = |n: usize| (n as u64).saturating_mul(TURN_MS);
        if revoked {
            turns(self.place / TREE_KEEPERS).min(WELCOME_WAIT_MS / 2)
        } else if self.fresh {
            TREE_CHECK_MS + turns(self.place)
        } else {
            turns(self.place + 1)
        }
    }
}

#[derive(Default)]
struct SpaceMls {
    meta: Meta,
    group: Option<RsGroup>,
    /// The hashes of the tree pages stored.
    pages: Vec<[u8; 32]>,
    /// Key packages of member devices not in the group, by account and device: the newest one each device posted
    /// that was certified (by its own account) when it came.
    packages: BTreeMap<PackageKey, Vec<u8>>,
    links: BTreeMap<u32, ChainLink>,
    /// Commits that came after a welcome this device waits to use, with the log each is checked against.
    queue: Vec<(MlsEvent, Log)>,
    /// A welcome to this device, its epoch, and the log as it stood there.
    welcome: Option<(u32, Vec<u8>, Log)>,
    /// The newest group info and its epoch.
    info: Option<(u32, Vec<u8>)>,
    own: Option<Zeroizing<Vec<u8>>>,
    /// The commits this device built and hasn't posted yet, oldest first.
    built: Vec<Made>,
    /// The commits this device posted that the log may still bring back, oldest first.
    kept: Vec<Kept>,
    /// The group info (its epoch) an external join waits on, with the log's length and the number of device
    /// certificates then: by those the group has a leaf that must go first. Tried again once any of them changes.
    blocked: Option<(u32, usize, usize)>,
    /// The epoch in which this device saw leaves the log doesn't keep, and when its turn comes to take them out (Unix
    /// milliseconds).
    turn: Option<(u32, u64)>,
    /// The trees kept until the server has them, by epoch.
    trees: BTreeMap<u32, KeptTree>,
    /// Key packages a commit couldn't add (they fail MLS's checks), to delete from the store.
    dropped: Vec<PackageKey>,
}

/// The MLS side of a keyring.
#[derive(Default)]
pub(crate) struct MlsState {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    device: Option<MlsDevice>,
    spaces: BTreeMap<SpaceId, SpaceMls>,
    /// This account's devices it revoked: their leaves go at the next commit, and they don't come back.
    revoked: BTreeSet<DeviceId>,
    /// Spaces whose last change failed and that couldn't be read back yet: not in `spaces` until they are.
    unread: BTreeSet<SpaceId>,
}

impl std::fmt::Debug for MlsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsState").finish_non_exhaustive()
    }
}

fn corrupt(what: &str) -> StoreError {
    StoreError::Corrupt(format!("MLS {what}"))
}

fn crypto(e: CryptoError) -> KeysError {
    KeysError::Crypto(e)
}

fn epoch_id(e: u32) -> Vec<u8> {
    e.to_be_bytes().to_vec()
}

fn space_ctx(space: SpaceId) -> Vec<u8> {
    space.as_bytes().to_vec()
}

/// The key events an MLS event payload is, as posted.
fn event_bytes(ev: MlsEvent) -> Result<Vec<u8>, KeysError> {
    Ok(KeyPayload::Mls(ev).to_bytes()?)
}

fn made_page_id(hash: &[u8; 32], page: u32) -> Vec<u8> {
    [hash.as_slice(), &page.to_be_bytes()].concat()
}

impl SpaceMls {
    /// This device's place in the group among its account's that aren't revoked, by `log` or in `revoked`.
    fn place(&self, log: &Log, revoked: &BTreeSet<DeviceId>) -> Option<usize> {
        let group = self.group.as_ref()?;
        let own = group.own_leaf().ok()?;
        let gone = |l: &Leaf| revoked.contains(&l.device) || log.device_revoked(&l.account, l.device);
        group.leaves().iter().filter(|l| l.account == own.account && !gone(l)).position(|l| *l == own)
    }

    /// Keeps the tree of `epoch`, which the group is at, until the server has it, here and in `rows`: this device's own
    /// (`owed`), or one of another device of its account. See [`Self::bound_trees`].
    fn keep_tree(&mut self, epoch: u32, owed: bool, place: usize, rows: &mut Vec<MlsWrite>) {
        let Some(tree) = self.group.as_ref().and_then(|g| g.tree().ok()) else { return };
        if !owed && tree.len() > MAX_MLS_TREE_BYTES {
            return;
        }
        self.drop_tree(epoch, rows);
        let kept = KeptTree { size: tree.len(), owed, place, fresh: true, at: None };
        rows.push((kept.kind(), epoch_id(epoch), Some(tree)));
        self.trees.insert(epoch, kept);
        self.bound_trees(rows);
    }

    /// Before the group moves on by a commit checked against `log`: keeps the tree of the epoch it is at if that one's
    /// committer, another device of this account `me`, is revoked, and may never have uploaded it. Whatever this
    /// device's place: the first ones may all be away.
    fn keep_left(&mut self, me: &SignPublic, log: &Log, revoked: &BTreeSet<DeviceId>, rows: &mut Vec<MlsWrite>) {
        let epoch = self.meta.group_epoch;
        let there = self.meta.commits.get(&epoch).is_none_or(|c| c.there);
        if self.meta.stale || there || self.trees.contains_key(&epoch) || !self.meta.committer_revoked(epoch, log, me) {
            return;
        }
        if let Some(place) = self.place(log, revoked) {
            self.keep_tree(epoch, false, place, rows);
        }
    }

    /// Drops the tree kept of `epoch`, here and in `rows`, where it may not have been written yet.
    fn drop_tree(&mut self, epoch: u32, rows: &mut Vec<MlsWrite>) {
        if let Some(t) = self.trees.remove(&epoch) {
            let id = epoch_id(epoch);
            rows.retain(|(kind, i, _)| *kind != t.kind() || *i != id);
            rows.push((t.kind(), id, None));
        }
    }

    /// Holds the trees kept to the size of the largest one the server takes, all together: the copies go first (the
    /// server probably has those), then the trees owed to it, the oldest first each time. The newest one stays.
    fn bound_trees(&mut self, rows: &mut Vec<MlsWrite>) {
        while self.trees.values().map(|t| t.size).sum::<usize>() > MAX_MLS_TREE_BYTES {
            let older = || self.trees.iter().rev().skip(1).rev();
            let Some((&epoch, _)) = older().find(|(_, t)| !t.owed).or_else(|| older().next()) else { return };
            self.drop_tree(epoch, rows);
        }
    }

    /// Drops the trees kept of epochs so far before `newest` that the server keeps none for them any more.
    fn drop_old_trees(&mut self, newest: u32, rows: &mut Vec<MlsWrite>) {
        let old: Vec<u32> =
            self.trees.keys().copied().take_while(|e| e.saturating_add(MLS_TREES_KEPT) <= newest).collect();
        for e in old {
            self.drop_tree(e, rows);
        }
    }

    /// Drops the trees kept that are no use to a space whose log is at `newest`: the old ones, and those of epochs a
    /// log taken from a restored server hasn't got to.
    fn settle_trees(&mut self, newest: u32, rows: &mut Vec<MlsWrite>) {
        self.drop_old_trees(newest, rows);
        let beyond: Vec<u32> = self.trees.keys().copied().filter(|e| *e > newest).collect();
        for e in beyond {
            self.drop_tree(e, rows);
        }
    }

    /// The key log, at `newest`, has the commit with `hash` for `epoch`. A tree kept for that epoch from another commit
    /// (which a server restore lost) goes: it fits no welcome the server has now.
    fn saw_commit(&mut self, epoch: u32, hash: [u8; 32], newest: u32, rows: &mut Vec<MlsWrite>) {
        let new = LoggedCommit { hash, in_log: true, committer: None, there: false };
        match self.meta.commits.get_mut(&epoch) {
            Some(c) if c.hash == hash => c.in_log = true,
            Some(c) => {
                *c = new;
                self.drop_tree(epoch, rows);
            }
            None => {
                self.meta.commits.insert(epoch, new);
            }
        }
        self.meta.commits.retain(|e, _| e.saturating_add(MLS_TREES_KEPT) > newest);
    }

    /// Reads the trees kept from the store, but for those that are no use any more.
    fn load_trees(
        &mut self,
        store: &mut Store,
        space: SpaceId,
        log: Option<&Log>,
        revoked: &BTreeSet<DeviceId>,
    ) -> Result<(), StoreError> {
        let place = log.and_then(|l| self.place(l, revoked)).unwrap_or(TREE_KEEPERS);
        for (kind, owed) in [(COPY, false), (UPLOAD, true)] {
            for (id, tree) in store.mls_rows(space, kind)? {
                if let Ok(e) = <[u8; 4]>::try_from(id.as_slice()) {
                    let kept = KeptTree { size: tree.len(), owed, place, fresh: false, at: None };
                    self.trees.insert(u32::from_be_bytes(e), kept);
                }
            }
        }
        let mut rows = Vec::new();
        if let Some(log) = log {
            self.settle_trees(log.epoch(), &mut rows);
        }
        self.bound_trees(&mut rows);
        if rows.is_empty() { Ok(()) } else { store.mls_write(space, &[], &rows) }
    }

    /// Holds a commit this device built until it is posted ([`StoreKeyring::mls_keep`]).
    fn push_built(&mut self, made: Made) {
        if self.built.len() >= MAX_BUILT {
            self.built.remove(0);
        }
        self.built.push(made);
    }

    /// Forgets the commits of this device whose epoch and hash `gone` picks, here and in the store.
    fn drop_made(
        &mut self,
        store: &mut Store,
        space: SpaceId,
        gone: impl Fn(u32, &[u8; 32]) -> bool,
    ) -> Result<(), StoreError> {
        let rows: Vec<_> = self.kept.iter().filter(|k| gone(k.epoch, &k.hash)).flat_map(Kept::gone).collect();
        if !rows.is_empty() {
            store.mls_write(space, &[], &rows)?;
        }
        self.kept.retain(|k| !gone(k.epoch, &k.hash));
        self.built.retain(|m| !gone(m.epoch, &m.hash));
        Ok(())
    }

    /// Forgets the posted commits that `log` shows the server never took, and those it is past.
    fn drop_settled(&mut self, store: &mut Store, space: SpaceId, log: &Log) -> Result<(), StoreError> {
        let never = |k: &Kept| k.at_its_place(log).is_some_and(|e| *e != k.entry);
        let gone: Vec<[u8; 32]> = self.kept.iter().filter(|k| never(k)).map(|k| k.hash).collect();
        self.drop_made(store, space, |epoch, hash| epoch < log.epoch() || gone.contains(hash))
    }
}

impl MlsState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What the commit this device builds for a new epoch brings.
pub(crate) struct EpochCommit {
    pub(crate) events: Vec<Vec<u8>>,
    pub(crate) key: EpochKey,
}

impl StoreKeyring {
    fn mls_device(&self, inner: &mut Inner) -> Result<(), KeysError> {
        if inner.device.is_none() {
            // The leaf's credential: a format-1 certificate of the device's keys (without the ML-KEM key, which MLS
            // doesn't use: 1.2 KB less in every leaf of the tree), certified by the account. Its time doesn't matter.
            let keys = self.device_keys_ref();
            let public = DevicePublic { pq: None, ..keys.public() };
            let cert = self.account().certify(self.device_id(), &public, 0);
            inner.device = Some(MlsDevice::new(&keys, &cert).map_err(crypto)?);
        }
        Ok(())
    }

    /// Loads the MLS state of every space from the store (at open). A group whose state no longer opens (the account
    /// moved to a new root key) is dropped: the device joins again.
    pub(crate) fn mls_load(&self, store: &mut Store) -> Result<(), StoreError> {
        if let Some(b) = store.keyring_secret(REVOKED)? {
            self.mls.lock().revoked = b.as_chunks::<16>().0.iter().map(|c| DeviceId::from_bytes(*c)).collect();
        }
        for space in store.mls_spaces(META)? {
            self.mls_load_space(store, space)?;
        }
        Ok(())
    }

    /// Makes a change to `space`'s MLS state, here and in the store. When it fails, the state here is dropped and read
    /// back from the store, as a restart would: else a later write could store a part of what failed, or what failed
    /// would count as done and never be tried again.
    fn mls_change<T, E: From<StoreError>>(
        &self,
        store: &mut Store,
        space: SpaceId,
        change: impl FnOnce(&mut Store) -> Result<T, E>,
    ) -> Result<T, E> {
        self.mls_read_back(store, space)?;
        let done = change(store);
        if done.is_err() {
            {
                let mut inner = self.mls.lock();
                inner.spaces.remove(&space);
                inner.unread.insert(space);
            }
            // When the store can't be read now either: before the next change, or on the next pass.
            let _ = self.mls_read_back(store, space);
        }
        done
    }

    /// Reads `space`'s MLS state from the store if a failed change left it unread.
    fn mls_read_back(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        let unread = self.mls.lock().unread.contains(&space);
        if unread { self.mls_load_space(store, space) } else { Ok(()) }
    }

    fn mls_load_space(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        let log = self.log(space);
        let mut inner = self.mls.lock();
        let mut sp = SpaceMls::default();
        if let Some(b) = store.mls_row(space, META, &[])? {
            sp.meta = Meta::from_row(&b)?;
        }
        let vault = self.account().vault();
        let state = store.mls_row(space, STATE, &[])?;
        let pages = store.mls_rows(space, PAGE)?;
        if let Some(sealed) = state {
            let opened = open_at_rest(vault, "mls-state", &space_ctx(space), &sealed).ok().map(Zeroizing::new);
            let tree = join_tree_pages(&pages.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>());
            let group = match opened {
                Some(s) => {
                    if self.mls_device(&mut inner).is_err() {
                        None
                    } else {
                        inner.device.as_ref().and_then(|d| d.load(&s, &tree).ok())
                    }
                }
                None => None,
            };
            if let Some(g) = group {
                sp.group = Some(g);
                sp.pages = pages.iter().map(|(_, p)| sha256_page(p)).collect();
            } else {
                sp.meta.stale = true;
                let meta = sp.meta.to_row()?;
                store.mls_write(space, &[STATE, PAGE], &[(META, Vec::new(), Some(meta))])?;
            }
        }
        for (id, row) in store.mls_rows(space, MADE)? {
            let (Ok(hash), Ok((r, _))) =
                (<[u8; 32]>::try_from(id.as_slice()), postcard::take_from_bytes::<MadeRow>(&row))
            else {
                continue;
            };
            sp.kept.push(Kept {
                n: r.n,
                epoch: r.epoch,
                hash,
                external: r.external,
                entry: r.entry,
                pages: r.pages,
                conflict: false,
            });
        }
        sp.kept.sort_by_key(|k| k.n);
        if let Some(log) = &log {
            sp.drop_settled(store, space, log)?;
        }
        for (id, kp) in store.mls_rows(space, PACKAGE)? {
            let Some((a, d)) = id.split_first_chunk::<32>() else { continue };
            let Ok(d) = <[u8; 16]>::try_from(d) else { continue };
            sp.packages.insert((*a, d), kp);
        }
        for (id, b) in store.mls_rows(space, LINK)? {
            if let (Ok(e), Ok(l)) = (<[u8; 4]>::try_from(id.as_slice()), postcard::from_bytes::<ChainLink>(&b)) {
                sp.links.insert(u32::from_be_bytes(e), l);
            }
        }
        if let Some(sealed) = store.mls_row(space, OWN, &[])? {
            sp.own = open_at_rest(vault, "mls-key-package", &space_ctx(space), &sealed).ok().map(Zeroizing::new);
        }
        if let Some(b) = store.mls_row(space, INFO, &[])?
            && let Some((e, m)) = b.split_first_chunk::<4>()
        {
            sp.info = Some((u32::from_be_bytes(*e), m.to_vec()));
        }
        // A welcome and the commits after it, with the log each was checked against, as far as it went then.
        let prefix = |len: u64| -> Option<Log> {
            let log = log.as_ref()?;
            let n = usize::try_from(len).ok()?.min(log.len());
            Log::replay(space, log.entries()[..n].iter().cloned()).ok()
        };
        if let Some(b) = store.mls_row(space, WELCOME, &[])?
            && let Some((e, rest)) = b.split_first_chunk::<4>()
            && let Some((len, m)) = rest.split_first_chunk::<8>()
            && let Some(log) = prefix(u64::from_be_bytes(*len))
        {
            sp.welcome = Some((u32::from_be_bytes(*e), m.to_vec(), log));
            for (_, b) in store.mls_rows(space, QUEUE)? {
                let Some((len, ev)) = b.split_first_chunk::<8>() else { continue };
                if let (Ok(KeyPayload::Mls(ev)), Some(log)) =
                    (KeyPayload::from_bytes(ev), prefix(u64::from_be_bytes(*len)))
                {
                    sp.queue.push((ev, log));
                }
            }
        }
        sp.load_trees(store, space, log.as_ref(), &inner.revoked)?;
        inner.spaces.insert(space, sp);
        inner.unread.remove(&space);
        Ok(())
    }

    /// A commit this device posted, from the store: `None` when its group no longer opens (the account moved to a new
    /// root key), or the tree pages it shares with the group's changed.
    fn load_made(&self, store: &Store, space: SpaceId, hash: [u8; 32]) -> Result<Option<Made>, StoreError> {
        let Some(row) = store.mls_row(space, MADE, &hash)? else { return Ok(None) };
        let Ok((head, sealed)) = postcard::take_from_bytes::<MadeRow>(&row) else { return Ok(None) };
        let Ok(state) = open_at_rest(self.account().vault(), "mls-made", &space_ctx(space), sealed).map(Zeroizing::new)
        else {
            return Ok(None);
        };
        let mut tree = Vec::with_capacity(head.hashes.len());
        for (i, h) in head.hashes.iter().enumerate() {
            let i = i as u32;
            let page = if head.pages.contains(&i) {
                store.mls_row(space, MADE_PAGE, &made_page_id(&hash, i))?
            } else {
                store.mls_row(space, PAGE, &epoch_id(i))?
            };
            let Some(page) = page.filter(|p| sha256_page(p) == *h) else { return Ok(None) };
            tree.push(page);
        }
        let mut inner = self.mls.lock();
        if self.mls_device(&mut inner).is_err() {
            return Ok(None);
        }
        let group = inner.device.as_ref().and_then(|d| d.load(&state, &join_tree_pages(&tree)).ok());
        let leaves = |l: &[PackageKey]| l.iter().map(package_leaf).collect();
        Ok(group.map(|group| Made {
            epoch: head.epoch,
            hash,
            external: head.external,
            before: leaves(&head.before),
            adds: leaves(&head.adds),
            removes: leaves(&head.removes),
            group,
        }))
    }

    /// Stores the commits among `events`, which this device is about to post to `space`, until the key log settles
    /// their epochs: the server may take them though the answer is lost, or this device restarts before they come back.
    /// Call it before every post of key events, and [`Self::mls_refused`] when the server didn't take them. `false`:
    /// they must not be posted, but built again, as after a conflict: this device no longer has the group their commit
    /// leads to.
    ///
    /// # Errors
    /// The store's.
    pub fn mls_keep(&self, store: &mut Store, space: SpaceId, events: &[Vec<u8>]) -> Result<bool, StoreError> {
        let hashes = commit_hashes(events);
        if hashes.is_empty() {
            return Ok(true);
        }
        let entry = events.iter().find_map(|e| match KeyPayload::from_bytes(e) {
            Ok(KeyPayload::Member(e)) => Some(e),
            _ => None,
        });
        let (Some(log), Some(entry)) = (self.log(space), entry) else { return Ok(false) };
        self.mls_change(store, space, |store| self.keep_commits(store, space, &log, &entry, hashes))
    }

    fn keep_commits(
        &self,
        store: &mut Store,
        space: SpaceId,
        log: &Log,
        entry: &Entry,
        hashes: Vec<[u8; 32]>,
    ) -> Result<bool, StoreError> {
        let mut inner = self.mls.lock();
        let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(false) };
        sp.drop_settled(store, space, log)?;
        for hash in hashes {
            if sp.kept.iter().any(|k| k.hash == hash) {
                continue;
            }
            let Some(at) = sp.built.iter().position(|m| m.hash == hash) else { return Ok(false) };
            let n = sp.kept.last().map_or(0, |k| k.n + 1);
            let m = &mut sp.built[at];
            let state = m.group.save().map_err(|_| corrupt("state"))?;
            let sealed = seal_at_rest(self.account().vault(), "mls-made", &space_ctx(space), &state)
                .map_err(|_| corrupt("state"))?;
            let tree = m.group.tree_pages().map_err(|_| corrupt("tree"))?;
            let hashes: Vec<[u8; 32]> = tree.iter().map(|p| sha256_page(p)).collect();
            let pages: Vec<u32> =
                (0..hashes.len()).filter(|i| sp.pages.get(*i) != Some(&hashes[*i])).map(|i| i as u32).collect();
            let keys = |l: &[Leaf]| l.iter().map(package_key).collect();
            let head = MadeRow {
                n,
                epoch: m.epoch,
                external: m.external,
                before: keys(&m.before),
                adds: keys(&m.adds),
                removes: keys(&m.removes),
                hashes,
                pages: pages.clone(),
                entry: entry.clone(),
            };
            let mut row = postcard::to_stdvec(&head).map_err(|_| corrupt("commit"))?;
            row.extend_from_slice(&sealed);
            // The space's bookkeeping too: before its first commit is in, a switch has stored none.
            let meta = sp.meta.to_row()?;
            let mut rows = vec![(META, Vec::new(), Some(meta)), (MADE, hash.to_vec(), Some(row))];
            rows.extend(
                tree.into_iter()
                    .enumerate()
                    .filter(|(i, _)| pages.contains(&(*i as u32)))
                    .map(|(i, p)| (MADE_PAGE, made_page_id(&hash, i as u32), Some(p))),
            );
            // Over the most kept: one the server answered with a conflict goes, else the oldest. Never the first, a
            // conflict or not: a proxy may have posted it twice, and the server took it.
            let mut left = sp.kept.clone();
            while left.len() >= MAX_KEPT {
                let old = left.remove(left.iter().skip(1).position(|k| k.conflict).map_or(1, |i| i + 1));
                rows.extend(old.gone());
            }
            left.push(Kept {
                n,
                epoch: m.epoch,
                hash,
                external: m.external,
                entry: entry.clone(),
                pages,
                conflict: false,
            });
            store.mls_write(space, &[], &rows)?;
            sp.kept = left;
            sp.built.remove(at);
        }
        Ok(true)
    }

    /// The epoch of a commit this device posted to `space` when it isn't known whether the server took it (the answer
    /// was lost, or this device restarted) and `events` bring another commit: post them only once the server answers
    /// (ask it for that epoch's tree, say), so tries don't pile up while it doesn't.
    ///
    /// # Errors
    /// The store's.
    pub fn mls_unsettled(
        &self,
        store: &mut Store,
        space: SpaceId,
        events: &[Vec<u8>],
    ) -> Result<Option<u32>, StoreError> {
        if commit_hashes(events).is_empty() {
            return Ok(None);
        }
        let Some(log) = self.log(space) else { return Ok(None) };
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(None) };
            sp.drop_settled(store, space, &log)?;
            Ok(sp.kept.iter().rev().find(|k| !k.conflict).map(|k| k.epoch))
        })
    }

    /// The server didn't take `events` for `space`: it refused them, or they never reached it. Their commits are
    /// dropped; after a `conflict` only once the log shows another entry in their place, as the server answers one to
    /// events it has already too. Not for a post whose outcome isn't known.
    ///
    /// # Errors
    /// The store's.
    pub fn mls_refused(
        &self,
        store: &mut Store,
        space: SpaceId,
        events: &[Vec<u8>],
        conflict: bool,
    ) -> Result<(), StoreError> {
        let hashes = commit_hashes(events);
        if hashes.is_empty() {
            return Ok(());
        }
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(()) };
            if conflict {
                sp.kept.iter_mut().filter(|k| hashes.contains(&k.hash)).for_each(|k| k.conflict = true);
                return Ok(());
            }
            sp.drop_made(store, space, |_, hash| hashes.contains(hash))
        })
    }

    /// Forgets the kept commits that `space`'s log, now `log`, shows the server never took, and those it is past; also
    /// the trees kept of epochs so old that the server keeps none for them any more.
    pub(crate) fn mls_settle(&self, store: &mut Store, space: SpaceId, log: &Log) -> Result<(), StoreError> {
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(()) };
            let mut rows = Vec::new();
            sp.settle_trees(log.epoch(), &mut rows);
            if !rows.is_empty() {
                store.mls_write(space, &[], &rows)?;
            }
            sp.drop_settled(store, space, log)
        })
    }

    /// This device takes a restored server's branch of `space`'s log, which `lineage`, the epochs its own log started
    /// after the fork, isn't on: forgets what those brought, so that the branch's epochs of the same numbers count. A
    /// group that took one of their commits can't follow the branch: it is out of step, and the device joins again.
    pub(crate) fn mls_leave_lineage(
        &self,
        store: &mut Store,
        space: SpaceId,
        lineage: &BTreeSet<u32>,
        fork: u64,
        branch: &Log,
    ) -> Result<(), StoreError> {
        let Some(&first) = lineage.first() else { return Ok(()) };
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(()) };
            // The commits posted on its own log: the server never takes them now. One posted on the branch stays.
            let posted: Vec<[u8; 32]> = sp.kept.iter().filter(|k| k.on_branch(fork, branch)).map(|k| k.hash).collect();
            sp.drop_made(store, space, |_, hash| !posted.contains(hash))?;
            let mut clear = Vec::new();
            let mut rows: Vec<MlsWrite> = lineage.iter().map(|e| (LINK, epoch_id(*e), None)).collect();
            sp.links.retain(|e, _| !lineage.contains(e));
            // Its trees too, those kept from the account's other devices as well.
            for e in lineage {
                sp.drop_tree(*e, &mut rows);
            }
            if sp.info.as_ref().is_some_and(|(e, _)| lineage.contains(e)) {
                sp.info = None;
                clear.push(INFO);
            }
            if sp.welcome.as_ref().is_some_and(|(e, _, _)| lineage.contains(e)) {
                sp.welcome = None;
                sp.queue.clear();
                sp.meta.stale = true;
                clear.extend([WELCOME, QUEUE]);
            }
            sp.queue.retain(|(ev, _)| !lineage.contains(&ev.epoch()));
            rows.extend(lineage.iter().map(|e| (QUEUE, epoch_id(*e), None)));
            let meta = &mut sp.meta;
            meta.committed.retain(|e| !lineage.contains(e));
            meta.commits.retain(|e, _| !lineage.contains(e));
            meta.phase1 = meta.phase1.filter(|(e, _)| !lineage.contains(e));
            meta.tried = None;
            if lineage.contains(&meta.group_epoch) {
                meta.stale = true;
                meta.group_epoch = first.saturating_sub(1);
            }
            rows.push((META, Vec::new(), Some(meta.to_row()?)));
            store.mls_write(space, &clear, &rows)
        })
    }

    fn save_meta(store: &mut Store, space: SpaceId, meta: &Meta) -> Result<(), StoreError> {
        store.mls_write(space, &[], &[(META, Vec::new(), Some(meta.to_row()?))])
    }

    /// Whether `epoch`'s group info, or its tree, has been missing for [`WELCOME_WAIT_MS`]: counted from the first time
    /// this is asked for that epoch, across restarts.
    fn waited_for_info(store: &mut Store, space: SpaceId, meta: &mut Meta, epoch: u32) -> Result<bool, StoreError> {
        let now = now_ms();
        let since = match meta.info_missing {
            Some((e, since)) if e == epoch => since,
            _ => {
                meta.info_missing = Some((epoch, now));
                Self::save_meta(store, space, meta)?;
                now
            }
        };
        Ok(now.saturating_sub(since) >= WELCOME_WAIT_MS)
    }

    /// Writes the group's state and the tree pages that changed, with what else `moved` brings: all of it or nothing,
    /// so the group is never stored past an epoch whose key isn't.
    fn save_group(&self, store: &mut Store, space: SpaceId, sp: &mut SpaceMls, moved: Moved) -> Result<(), StoreError> {
        let seal = |k: &EpochKey| Ok((k.epoch, self.sealed_epoch(k).ok_or_else(|| corrupt("epoch key"))?));
        let keys = moved.keys.iter().map(seal).collect::<Result<Vec<_>, StoreError>>()?;
        let mut rows = moved.rows;
        let Some(group) = sp.group.as_mut() else {
            // No group (removed, or it fell out of step): its bookkeeping still goes, so a restart keeps it.
            let b = sp.meta.to_row()?;
            rows.push((META, Vec::new(), Some(b)));
            store.mls_write_with_keys(space, &[&moved.clear[..], &[STATE, PAGE]].concat(), &rows, &keys)?;
            sp.pages.clear();
            self.hold_epoch_keys(space, moved.keys);
            return Ok(());
        };
        let state = group.save().map_err(|_| corrupt("state"))?;
        let sealed = seal_at_rest(self.account().vault(), "mls-state", &space_ctx(space), &state)
            .map_err(|_| corrupt("state"))?;
        let pages = group.tree_pages().map_err(|_| corrupt("tree"))?;
        let hashes: Vec<[u8; 32]> = pages.iter().map(|p| sha256_page(p)).collect();
        rows.push((STATE, Vec::new(), Some(sealed)));
        for (i, (p, h)) in pages.into_iter().zip(&hashes).enumerate() {
            if sp.pages.get(i) != Some(h) {
                rows.push((PAGE, epoch_id(i as u32), Some(p)));
            }
        }
        for i in hashes.len()..sp.pages.len() {
            rows.push((PAGE, epoch_id(i as u32), None));
        }
        let b = sp.meta.to_row()?;
        rows.push((META, Vec::new(), Some(b)));
        store.mls_write_with_keys(space, &moved.clear, &rows, &keys)?;
        sp.pages = hashes;
        self.hold_epoch_keys(space, moved.keys);
        Ok(())
    }

    /// Takes one MLS key event of `space`'s log (in order), with `log` the membership log as it stands there. A
    /// commit that gives this device the epoch's key returns it, sealed for the store, like a wrap would.
    pub(crate) fn mls_receive(
        &self,
        store: &mut Store,
        space: SpaceId,
        ev: MlsEvent,
        log: impl FnOnce() -> Option<Log>,
    ) -> Result<Option<Applied>, StoreError> {
        self.mls_change(store, space, |store| self.mls_take(store, space, ev, log))
    }

    #[allow(clippy::too_many_lines)] // one arm per kind of MLS event
    fn mls_take(
        &self,
        store: &mut Store,
        space: SpaceId,
        ev: MlsEvent,
        log: impl FnOnce() -> Option<Log>,
    ) -> Result<Option<Applied>, StoreError> {
        if ev.space() != space || ev.verify().is_err() {
            return Ok(None);
        }
        let me = self.account().identity_public();
        // A key package's device: who certified it in this space, read before the MLS state is locked.
        let certified_now = match ev.kind() {
            MlsKind::KeyPackage => key_package_leaf(ev.message())
                .ok()
                .filter(|l| !self.log(space).is_some_and(|log| log.device_revoked(&l.account, l.device)))
                .and_then(|l| self.device_certified_by(space, l.device)),
            _ => None,
        };
        let mut guard = self.mls.lock();
        if self.mls_device(&mut guard).is_err() {
            return Ok(None);
        }
        let inner = &mut *guard;
        let own_leaf = inner.device.as_ref().map(MlsDevice::leaf);
        let sp = inner.spaces.entry(space).or_default();
        match ev.kind() {
            MlsKind::KeyPackage => {
                // Checked as far as a member can now (its certificate, suite and lifetime); a package that still fails
                // when a commit adds it is dropped then. One per device: the newest replaces the one before.
                let Ok(leaf) = check_key_package(ev.message(), now_ms()) else { return Ok(None) };
                let in_group = sp.group.as_ref().is_some_and(|g| g.leaves().contains(&leaf));
                // Only for a device its own account certified in this space, as it stands now (and not one its
                // account revoked, in the log or as this device knows, or a commit took out while its account stayed):
                // a member can't put its package in for another account's device, nor mint packages for devices the
                // log doesn't know.
                let certified = certified_now == Some(leaf.account)
                    && !(leaf.account == me && inner.revoked.contains(&leaf.device))
                    && !sp.meta.barred.contains(&package_key(&leaf));
                if leaf.account != ev.author() || Some(leaf) == own_leaf || in_group || !certified {
                    return Ok(None);
                }
                let key = package_key(&leaf);
                store.mls_write(space, &[], &[(PACKAGE, package_id(&key), Some(ev.message().to_vec()))])?;
                sp.packages.insert(key, ev.message().to_vec());
                Self::save_meta(store, space, &sp.meta)?;
                Ok(None)
            }
            MlsKind::GroupInfo => {
                if sp.info.as_ref().is_none_or(|(e, _)| *e <= ev.epoch()) {
                    let row = [ev.epoch().to_be_bytes().as_slice(), ev.message()].concat();
                    store.mls_write(space, &[], &[(INFO, Vec::new(), Some(row))])?;
                    sp.info = Some((ev.epoch(), ev.message().to_vec()));
                    Self::save_meta(store, space, &sp.meta)?;
                }
                Ok(None)
            }
            MlsKind::Welcome { to } => {
                let Some(log) = log() else { return Ok(None) };
                let for_me = to.is_none_or(|t| t == me);
                let joined = sp.group.is_some() && !sp.meta.stale;
                // Only a welcome to this device's own key package, and the first: a welcome to other devices (of this
                // account, or everyone added at once) doesn't open here, and doesn't replace one that does.
                let names_me =
                    sp.own.as_ref().and_then(|o| own_secret(o)).is_some_and(|o| welcome_for(ev.message(), o));
                if !for_me || joined || !names_me || sp.welcome.is_some() || sp.meta.removed {
                    return Ok(None);
                }
                let row =
                    [ev.epoch().to_be_bytes().as_slice(), &(log.len() as u64).to_be_bytes(), ev.message()].concat();
                store.mls_write(space, &[QUEUE], &[(WELCOME, Vec::new(), Some(row))])?;
                sp.welcome = Some((ev.epoch(), ev.message().to_vec(), log));
                sp.queue.clear();
                Ok(None)
            }
            MlsKind::Commit { external, prev } => {
                let Some(log) = log() else { return Ok(None) };
                let epoch = ev.epoch();
                if !sp.meta.committed.contains(&epoch) {
                    sp.meta.committed.push(epoch);
                }
                if let Some(link) = prev {
                    let b = postcard::to_stdvec(link).map_err(|_| corrupt("link"))?;
                    store.mls_write(space, &[], &[(LINK, epoch_id(epoch), Some(b))])?;
                    sp.links.insert(epoch, link.clone());
                }
                let hash = sha256_page(ev.message());
                let mut rows = Vec::new();
                if log.rotator(epoch) == Some(ev.author()) {
                    sp.saw_commit(epoch, hash, log.epoch(), &mut rows);
                }
                rows.push((META, Vec::new(), Some(sp.meta.to_row()?)));
                store.mls_write(space, &[], &rows)?;
                // This device's own commit, back from the key log with the entry it was posted with: it moves to the
                // group it kept for it. The rows go only once that group and its epoch's key are stored, so an error or
                // a crash before finds them again.
                let mine = |e: u32, x: bool, h: &[u8; 32]| e == epoch && x == *external && *h == hash;
                let kept = sp.kept.iter().any(|k| mine(k.epoch, k.external, &k.hash) && k.in_log(&log));
                let built =
                    sp.built.iter().position(|m| mine(m.epoch, m.external, &m.hash)).map(|i| sp.built.remove(i));
                drop(guard);
                let made = if kept { self.load_made(store, space, hash)? } else { built };
                let applied = match made {
                    Some(made) if *external => Some(self.mls_join_own(store, space, &ev, &log, made)?),
                    Some(made) => Some(self.mls_apply_own(store, space, &ev, &log, made)?),
                    None => None,
                };
                let mut guard = self.mls.lock();
                let Some(sp) = guard.spaces.get_mut(&space) else { return Ok(None) };
                // Any other commit of this device at this epoch (or before): the log went on without it.
                sp.drop_made(store, space, |e, _| e <= epoch)?;
                if let Some(applied) = applied {
                    return Ok(applied);
                }
                if sp.welcome.is_some() {
                    if sp.queue.len() < MAX_QUEUE {
                        let row = [
                            (log.len() as u64).to_be_bytes().as_slice(),
                            &event_bytes(ev.clone()).map_err(|_| corrupt("event"))?,
                        ]
                        .concat();
                        store.mls_write(space, &[], &[(QUEUE, epoch_id(epoch), Some(row))])?;
                        sp.queue.push((ev, log));
                    }
                    return Ok(None);
                }
                if epoch == sp.meta.group_epoch {
                    // Taken before, but the event's cursor wasn't stored then.
                    let key = self.epoch(space, epoch).filter(|_| sp.group.is_some());
                    return Ok(key.and_then(|k| self.sealed_epoch(&k).map(|s| Applied::Epoch(s, k))));
                }
                if sp.group.is_none() || sp.meta.stale || epoch < sp.meta.group_epoch {
                    return Ok(None);
                }
                drop(guard);
                self.mls_apply(store, space, &ev, &log)
            }
            _ => Ok(None),
        }
    }

    /// Whether `leaf` is a certified device of its account in `space`, by the certificates this device took, and
    /// isn't one a commit took out while its account stayed (a revoked device: its account's certificate of it still
    /// verifies for everyone else). What commits are checked with; the checks add the devices revoked in the log
    /// ([`Action::RevokeDevices`]), which every member sees alike. The devices this account revoked that the log
    /// doesn't name yet count only for what this device commits ([`Self::commit_fn`]): checking others' commits
    /// against them would leave this account's devices alone out of step until its revocation lands.
    fn certified_fn(&self, space: SpaceId) -> impl Fn(&Leaf) -> bool + use<> {
        let barred = self.mls.lock().spaces.get(&space).map(|s| s.meta.barred.clone()).unwrap_or_default();
        self.certified_but(space, &barred)
    }

    /// [`Self::certified_fn`], with the `barred` devices of the space's [`Meta`].
    fn certified_but(&self, space: SpaceId, barred: &[PackageKey]) -> impl Fn(&Leaf) -> bool + use<> {
        let by = self.certified_by_of(space);
        let barred: BTreeSet<PackageKey> = barred.iter().copied().collect();
        move |l: &Leaf| by.get(&l.device) == Some(&l.account) && !barred.contains(&package_key(l))
    }

    /// The devices this device's commits keep or add in `space` (by `log`): certified ([`Self::certified_fn`]), not
    /// revoked in the log, and not among this account's devices it revoked.
    fn commit_fn(&self, space: SpaceId, log: &Log) -> impl Fn(&Leaf) -> bool + use<> {
        let certified = self.certified_fn(space);
        let me = self.account().identity_public();
        let revoked = self.mls.lock().revoked.clone();
        let in_log: BTreeSet<([u8; 32], DeviceId)> = log
            .members()
            .flat_map(|(a, _)| log.revoked_devices(&a).map(move |d| (a.0, d)).collect::<Vec<_>>())
            .collect();
        move |l: &Leaf| {
            certified(l)
                && !(l.account == me && revoked.contains(&l.device))
                && !in_log.contains(&(l.account.0, l.device))
        }
    }

    /// The entry that publishes, in `space`'s log, devices this account revoked that the log doesn't name yet (at most
    /// [`MAX_REVOKED_DEVICES`]; the rest go in a later one), so every member's device leaves them out of the group
    /// ([`Action::RevokeDevices`]). Applied to `log`. `None` outside an MLS space, for an account that isn't a member,
    /// or with nothing to publish.
    pub(crate) fn mls_revoke_entry(&self, log: &mut Log) -> Result<Option<Entry>, KeysError> {
        let me = self.account().identity_public();
        if !log.group_keys().is_mls() || log.switching().is_some() || log.deleted() || log.member(&me).is_none() {
            return Ok(None);
        }
        let devices: Vec<DeviceId> = self
            .mls
            .lock()
            .revoked
            .iter()
            .filter(|d| !log.device_revoked(&me, **d))
            .take(MAX_REVOKED_DEVICES)
            .copied()
            .collect();
        if devices.is_empty() {
            return Ok(None);
        }
        let e = log.sign(self.account(), Action::RevokeDevices { devices })?;
        log.apply(e.clone())?;
        Ok(Some(e))
    }

    /// The anchor of space epoch `epoch`: the key of the newest phase-1 epoch before it this device holds.
    fn mls_anchor(&self, space: SpaceId, epoch: u32, committed: &[u32]) -> Option<EpochKey> {
        self.held_keys(space, epoch).into_iter().rev().find(|k| !committed.contains(&k.epoch))
    }

    /// The key a commit that starts space epoch `epoch` links back to ([`ChainLink`]), of those this device holds: the
    /// previous epoch's, or, when phase-1 rotations came since the last MLS epoch, that epoch's. A rotation wraps its own
    /// key to every member but carries no link, so a member's device that joins later would find the MLS epochs before it
    /// closed. Not past an invitation without history: its account opens the commit's key too. (Nor past one with
    /// history whose author's own rotation is the next entry: the log doesn't tell the two apart.)
    fn mls_link(&self, space: SpaceId, epoch: u32, log: &Log, committed: &[u32]) -> Option<EpochKey> {
        let held = self.held_keys(space, epoch);
        let last = committed.iter().copied().filter(|c| *c < epoch).max();
        last.filter(|c| c + 1 < epoch && !invited_without_history(log, *c, epoch, committed))
            .and_then(|c| held.iter().find(|k| k.epoch == c).cloned())
            .or_else(|| held.into_iter().next_back().filter(|k| k.epoch + 1 == epoch))
    }

    /// Applies a commit to this device's group and stores it; returns the epoch key.
    fn mls_apply(
        &self,
        store: &mut Store,
        space: SpaceId,
        ev: &MlsEvent,
        log: &Log,
    ) -> Result<Option<Applied>, StoreError> {
        let mut guard = self.mls.lock();
        let Inner { spaces, revoked, .. } = &mut *guard;
        let Some(sp) = spaces.get_mut(&space) else { return Ok(None) };
        let mut moved = Moved::default();
        let key = self.mls_step(space, sp, revoked, ev, log, &mut moved);
        self.save_group(store, space, sp, moved)?;
        Ok(key.and_then(|key| self.sealed_epoch(&key).map(|s| Applied::Epoch(s, key))))
    }

    /// Applies a commit to this device's group, here only: [`Self::save_group`] stores it, with what this adds to
    /// `moved`. Returns the epoch key; `None` when the commit takes this device out, or the group is out of step after it.
    fn mls_step(
        &self,
        space: SpaceId,
        sp: &mut SpaceMls,
        own_revoked: &BTreeSet<DeviceId>,
        ev: &MlsEvent,
        log: &Log,
        moved: &mut Moved,
    ) -> Option<EpochKey> {
        let certified = self.certified_but(space, &sp.meta.barred);
        // A commit sent by one of this account's devices it revoked, though the log doesn't name the device yet, is
        // refused here when it takes the account's other devices out. Any other one it takes, as every member does:
        // refused, this device would fall out of step and never get the key of what was written in that epoch. The
        // revoked device holds that key, as it does the epoch's before; the rekey that names it ends both. (Which leaves
        // others' commits keep goes by the log alone.)
        let me = self.account().identity_public();
        let committer = std::cell::Cell::new(None);
        let harmless = |c: &mls::CommitInfo| {
            let revoked = |l: &Leaf| l.account == me && own_revoked.contains(&l.device);
            committer.set(Some(c.committer));
            !revoked(&c.committer) || c.removes.iter().all(|l| l.account != me || revoked(l))
        };
        sp.keep_left(&me, log, own_revoked, &mut moved.rows);
        let group = sp.group.as_mut()?;
        let Some(anchor) = self.mls_anchor(space, ev.epoch(), &sp.meta.committed) else {
            // No anchor here (this account never got a phase-1 key of the space): nothing to derive the key with.
            sp.meta.stale = true;
            return None;
        };
        let before = group.leaves();
        match mls::apply_commit_from(group, log, ev, &certified, harmless, &anchor) {
            Ok(key) => {
                self.mls_moved(space, sp, &before, &key, log, moved);
                if ev.author() == me {
                    if let Some(c) = sp.meta.commits.get_mut(&key.epoch) {
                        c.committer = committer.get().map(|l| *l.device.as_bytes());
                    }
                    if let Some(place) = sp.place(log, own_revoked).filter(|p| *p < TREE_KEEPERS) {
                        sp.keep_tree(key.epoch, false, place, &mut moved.rows);
                    }
                }
                Some(key)
            }
            Err(_) if group.removed() => {
                // Removed. Its account still a member: the account revoked this device, which never joins again by
                // itself. Its account gone: it posts a key package again if the account is added back.
                let revoked = log.member(&me).is_some();
                sp.group = None;
                sp.own = None;
                sp.meta.posted = revoked;
                sp.meta.removed = revoked;
                sp.meta.group_epoch = ev.epoch();
                moved.clear.push(OWN);
                None
            }
            Err(_) => {
                // Refused, or the group is out of step: it can't follow the log any more. It joins again.
                group.clear_pending();
                sp.meta.stale = true;
                None
            }
        }
    }

    /// Applies this device's own commit, `made`, back from the key log, checked against it like any other; returns the
    /// epoch key. The tree of the epoch it starts goes to the server, kept until it is uploaded.
    fn mls_apply_own(
        &self,
        store: &mut Store,
        space: SpaceId,
        ev: &MlsEvent,
        log: &Log,
        made: Made,
    ) -> Result<Option<Applied>, StoreError> {
        let certified = self.certified_fn(space);
        let mut guard = self.mls.lock();
        let inner = &mut *guard;
        let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(None) };
        let anchor = self.mls_anchor(space, ev.epoch(), &sp.meta.committed);
        let Made { before, adds, removes, group, .. } = made;
        let key = group.own_leaf().and_then(|committer| {
            let info = CommitInfo { committer, external: false, adds, removes };
            ev.verify()?;
            mls::check_commit(log, &before, ev, &info, &certified)?;
            mls::epoch_key(&group, space, ev.epoch(), anchor.as_ref().ok_or(CryptoError::Malformed("no anchor"))?)
        });
        let Ok(key) = key else {
            sp.meta.stale = true;
            Self::save_meta(store, space, &sp.meta)?;
            return Ok(None);
        };
        let mut moved = Moved::default();
        sp.keep_left(&self.account().identity_public(), log, &inner.revoked, &mut moved.rows);
        sp.group = Some(group);
        sp.meta.stale = false;
        sp.meta.removed = false;
        sp.meta.tried = None;
        // In the group: a key package it posted meanwhile (its switch lost by a restart) isn't needed.
        sp.own = None;
        sp.meta.posted = false;
        self.mls_moved(space, sp, &before, &key, log, &mut moved);
        sp.keep_tree(key.epoch, true, 0, &mut moved.rows);
        self.save_group(store, space, sp, moved)?;
        Ok(self.sealed_epoch(&key).map(|s| Applied::Epoch(s, key)))
    }

    /// This device's own external commit, back from the key log: it joins by it, when the log takes it as every member
    /// checks it.
    fn mls_join_own(
        &self,
        store: &mut Store,
        space: SpaceId,
        ev: &MlsEvent,
        log: &Log,
        made: Made,
    ) -> Result<Option<Applied>, StoreError> {
        let certified = self.certified_fn(space);
        let mut guard = self.mls.lock();
        let inner = &mut *guard;
        let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(None) };
        let taken = made.group.own_leaf().and_then(|own| {
            let before: Vec<Leaf> = made.group.leaves().into_iter().filter(|l| *l != own).collect();
            let info = CommitInfo { committer: own, external: true, adds: vec![own], removes: vec![] };
            mls::check_commit(log, &before, ev, &info, &certified)
        });
        if taken.is_err() {
            // Still out of step: it tries again from the next group info.
            return Ok(None);
        }
        sp.group = Some(made.group);
        sp.meta.stale = false;
        sp.meta.tried = None;
        sp.meta.group_epoch = made.epoch;
        // The tree of the epoch it starts goes to the server, for the next joiner.
        let mut rows = Vec::new();
        sp.keep_tree(made.epoch, true, 0, &mut rows);
        store.mls_write(space, &[], &rows)?;
        drop(guard);
        self.mls_joined(store, space, log, made.epoch)
    }

    /// The group moved to `key`'s epoch from one with the leaves `before`: the bookkeeping that goes with it, here and
    /// in `moved`, with that key and those its links open.
    fn mls_moved(
        &self,
        space: SpaceId,
        sp: &mut SpaceMls,
        before: &[Leaf],
        key: &EpochKey,
        log: &Log,
        moved: &mut Moved,
    ) {
        sp.meta.group_epoch = key.epoch;
        let leaves = sp.group.as_ref().map(MlsGroup::leaves).unwrap_or_default();
        // Leaves taken out while their account stays: revoked devices, which don't come back in.
        for l in before.iter().filter(|l| !leaves.contains(l) && log.member(&l.account).is_some()) {
            let b = (l.account.0, *l.device.as_bytes());
            if !sp.meta.barred.contains(&b) {
                sp.meta.barred.push(b);
            }
        }
        let gone: Vec<PackageKey> = sp.packages.keys().filter(|k| leaves.contains(&package_leaf(k))).copied().collect();
        for k in &gone {
            sp.packages.remove(k);
        }
        moved.rows.extend(gone.iter().map(|k| (PACKAGE, package_id(k), None)));
        sp.drop_old_trees(key.epoch, &mut moved.rows);
        if sp.own.is_none() {
            moved.clear.push(OWN);
        }
        self.mls_opened(space, sp, key, false, &mut moved.keys);
    }

    /// Adds `key` to `keys`, and the keys of the epochs before it that its chain links open here. A device in the group
    /// holds what comes before an epoch it holds; one that just `joined` may not (it was given a later epoch's key alone,
    /// by an admin's device after a server restore), so the links are followed all the way.
    fn mls_opened(&self, space: SpaceId, sp: &SpaceMls, key: &EpochKey, joined: bool, keys: &mut Vec<EpochKey>) {
        let mut k = key.clone();
        while let Some(link) = sp.links.get(&k.epoch).filter(|l| l.epoch() < k.epoch) {
            let held = self.epoch(space, link.epoch());
            if !joined && (held.is_some() || keys.iter().any(|h| h.epoch == link.epoch())) {
                break;
            }
            let Some(prev) = held.clone().or_else(|| link.open(&k).ok()) else { break };
            if held.is_none() {
                keys.push(prev.clone());
            }
            k = prev;
        }
        keys.push(key.clone());
    }

    /// After this device joined the group at `epoch` (a welcome or its external commit): the epoch's key, the keys
    /// before it its links open, and the commits that queued meanwhile. All of it is stored at once, so the welcome and
    /// its queue stay until then, and the join starts over after an error or a crash.
    fn mls_joined(
        &self,
        store: &mut Store,
        space: SpaceId,
        log: &Log,
        epoch: u32,
    ) -> Result<Option<Applied>, StoreError> {
        let mut guard = self.mls.lock();
        let Inner { spaces, revoked, .. } = &mut *guard;
        let Some(sp) = spaces.get_mut(&space) else { return Ok(None) };
        let certified = self.certified_but(space, &sp.meta.barred);
        let anchor = self.mls_anchor(space, epoch, &sp.meta.committed);
        let Some(group) = sp.group.as_ref() else { return Ok(None) };
        let ok = mls::check_leaves(log, &group.leaves(), &certified).is_ok();
        let key = anchor.and_then(|a| mls::epoch_key(group, space, epoch, &a).ok());
        sp.welcome = None;
        let queue = std::mem::take(&mut sp.queue);
        let mut moved = Moved { clear: vec![WELCOME, QUEUE], ..Moved::default() };
        let Some(key) = key.filter(|_| ok) else {
            sp.group = None;
            sp.meta.stale = true;
            self.save_group(store, space, sp, moved)?;
            return Ok(None);
        };
        sp.meta.group_epoch = epoch;
        sp.meta.stale = false;
        sp.own = None;
        sp.meta.posted = false;
        moved.clear.push(OWN);
        self.mls_opened(space, sp, &key, true, &mut moved.keys);
        for (ev, log) in queue {
            if sp.group.is_none() || sp.meta.stale {
                break;
            }
            // (One the server sent again is there twice.)
            if ev.epoch() > sp.meta.group_epoch {
                self.mls_step(space, sp, revoked, &ev, &log, &mut moved);
            }
        }
        self.save_group(store, space, sp, moved)?;
        // As for any epoch key that came: what waited for it can go, and children's keys open.
        Ok(self.sealed_epoch(&key).map(|s| Applied::Epoch(s, key)))
    }

    /// The ratchet trees this device waits for, by space and epoch: a welcome's, or, for a device out of step (or a
    /// member's device whose key package no commit took), the newest group info's to join by an external commit. Fetch
    /// each from the server and hand it to [`Self::mls_tree`].
    pub fn mls_trees_wanted(&self) -> Vec<(SpaceId, u32)> {
        let inner = self.mls.lock();
        inner.spaces.iter().filter_map(|(s, sp)| self.mls_tree_wanted(*s, sp).map(|e| (*s, e))).collect()
    }

    /// Whether this device waits for a tree of `space` ([`Self::mls_trees_wanted`]).
    pub(crate) fn mls_waits_for_tree(&self, space: SpaceId) -> bool {
        self.mls.lock().spaces.get(&space).is_some_and(|sp| self.mls_tree_wanted(space, sp).is_some())
    }

    fn mls_tree_wanted(&self, space: SpaceId, sp: &SpaceMls) -> Option<u32> {
        if let Some((e, _, _)) = &sp.welcome {
            return Some(*e);
        }
        // Holding: its external commit is on its way back, say.
        if self.holding(space) || !(sp.meta.stale || self.mls_lost(space, sp)) {
            return None;
        }
        let log = self.log(space)?;
        let e = self.mls_joins_from(space, sp, &log)?;
        // Not from a group info an external join already failed from, nor while a leaf that must go first is there.
        let blocked = sp.blocked == Some((e, log.len(), self.certified_by_of(space).len()));
        (sp.meta.tried != Some(e) && !blocked).then_some(e)
    }

    /// The epoch whose group info this device may join from by an external commit, as `space`'s `log` stands: the
    /// newest one's, for a member's device, unless the log owes an epoch first. The server gives anyone else no tree.
    fn mls_joins_from(&self, space: SpaceId, sp: &SpaceMls, log: &Log) -> Option<u32> {
        let may = !sp.meta.removed
            && log.member(&self.account().identity_public()).is_some()
            && log.group_keys().is_mls()
            && !log.pending_rotation()
            && !log.deleted()
            && self.mls_info_newest(space, sp, log);
        sp.info.as_ref().filter(|_| may).map(|(e, _)| *e)
    }

    /// Whether the newest group info here is the one of the group's newest commit, as an external join needs: built from
    /// an older one, every other member refuses it and falls out of step. No commit came after it, and the epoch `log`
    /// started last isn't one whose commit is still to come (its `Rotate` comes first, maybe in an earlier page): this
    /// device holds its key without a commit, so it is a phase-1 epoch, which leaves the group as it was. Otherwise that
    /// epoch's key or group info follows its `Rotate`, or the next commit's does.
    fn mls_info_newest(&self, space: SpaceId, sp: &SpaceMls, log: &Log) -> bool {
        let newest = log.epoch();
        sp.info.as_ref().is_some_and(|(e, _)| {
            sp.meta.committed.iter().all(|c| c <= e) && (newest <= *e || self.epoch_key_held(space, newest))
        })
    }

    /// Whether this device belongs in `space`'s group and has no way in yet but an external commit: an MLS space
    /// whose newest epoch is past the device's key package, with no welcome coming.
    fn mls_lost(&self, space: SpaceId, sp: &SpaceMls) -> bool {
        let Some(log) = self.log(space) else { return false };
        let me = self.account().identity_public();
        // Its key package was taken (and the welcome is gone), or no commit took it for a while, or it expired.
        let package_stuck = sp.own.is_none()
            || sp.meta.posted_at.is_none_or(|at| log.epoch() >= at.saturating_add(PACKAGE_WAIT))
            || own_message(sp.own.as_ref().map(|o| o.as_slice()))
                .is_none_or(|m| check_key_package(&m, now_ms()).is_err());
        log.group_keys().is_mls()
            && log.member(&me).is_some()
            && !log.device_revoked(&me, self.device_id())
            && sp.group.is_none()
            && sp.welcome.is_none()
            && sp.meta.posted
            && !sp.meta.removed
            && package_stuck
    }

    /// Whether a device that only an external commit gets in ([`Self::mls_lost`]) can't join by one either: the newest
    /// group info failed already (its tree never came, or the server refused the join), or never came itself. It posts a
    /// key package again then, so that a member adds it; that one gets the time any does ([`PACKAGE_WAIT`]) before the
    /// device looks for another way in, so it goes one way at a time.
    fn mls_shut_out(
        &self,
        store: &mut Store,
        space: SpaceId,
        sp: &mut SpaceMls,
        log: &Log,
    ) -> Result<bool, StoreError> {
        if !self.mls_lost(space, sp) {
            return Ok(false);
        }
        let info = sp.info.as_ref().map(|(e, _)| *e);
        match info.filter(|_| self.mls_info_newest(space, sp, log)) {
            Some(e) => Ok(sp.meta.tried == Some(e)),
            None => Self::waited_for_info(store, space, &mut sp.meta, log.epoch()),
        }
    }

    /// Takes the ratchet tree of `space` at `epoch` the server returned (`None`: not there). With a welcome waiting,
    /// the device joins (no tree yet: it waits, until the server can't have it any more); out of step, it builds an
    /// external commit and returns the events to post (a `Rotate`, the commit and the new epoch's group info). The
    /// tree of the epoch it starts goes to the server once the commit is back ([`Self::mls_uploads`]).
    pub fn mls_tree(
        &self,
        store: &mut Store,
        space: SpaceId,
        epoch: u32,
        tree: Option<&[u8]>,
    ) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        let post = self.mls_change(store, space, |store| self.mls_join(store, space, epoch, tree))?;
        // A join brings epoch keys: those of spaces under this one that waited for them open now. When that can't be
        // stored they open at the next key event or handshake; the join stands either way.
        let _ = self.open_children(store);
        Ok(post)
    }

    fn mls_join(
        &self,
        store: &mut Store,
        space: SpaceId,
        epoch: u32,
        tree: Option<&[u8]>,
    ) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        let log = self.log(space);
        let certified = self.certified_fn(space);
        let certificates = self.certified_by_of(space).len();
        let mut guard = self.mls.lock();
        self.mls_device(&mut guard)?;
        let Inner { device, spaces, .. } = &mut *guard;
        let device = device.as_ref().ok_or(KeysError::NoKey)?;
        let Some(sp) = spaces.get_mut(&space) else { return Ok(None) };
        if sp.welcome.as_ref().is_some_and(|(e, _, _)| *e == epoch) {
            let newest = log.as_ref().map_or(0, Log::epoch);
            if tree.is_none() {
                // Not uploaded yet (the committer uploads it once its commit is in): ask again later, for a while.
                let now = now_ms();
                let since = *sp.meta.welcome_missing_ms.get_or_insert(now);
                Self::save_meta(store, space, &sp.meta)?;
                if newest < epoch.saturating_add(MLS_TREES_KEPT) && now.saturating_sub(since) < WELCOME_WAIT_MS {
                    return Ok(None);
                }
            }
            sp.meta.welcome_missing_ms = None;
            let Some((e, welcome, log)) = sp.welcome.take() else { return Ok(None) };
            let joined = match (tree, &sp.own) {
                (Some(t), Some(own)) => own_secret(own).and_then(|o| device.join(&welcome, t, o).ok()),
                _ => None,
            };
            let Some(group) = joined else {
                // The tree is gone (or doesn't fit): join by an external commit instead.
                sp.queue.clear();
                sp.meta.stale = true;
                let meta = sp.meta.to_row()?;
                store.mls_write(space, &[WELCOME, QUEUE], &[(META, Vec::new(), Some(meta))])?;
                return Ok(None);
            };
            sp.group = Some(group);
            drop(guard);
            self.mls_joined(store, space, &log, e)?;
            return Ok(None);
        }
        // An external join, from the newest group info (no commit came after it; a phase-1 epoch may have).
        let Some(log) = log else { return Ok(None) };
        let Some((info_epoch, info)) = sp.info.clone() else { return Ok(None) };
        if self.mls_joins_from(space, sp, &log) != Some(epoch) {
            return Ok(None);
        }
        // Not uploaded yet, as for a welcome: ask again later, for a while.
        if tree.is_none() && !Self::waited_for_info(store, space, &mut sp.meta, epoch)? {
            return Ok(None);
        }
        let joined = tree.map(|t| device.join_external(&info, t));
        let Some(Ok((group, commit))) = joined else {
            // Its tree never came, or it doesn't join: not again until a newer group info comes.
            sp.meta.tried = Some(info_epoch);
            Self::save_meta(store, space, &sp.meta)?;
            return Ok(None);
        };
        let mut log = log;
        let entries = log.len();
        let next = log.epoch() + 1;
        let rotate = log.sign(self.account(), Action::Rotate { epoch: next })?;
        log.apply(rotate.clone())?;
        // An external commit takes out no leaf but its own device's. Where the group still has one the log doesn't keep
        // (a device revoked in a phase-1 epoch), every member refuses it and falls out of step with it: wait for the
        // commit of a member that takes the leaf out ([`Self::mls_commit_events`]) and its group info.
        if mls::check_leaves(&log, &group.leaves(), &certified).is_err() {
            sp.blocked = Some((info_epoch, entries, certificates));
            return Ok(None);
        }
        // History for whoever joins later: an earlier epoch's key under the new one, when this device holds it (a
        // device that fell out of step often does).
        let prev = self.mls_link(space, next, &log, &sp.meta.committed);
        let anchor = self.mls_anchor(space, next, &sp.meta.committed);
        let link = match (prev, anchor) {
            (Some(prev), Some(anchor)) => {
                mls::epoch_key(&group, space, next, &anchor).ok().and_then(|key| ChainLink::seal(&key, &prev).ok())
            }
            _ => None,
        };
        let kind = MlsKind::Commit { external: true, prev: link };
        let ev = MlsEvent::new(self.account(), space, next, kind, commit.clone())?;
        let info = MlsEvent::new(self.account(), space, next, MlsKind::GroupInfo, group.group_info()?)?;
        sp.push_built(Made {
            epoch: next,
            hash: sha256_page(&commit),
            external: true,
            before: Vec::new(),
            adds: Vec::new(),
            removes: Vec::new(),
            group,
        });
        Ok(Some(vec![KeyPayload::Member(rotate).to_bytes()?, event_bytes(ev)?, event_bytes(info)?]))
    }

    /// The external commit this device built for `space` from the group info of `epoch` ([`Self::mls_trees_wanted`])
    /// was refused by the server for good: not tried again from that group info. Not for a conflict: after a phase-1
    /// rotation that came first, the group info is still the newest.
    pub fn mls_external_failed(&self, store: &mut Store, space: SpaceId, epoch: u32) -> Result<(), StoreError> {
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(()) };
            sp.meta.tried = Some(epoch);
            Self::save_meta(store, space, &sp.meta)
        })
    }

    /// The epochs committed by another device of this account whose tree this device kept and whose turn to ask the
    /// server for came at `now_ms`, a space's newest first: ask whether it has each, then [`Self::mls_tree_checked`].
    /// [`Self::mls_turn_in`] says when the next one's turn comes. After a restart only the wait for the account's devices
    /// before it begins again; with the committer revoked in the log there is none.
    pub fn mls_trees_to_check(&self, now_ms: u64) -> Vec<(SpaceId, u32)> {
        let me = self.account().identity_public();
        let mut due = Vec::new();
        for (space, sp) in &mut self.mls.lock().spaces {
            let log = self.log(*space);
            for (epoch, t) in sp.trees.iter_mut().rev().filter(|(e, t)| !t.owed && sp.meta.tree_in_log(**e)) {
                let revoked = log.as_ref().is_some_and(|l| sp.meta.committer_revoked(*epoch, l, &me));
                let at = now_ms.saturating_add(t.wait(revoked));
                // (A clock set back doesn't make the turn come later than that.)
                if *t.at.insert(t.at.map_or(at, |a| a.min(at))) <= now_ms {
                    due.push((*space, *epoch));
                }
            }
        }
        due
    }

    /// What the server said about the tree of `epoch` this device kept ([`Self::mls_trees_to_check`]): `there`, or no
    /// use to it, and the copy goes; or missing, and this device uploads it ([`Self::mls_uploads`]).
    pub fn mls_tree_checked(
        &self,
        store: &mut Store,
        space: SpaceId,
        epoch: u32,
        there: bool,
    ) -> Result<(), StoreError> {
        if there {
            return self.mls_tree_gone(store, space, epoch, false);
        }
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(()) };
            let Some(t) = sp.trees.get_mut(&epoch).filter(|t| !t.owed) else { return Ok(()) };
            let Some(tree) = store.mls_row(space, COPY, &epoch_id(epoch))? else { return Ok(()) };
            store.mls_write(space, &[], &[(COPY, epoch_id(epoch), None), (UPLOAD, epoch_id(epoch), Some(tree))])?;
            t.owed = true;
            Ok(())
        })
    }

    /// The server has the tree of `epoch`, or no use for it: the one kept here goes, if it is `owed` as said.
    fn mls_tree_gone(&self, store: &mut Store, space: SpaceId, epoch: u32, owed: bool) -> Result<(), StoreError> {
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(()) };
            if sp.trees.get(&epoch).is_none_or(|t| t.owed != owed) {
                return Ok(());
            }
            let mut rows = Vec::new();
            sp.drop_tree(epoch, &mut rows);
            if let Some(c) = sp.meta.commits.get_mut(&epoch) {
                c.there = true;
            }
            rows.push((META, Vec::new(), Some(sp.meta.to_row()?)));
            store.mls_write(space, &[], &rows)
        })
    }

    /// `space`'s key log is read again from the start after a server restore, which may have lost commits: the trees
    /// kept stay here until the log shows their commit again. Those an earlier build kept, without their commit's hash,
    /// go: nothing would tell them from the tree of another commit for the same epoch.
    pub(crate) fn mls_rewound(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(()) };
            if sp.meta.commits.is_empty() && sp.trees.is_empty() {
                return Ok(());
            }
            for c in sp.meta.commits.values_mut() {
                (c.in_log, c.there) = (false, false);
            }
            let mut rows = Vec::new();
            let unknown: Vec<u32> = sp.trees.keys().copied().filter(|e| !sp.meta.commits.contains_key(e)).collect();
            for e in unknown {
                sp.drop_tree(e, &mut rows);
            }
            rows.push((META, Vec::new(), Some(sp.meta.to_row()?)));
            store.mls_write(space, &[], &rows)
        })
    }

    /// The epochs whose ratchet tree this device owes the server (it committed them, or another device of its account
    /// did and the server has none, [`Self::mls_trees_to_check`]), a space's newest first, so one the server keeps
    /// failing on doesn't hold up those after it: upload [`Self::mls_tree_bytes`] for each, then
    /// [`Self::mls_tree_uploaded`]. They survive a restart, and go unsent once the server would keep them no more.
    pub fn mls_uploads(&self) -> Vec<(SpaceId, u32)> {
        let inner = self.mls.lock();
        let owed = |sp: &SpaceMls| -> Vec<u32> {
            sp.trees.iter().rev().filter(|(e, t)| t.owed && sp.meta.tree_in_log(**e)).map(|(e, _)| *e).collect()
        };
        inner.spaces.iter().flat_map(|(s, sp)| owed(sp).into_iter().map(|e| (*s, e))).collect()
    }

    /// The ratchet tree of `space` at `epoch` this device owes the server ([`Self::mls_uploads`]); `None` when it owes
    /// none any more.
    pub fn mls_tree_bytes(&self, store: &Store, space: SpaceId, epoch: u32) -> Result<Option<Vec<u8>>, StoreError> {
        let owed = self.mls.lock().spaces.get(&space).is_some_and(|sp| sp.meta.tree_in_log(epoch));
        if owed { store.mls_row(space, UPLOAD, &epoch_id(epoch)) } else { Ok(None) }
    }

    /// The server has the tree of `epoch` (or refused it for good).
    pub fn mls_tree_uploaded(&self, store: &mut Store, space: SpaceId, epoch: u32) -> Result<(), StoreError> {
        self.mls_tree_gone(store, space, epoch, true)
    }

    /// Key packages this device posts: in each space where it belongs in the group and isn't (an MLS space, or a
    /// phase-1 space the policy would switch), once. Post each, then [`Self::mls_key_package_posted`].
    pub fn mls_key_package_events(&self, store: &mut Store) -> Result<Vec<(SpaceId, Vec<u8>)>, KeysError> {
        // The first step of a pass: what a failed change left unread comes back for the others.
        let unread: Vec<SpaceId> = self.mls.lock().unread.iter().copied().collect();
        for space in unread {
            self.mls_read_back(store, space)?;
        }
        let me = self.account().identity_public();
        let policy = self.group_keys_policy();
        let spaces = self.private_logs();
        let mut out = Vec::new();
        let mut inner = self.mls.lock();
        self.mls_device(&mut inner)?;
        // Key packages a commit couldn't add go from the store too.
        for (space, sp) in &mut inner.spaces {
            if !sp.dropped.is_empty() {
                let rows: Vec<_> = sp.dropped.iter().map(|k| (PACKAGE, package_id(k), None)).collect();
                store.mls_write(*space, &[], &rows)?;
                sp.dropped.clear();
            }
        }
        for (space, log) in spaces {
            // A member's device only: an invitee can't be added before it accepts (and the server refuses its packages).
            if log.member(&me).is_none() || log.deleted() || log.parent().is_some() {
                continue;
            }
            // My certificate first: members add only certified devices. A device its account revoked in the log never
            // joins again.
            if !self.device_announced(space) || log.device_revoked(&me, self.device_id()) {
                continue;
            }
            let wanted = log.group_keys().is_mls()
                || (policy.auto_mls
                    && log.members().count() > policy.mls_threshold
                    && log.group_keys() == GroupKeys::Hpke);
            let sp = inner.spaces.entry(space).or_default();
            if !wanted
                || (sp.meta.posted && !self.mls_shut_out(store, space, sp, &log)?)
                || sp.meta.removed
                || (sp.group.is_some() && !sp.meta.stale)
                || sp.welcome.is_some()
                // Its own switch is on its way, say.
                || self.holding(space)
            {
                continue;
            }
            // (One posted before may have expired since.)
            let own = own_message(sp.own.as_ref().map(|o| o.as_slice()));
            if own.is_none_or(|m| check_key_package(&m, now_ms()).is_err()) {
                let device = inner.device.as_ref().ok_or(KeysError::NoKey)?;
                let kp = device.key_package()?;
                let own = Zeroizing::new(
                    [(kp.message.len() as u64).to_be_bytes().as_slice(), &kp.message, &kp.secret].concat(),
                );
                let sealed = seal_at_rest(self.account().vault(), "mls-key-package", &space_ctx(space), &own)?;
                store.mls_write(space, &[], &[(OWN, Vec::new(), Some(sealed))])?;
                inner.spaces.entry(space).or_default().own = Some(own);
            }
            let sp = inner.spaces.entry(space).or_default();
            let Some(message) = own_message(sp.own.as_ref().map(|o| o.as_slice())) else { continue };
            let ev = MlsEvent::new(self.account(), space, log.epoch(), MlsKind::KeyPackage, message)?;
            out.push((space, event_bytes(ev)?));
        }
        Ok(out)
    }

    /// This device's key package of `space` is posted.
    pub fn mls_key_package_posted(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        let epoch = self.log(space).map(|l| l.epoch());
        self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let sp = inner.spaces.entry(space).or_default();
            sp.meta.posted = true;
            sp.meta.posted_at = epoch;
            Self::save_meta(store, space, &sp.meta)
        })
    }

    /// Records the devices this account keeps at a revocation ([`StoreKeyring::rotate_box`]): its other leaves go at
    /// the next commit of each MLS space.
    pub(crate) fn mls_keep_devices(&self, store: &mut Store, kept: &[DeviceId]) -> Result<(), StoreError> {
        // Revoked: this account's devices known now (certified in a space, or a leaf of a group) that it doesn't keep.
        // Devices it links later aren't in the set, so they stay.
        let me = self.account().identity_public();
        let mut known: BTreeSet<DeviceId> = BTreeSet::new();
        for (space, _) in self.private_logs() {
            known.extend(self.certified_by_of(space).into_iter().filter(|(_, a)| *a == me).map(|(d, _)| d));
        }
        let mut inner = self.mls.lock();
        for sp in inner.spaces.values() {
            if let Some(g) = &sp.group {
                known.extend(g.leaves().into_iter().filter(|l| l.account == me).map(|l| l.device));
            }
        }
        let keep: BTreeSet<DeviceId> = kept.iter().copied().chain([self.device_id()]).collect();
        let mut revoked = inner.revoked.clone();
        revoked.extend(known.difference(&keep));
        // A device kept now (linked again) is no longer revoked.
        revoked.retain(|d| !keep.contains(d));
        let bytes: Vec<u8> = revoked.iter().flat_map(|d| *d.as_bytes()).collect();
        store.set_keyring_secret(REVOKED, &bytes)?;
        inner.revoked = revoked;
        Ok(())
    }

    /// Adds `devices` (this account's devices the server lists as revoked) to the ones this account revoked: a device
    /// revoked before it announced itself in any space (its certificate may come later, relayed by the rekey) is then
    /// published and kept out too.
    pub(crate) fn mls_note_revoked(&self, store: &mut Store, devices: &[DeviceId]) -> Result<(), StoreError> {
        let me = self.device_id();
        let mut inner = self.mls.lock();
        let mut revoked = inner.revoked.clone();
        revoked.extend(devices.iter().copied().filter(|d| *d != me));
        if revoked.len() != inner.revoked.len() {
            let bytes: Vec<u8> = revoked.iter().flat_map(|d| *d.as_bytes()).collect();
            store.set_keyring_secret(REVOKED, &bytes)?;
            inner.revoked = revoked;
        }
        Ok(())
    }

    /// The MLS events that start space epoch `epoch` (whose `Rotate` is in `log` already) with a commit from this
    /// device, and the epoch's key: `None` when this device can't (it isn't in the group, or its group is behind), or
    /// its log isn't in step yet with a restored server's: the group may be on an epoch the server lost, and nobody
    /// could follow a commit made there. An admin's epoch is a phase-1 rotation then.
    pub(crate) fn mls_epoch_events(&self, space: SpaceId, log: &Log) -> Result<Option<EpochCommit>, KeysError> {
        if self.resyncs(space) {
            return Ok(None);
        }
        let epoch = log.epoch();
        let certified = self.commit_fn(space, log);
        let prev_key = self.held_keys(space, epoch).into_iter().next_back();
        // The previous epoch's key first: without it, its commit (or its wraps) hasn't come here yet, though its
        // `Rotate` has (a batch split across pages), and a commit built now would be on a group behind the log.
        if prev_key.as_ref().is_none_or(|k| k.epoch + 1 != epoch) {
            return Ok(None);
        }
        let mut inner = self.mls.lock();
        let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(None) };
        let Some(anchor) = self.mls_anchor(space, epoch, &sp.meta.committed) else { return Ok(None) };
        let prev = self.mls_link(space, epoch, log, &sp.meta.committed);
        let SpaceMls { group, packages, meta, dropped, .. } = sp;
        let Some(group) = group.as_mut().filter(|_| meta.current()) else { return Ok(None) };
        // Out: accounts that left, devices no longer certified or revoked in the log, and this account's own revoked
        // ones.
        let removes: Vec<Leaf> =
            group.leaves().into_iter().filter(|l| log.member(&l.account).is_none() || !certified(l)).collect();
        let leaves = group.leaves();
        let adds: Vec<(Leaf, Vec<u8>)> = packages
            .iter()
            .map(|(k, kp)| (package_leaf(k), kp.clone()))
            .filter(|(l, _)| log.member(&l.account).is_some() && certified(l) && !leaves.contains(l))
            .collect();
        let (c, made, bad) =
            build_commit(group, self.account(), space, epoch, &adds, &removes, &anchor, prev.as_ref())?;
        for l in bad {
            packages.remove(&package_key(&l));
            dropped.push(package_key(&l));
        }
        sp.push_built(made);
        Ok(Some(c))
    }

    /// The events that switch `space` to MLS ([`StoreKeyring::group_keys_due`]): `SetGroupKeys`, the `Rotate` that
    /// starts the first MLS epoch, and its commit, which makes the group (this device) and adds the member devices whose
    /// key packages are here (as many as fit; the rest come in later commits), with the welcome and the group info.
    /// The commit links the first MLS epoch's key to the last phase-1 epoch's, which is its anchor too.
    pub fn switch_events(&self, space: SpaceId) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        // Events this device posted haven't come back yet (its switch, say): a switch built now would start from a log
        // behind them, and the server would refuse it.
        if self.holding(space) {
            return Ok(None);
        }
        let Some(keys) = self.group_keys_due(space) else { return Ok(None) };
        let Some(mut log) = self.log(space) else { return Ok(None) };
        let n = log.epoch() + 1;
        let Some(anchor) = self.held_keys(space, n).into_iter().next_back().filter(|k| k.epoch == n - 1) else {
            return Ok(None);
        };
        let switch = log.sign(self.account(), Action::SetGroupKeys { keys })?;
        log.apply(switch.clone())?;
        let rotate = log.sign(self.account(), Action::Rotate { epoch: n })?;
        log.apply(rotate.clone())?;
        let certified = self.commit_fn(space, &log);
        let mut inner = self.mls.lock();
        self.mls_device(&mut inner)?;
        let device = inner.device.as_ref().ok_or(KeysError::NoKey)?;
        let own = device.leaf();
        let mut group = device.create(space, n)?;
        let sp = inner.spaces.entry(space).or_default();
        // A space that was in an MLS group before: back to its last epoch there.
        let prev = self.mls_link(space, n, &log, &sp.meta.committed);
        let adds: Vec<(Leaf, Vec<u8>)> = sp
            .packages
            .iter()
            .map(|(k, kp)| (package_leaf(k), kp.clone()))
            .filter(|(l, _)| log.member(&l.account).is_some() && certified(l) && *l != own)
            .collect();
        let link = prev.as_ref().unwrap_or(&anchor);
        let (c, made, bad) = build_commit(&mut group, self.account(), space, n, &adds, &[], &anchor, Some(link))?;
        for l in bad {
            sp.packages.remove(&package_key(&l));
            sp.dropped.push(package_key(&l));
        }
        // The group comes here once the key log brings its commit back. If another admin's switch gets in first, this
        // device joins by that one's welcome (its key package stays).
        sp.push_built(made);
        let mut out = vec![KeyPayload::Member(switch).to_bytes()?, KeyPayload::Member(rotate).to_bytes()?];
        out.extend(c.events);
        Ok(Some(out))
    }

    /// The events of a commit this device makes on its own: to add member devices whose key packages wait (its own
    /// account's, or anyone's when it is an admin), to take out devices the log no longer keeps, or to warm its block of
    /// the tree ([`RsGroup::warm_up_due`]). A `Rotate` and the commit; `None` when nothing is due.
    pub fn mls_commit_events(&self, space: SpaceId, now_ms: u64) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        // As for the switch: built now, it would start from a log behind this device's own post, and be refused.
        if self.holding(space) {
            return Ok(None);
        }
        let Some(mut log) = self.log(space) else { return Ok(None) };
        let me = self.account().identity_public();
        let Some(mine) = log.member(&me) else { return Ok(None) };
        // Devices this account revoked that the log doesn't name yet (a revocation made before the space switched, or
        // a rekey that didn't get through): published now, with the commit that takes them out when this device can
        // make it (otherwise another member does, as the log then owes an epoch).
        if !log.pending_rotation()
            && let Some(revoke) = self.mls_revoke_entry(&mut log)?
        {
            let mut out = vec![KeyPayload::Member(revoke).to_bytes()?];
            let rotate = log.sign(self.account(), Action::Rotate { epoch: log.epoch() + 1 })?;
            let mut with = log.clone();
            with.apply(rotate.clone())?;
            if let Some(c) = self.mls_epoch_events(space, &with)? {
                out.push(KeyPayload::Member(rotate).to_bytes()?);
                out.extend(c.events);
            }
            return Ok(Some(out));
        }
        if !log.group_keys().is_mls() || log.pending_rotation() || log.switching().is_some() || log.deleted() {
            return Ok(None);
        }
        let due = {
            let certified = self.commit_fn(space, &log);
            let mut inner = self.mls.lock();
            let Some(sp) = inner.spaces.get_mut(&space) else { return Ok(None) };
            let Some(group) = sp.group.as_ref().filter(|_| sp.meta.current()) else {
                return Ok(None);
            };
            let leaves = group.leaves();
            let adds = sp.packages.keys().map(package_leaf).any(|l| {
                (mine.role == ROLE_ADMIN || l.account == me)
                    && log.member(&l.account).is_some()
                    && certified(&l)
                    && !leaves.contains(&l)
            });
            // Left in by a phase-1 epoch (an admin's, whose device couldn't commit): until they are out no device can
            // join by an external commit, so any member's device may take them out. Not all at once: an admin's device
            // and the group's first do at once, the others in turn while the leaves are still there. The account that
            // started the epoch doesn't count as the first: its device is the one that couldn't commit.
            let kept = |l: &Leaf| log.member(&l.account).is_some() && certified(l);
            let own = group.own_leaf()?;
            // (A device that is to go itself can't commit that.)
            let removes = kept(&own) && !leaves.iter().all(kept) && {
                let stuck = log.rotator(log.epoch());
                let before =
                    leaves.iter().take_while(|l| **l != own).filter(|l| kept(l) && Some(l.account) != stuck).count();
                let wait = if mine.role == ROLE_ADMIN { 0 } else { turn_after(before) };
                // (A clock set back doesn't make the turn come later than that.)
                let at = sp.turn.filter(|(e, at)| *e == log.epoch() && *at <= now_ms.saturating_add(wait));
                let (_, at) = *sp.turn.insert(at.unwrap_or((log.epoch(), now_ms.saturating_add(wait))));
                at <= now_ms
            };
            adds || removes || group.warm_up_due()
        };
        if !due {
            return Ok(None);
        }
        let rotate = log.sign(self.account(), Action::Rotate { epoch: log.epoch() + 1 })?;
        log.apply(rotate.clone())?;
        let Some(c) = self.mls_epoch_events(space, &log)? else { return Ok(None) };
        let mut out = vec![KeyPayload::Member(rotate).to_bytes()?];
        out.extend(c.events);
        Ok(Some(out))
    }

    /// How long from `now_ms` until this device's next turn, in milliseconds: to take leaves the log doesn't keep out
    /// of a space's group, or to ask the server for a tree it kept ([`Self::mls_trees_to_check`]); `None` when it
    /// waits for none. `now_ms`: what [`Self::mls_commit_events`] and [`Self::mls_trees_to_check`] were last called
    /// with, so a turn that came since counts.
    pub fn mls_turn_in(&self, now_ms: u64) -> Option<u64> {
        let inner = self.mls.lock();
        let turns = inner.spaces.iter().filter_map(|(space, sp)| {
            let (epoch, at) = sp.turn?;
            (at > now_ms && self.log(*space).is_some_and(|l| l.epoch() == epoch)).then(|| at - now_ms)
        });
        let checks = inner.spaces.values().flat_map(|sp| {
            sp.trees.iter().filter(|(e, t)| !t.owed && sp.meta.tree_in_log(**e)).filter_map(|(_, t)| t.at)
        });
        turns.chain(checks.filter(|at| *at > now_ms).map(|at| at - now_ms)).min()
    }

    /// Whether an admin's device owes `space` its scheduled phase-1 (post-quantum) rotation by its policy at `now_ms`:
    /// its newest phase-1 epoch was first seen here at least the policy's interval ago.
    pub fn pq_rotation_due(&self, store: &mut Store, space: SpaceId, now_ms: u64) -> Result<bool, StoreError> {
        let Some(log) = self.log(space) else { return Ok(false) };
        if !log.group_keys().is_mls() || log.pending_rotation() {
            return Ok(false);
        }
        let last = self.mls_change(store, space, |store| {
            let mut inner = self.mls.lock();
            let sp = inner.spaces.entry(space).or_default();
            let held = self.held_keys(space, log.epoch() + 1);
            let Some(newest) = held.into_iter().rev().find(|k| !sp.meta.committed.contains(&k.epoch)) else {
                return Ok(None);
            };
            // Seen for the first time: the timer starts now.
            if sp.meta.phase1.is_none_or(|(e, ms)| e < newest.epoch || ms == 0) {
                sp.meta.phase1 = Some((newest.epoch, now_ms));
                Self::save_meta(store, space, &sp.meta)?;
            }
            Ok::<_, StoreError>(sp.meta.phase1.map(|(_, ms)| ms))
        })?;
        if last.is_none() {
            return Ok(false);
        }
        Ok(self.group_keys_policy().pq_rotation_due(
            &log,
            &self.account().identity_public(),
            crate::group_keys::MLS_SUITE,
            last,
            now_ms,
        ))
    }

    /// The events of `space`'s scheduled phase-1 (post-quantum) rotation, when it is due ([`Self::pq_rotation_due`]): a
    /// `Rotate` and its key wrapped (hybrid) to every member, which anchors the MLS epochs after it.
    pub fn pq_rotation_events(
        &self,
        store: &mut Store,
        space: SpaceId,
        now_ms: u64,
    ) -> Result<Option<Vec<Vec<u8>>>, KeysError> {
        if !self.pq_rotation_due(store, space, now_ms)? {
            return Ok(None);
        }
        let Some(mut log) = self.log(space) else { return Ok(None) };
        self.start_epoch_with(space, &mut log, true)
    }

    /// The spaces where this device is in the MLS group.
    pub fn mls_spaces(&self) -> Vec<SpaceId> {
        self.mls.lock().spaces.iter().filter(|(_, sp)| sp.group.is_some()).map(|(s, _)| *s).collect()
    }

    /// Drops the MLS state held in memory (a wipe).
    pub(crate) fn mls_forget(&self) {
        *self.mls.lock() = Inner::default();
    }
}

/// The hashes of the MLS commits among key events.
fn commit_hashes(events: &[Vec<u8>]) -> Vec<[u8; 32]> {
    let commit = |e: &Vec<u8>| match KeyPayload::from_bytes(e) {
        Ok(KeyPayload::Mls(ev)) if matches!(ev.kind(), MlsKind::Commit { .. }) => Some(sha256_page(ev.message())),
        _ => None,
    };
    events.iter().filter_map(commit).collect()
}

fn own_message(own: Option<&[u8]>) -> Option<Vec<u8>> {
    let own = own?;
    let (len, rest) = own.split_first_chunk::<8>()?;
    rest.get(..usize::try_from(u64::from_be_bytes(*len)).ok()?).map(<[u8]>::to_vec)
}

fn own_secret(own: &[u8]) -> Option<&[u8]> {
    let (len, rest) = own.split_first_chunk::<8>()?;
    rest.get(usize::try_from(u64::from_be_bytes(*len)).ok()?..)
}

/// How long a device waits, in milliseconds, before it takes out leaves the log doesn't keep, with `before` devices in
/// the group ahead of it: the first not at all, then eight times as many every [`TURN_MS`], so a commit that lands
/// meanwhile spares the rest theirs.
fn turn_after(before: usize) -> u64 {
    before.checked_ilog(8).map_or(0, |n| (u64::from(n) + 1) * TURN_MS)
}

/// A commit for space epoch `epoch` that removes `removes` and adds as many of `adds` as fit a key event, with its
/// welcome, the new epoch's group info and the chain link to `prev`, when this device holds that key. Also returns the
/// group as the commit leaves it ([`Made`]; `group` stays at its epoch), and the devices whose key packages MLS
/// refused: they are left out (one bad package doesn't hold up a removal).
#[allow(clippy::too_many_arguments)]
fn build_commit(
    group: &mut RsGroup,
    account: &teisync_crypto::keys::AccountKeys,
    space: SpaceId,
    epoch: u32,
    adds: &[(Leaf, Vec<u8>)],
    removes: &[Leaf],
    anchor: &EpochKey,
    prev: Option<&EpochKey>,
) -> Result<(EpochCommit, Made, Vec<Leaf>), KeysError> {
    let mut adds: Vec<(Leaf, Vec<u8>)> = adds.to_vec();
    let mut bad = Vec::new();
    let mut n = adds.len().min(MAX_ADDS);
    loop {
        let chosen = &adds[..n];
        let packages: Vec<Vec<u8>> = chosen.iter().map(|(_, kp)| kp.clone()).collect();
        let out = match group.commit(&packages, removes) {
            Ok(out) => out,
            Err(e) if n == 0 => return Err(e.into()),
            Err(_) => {
                // Find the packages MLS refuses on their own, leave them out, and try again.
                let refused: Vec<Leaf> = chosen
                    .iter()
                    .filter(|(_, kp)| {
                        let r = group.commit(std::slice::from_ref(kp), &[]);
                        group.clear_pending();
                        r.is_err()
                    })
                    .map(|(l, _)| *l)
                    .collect();
                if refused.is_empty() {
                    // Together they fail, each alone passes: add one fewer.
                    n -= 1;
                    continue;
                }
                adds.retain(|(l, _)| !refused.contains(l));
                bad.extend(refused);
                n = n.min(adds.len());
                continue;
            }
        };
        let fits = out.commit.len() + 512 <= MAX_MLS_EVENT_BYTES
            && out.welcome.as_ref().is_none_or(|w| w.len() + 512 <= MAX_MLS_EVENT_BYTES)
            && out.commit.len() + out.welcome.as_ref().map_or(0, Vec::len) + out.group_info.len() + 2048
                <= MAX_MLS_BATCH_BYTES;
        if !fits {
            group.clear_pending();
            if n == 0 {
                return Err(KeysError::Membership("the MLS commit is larger than a key event: warm the tree first"));
            }
            n /= 2;
            continue;
        }
        let chosen = &adds[..n];
        let next = group.next_epoch()?;
        group.clear_pending();
        let key = mls::epoch_key(&next, space, epoch, anchor)?;
        let link = prev.filter(|p| p.epoch < epoch).map(|p| ChainLink::seal(&key, p)).transpose()?;
        let made = Made {
            epoch,
            hash: sha256_page(&out.commit),
            external: false,
            before: group.leaves(),
            adds: chosen.iter().map(|(l, _)| *l).collect(),
            removes: removes.to_vec(),
            group: next,
        };
        let mut events = vec![event_bytes(MlsEvent::new(
            account,
            space,
            epoch,
            MlsKind::Commit { external: false, prev: link },
            out.commit,
        )?)?];
        if let Some(w) = out.welcome {
            let first = chosen.first().map(|(l, _)| l.account);
            let to = first.filter(|a| chosen.iter().all(|(l, _)| l.account == *a));
            events.push(event_bytes(MlsEvent::new(account, space, epoch, MlsKind::Welcome { to }, w)?)?);
        }
        events.push(event_bytes(MlsEvent::new(account, space, epoch, MlsKind::GroupInfo, out.group_info)?)?);
        return Ok((EpochCommit { events, key }, made, bad));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use teisync_crypto::keys::{AccountKeys, DeviceKeys};
    use teisync_foundation::{Seq, SystemClock};
    use teisync_schema::Schema;

    use teisync_crypto::membership::ROLE_ADMIN;
    use teisync_crypto::wrap::Recipient;

    use super::*;
    use crate::group_keys::GroupKeysPolicy;

    const DAY: u64 = 24 * 60 * 60 * 1000;

    struct Dev {
        ring: StoreKeyring,
        store: Store,
    }

    fn store() -> Store {
        Store::open_in_memory(Arc::new(Schema::from_toml("version = 1").unwrap()), Arc::new(SystemClock)).unwrap()
    }

    fn dev(account: &Arc<AccountKeys>) -> Dev {
        let mut store = store();
        let ring = StoreKeyring::open(&mut store, account.clone()).unwrap();
        ring.set_group_keys_policy(GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(1));
        Dev { ring, store }
    }

    /// The server: the space's key log, fed to every device in order.
    struct World {
        space: SpaceId,
        log: Vec<Vec<u8>>,
        /// The ratchet trees committers uploaded, by epoch.
        trees: BTreeMap<u32, Vec<u8>>,
    }

    impl World {
        fn post(&mut self, devs: &mut [&mut Dev], events: Vec<Vec<u8>>) {
            self.log.extend(events);
            for d in devs.iter_mut() {
                self.catch_up(d);
            }
        }

        /// Feeds a device the log, then takes the trees it owes the server.
        fn catch_up(&mut self, d: &mut Dev) {
            // From its cursor each time: one that takes a restored server's log reads it again from the start.
            let at = |d: &Dev| d.ring.key_cursor(self.space).map_or(0, |s| s.0);
            while let Some(e) = self.log.get(at(d) as usize) {
                let seq = Seq(at(d) + 1);
                d.ring.receive(&mut d.store, self.space, seq, e).unwrap();
            }
            for (space, epoch) in d.ring.mls_uploads() {
                let tree = d.ring.mls_tree_bytes(&d.store, space, epoch).unwrap().unwrap();
                self.trees.insert(epoch, tree);
                d.ring.mls_tree_uploaded(&mut d.store, space, epoch).unwrap();
            }
        }

        /// Each device fetches the trees it waits for from the server; returns the events they post (external joins).
        fn fetch(&self, devs: &mut [&mut Dev]) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            for d in devs.iter_mut() {
                for (space, epoch) in d.ring.mls_trees_wanted() {
                    let tree = self.trees.get(&epoch);
                    out.extend(
                        d.ring
                            .mls_tree(&mut d.store, space, epoch, tree.map(Vec::as_slice))
                            .unwrap()
                            .unwrap_or_default(),
                    );
                }
            }
            out
        }
    }

    fn key(d: &Dev, space: SpaceId, epoch: u32) -> Option<[u8; 32]> {
        d.ring.epoch(space, epoch).map(|k| *k.secret().expose())
    }

    #[test]
    fn a_space_switches_to_mls_and_its_devices_follow_adds_removals_revocations_and_pq_rotations() {
        let (alice, bob, carol) = (
            Arc::new(AccountKeys::generate().unwrap()),
            Arc::new(AccountKeys::generate().unwrap()),
            Arc::new(AccountKeys::generate().unwrap()),
        );
        let (mut a1, mut b1, mut b2, mut c1) = (dev(&alice), dev(&bob), dev(&bob), dev(&carol));
        let space = SpaceId::new_v7(5);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        for card in [b1.ring.card().unwrap(), c1.ring.card().unwrap()] {
            let add = a1.ring.add_events(space, &card, 2).unwrap();
            w.post(&mut [&mut a1], add);
        }
        for d in [&mut b1, &mut b2, &mut c1] {
            let cert = d.ring.device_event(1).unwrap();
            w.log.push(cert);
        }
        for d in [&mut a1, &mut b1, &mut b2, &mut c1] {
            w.catch_up(d);
        }
        // Three members, over the threshold of one: every device but the switching admin's posts a key package.
        for d in [&mut a1, &mut b1, &mut b2, &mut c1] {
            for (sp, ev) in d.ring.mls_key_package_events(&mut d.store).unwrap() {
                w.log.push(ev);
                d.ring.mls_key_package_posted(&mut d.store, sp).unwrap();
            }
        }
        let mut all = [&mut a1, &mut b1, &mut b2, &mut c1];
        for d in &mut all {
            w.catch_up(d);
        }

        // The switch: the group's first commit adds every device with a key package but Alice's own.
        let switch = all[0].ring.switch_events(space).unwrap().unwrap();
        w.post(&mut all, switch);
        let n = all[0].ring.log(space).unwrap().epoch();
        assert!(all[0].ring.log(space).unwrap().group_keys().is_mls());
        assert!(w.trees.contains_key(&n), "the switching admin uploaded the tree");
        assert_eq!(all[0].ring.mls_uploads(), vec![], "and owes none");
        assert_eq!(w.fetch(&mut all), Vec::<Vec<u8>>::new());
        let k = key(all[0], space, n).unwrap();
        for d in &all {
            assert_eq!(key(d, space, n), Some(k), "every device derives the first MLS epoch's key");
            assert_eq!(d.ring.current(space).unwrap().epoch, n);
            assert!(key(d, space, n - 1).is_some(), "and holds the phase-1 epoch before it");
        }

        // Alice removes Carol: the commit takes her device out, and she can't follow.
        let remove = all[0].ring.remove_events(space, carol.identity_public()).unwrap();
        w.post(&mut all, remove);
        let k2 = key(all[0], space, n + 1).unwrap();
        assert_eq!(key(all[1], space, n + 1), Some(k2));
        assert_eq!(key(all[2], space, n + 1), Some(k2));
        assert_eq!(key(all[3], space, n + 1), None, "the removed member's device gets nothing new");

        // Bob (not an admin) revokes his second device: his first one's commit takes its leaf out.
        let [a1, b1, b2, c1] = all;
        b1.ring.rotate_box(&mut b1.store, &[]).unwrap();
        let rekey = b1.ring.rekey_events(space).unwrap().unwrap();
        w.post(&mut [&mut *a1, &mut *b1, &mut *b2, &mut *c1], rekey);
        let k3 = key(a1, space, n + 2).unwrap();
        assert_eq!(key(b1, space, n + 2), Some(k3));
        assert_eq!(key(b2, space, n + 2), None, "the revoked device gets nothing new");

        // A week on, Alice's device owes a phase-1 rotation: its key is wrapped to every member.
        assert!(a1.ring.pq_rotation_events(&mut a1.store, space, DAY).unwrap().is_none(), "the timer starts");
        let pq = a1.ring.pq_rotation_events(&mut a1.store, space, 8 * DAY).unwrap().unwrap();
        w.post(&mut [&mut *a1, &mut *b1], pq);
        let k4 = key(a1, space, n + 3).unwrap();
        assert_eq!(key(b1, space, n + 3), Some(k4), "Bob opens the post-quantum epoch's wrap");

        // Dave joins: Alice's commit adds his device from its key package, under the new anchor.
        let dave = Arc::new(AccountKeys::generate().unwrap());
        let mut d1 = dev(&dave);
        let add = a1.ring.add_events(space, &d1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut *a1, &mut *b1], add);
        w.log.push(d1.ring.device_event(1).unwrap());
        w.catch_up(&mut d1);
        for (sp, ev) in d1.ring.mls_key_package_events(&mut d1.store).unwrap() {
            w.log.push(ev);
            d1.ring.mls_key_package_posted(&mut d1.store, sp).unwrap();
        }
        w.catch_up(a1);
        let commit = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut *a1, &mut *b1, &mut d1], commit);
        w.fetch(&mut [&mut d1]);
        let k5 = key(a1, space, n + 4).unwrap();
        assert_eq!(key(b1, space, n + 4), Some(k5));
        assert_eq!(key(&d1, space, n + 4), Some(k5), "Dave's device joined from the welcome");

        // A restart keeps the group: Bob's device follows the next commit after reopening its store.
        let Dev { store: mut sb, .. } = std::mem::replace(b1, dev(&bob));
        let reopened = StoreKeyring::open(&mut sb, bob.clone()).unwrap();
        *b1 = Dev { ring: reopened, store: sb };
        let remove = a1.ring.remove_events(space, dave.identity_public()).unwrap();
        w.post(&mut [&mut *a1, &mut *b1, &mut d1], remove);
        let k6 = key(a1, space, n + 5).unwrap();
        assert_eq!(key(b1, space, n + 5), Some(k6));
        assert_eq!(key(&d1, space, n + 5), None);
    }

    #[test]
    fn a_device_whose_welcome_tree_is_gone_joins_by_an_external_commit() {
        let (alice, bob) = (Arc::new(AccountKeys::generate().unwrap()), Arc::new(AccountKeys::generate().unwrap()));
        let (mut a1, mut b1) = (dev(&alice), dev(&bob));
        let space = SpaceId::new_v7(6);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        w.log.push(b1.ring.device_event(1).unwrap());
        w.catch_up(&mut b1);
        for (sp, ev) in b1.ring.mls_key_package_events(&mut b1.store).unwrap() {
            w.log.push(ev);
            b1.ring.mls_key_package_posted(&mut b1.store, sp).unwrap();
        }
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1], switch);
        let n = a1.ring.log(space).unwrap().epoch();
        // Not uploaded yet: the welcome waits for it (a 404 is "not yet").
        assert_eq!(b1.ring.mls_trees_wanted(), vec![(space, n)]);
        assert!(b1.ring.mls_tree(&mut b1.store, space, n, None).unwrap().is_none());
        assert_eq!(b1.ring.mls_trees_wanted(), vec![(space, n)], "still waiting");
        // A tree that doesn't fit the welcome: the device joins by an external commit from the newest group info.
        assert!(b1.ring.mls_tree(&mut b1.store, space, n, Some(b"not a tree")).unwrap().is_none());
        assert_eq!(key(&b1, space, n), None);
        let join = w.fetch(&mut [&mut b1]);
        assert_eq!(join.len(), 3, "a rotation, the external commit and the new epoch's group info");
        w.post(&mut [&mut a1, &mut b1], join);
        assert!(w.trees.contains_key(&(n + 1)), "the joiner uploaded the tree of its epoch");
        let k = key(&a1, space, n + 1).unwrap();
        assert_eq!(key(&b1, space, n + 1), Some(k));
        assert_eq!(b1.ring.current(space).unwrap().epoch, n + 1);
        assert_eq!(b1.ring.mls_trees_wanted(), vec![]);
        assert_eq!(b1.ring.mls_spaces(), vec![space]);
    }

    /// Posts each device's key package, as the SDK does.
    fn post_packages(w: &mut World, devs: &mut [&mut Dev]) {
        for d in devs.iter_mut() {
            for (sp, ev) in d.ring.mls_key_package_events(&mut d.store).unwrap() {
                w.log.push(ev);
                d.ring.mls_key_package_posted(&mut d.store, sp).unwrap();
            }
        }
    }

    #[test]
    fn a_revocation_goes_in_the_log_and_every_members_device_keeps_the_device_out() {
        let (alice, bob) = (Arc::new(AccountKeys::generate().unwrap()), Arc::new(AccountKeys::generate().unwrap()));
        let (mut a1, mut b1, mut b2) = (dev(&alice), dev(&bob), dev(&bob));
        let space = SpaceId::new_v7(8);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        for d in [&mut b1, &mut b2] {
            w.log.push(d.ring.device_event(1).unwrap());
        }
        for d in [&mut a1, &mut b1, &mut b2] {
            w.catch_up(d);
        }
        post_packages(&mut w, &mut [&mut b1, &mut b2]);
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b2], switch);
        w.fetch(&mut [&mut b1, &mut b2]);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b1, space, n).is_some() && key(&b2, space, n).is_some());
        let phone = b2.store.device_id();

        // Bob revokes his phone, but his laptop's events haven't gone out yet when Alice's device commits (a warm-up,
        // say), keeping the phone as everyone but Bob's devices sees it. Bob's laptop follows that commit all the same:
        // what it alone knows doesn't put it out of step.
        b1.ring.rotate_box(&mut b1.store, &[]).unwrap();
        let mut log = a1.ring.log(space).unwrap();
        let rotate = log.sign(&alice, Action::Rotate { epoch: n + 1 }).unwrap();
        log.apply(rotate.clone()).unwrap();
        let c = a1.ring.mls_epoch_events(space, &log).unwrap().unwrap();
        let mut events = vec![KeyPayload::Member(rotate).to_bytes().unwrap()];
        events.extend(c.events);
        w.post(&mut [&mut a1, &mut b1, &mut b2], events);
        assert!(key(&a1, space, n + 1).is_some());
        assert_eq!(key(&b1, space, n + 1), key(&a1, space, n + 1), "Bob's laptop took Alice's commit");
        assert!(b1.ring.mls.lock().spaces[&space].meta.current());

        // Bob's laptop publishes the revocation in the log, with the commit that takes the phone out.
        let events = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        let first = KeyPayload::from_bytes(&events[0]).unwrap();
        assert!(
            matches!(&first, KeyPayload::Member(e) if *e.action() == Action::RevokeDevices { devices: vec![phone] }),
            "the revocation comes first"
        );
        w.post(&mut [&mut a1, &mut b1, &mut b2], events);
        let log = a1.ring.log(space).unwrap();
        assert!(log.device_revoked(&bob.identity_public(), phone));
        let e = log.epoch();
        assert!(key(&a1, space, e).is_some() && key(&b1, space, e) == key(&a1, space, e));
        assert_eq!(key(&b2, space, e), None, "the phone gets nothing new");
        assert!(b1.ring.mls_commit_events(space, 0).unwrap().is_none(), "published once");
        // The phone sees itself revoked in the log: it asks for nothing and posts nothing.
        assert_eq!(b2.ring.mls_trees_wanted(), vec![]);
        assert_eq!(b2.ring.mls_key_package_events(&mut b2.store).unwrap(), vec![]);

        // A device that never saw the commit take the phone out (Alice's new tablet, reading the log from the start)
        // still keeps no key package the phone posts again (it holds Bob's root key): the log names it revoked.
        let keys = b2.ring.device_keys_ref();
        let cert = bob.certify(phone, &DevicePublic { pq: None, ..keys.public() }, 0);
        let kp = MlsDevice::new(&keys, &cert).unwrap().key_package().unwrap();
        let ev = MlsEvent::new(&bob, space, e, MlsKind::KeyPackage, kp.message.clone()).unwrap();
        w.log.push(event_bytes(ev).unwrap());
        let mut a2 = dev(&alice);
        w.catch_up(&mut a2);
        w.catch_up(&mut a1);
        for d in [&a1, &a2] {
            let held =
                d.ring.mls.lock().spaces.get(&space).is_some_and(|sp| sp.packages.values().any(|p| *p == kp.message));
            assert!(!held, "no member keeps the revoked phone's new key package");
        }
    }

    /// Alice's laptop and phone and Bob's device in an MLS space, before Alice revokes the phone.
    fn revoking() -> (World, Dev, Dev) {
        revoking_as(&Arc::new(AccountKeys::generate().unwrap()))
    }

    fn revoking_as(alice: &Arc<AccountKeys>) -> (World, Dev, Dev) {
        let bob = Arc::new(AccountKeys::generate().unwrap());
        let (mut a1, mut a2, mut b1) = (dev(alice), dev(alice), dev(&bob));
        let space = SpaceId::new_v7(9);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        for d in [&mut a2, &mut b1] {
            w.log.push(d.ring.device_event(1).unwrap());
        }
        for d in [&mut a1, &mut a2, &mut b1] {
            w.catch_up(d);
        }
        post_packages(&mut w, &mut [&mut a2, &mut b1]);
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut a2, &mut b1], switch);
        w.fetch(&mut [&mut a2, &mut b1]);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b1, space, n).is_some());
        a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
        a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
        (w, a1, b1)
    }

    /// A space with Alice's devices and Bob's first in its MLS group; also Bob's second device, which hasn't joined.
    fn switched(alice: &Arc<AccountKeys>, bob: &Arc<AccountKeys>) -> (World, [Dev; 4]) {
        let (mut a1, mut a2, mut b1, b2) = (dev(alice), dev(alice), dev(bob), dev(bob));
        let space = SpaceId::new_v7(9);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        for d in [&mut a2, &mut b1] {
            w.log.push(d.ring.device_event(1).unwrap());
        }
        for d in [&mut a1, &mut a2, &mut b1] {
            w.catch_up(d);
        }
        post_packages(&mut w, &mut [&mut a2, &mut b1]);
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut a2, &mut b1], switch);
        w.fetch(&mut [&mut a2, &mut b1]);
        (w, [a1, a2, b1, b2])
    }

    fn rotate(d: &Dev, space: SpaceId, phase1: bool) -> Vec<Vec<u8>> {
        let mut log = d.ring.log(space).unwrap();
        d.ring.start_epoch_with(space, &mut log, phase1).unwrap().unwrap()
    }

    /// Simulation seed 814: a member's device that joins after a phase-1 rotation reads the MLS epochs before it. After
    /// an invitation without history the chain ends instead, as the account invited opens the newest key too.
    #[test]
    fn history_goes_past_a_phase1_rotation_but_not_past_an_invitation_without_history() {
        // An invitation: none, one with history that isn't accepted yet, or one without.
        for invited in [None, Some(true), Some(false)] {
            let invite = invited == Some(false);
            let [alice, bob, carol] = [(); 3].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, _, mut b1, mut b2]) = switched(&alice, &bob);
            let mut c1 = dev(&carol);
            let space = w.space;
            let commit = rotate(&b1, space, false);
            w.post(&mut [&mut a1, &mut b1], commit);
            let last = a1.ring.log(space).unwrap().epoch();
            if invite {
                let events = a1.ring.invite_events(space, &c1.ring.card().unwrap(), 2, false).unwrap();
                w.post(&mut [&mut a1, &mut b1], events);
            } else {
                for _ in 0..2 {
                    let events = rotate(&a1, space, true);
                    w.post(&mut [&mut a1, &mut b1], events);
                }
            }
            if invited == Some(true) {
                let events = a1.ring.invite_events(space, &c1.ring.card().unwrap(), 2, true).unwrap();
                w.post(&mut [&mut a1, &mut b1], events);
            }
            let phase1 = a1.ring.log(space).unwrap().epoch();
            w.catch_up(&mut b2);
            w.log.push(b2.ring.device_event(1).unwrap());
            w.catch_up(&mut b2);
            post_packages(&mut w, &mut [&mut b2]);
            w.catch_up(&mut a1);
            w.catch_up(&mut b1);
            let add = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
            w.post(&mut [&mut a1, &mut b1, &mut b2], add);
            w.fetch(&mut [&mut b2]);
            let newest = phase1 + 1;
            assert_eq!(a1.ring.log(space).unwrap().epoch(), newest);
            let linked = a1.ring.mls.lock().spaces[&space].links[&newest].epoch();
            assert_eq!(linked, if invite { phase1 } else { last });
            for e in 0..=newest {
                assert!(key(&a1, space, e).is_some() && key(&b1, space, e).is_some());
                // Phase-1 epochs come in wraps; the MLS epochs before the invitation don't come at all.
                let mls = (1..=last).contains(&e);
                assert_eq!(key(&b2, space, e).is_some(), !(invite && mls), "epoch {e}, invitation: {invite}");
            }
            if invite {
                w.catch_up(&mut c1);
                let held: Vec<u32> = (0..=newest).filter(|e| key(&c1, space, *e).is_some()).collect();
                assert_eq!(held, [phase1], "the account invited gets nothing from before");
            }
        }
    }

    /// In a larger group the devices take turns: whoever comes later waits, and one that waited does commit.
    #[test]
    fn devices_take_turns_to_take_a_revoked_one_out() {
        let waits: Vec<u64> = [0, 1, 7, 8, 63, 64, 12_500].map(turn_after).to_vec();
        assert_eq!(waits, [0, 1, 1, 2, 2, 3, 5].map(|n| n * TURN_MS));

        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, a2, mut b1, mut b2]) = switched(&alice, &bob);
        let space = w.space;
        w.catch_up(&mut b2);
        w.log.push(b2.ring.device_event(1).unwrap());
        w.catch_up(&mut b2);
        post_packages(&mut w, &mut [&mut b2]);
        w.catch_up(&mut a1);
        let add = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b2], add);
        w.fetch(&mut [&mut b2]);
        a1.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.stale = true;
        a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
        a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
        let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b2], rekey);
        assert_eq!(b2.ring.mls_turn_in(1_000), None, "it hasn't looked yet");
        assert!(b2.ring.mls_commit_events(space, 1_000).unwrap().is_none(), "Bob's first device goes first");
        assert_eq!(b2.ring.mls_turn_in(2_000), Some(TURN_MS - 1_000));
        assert!(b2.ring.mls_commit_events(space, 2_000).unwrap().is_none(), "looking again doesn't bring it forward");
        assert!(b2.ring.mls_commit_events(space, 1_000 + TURN_MS).unwrap().is_some());
        let out = b1.ring.mls_commit_events(space, 1_000).unwrap().unwrap();
        w.post(&mut [&mut b1, &mut b2], out);
        assert_eq!(b2.ring.mls_turn_in(2_000), None, "done");
        assert!(b2.ring.mls_commit_events(space, 1_000 + TURN_MS).unwrap().is_none());
    }

    /// Simulation seed 675: an admin's device out of step with the group revokes the account's other device, and so
    /// rekeys in phase 1. It doesn't join again while the revoked device is still in the group (every member
    /// would refuse that commit and fall out of step too, and all would try again without end): another member's device
    /// takes it out first.
    #[test]
    fn a_device_out_of_step_joins_again_only_once_a_revoked_one_is_out_of_the_group() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, mut a2, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        a1.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.stale = true;
        a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
        a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
        let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1], rekey);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&a1, space, n).is_some());
        assert!(w.fetch(&mut [&mut a1]).is_empty(), "the revoked device is still in the group");
        assert!(a1.ring.mls_trees_wanted().is_empty(), "it waits for the group or the log to change");
        let carol = dev(&Arc::new(AccountKeys::generate().unwrap()));
        let add = a1.ring.add_events(space, &carol.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        assert_eq!(a1.ring.mls_trees_wanted().len(), 1, "the log changed: it looks again");
        assert_eq!(w.fetch(&mut [&mut a1]), Vec::<Vec<u8>>::new());

        // Bob is no admin, and Alice's leaf comes first; but she started the epoch without a commit, so it's his turn.
        w.catch_up(&mut a2);
        assert!(a2.ring.mls_commit_events(space, 0).unwrap().is_none(), "the revoked device can't take itself out");
        w.catch_up(&mut b1);
        let out = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1], out);
        let join = w.fetch(&mut [&mut a1]);
        assert_ne!(join, Vec::<Vec<u8>>::new());
        w.post(&mut [&mut a1, &mut b1], join);
        let newest = a1.ring.log(space).unwrap().epoch();
        assert_eq!(newest, n + 2);
        assert!(key(&a1, space, newest).is_some());
        assert_eq!(key(&a1, space, newest), key(&b1, space, newest));
        for d in [&mut a1, &mut b1] {
            assert_eq!(d.ring.mls_trees_wanted(), []);
            assert!(d.ring.mls_commit_events(space, 0).unwrap().is_none(), "nothing more to do");
        }
        w.catch_up(&mut a2);
        assert_eq!(key(&a2, space, newest), None, "the revoked device is out");
    }

    /// #443, simulation seeds 488 and 993: the rekey's `RevokeDevices` came back before its commit, the background
    /// task saw an epoch due and built another commit, and the group lost the one the log had.
    #[test]
    fn a_rekey_on_its_way_back_keeps_its_commit() {
        let (mut w, mut a1, mut b1) = revoking();
        let space = w.space;
        let bob = b1.ring.card().unwrap().identity();
        // Posted while the connection is down: the events come back one by one.
        let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
        a1.ring.mls_keep(&mut a1.store, space, &rekey).unwrap();
        let at = a1.ring.key_cursor(space).unwrap().0;
        w.log.extend(rekey);
        a1.ring.hold(&mut a1.store, space, Seq(w.log.len() as u64)).unwrap();
        let mut due = false;
        for (i, e) in w.log.clone().iter().enumerate().skip(at as usize) {
            due |= a1.ring.pending_rotations().contains(&space);
            assert!(a1.ring.rotate_events(space).unwrap().is_none(), "the rekey on its way starts the epoch");
            // Neither does a change the app makes meanwhile (the server refuses it: the log moved on) replace it.
            let _ = a1.ring.remove_events(space, bob);
            a1.ring.receive(&mut a1.store, space, Seq(i as u64 + 1), e).unwrap();
        }
        assert!(due, "an epoch was due while the rekey came back");
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&a1, space, n).is_some(), "the device applied its own commit");
        assert!(!a1.ring.holding(space) && a1.ring.current(space).is_some_and(|k| k.epoch == n));
        w.catch_up(&mut a1);
        assert!(w.trees.contains_key(&n), "joiners get the epoch's tree");
        w.catch_up(&mut b1);
        assert_eq!(key(&b1, space, n), key(&a1, space, n));
    }

    /// Waiting for another kind of event of its own (a certificate, a policy), a device still commits: a removal goes
    /// out with an MLS commit, not with a key wrapped to every member.
    #[test]
    fn a_removal_commits_while_another_kind_of_event_is_on_its_way() {
        let (w, mut a1, b1) = revoking();
        let space = w.space;
        let bob = b1.ring.card().unwrap().identity();
        let seq = a1.ring.key_cursor(space).unwrap().0;
        a1.ring.hold(&mut a1.store, space, Seq(seq + 1)).unwrap();
        let removal = a1.ring.remove_events(space, bob).unwrap();
        assert!(removal.iter().any(|e| matches!(
            KeyPayload::from_bytes(e),
            Ok(KeyPayload::Mls(ev)) if matches!(ev.kind(), MlsKind::Commit { .. })
        )));
    }

    /// Simulation seed 675: a device's last commit, which reaches the account's others after they revoked it, is taken
    /// like any other member's (they need the key of what was written in its epoch), unless it takes one of them out.
    #[test]
    fn an_accounts_devices_refuse_a_revoked_devices_commit_only_when_it_takes_one_of_them_out() {
        for harmful in [false, true] {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, mut a2, mut b1, _]) = switched(&alice, &bob);
            let space = w.space;
            let n = a1.ring.log(space).unwrap().epoch();
            // Alice revokes her phone; before her events go out, the phone (it still holds her root key) commits.
            a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
            a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
            if harmful {
                a2.ring.note_revoked(&mut a2.store, &[a1.store.device_id()]).unwrap();
            }
            let last = rotate(&a2, space, false);
            w.post(&mut [&mut a1, &mut a2, &mut b1], last);
            // Bob can't tell yet and takes it.
            assert!(key(&b1, space, n + 1).is_some());
            assert_eq!(key(&a1, space, n + 1).is_some(), !harmful);
            assert_eq!(a1.ring.mls.lock().spaces[&space].meta.current(), !harmful);
            if harmful {
                continue;
            }
            // Still in the group, Alice's laptop commits the phone out with the rekey that names it.
            let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
            w.post(&mut [&mut a1, &mut a2, &mut b1], rekey);
            assert!(key(&a1, space, n + 2).is_some());
            assert_eq!(key(&a1, space, n + 2), key(&b1, space, n + 2));
            assert_eq!(key(&a2, space, n + 2), None, "the revoked device is out");
        }
    }

    #[test]
    fn a_revoked_device_stays_out_a_new_one_stays_in_and_a_bad_key_package_holds_nothing_up() {
        let (alice, bob, carol) = (
            Arc::new(AccountKeys::generate().unwrap()),
            Arc::new(AccountKeys::generate().unwrap()),
            Arc::new(AccountKeys::generate().unwrap()),
        );
        let (mut a1, mut b1, mut b2, mut c1) = (dev(&alice), dev(&bob), dev(&bob), dev(&carol));
        let space = SpaceId::new_v7(7);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        // Bob is an admin too: his devices add anyone's.
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), ROLE_ADMIN).unwrap();
        w.post(&mut [&mut a1], add);
        for d in [&mut b1, &mut b2] {
            w.log.push(d.ring.device_event(1).unwrap());
        }
        for d in [&mut a1, &mut b1, &mut b2] {
            w.catch_up(d);
        }
        post_packages(&mut w, &mut [&mut b1, &mut b2]);
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b2], switch);
        w.fetch(&mut [&mut b1, &mut b2]);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b2, space, n).is_some());

        // Bob revokes his second device; his first one's commit takes it out.
        b1.ring.rotate_box(&mut b1.store, &[]).unwrap();
        let rekey = b1.ring.rekey_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b2], rekey);
        let e = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b1, space, e).is_some() && key(&b2, space, e).is_none());
        // The revoked device asks for no tree, posts no key package: it doesn't come back by itself, also after a
        // restart.
        assert_eq!(b2.ring.mls_trees_wanted(), vec![]);
        assert_eq!(b2.ring.mls_key_package_events(&mut b2.store).unwrap(), vec![]);
        let Dev { store: mut s2, .. } = std::mem::replace(&mut b2, dev(&bob));
        b2 = Dev { ring: StoreKeyring::open(&mut s2, bob.clone()).unwrap(), store: s2 };
        assert_eq!(b2.ring.mls_trees_wanted(), vec![]);
        assert_eq!(b2.ring.mls_key_package_events(&mut b2.store).unwrap(), vec![]);

        // Bob links a new device later: his laptop adds it, and its own later commits keep it.
        let mut b3 = dev(&bob);
        w.log.push(b3.ring.device_event(1).unwrap());
        w.catch_up(&mut b3);
        post_packages(&mut w, &mut [&mut b3]);
        w.catch_up(&mut b1);
        let commit = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b3], commit);
        w.fetch(&mut [&mut b3]);
        let e = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b3, space, e).is_some(), "the new device joined");

        // A member can't put its own key package in for another account's device: Carol certifies a device under
        // Bob's laptop's id; members keep nothing of it.
        let add = b1.ring.add_events(space, &c1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b3], add);
        let fake = DeviceKeys::generate().unwrap();
        let cert = carol.certify(b1.store.device_id(), &DevicePublic { pq: None, ..fake.public() }, 0);
        let kp = MlsDevice::new(&fake, &cert).unwrap().key_package().unwrap();
        let ev = MlsEvent::new(&carol, space, a1.ring.log(space).unwrap().epoch(), MlsKind::KeyPackage, kp.message);
        w.log.push(event_bytes(ev.unwrap()).unwrap());
        w.catch_up(&mut a1);
        assert!(
            a1.ring.mls.lock().spaces[&space].packages.is_empty(),
            "nothing kept for a device Carol didn't certify"
        );

        // Carol joins with a key package whose signature doesn't check: Bob's commit leaves it out and still goes
        // through (here with Carol's good one after).
        w.catch_up(&mut b1);
        w.catch_up(&mut b3);
        w.log.push(c1.ring.device_event(1).unwrap());
        w.catch_up(&mut c1);
        let good = c1.ring.mls_key_package_events(&mut c1.store).unwrap().pop().unwrap().1;
        let Ok(KeyPayload::Mls(ev)) = KeyPayload::from_bytes(&good) else { panic!() };
        let mut bad = ev.message().to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let bad = MlsEvent::new(&carol, space, ev.epoch(), MlsKind::KeyPackage, bad).unwrap();
        w.log.push(event_bytes(bad).unwrap());
        for d in [&mut a1, &mut b1, &mut b3] {
            w.catch_up(d);
        }
        let commit = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b3, &mut c1], commit);
        let e = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b1, space, e).is_some() && key(&b3, space, e).is_some(), "the commit went through, b3 kept");
        assert_eq!(c1.ring.mls_trees_wanted(), vec![], "no welcome for Carol's device yet");
        // Her good key package (posted again) gets her in.
        w.log.push(good);
        w.catch_up(&mut b1);
        let commit = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b3, &mut c1], commit);
        w.fetch(&mut [&mut c1]);
        let e = a1.ring.log(space).unwrap().epoch();
        assert!(key(&c1, space, e).is_some());

        // The revoked device forges its way back by an external commit (it still holds Bob's root key): devices refuse
        // it, and none derives a key under it.
        let (info_epoch, info) = a1.ring.mls.lock().spaces[&space].info.clone().unwrap();
        let keys = b2.ring.device_keys_ref();
        let cert = bob.certify(b2.store.device_id(), &DevicePublic { pq: None, ..keys.public() }, 0);
        let forged = MlsDevice::new(&keys, &cert).unwrap();
        let (_, commit) = forged.join_external(&info, &w.trees[&info_epoch]).unwrap();
        let mut log = a1.ring.log(space).unwrap();
        let rotate = log.sign(&bob, Action::Rotate { epoch: log.epoch() + 1 }).unwrap();
        log.apply(rotate.clone()).unwrap();
        let ev =
            MlsEvent::new(&bob, space, log.epoch(), MlsKind::Commit { external: true, prev: None }, commit).unwrap();
        w.post(&mut [&mut a1, &mut b1], vec![KeyPayload::Member(rotate).to_bytes().unwrap(), event_bytes(ev).unwrap()]);
        assert!(key(&a1, space, log.epoch()).is_none() && key(&b1, space, log.epoch()).is_none());
    }

    #[test]
    fn a_device_left_waiting_joins_by_an_external_commit() {
        let (alice, bob) = (Arc::new(AccountKeys::generate().unwrap()), Arc::new(AccountKeys::generate().unwrap()));
        let (mut a1, mut b1) = (dev(&alice), dev(&bob));
        let space = SpaceId::new_v7(8);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        w.log.push(b1.ring.device_event(1).unwrap());
        w.catch_up(&mut b1);
        post_packages(&mut w, &mut [&mut b1]);
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1], switch);
        let n = a1.ring.log(space).unwrap().epoch();

        // The welcome's tree never comes (its committer is gone, say): after a while the device stops waiting.
        assert!(b1.ring.mls_tree(&mut b1.store, space, n, None).unwrap().is_none());
        assert_eq!(b1.ring.mls_trees_wanted(), vec![(space, n)], "still waiting");
        b1.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.welcome_missing_ms = Some(0);
        assert!(b1.ring.mls_tree(&mut b1.store, space, n, None).unwrap().is_none());
        let join = w.fetch(&mut [&mut b1]);
        assert_eq!(join.len(), 3, "it joins by an external commit");
        w.post(&mut [&mut a1, &mut b1], join);
        assert_eq!(key(&b1, space, n + 1), key(&a1, space, n + 1));
        assert!(key(&b1, space, n + 1).is_some());

        // A device whose key package no commit takes: after `PACKAGE_WAIT` epochs it joins by itself.
        let mut b2 = dev(&bob);
        w.log.push(b2.ring.device_event(1).unwrap());
        w.catch_up(&mut b2);
        post_packages(&mut w, &mut [&mut b2]);
        assert_eq!(b2.ring.mls_trees_wanted(), vec![], "waiting for a commit to add it");
        // (As if it posted `PACKAGE_WAIT` epochs ago: when it posted isn't known any more.)
        b2.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.posted_at = None;
        let join = w.fetch(&mut [&mut b2]);
        assert_eq!(join.len(), 3);
        w.post(&mut [&mut a1, &mut b1, &mut b2], join);
        let e = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b2, space, e).is_some() && key(&b2, space, e) == key(&b1, space, e));
    }

    /// `d` after a restart: its keyring opened again from its store.
    fn restart(d: &mut Dev, account: &Arc<AccountKeys>) {
        let Dev { mut store, .. } = std::mem::replace(d, dev(account));
        let ring = StoreKeyring::open(&mut store, account.clone()).unwrap();
        ring.set_group_keys_policy(GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0));
        *d = Dev { ring, store };
    }

    fn made_rows(d: &Dev, space: SpaceId) -> usize {
        d.store.mls_rows(space, MADE).unwrap().len() + d.store.mls_rows(space, MADE_PAGE).unwrap().len()
    }

    /// The server took a switch, a rekey and an external join, but their answers got lost: the device that posted them
    /// tries again (and is refused), then restarts, and still takes the commit the log kept, tree and all.
    #[test]
    fn a_commit_whose_answer_was_lost_survives_other_tries_and_a_restart() {
        for restarts in [false, true] {
            let (alice, bob) = (Arc::new(AccountKeys::generate().unwrap()), Arc::new(AccountKeys::generate().unwrap()));
            let (mut a1, mut b1) = (dev(&alice), dev(&bob));
            let space = SpaceId::new_v7(9);
            let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
            w.catch_up(&mut a1);
            let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
            w.post(&mut [&mut a1], add);
            w.log.push(b1.ring.device_event(1).unwrap());
            for d in [&mut a1, &mut b1] {
                w.catch_up(d);
            }
            post_packages(&mut w, &mut [&mut b1]);
            w.catch_up(&mut a1);

            // Posts what `build` makes and loses the answer, posts it built again twice (one refused, one whose outcome
            // isn't known either), and takes the log.
            let lost = |w: &mut World, d: &mut Dev, account, build: &dyn Fn(&mut Dev) -> Vec<Vec<u8>>| {
                let events = build(d);
                assert_eq!(d.ring.mls_unsettled(&mut d.store, space, &events).unwrap(), None);
                assert!(d.ring.mls_keep(&mut d.store, space, &events).unwrap());
                assert!(made_rows(d, space) > 0);
                w.log.extend(events);
                if restarts {
                    restart(d, account);
                }
                let entry =
                    w.log.iter().rfind(|e| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Member(_)))).cloned();
                let again = build(d);
                assert!(!again.contains(&entry.unwrap()), "built again, its `Rotate` is another entry");
                let next = d.ring.log(space).unwrap().epoch() + 1;
                assert_eq!(d.ring.mls_unsettled(&mut d.store, space, &again).unwrap(), Some(next));
                assert!(d.ring.mls_keep(&mut d.store, space, &again).unwrap());
                d.ring.mls_refused(&mut d.store, space, &again, true).unwrap();
                let again = build(d);
                assert!(d.ring.mls_keep(&mut d.store, space, &again).unwrap());
                if restarts {
                    restart(d, account);
                }
                w.catch_up(d);
                let n = d.ring.log(space).unwrap().epoch();
                assert!(key(d, space, n).is_some(), "it took its own commit (restarts: {restarts})");
                assert!(w.trees.contains_key(&n), "joiners get the epoch's tree");
                assert_eq!(made_rows(d, space), 0, "nothing stays behind");
                assert!(d.ring.mls.lock().spaces[&space].kept.is_empty());
                n
            };

            // The switch, whose group nobody else has yet.
            let n = lost(&mut w, &mut a1, &alice, &|d| d.ring.switch_events(space).unwrap().unwrap());
            w.catch_up(&mut b1);
            w.fetch(&mut [&mut b1]);
            assert_eq!(key(&b1, space, n), key(&a1, space, n));

            // A rekey.
            a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
            let n = lost(&mut w, &mut a1, &alice, &|d| d.ring.rekey_events(space).unwrap().unwrap());
            w.catch_up(&mut b1);
            assert_eq!(key(&b1, space, n), key(&a1, space, n));

            // An external join.
            b1.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.stale = true;
            let meta = b1.ring.mls.lock().spaces[&space].meta.clone();
            StoreKeyring::save_meta(&mut b1.store, space, &meta).unwrap();
            let tree = w.trees[&n].clone();
            let n = lost(&mut w, &mut b1, &bob, &|d| {
                assert_eq!(d.ring.mls_trees_wanted(), vec![(space, n)]);
                d.ring.mls_tree(&mut d.store, space, n, Some(&tree)).unwrap().unwrap()
            });
            w.catch_up(&mut a1);
            assert_eq!(key(&b1, space, n), key(&a1, space, n));

            // And the group goes on from there.
            let next = a1.ring.rotate_box(&mut a1.store, &[]).map(|_| a1.ring.rekey_events(space).unwrap().unwrap());
            w.post(&mut [&mut a1, &mut b1], next.unwrap());
            let n = a1.ring.log(space).unwrap().epoch();
            assert!(key(&b1, space, n).is_some() && key(&b1, space, n) == key(&a1, space, n));
        }
    }

    /// Kept commits and the rules for revoked devices together, each answer lost and the device restarted: a commit made
    /// before its account revoked a device still counts, and so do the one that takes out a device a phase-1 epoch left
    /// in (with its link past that epoch) and the external join that waited for it.
    #[test]
    fn kept_commits_hold_when_a_device_is_revoked_meanwhile() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, a2, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        let lose = |w: &mut World, d: &mut Dev, account, events: Vec<Vec<u8>>| {
            assert!(d.ring.mls_keep(&mut d.store, space, &events).unwrap());
            w.log.extend(events);
            restart(d, account);
        };
        let stale = |d: &mut Dev| {
            let mut inner = d.ring.mls.lock();
            let meta = &mut inner.spaces.get_mut(&space).unwrap().meta;
            meta.stale = true;
            StoreKeyring::save_meta(&mut d.store, space, meta).unwrap();
        };

        // Alice's laptop commits, then revokes her phone before its commit is back.
        let commit = rotate(&a1, space, false);
        lose(&mut w, &mut a1, &alice, commit);
        a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
        a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
        w.catch_up(&mut a1);
        w.catch_up(&mut b1);
        let last = a1.ring.log(space).unwrap().epoch();
        assert!(key(&a1, space, last).is_some() && key(&a1, space, last) == key(&b1, space, last));
        assert!(a1.ring.mls.lock().spaces[&space].meta.current(), "still in step");

        // Out of step, it names the phone in the log with a phase-1 epoch, and waits.
        stale(&mut a1);
        let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1], rekey);
        assert!(w.fetch(&mut [&mut a1]).is_empty(), "the phone is still in the group");

        // Bob's device takes the phone out; it tries again before its commit is back.
        let out = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        lose(&mut w, &mut b1, &bob, out);
        let again = b1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        assert_eq!(b1.ring.mls_unsettled(&mut b1.store, space, &again).unwrap(), Some(last + 2));
        assert!(b1.ring.mls_keep(&mut b1.store, space, &again).unwrap());
        w.catch_up(&mut b1);
        w.catch_up(&mut a1);
        assert!(key(&b1, space, last + 2).is_some() && w.trees.contains_key(&(last + 2)));
        assert_eq!(b1.ring.mls.lock().spaces[&space].links[&(last + 2)].epoch(), last, "past the phase-1 epoch");
        assert!(b1.ring.mls_commit_events(space, 0).unwrap().is_none(), "the phone is out");

        // Now the laptop joins again.
        let join = w.fetch(&mut [&mut a1]);
        lose(&mut w, &mut a1, &alice, join);
        w.catch_up(&mut a1);
        w.catch_up(&mut b1);
        let n = a1.ring.log(space).unwrap().epoch();
        assert_eq!(n, last + 3);
        assert!(key(&a1, space, n).is_some() && key(&a1, space, n) == key(&b1, space, n));
        for d in [&a1, &b1] {
            assert_eq!(made_rows(d, space), 0);
            assert!(d.ring.mls.lock().spaces[&space].meta.current());
        }
    }

    /// Commits whose outcome isn't known don't pile up, across restarts too: conflicts go first, then the oldest but the
    /// first, rows and all, and all of them once the log shows another entry in their place.
    #[test]
    fn kept_commits_are_bounded_and_go_once_the_log_moves() {
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let (mut w, mut a1, b1) = revoking_as(&alice);
        let space = w.space;
        let hashes = |d: &Dev| d.ring.mls.lock().spaces[&space].kept.iter().map(|k| k.hash).collect::<Vec<_>>();
        let post = |d: &mut Dev| {
            let events = d.ring.rekey_events(space).unwrap().unwrap();
            assert!(d.ring.mls_keep(&mut d.store, space, &events).unwrap());
            events
        };
        for i in 0..2 * MAX_KEPT {
            let first = hashes(&a1).first().copied();
            post(&mut a1);
            assert_eq!(a1.store.mls_rows(space, MADE).unwrap().len(), (i + 1).min(MAX_KEPT));
            assert!(first.is_none() || first == hashes(&a1).first().copied(), "the first stays");
        }
        let refused = post(&mut a1);
        a1.ring.mls_refused(&mut a1.store, space, &refused, true).unwrap();
        let before = hashes(&a1);
        post(&mut a1);
        let kept = hashes(&a1);
        assert_eq!(kept[..MAX_KEPT - 1], before[..MAX_KEPT - 1], "only the conflict went");
        let pages = a1.store.mls_rows(space, MADE_PAGE).unwrap();
        assert!(pages.iter().all(|(id, _)| kept.iter().any(|h| id.starts_with(h))));
        restart(&mut a1, &alice);
        assert_eq!(hashes(&a1), kept, "in the order they were posted");
        let gone = post(&mut a1);
        a1.ring.mls_refused(&mut a1.store, space, &gone, false).unwrap();
        assert_eq!(a1.store.mls_rows(space, MADE).unwrap().len(), MAX_KEPT - 1, "refused for good");

        // The server never took it, and another member's entry is there now.
        let mut log = b1.ring.log(space).unwrap();
        let bob = b1.ring.account();
        let boxk = b1.ring.box_recipient().boxk;
        let entry = log.sign(bob, Action::SetBox { boxk }).unwrap();
        log.apply(entry.clone()).unwrap();
        w.log.push(KeyPayload::Member(entry).to_bytes().unwrap());
        w.catch_up(&mut a1);
        let next = a1.ring.rekey_events(space).unwrap().unwrap();
        assert_eq!(a1.ring.mls_unsettled(&mut a1.store, space, &next).unwrap(), None);
        assert!(a1.ring.mls_keep(&mut a1.store, space, &next).unwrap());
        assert_eq!(a1.store.mls_rows(space, MADE).unwrap().len(), 1);
        w.log.extend(next);
        w.catch_up(&mut a1);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&a1, space, n).is_some());
        assert_eq!(made_rows(&a1, space), 0);

        // One pushed out before it was posted isn't posted: it couldn't be applied.
        a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
        let first = a1.ring.rekey_events(space).unwrap().unwrap();
        for _ in 0..MAX_BUILT {
            a1.ring.rekey_events(space).unwrap().unwrap();
        }
        assert!(!a1.ring.mls_keep(&mut a1.store, space, &first).unwrap());
    }

    /// Two admins switch at once and the second is refused: it has no group of its own left, keeps its key package and
    /// joins by the first one's welcome or the next commit, not by an external commit.
    #[test]
    fn an_admin_whose_switch_was_refused_waits_to_be_added() {
        let (alice, bob) = (Arc::new(AccountKeys::generate().unwrap()), Arc::new(AccountKeys::generate().unwrap()));
        let (mut a1, mut b1) = (dev(&alice), dev(&bob));
        let space = SpaceId::new_v7(9);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        let admin = a1.ring.set_role_events(space, bob.identity_public(), ROLE_ADMIN, &[1, 2]).unwrap();
        w.post(&mut [&mut a1], admin);
        for d in [&mut a1, &mut b1] {
            w.log.push(d.ring.device_event(1).unwrap());
        }
        for d in [&mut a1, &mut b1] {
            w.catch_up(d);
        }
        let lost = b1.ring.switch_events(space).unwrap().unwrap();
        assert!(b1.ring.mls_keep(&mut b1.store, space, &lost).unwrap());
        let won = a1.ring.switch_events(space).unwrap().unwrap();
        w.log.extend(won);
        b1.ring.mls_refused(&mut b1.store, space, &lost, true).unwrap();
        for d in [&mut a1, &mut b1] {
            w.catch_up(d);
        }
        {
            let inner = b1.ring.mls.lock();
            assert!(inner.spaces[&space].group.is_none() && !inner.spaces[&space].meta.stale);
        }
        assert_eq!(b1.ring.mls_trees_wanted(), vec![]);
        post_packages(&mut w, &mut [&mut b1]);
        w.catch_up(&mut a1);
        let commit = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1], commit);
        w.fetch(&mut [&mut b1]);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&b1, space, n).is_some() && key(&b1, space, n) == key(&a1, space, n));
    }

    /// The store fails while a device takes its own commit back: the event comes again, and it takes it then.
    #[test]
    fn a_failed_write_while_taking_its_commit_back_loses_nothing() {
        let disk = Disk::new();
        let mut a1 = disk.open(&Arc::new(AccountKeys::generate().unwrap()));
        let space = SpaceId::new_v7(9);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        assert!(a1.ring.mls_keep(&mut a1.store, space, &switch).unwrap());
        let at = w.log.len();
        w.log.extend(switch);
        let mut failed = 0;
        for (i, e) in w.log.clone().iter().enumerate().skip(at) {
            let commit = matches!(
                KeyPayload::from_bytes(e),
                Ok(KeyPayload::Mls(ev)) if matches!(ev.kind(), MlsKind::Commit { .. })
            );
            if commit {
                disk.fail("INSERT ON _ts_key_mls WHEN NEW.kind = 1");
                failed += u32::from(a1.ring.receive(&mut a1.store, space, Seq(i as u64 + 1), e).is_err());
                disk.heal();
            }
            a1.ring.receive(&mut a1.store, space, Seq(i as u64 + 1), e).unwrap();
        }
        assert_eq!(failed, 1);
        w.catch_up(&mut a1);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&a1, space, n).is_some() && w.trees.contains_key(&n));
        assert_eq!(made_rows(&a1, space), 0);
    }

    /// A device's store in a file, where writes can be made to fail; the file goes with this, also when a test fails.
    struct Disk {
        path: std::path::PathBuf,
    }

    impl Drop for Disk {
        fn drop(&mut self) {
            for end in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{end}", self.path.display()));
            }
        }
    }

    impl Disk {
        fn new() -> Self {
            Self { path: std::env::temp_dir().join(format!("teisync-mls-{}.db", DeviceId::new_random())) }
        }

        /// The device with this store: a new one, or the same after a restart.
        fn open(&self, account: &Arc<AccountKeys>) -> Dev {
            let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
            let mut store = Store::open(&self.path, schema, Arc::new(SystemClock)).unwrap();
            let ring = StoreKeyring::open(&mut store, account.clone()).unwrap();
            ring.set_group_keys_policy(GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0));
            Dev { ring, store }
        }

        fn sql(&self, sql: &str) {
            rusqlite::Connection::open(&self.path).unwrap().execute_batch(sql).unwrap();
        }

        /// From here on, the write `what` ("INSERT ON some_table") fails.
        fn fail(&self, what: &str) {
            self.sql(&format!("CREATE TRIGGER full BEFORE {what} BEGIN SELECT RAISE(ABORT, 'full'); END"));
        }

        fn heal(&self) {
            self.sql("DROP TRIGGER full");
        }
    }

    const KEY_WRITE: &str = "INSERT ON _ts_key_epoch";
    const CURSOR_WRITE: &str = "UPDATE OF cursor ON _ts_key_space";

    /// Alice's device and Bob's, whose store is a file; she switched their space to MLS, and he has the welcome.
    fn with_store_on_disk(bob: &Arc<AccountKeys>) -> (World, Dev, Dev, Disk) {
        let disk = Disk::new();
        let (mut a1, mut b1) = (dev(&Arc::new(AccountKeys::generate().unwrap())), disk.open(bob));
        let space = SpaceId::new_v7(9);
        let mut w = World { space, trees: BTreeMap::new(), log: a1.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut a1);
        let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
        w.post(&mut [&mut a1], add);
        w.log.push(b1.ring.device_event(1).unwrap());
        w.catch_up(&mut a1);
        w.catch_up(&mut b1);
        post_packages(&mut w, &mut [&mut b1]);
        w.catch_up(&mut a1);
        let switch = a1.ring.switch_events(space).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1], switch);
        (w, a1, b1, disk)
    }

    /// Both hold the same keys of the epochs `from` on, and the group goes on for both.
    fn assert_in_step(w: &mut World, a1: &mut Dev, b1: &mut Dev, from: u32, what: &str) {
        let space = w.space;
        w.catch_up(b1);
        w.catch_up(a1);
        let next = rotate(b1, space, false);
        w.post(&mut [&mut *a1, &mut *b1], next);
        for e in from..=a1.ring.log(space).unwrap().epoch() {
            assert!(key(b1, space, e).is_some() && key(b1, space, e) == key(a1, space, e), "epoch {e}: {what}");
        }
    }

    /// The group and its epoch's key are stored together: writes that fail while a commit is taken, this device's own
    /// or another's, lose neither, whatever the device does before the event comes again.
    #[test]
    fn a_failed_write_never_leaves_the_group_past_an_epoch_without_its_key() {
        #[derive(Clone, Copy, Debug)]
        enum Then {
            Nothing,
            /// The event comes again and fails again.
            FailAgain,
            /// The space's bookkeeping is written for another reason.
            WriteMeta,
        }
        for own in [true, false] {
            for restarts in [true, false] {
                for full in [KEY_WRITE, CURSOR_WRITE] {
                    for then in [Then::Nothing, Then::FailAgain, Then::WriteMeta] {
                        let what = format!("own commit: {own}, restarts: {restarts}, {full}, {then:?}");
                        let bob = Arc::new(AccountKeys::generate().unwrap());
                        let (mut w, mut a1, mut b1, disk) = with_store_on_disk(&bob);
                        let space = w.space;
                        w.fetch(&mut [&mut b1]);
                        let commit = rotate(if own { &b1 } else { &a1 }, space, false);
                        if own {
                            assert!(b1.ring.mls_keep(&mut b1.store, space, &commit).unwrap());
                        }
                        let at = w.log.len();
                        w.log.extend(commit);
                        // The `Rotate`, then its commit, whose write fails.
                        b1.ring.receive(&mut b1.store, space, Seq(at as u64 + 1), &w.log[at]).unwrap();
                        let take =
                            |b1: &mut Dev| b1.ring.receive(&mut b1.store, space, Seq(at as u64 + 2), &w.log[at + 1]);
                        disk.fail(full);
                        assert!(take(&mut b1).is_err(), "{what}");
                        if matches!(then, Then::FailAgain) {
                            assert!(take(&mut b1).is_err(), "{what}");
                        }
                        disk.heal();
                        if matches!(then, Then::WriteMeta) {
                            b1.ring.pq_rotation_due(&mut b1.store, space, 1).unwrap();
                        }
                        if restarts {
                            drop(b1);
                            b1 = disk.open(&bob);
                        }
                        assert!(take(&mut b1).unwrap(), "what waits for the key opens now ({what})");
                        assert_eq!(made_rows(&b1, space), 0);
                        let n = b1.ring.log(space).unwrap().epoch();
                        assert_in_step(&mut w, &mut a1, &mut b1, n, &what);
                    }
                }
            }
        }
    }

    /// A join by a welcome whose write fails starts over, with or without a restart: the welcome stays, and so do the
    /// commits that came after it, whichever of their keys couldn't be written.
    #[test]
    fn a_failed_write_while_joining_keeps_the_welcome_and_what_came_after() {
        for restarts in [true, false] {
            for failing in [Some(0), Some(1), Some(2), None] {
                let what = format!("restarts: {restarts}, failing key: {failing:?}");
                let bob = Arc::new(AccountKeys::generate().unwrap());
                let (mut w, mut a1, mut b1, disk) = with_store_on_disk(&bob);
                let space = w.space;
                let n = a1.ring.log(space).unwrap().epoch();
                for _ in 0..2 {
                    let commit = rotate(&a1, space, false);
                    w.post(&mut [&mut a1], commit);
                }
                // The last commit comes twice, as its cursor wasn't stored the first time.
                let last = w.log.iter().rposition(|e| !commit_hashes(std::slice::from_ref(e)).is_empty()).unwrap();
                for (i, e) in w.log.iter().enumerate().skip(b1.ring.key_cursor(space).unwrap().0 as usize) {
                    if i == last {
                        disk.fail(CURSOR_WRITE);
                        assert!(b1.ring.receive(&mut b1.store, space, Seq(i as u64 + 1), e).is_err());
                        disk.heal();
                    }
                    b1.ring.receive(&mut b1.store, space, Seq(i as u64 + 1), e).unwrap();
                }
                assert_eq!(b1.ring.mls_trees_wanted(), vec![(space, n)]);
                if let Some(failing) = failing {
                    disk.fail(&format!("{KEY_WRITE} WHEN NEW.epoch = {}", n + failing));
                    assert!(b1.ring.mls_tree(&mut b1.store, space, n, Some(&w.trees[&n])).is_err(), "{what}");
                    disk.heal();
                }
                if restarts {
                    drop(b1);
                    b1 = disk.open(&bob);
                }
                assert_eq!(b1.ring.mls_trees_wanted(), vec![(space, n)], "it asks again ({what})");
                assert!(w.fetch(&mut [&mut b1]).is_empty(), "no external commit needed");
                assert_eq!(b1.ring.mls_trees_wanted(), []);
                assert_in_step(&mut w, &mut a1, &mut b1, n, &what);
            }
        }
    }

    /// A join by a welcome brings the group's keys, and the keys of a space under it that waited for them open too.
    #[test]
    fn a_join_opens_the_spaces_under_the_group() {
        for full in [false, true] {
            opens_the_spaces_under_the_group(full);
        }
    }

    /// `full`: the store can't take what waited. The device is in the group all the same, and the next handshake opens it.
    fn opens_the_spaces_under_the_group(full: bool) {
        let (mut w, mut a1, mut b1, disk) = with_store_on_disk(&Arc::new(AccountKeys::generate().unwrap()));
        let bike = SpaceId::new_v7(10);
        let mut log = a1.ring.create_events(bike, 1).unwrap();
        let take = |d: &mut Dev, log: &[Vec<u8>]| {
            let at = d.ring.key_cursor(bike).unwrap().0;
            for (seq, e) in (1..).zip(log).skip(at as usize) {
                d.ring.receive(&mut d.store, bike, Seq(seq), e).unwrap();
            }
        };
        take(&mut a1, &log);
        log.extend(a1.ring.attach_events(bike, w.space).unwrap());
        take(&mut a1, &log);
        take(&mut b1, &log);
        assert!(key(&b1, bike, 0).is_none(), "it waits for the group's key");
        if full {
            disk.fail("INSERT ON _ts_meta WHEN NEW.k = 'key:parked-children'");
        }
        assert!(w.fetch(&mut [&mut b1]).is_empty(), "no external commit needed");
        if full {
            disk.heal();
            assert!(key(&b1, w.space, 1).is_some() && key(&b1, bike, 0).is_none());
            Keyring::granted(&b1.ring, &mut b1.store, &[]).unwrap();
        }
        assert!(key(&b1, bike, 0).is_some() && key(&b1, bike, 0) == key(&a1, bike, 0));
        let n = a1.ring.log(w.space).unwrap().epoch();
        assert_in_step(&mut w, &mut a1, &mut b1, n, "the group goes on");
    }

    /// A device out of the group whose key package is used up or expired, with no group info to join from: the newest
    /// one failed (the server refused the join, or its tree never came), or never came. It posts a key package again,
    /// once, and a member adds it. With a group info to join from it does that instead.
    #[test]
    fn a_device_with_no_group_info_to_join_from_posts_a_key_package_again() {
        for (info, expired) in [("good", false), ("refused", false), ("refused", true), ("none", false)] {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, mut a2, mut b1, mut b2]) = switched(&alice, &bob);
            let space = w.space;
            let n = a1.ring.log(space).unwrap().epoch();
            w.catch_up(&mut b2);
            w.log.push(b2.ring.device_event(1).unwrap());
            w.catch_up(&mut b2);
            {
                let mut inner = b2.ring.mls.lock();
                let sp = inner.spaces.get_mut(&space).unwrap();
                sp.meta.posted = true;
                if expired {
                    sp.own = Some(Zeroizing::new([&3u64.to_be_bytes()[..], b"old", b"secret"].concat()));
                }
                if info == "none" {
                    sp.info = None;
                }
            }
            if info == "refused" {
                assert_eq!(b2.ring.mls_trees_wanted(), [(space, n)]);
                b2.ring.mls_external_failed(&mut b2.store, space, n).unwrap();
            }
            let package = |d: &mut Dev| d.ring.mls_key_package_events(&mut d.store).unwrap().len();
            if info == "good" {
                assert_eq!((package(&mut b2), b2.ring.mls_trees_wanted()), (0, vec![(space, n)]));
                continue;
            }
            assert_eq!(b2.ring.mls_trees_wanted(), [], "no way in ({info})");
            if info == "none" {
                assert_eq!(package(&mut b2), 0, "it may still come: it follows its commit");
                let mut inner = b2.ring.mls.lock();
                let missing = &mut inner.spaces.get_mut(&space).unwrap().meta.info_missing;
                assert_eq!(missing.map(|(e, _)| e), Some(n));
                *missing = Some((n, 0));
            }
            post_packages(&mut w, &mut [&mut b2]);
            for d in [&mut a1, &mut a2, &mut b1, &mut b2] {
                w.catch_up(d);
            }
            assert_eq!((package(&mut b2), b2.ring.mls_trees_wanted()), (0, vec![]), "once, and no other way meanwhile");
            let add = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
            w.post(&mut [&mut a1, &mut a2, &mut b1, &mut b2], add);
            assert_eq!(w.fetch(&mut [&mut b2]), Vec::<Vec<u8>>::new());
            let k = key(&a1, space, n + 1);
            assert!(k.is_some() && key(&b2, space, n + 1) == k && key(&b1, space, n + 1) == k, "{info}, {expired}");
            assert_eq!((package(&mut b2), b2.ring.mls_trees_wanted()), (0, vec![]));
        }
    }

    /// A store that can't be read either after a failed write: the device shows no group meanwhile, and has it again on
    /// the next pass, without a restart.
    #[test]
    fn a_space_that_could_not_be_read_back_is_read_on_the_next_pass() {
        let bob = Arc::new(AccountKeys::generate().unwrap());
        let (mut w, mut a1, mut b1, disk) = with_store_on_disk(&bob);
        let space = w.space;
        w.fetch(&mut [&mut b1]);
        let n = b1.ring.log(space).unwrap().epoch();
        let commit = rotate(&a1, space, false);
        let at = w.log.len();
        w.log.extend(commit);
        b1.ring.receive(&mut b1.store, space, Seq(at as u64 + 1), &w.log[at]).unwrap();
        disk.sql("ALTER TABLE _ts_key_mls RENAME TO away");
        assert!(b1.ring.receive(&mut b1.store, space, Seq(at as u64 + 2), &w.log[at + 1]).is_err());
        assert_eq!(b1.ring.mls_spaces(), vec![]);
        assert!(b1.ring.mls_key_package_events(&mut b1.store).is_err());
        disk.sql("ALTER TABLE away RENAME TO _ts_key_mls");
        assert_eq!(b1.ring.mls_key_package_events(&mut b1.store).unwrap(), vec![]);
        assert_eq!(b1.ring.mls_spaces(), vec![space]);
        assert_in_step(&mut w, &mut a1, &mut b1, n, "read back");
    }

    /// The store works again before any pass, and the event that failed comes again at once: the space is read back
    /// first, so the device takes the commit, its own or another device's, with the group it had.
    #[test]
    fn a_space_that_could_not_be_read_back_is_read_before_the_event_comes_again() {
        for own in [false, true] {
            let bob = Arc::new(AccountKeys::generate().unwrap());
            let (mut w, mut a1, mut b1, disk) = with_store_on_disk(&bob);
            let space = w.space;
            w.fetch(&mut [&mut b1]);
            let n = b1.ring.log(space).unwrap().epoch();
            let commit = rotate(if own { &b1 } else { &a1 }, space, false);
            if own {
                assert!(b1.ring.mls_keep(&mut b1.store, space, &commit).unwrap());
            }
            let at = w.log.len();
            w.log.extend(commit);
            b1.ring.receive(&mut b1.store, space, Seq(at as u64 + 1), &w.log[at]).unwrap();
            disk.sql("ALTER TABLE _ts_key_mls RENAME TO away");
            assert!(b1.ring.receive(&mut b1.store, space, Seq(at as u64 + 2), &w.log[at + 1]).is_err());
            assert_eq!(b1.ring.mls_spaces(), vec![], "own: {own}");
            disk.sql("ALTER TABLE away RENAME TO _ts_key_mls");
            b1.ring.receive(&mut b1.store, space, Seq(at as u64 + 2), &w.log[at + 1]).unwrap();
            assert_eq!(b1.ring.mls_spaces(), vec![space], "own: {own}");
            assert!(key(&b1, space, n + 1).is_some(), "own: {own}");
            assert_in_step(&mut w, &mut a1, &mut b1, n, &format!("own: {own}"));
        }
    }

    /// A group whose stored state doesn't open is gone, and the device joins again, also after another restart.
    #[test]
    fn a_group_that_does_not_open_is_joined_again() {
        let bob = Arc::new(AccountKeys::generate().unwrap());
        let (w, _, mut b1, disk) = with_store_on_disk(&bob);
        let space = w.space;
        w.fetch(&mut [&mut b1]);
        assert_eq!(b1.ring.mls_trees_wanted(), vec![]);
        b1.store.mls_write(space, &[], &[(STATE, vec![], Some(vec![0]))]).unwrap();
        for _ in 0..2 {
            drop(b1);
            b1 = disk.open(&bob);
            assert_eq!(b1.ring.mls_spaces(), vec![]);
            assert_eq!(b1.ring.mls_trees_wanted().len(), 1, "for an external join");
        }
    }

    /// A commit that couldn't be kept isn't posted, and leaves nothing behind: the device builds another and takes that
    /// one, be it a switch, a rekey or an external join.
    #[test]
    fn a_commit_that_could_not_be_kept_is_built_again() {
        let bob = Arc::new(AccountKeys::generate().unwrap());
        let (mut w, mut a1, mut b1, disk) = with_store_on_disk(&bob);
        let space = w.space;
        w.fetch(&mut [&mut b1]);
        let own = SpaceId::new_v7(10);
        let mut mine = World { space: own, trees: BTreeMap::new(), log: b1.ring.create_events(own, 1).unwrap() };
        mine.catch_up(&mut b1);
        let keep = |w: &mut World, b1: &mut Dev, build: &dyn Fn(&mut Dev) -> Vec<Vec<u8>>| {
            let events = build(b1);
            disk.fail("INSERT ON _ts_key_mls WHEN NEW.kind = 11");
            assert!(b1.ring.mls_keep(&mut b1.store, w.space, &events).is_err());
            disk.heal();
            assert_eq!(made_rows(b1, w.space), 0);
            let events = build(b1);
            assert!(b1.ring.mls_keep(&mut b1.store, w.space, &events).unwrap());
            w.log.extend(events);
            w.catch_up(b1);
            let n = b1.ring.log(w.space).unwrap().epoch();
            assert!(key(b1, w.space, n).is_some() && w.trees.contains_key(&n));
            n
        };
        keep(&mut mine, &mut b1, &|d| d.ring.switch_events(own).unwrap().unwrap());
        keep(&mut w, &mut b1, &|d| rotate(d, space, false));
        {
            let mut inner = b1.ring.mls.lock();
            let meta = &mut inner.spaces.get_mut(&space).unwrap().meta;
            meta.stale = true;
            StoreKeyring::save_meta(&mut b1.store, space, meta).unwrap();
        }
        let trees = w.trees.clone();
        let n = keep(&mut w, &mut b1, &|d| {
            let (space, epoch) = d.ring.mls_trees_wanted()[0];
            d.ring.mls_tree(&mut d.store, space, epoch, Some(&trees[&epoch])).unwrap().unwrap()
        });
        assert_in_step(&mut w, &mut a1, &mut b1, n, "after an external join");
    }

    /// The first kept commit stays though the server answered it with a conflict: a proxy may have posted it twice, and
    /// the server took it the first time.
    #[test]
    fn the_first_kept_commit_stays_after_a_conflict_too() {
        let (mut w, mut a1, _) = revoking();
        let space = w.space;
        let first = a1.ring.rekey_events(space).unwrap().unwrap();
        assert!(a1.ring.mls_keep(&mut a1.store, space, &first).unwrap());
        a1.ring.mls_refused(&mut a1.store, space, &first, true).unwrap();
        for _ in 0..2 * MAX_KEPT {
            let events = a1.ring.rekey_events(space).unwrap().unwrap();
            assert!(a1.ring.mls_keep(&mut a1.store, space, &events).unwrap());
        }
        assert_eq!(a1.store.mls_rows(space, MADE).unwrap().len(), MAX_KEPT);
        w.log.extend(first);
        w.catch_up(&mut a1);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(key(&a1, space, n).is_some() && w.trees.contains_key(&n));
    }

    /// A device takes its own commit only when the log has the entry it was posted with, and by the checks every member
    /// makes: a server that relays it for another's epoch, or after an entry it doesn't fit, changes nothing.
    #[test]
    fn a_device_checks_its_own_commits_against_the_log() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let is_commit = |e: &Vec<u8>| !commit_hashes(std::slice::from_ref(e)).is_empty();

        // Bob's external join, but the epoch is one Alice's rotation started.
        for kept in [false, true] {
            let (mut w, [mut a1, _, mut b1, _]) = switched(&alice, &bob);
            let space = w.space;
            b1.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.stale = true;
            let join = w.fetch(&mut [&mut b1]);
            if kept {
                assert!(b1.ring.mls_keep(&mut b1.store, space, &join).unwrap());
            }
            let events = rotate(&a1, space, true);
            w.post(&mut [&mut a1, &mut b1], events);
            let n = a1.ring.log(space).unwrap().epoch();
            let before = b1.ring.mls.lock().spaces[&space].meta.group_epoch;
            w.post(&mut [&mut b1], join.into_iter().filter(is_commit).collect());
            assert_eq!(key(&b1, space, n), key(&a1, space, n), "Alice's key counts (kept: {kept})");
            assert!(!w.trees.contains_key(&n));
            let meta = b1.ring.mls.lock().spaces[&space].meta.clone();
            assert!(meta.stale && meta.group_epoch == before);
        }

        // Alice's laptop's commit, but the epoch is one her phone started after another entry: the same account, so the
        // commit's own checks pass.
        let (mut w, [mut a1, mut a2, _, _]) = switched(&alice, &bob);
        let space = w.space;
        let commit = rotate(&a1, space, false);
        assert!(a1.ring.mls_keep(&mut a1.store, space, &commit).unwrap());
        let boxk = a2.ring.box_recipient().boxk;
        let entry = a2.ring.log(space).unwrap().sign(&alice, Action::SetBox { boxk }).unwrap();
        w.post(&mut [&mut a1, &mut a2], vec![KeyPayload::Member(entry).to_bytes().unwrap()]);
        let events = rotate(&a2, space, true);
        w.post(&mut [&mut a1, &mut a2], events);
        w.post(&mut [&mut a1], commit.into_iter().filter(is_commit).collect());
        let n = a1.ring.log(space).unwrap().epoch();
        assert_eq!(key(&a1, space, n), key(&a2, space, n), "the phone's key counts");
        assert!(!w.trees.contains_key(&n));

        // Alice's laptop's commit and its own entry, but her phone's revocation came in between: a commit now has to
        // take the phone out, and every member refuses this one.
        let (mut w, [mut a1, _, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        let phone = b1.ring.mls.lock().spaces[&space].group.as_ref().unwrap().leaves();
        let phone = phone.iter().find(|l| l.account == alice.identity_public() && l.device != a1.store.device_id());
        let devices = vec![phone.unwrap().device];
        let mut commit = rotate(&a1, space, false);
        assert!(a1.ring.mls_keep(&mut a1.store, space, &commit).unwrap());
        w.post(&mut [&mut a1, &mut b1], vec![commit.remove(0)]);
        let revoke = a1.ring.log(space).unwrap().sign(&alice, Action::RevokeDevices { devices }).unwrap();
        w.post(&mut [&mut a1, &mut b1], vec![KeyPayload::Member(revoke).to_bytes().unwrap()]);
        w.post(&mut [&mut a1, &mut b1], commit);
        let n = a1.ring.log(space).unwrap().epoch();
        for d in [&a1, &b1] {
            assert_eq!(key(d, space, n), None);
            assert!(d.ring.mls.lock().spaces[&space].meta.stale);
        }
        assert!(!w.trees.contains_key(&n));
    }

    /// A kept commit whose stored tree isn't the one it was kept with isn't taken: its group would be another one.
    #[test]
    fn a_kept_commit_with_another_tree_is_not_taken() {
        let (mut w, mut a1, _) = revoking();
        let space = w.space;
        let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
        assert!(a1.ring.mls_keep(&mut a1.store, space, &rekey).unwrap());
        let (id, _) = a1.store.mls_rows(space, MADE_PAGE).unwrap().remove(0);
        let old = a1.store.mls_row(space, PAGE, &epoch_id(0)).unwrap().unwrap();
        a1.store.mls_write(space, &[], &[(MADE_PAGE, id, Some(old))]).unwrap();
        w.log.extend(rekey);
        w.catch_up(&mut a1);
        let n = a1.ring.log(space).unwrap().epoch();
        assert_eq!(key(&a1, space, n), None);
        assert!(!w.trees.contains_key(&n), "joiners don't get the wrong tree");
        assert!(a1.ring.mls.lock().spaces[&space].meta.stale, "it joins again");
        assert_eq!(made_rows(&a1, space), 0);
    }

    /// Kept commits go as soon as the log shows they weren't taken, though the device posts nothing more, and when it
    /// opens its store again.
    #[test]
    fn kept_commits_go_with_the_log_and_at_a_restart() {
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let (mut w, mut a1, b1) = revoking_as(&alice);
        let space = w.space;
        let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
        assert!(a1.ring.mls_keep(&mut a1.store, space, &rekey).unwrap());
        let rows = |d: &Dev, kind| {
            d.store
                .mls_rows(space, kind)
                .unwrap()
                .into_iter()
                .map(move |(id, b)| (kind, id, Some(b)))
                .collect::<Vec<_>>()
        };
        let kept = [rows(&a1, MADE), rows(&a1, MADE_PAGE)].concat();
        assert_ne!(kept.len(), 0);
        restart(&mut a1, &alice);
        assert_eq!(made_rows(&a1, space), kept.len(), "the log may still bring it");
        let boxk = b1.ring.box_recipient().boxk;
        let entry = b1.ring.log(space).unwrap().sign(b1.ring.account(), Action::SetBox { boxk }).unwrap();
        w.post(&mut [&mut a1], vec![KeyPayload::Member(entry).to_bytes().unwrap()]);
        assert_eq!(made_rows(&a1, space), 0, "Bob's entry is in its place");
        // Left by a crash, say.
        a1.store.mls_write(space, &[], &kept).unwrap();
        restart(&mut a1, &alice);
        assert_eq!(made_rows(&a1, space), 0);
        assert!(a1.ring.mls.lock().spaces[&space].kept.is_empty());
    }

    /// Feeds `d` the next `count` events of the log only, as when a page ends there; whether the last one wakes the
    /// key task.
    fn take_next(w: &World, d: &mut Dev, count: usize) -> bool {
        let at = d.ring.key_cursor(w.space).unwrap().0 as usize;
        let mut changed = false;
        for (i, e) in w.log.iter().enumerate().skip(at).take(count) {
            changed = d.ring.receive(&mut d.store, w.space, Seq(i as u64 + 1), e).unwrap();
        }
        changed
    }

    fn out_of_step(d: &Dev, space: SpaceId) {
        d.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.stale = true;
    }

    /// The `Rotate` of an epoch comes before its commit, maybe in an earlier page: a device out of step doesn't join
    /// again from the group info before it then (the others would all fall out of step with that join), but from the
    /// one that follows. After a phase-1 rotation the older group info is the newest, once the epoch's key is here.
    #[test]
    fn a_device_out_of_step_joins_only_once_the_newest_epoch_is_here() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, mut a2, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        let n = a1.ring.log(space).unwrap().epoch();
        // The newest epoch started with a commit, with one this device can't read, or as a phase-1 rotation.
        for (i, (phase1, readable)) in [(false, true), (false, false), (true, true)].into_iter().enumerate() {
            let e = n + 2 * i as u32;
            out_of_step(&b1, space);
            let rotation = rotate(&a1, space, phase1);
            let count = rotation.len();
            w.post(&mut [&mut a1, &mut a2], rotation);
            assert_eq!(b1.ring.mls_trees_wanted(), [(space, e)]);
            take_next(&w, &mut b1, 1);
            assert_eq!(b1.ring.log(space).unwrap().epoch(), e + 1);
            assert_eq!(b1.ring.mls_trees_wanted(), [], "only the `Rotate` is here");
            // (The tree it asked for just before.)
            let tree = w.trees[&e].clone();
            assert!(b1.ring.mls_tree(&mut b1.store, space, e, Some(&tree)).unwrap().is_none());
            if !readable {
                let at = b1.ring.key_cursor(space).unwrap().0;
                b1.ring.receive(&mut b1.store, space, Seq(at + 1), b"?").unwrap();
            }
            take_next(&w, &mut b1, count);
            assert_eq!(b1.ring.mls_trees_wanted(), [(space, if phase1 { e } else { e + 1 })]);
            let join = w.fetch(&mut [&mut b1]);
            assert_eq!(join.len(), 3);
            w.post(&mut [&mut a1, &mut a2, &mut b1], join);
            let k = key(&b1, space, e + 2);
            assert!(k.is_some());
            for d in [&a1, &a2] {
                assert_eq!(key(d, space, e + 2), k);
                assert_eq!(d.ring.mls_trees_wanted(), [], "still in step");
            }
        }
    }

    /// The group info a device out of step waits for comes last, after the `Rotate` that woke the key task: it wakes the
    /// task again, also where a leaf that had to go first held the device up.
    #[test]
    fn the_group_info_a_device_waits_for_wakes_the_key_task() {
        for blocked in [false, true] {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, a2, mut b1, _]) = switched(&alice, &bob);
            let space = w.space;
            out_of_step(&a1, space);
            if blocked {
                a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
                a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
                let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
                w.post(&mut [&mut a1, &mut b1], rekey);
                assert_eq!(w.fetch(&mut [&mut a1]), Vec::<Vec<u8>>::new());
                assert_eq!(a1.ring.mls_trees_wanted(), []);
            }
            let commit =
                if blocked { b1.ring.mls_commit_events(space, 0).unwrap().unwrap() } else { rotate(&b1, space, false) };
            let count = commit.len();
            w.log.extend(commit);
            assert!(!take_next(&w, &mut b1, count), "a device in step has nothing to do");
            take_next(&w, &mut a1, count - 1);
            assert_eq!(a1.ring.mls_trees_wanted(), []);
            assert!(take_next(&w, &mut a1, 1), "blocked: {blocked}");
            assert_eq!(a1.ring.mls_trees_wanted().len(), 1);
        }
    }

    /// The committer uploads its epoch's tree after its commit: a device out of step that asks for it earlier asks
    /// again, for as long as a welcome would wait for it.
    #[test]
    fn a_device_out_of_step_waits_for_the_tree_to_be_uploaded() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, _, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        out_of_step(&b1, space);
        let commit = rotate(&a1, space, false);
        w.post(&mut [&mut a1, &mut b1], commit);
        let n = a1.ring.log(space).unwrap().epoch();
        assert!(b1.ring.mls_tree(&mut b1.store, space, n, None).unwrap().is_none());
        assert_eq!(b1.ring.mls_trees_wanted(), [(space, n)], "not there yet");
        let join = w.fetch(&mut [&mut b1]);
        w.post(&mut [&mut a1, &mut b1], join);
        assert!(key(&b1, space, n + 1).is_some() && key(&b1, space, n + 1) == key(&a1, space, n + 1));

        // One that never comes (its committer is gone): the device stops asking, until the next group info.
        out_of_step(&b1, space);
        let commit = rotate(&a1, space, false);
        w.post(&mut [&mut a1, &mut b1], commit);
        assert!(b1.ring.mls_tree(&mut b1.store, space, n + 2, None).unwrap().is_none());
        b1.ring.mls.lock().spaces.get_mut(&space).unwrap().meta.info_missing = Some((n + 2, 0));
        assert!(b1.ring.mls_tree(&mut b1.store, space, n + 2, None).unwrap().is_none());
        assert_eq!(b1.ring.mls_trees_wanted(), []);
        let commit = rotate(&a1, space, false);
        w.post(&mut [&mut a1, &mut b1], commit);
        assert_eq!(b1.ring.mls_trees_wanted(), [(space, n + 3)]);
        assert!(b1.ring.mls_tree(&mut b1.store, space, n + 3, None).unwrap().is_none());
        assert_eq!(b1.ring.mls_trees_wanted(), [(space, n + 3)], "its own wait begins");
    }

    /// The wait for a group info's tree goes on across restarts, and a row from before it was stored still opens.
    #[test]
    fn the_wait_for_a_tree_survives_a_restart() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (w, [_, _, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        let n = b1.ring.log(space).unwrap().epoch();
        out_of_step(&b1, space);
        assert!(b1.ring.mls_tree(&mut b1.store, space, n, None).unwrap().is_none());
        let missing = |d: &Dev| d.ring.mls.lock().spaces[&space].meta.info_missing;
        let since = missing(&b1);
        assert!(since.is_some_and(|(e, _)| e == n));
        restart(&mut b1, &bob);
        assert_eq!(missing(&b1), since);
        assert_eq!(b1.ring.mls_trees_wanted(), [(space, n)]);

        let meta = b1.ring.mls.lock().spaces[&space].meta.clone();
        let old = postcard::to_stdvec(&meta).unwrap();
        b1.store.mls_write(space, &[], &[(META, Vec::new(), Some(old))]).unwrap();
        restart(&mut b1, &bob);
        assert_eq!(missing(&b1), None);
        assert_eq!(b1.ring.mls_trees_wanted(), [(space, n)], "the rest is there");
        // And a build from before reads the new row.
        let new = Meta { info_missing: since, ..meta }.to_row().unwrap();
        assert_eq!(postcard::from_bytes::<Meta>(&new).unwrap().committed, [n]);
    }

    /// A commit whose group info never came, then a phase-1 rotation: the device holds the newest key, but the group
    /// info it has is from before the commit, so it doesn't join from it.
    #[test]
    fn a_phase1_key_doesnt_make_a_superseded_group_info_the_newest() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, _, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        out_of_step(&b1, space);
        let mut commit = rotate(&a1, space, false);
        commit.pop();
        w.post(&mut [&mut a1, &mut b1], commit);
        let rotation = rotate(&a1, space, true);
        w.post(&mut [&mut a1, &mut b1], rotation);
        let newest = b1.ring.log(space).unwrap().epoch();
        assert!(key(&b1, space, newest).is_some());
        assert_eq!(b1.ring.mls_trees_wanted(), []);
    }

    /// Half of a rekey is here: the log owes an epoch, so a device out of step can't join and asks for no tree until the
    /// rest comes.
    #[test]
    fn a_device_out_of_step_wants_no_tree_while_an_epoch_is_due() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, a2, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        out_of_step(&b1, space);
        let n = b1.ring.log(space).unwrap().epoch();
        a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
        a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
        w.log.extend(a1.ring.rekey_events(space).unwrap().unwrap());
        while !b1.ring.log(space).unwrap().pending_rotation() {
            assert_eq!(b1.ring.mls_trees_wanted(), [(space, n)]);
            take_next(&w, &mut b1, 1);
        }
        assert_eq!(b1.ring.mls_trees_wanted(), []);
        w.catch_up(&mut b1);
        assert_eq!(b1.ring.mls_trees_wanted(), [(space, n + 1)]);
    }

    /// `space` as [`switched`] leaves it, and Alice's second device has added Bob's second one by a commit whose tree
    /// it never uploads: that device waits for it. Also that commit's epoch.
    fn left_waiting(alice: &Arc<AccountKeys>, bob: &Arc<AccountKeys>) -> (World, [Dev; 4], u32) {
        let (mut w, [mut a1, mut a2, mut b1, mut b2]) = switched(alice, bob);
        let space = w.space;
        w.catch_up(&mut b2);
        w.log.push(b2.ring.device_event(1).unwrap());
        w.catch_up(&mut b2);
        post_packages(&mut w, &mut [&mut b2]);
        w.catch_up(&mut a2);
        let add = a2.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b2], add);
        let n = b2.ring.log(space).unwrap().epoch();
        assert_eq!(b2.ring.mls_trees_wanted(), [(space, n)]);
        assert!(!w.trees.contains_key(&n), "its committer's upload never came");
        (w, [a1, a2, b1, b2], n)
    }

    /// Asks the server for the trees whose turn came at `now`, and uploads those it hasn't; returns the epochs asked
    /// for.
    fn check_trees(w: &mut World, d: &mut Dev, now: u64) -> Vec<u32> {
        let due = d.ring.mls_trees_to_check(now);
        for (space, epoch) in &due {
            d.ring.mls_tree_checked(&mut d.store, *space, *epoch, w.trees.contains_key(epoch)).unwrap();
        }
        w.catch_up(d);
        due.into_iter().map(|(_, e)| e).collect()
    }

    /// The epochs of the trees `d` keeps, those it owes the server or the others, the same in the store as here.
    fn trees(d: &Dev, space: SpaceId, owed: bool) -> Vec<u32> {
        let rows = d.store.mls_rows(space, if owed { UPLOAD } else { COPY }).unwrap();
        let stored: Vec<u32> =
            rows.iter().map(|(id, _)| u32::from_be_bytes(id.as_slice().try_into().unwrap())).collect();
        let inner = d.ring.mls.lock();
        let here = inner.spaces[&space].trees.iter().filter(|(_, t)| t.owed == owed).map(|(e, _)| *e);
        assert_eq!(here.collect::<Vec<_>>(), stored);
        stored
    }

    fn copies(d: &Dev, space: SpaceId) -> Vec<u32> {
        trees(d, space, false)
    }

    /// Gives a device the log from where it is, and leaves the trees it owes the server unsent.
    fn read_only(w: &World, d: &mut Dev) {
        take_next(w, d, usize::MAX);
    }

    /// Nightly simulation seed 2508061: Alice's second device adds one of Bob's and goes away before it uploaded the
    /// tree of that epoch. Her other device asks the server for the tree when its turn comes, and uploads its own
    /// copy, so Bob's device joins by its welcome and has the keys of every epoch: when the first device is revoked
    /// by the next commit, when other commits came in between, and when it is only offline; also after a restart.
    #[test]
    fn a_tree_its_committer_never_uploaded_comes_from_another_device_of_its_account() {
        let cases = [(true, 0), (true, 2), (false, 0), (false, 2)];
        for (revoked, between, restarted) in [false, true].iter().flat_map(|r| cases.map(|(a, b)| (a, b, *r))) {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, a2, mut b1, mut b2], n) = left_waiting(&alice, &bob);
            let space = w.space;
            for i in 0..between {
                let commit = rotate(if i == 0 { &b1 } else { &a1 }, space, false);
                w.post(&mut [&mut a1, &mut b1, &mut b2], commit);
            }
            if revoked {
                a1.ring.note_revoked(&mut a1.store, &[a2.store.device_id()]).unwrap();
                a1.ring.rotate_box(&mut a1.store, &[]).unwrap();
                let rekey = a1.ring.rekey_events(space).unwrap().unwrap();
                w.post(&mut [&mut a1, &mut b1, &mut b2], rekey);
            }
            let what = format!("revoked: {revoked}, {between} commits between, restarted: {restarted}");
            let newest = a1.ring.log(space).unwrap().epoch();
            assert_eq!(newest, n + between + u32::from(revoked), "{what}");
            assert_eq!(copies(&a1, space), [n], "{what}");
            assert_eq!(copies(&b1, space), [0; 0], "{what}: it can't upload it");

            let mut asked = 1_000;
            if revoked {
                // Its upload won't come: no wait, also for a device that was closed right after the commit.
                if restarted {
                    restart(&mut a1, &alice);
                }
                assert_eq!(check_trees(&mut w, &mut a1, asked), [n], "{what}");
            } else {
                assert_eq!(check_trees(&mut w, &mut a1, 1_000), [0; 0], "the committer's upload may be on its way");
                let turn = a1.ring.mls_turn_in(1_000).unwrap();
                assert!((TREE_CHECK_MS..WELCOME_WAIT_MS / 2).contains(&turn), "{turn}");
                assert_eq!(check_trees(&mut w, &mut a1, turn), [0; 0], "{what}");
                if restarted {
                    // Its turn among the account's devices is all it waits for then.
                    restart(&mut a1, &alice);
                    a1.ring.mls_trees_to_check(turn);
                    assert!(a1.ring.mls_turn_in(turn).is_some_and(|t| t < TREE_CHECK_MS));
                }
                asked = turn + if restarted { 2 * TURN_MS } else { 1_000 };
                assert_eq!(check_trees(&mut w, &mut a1, asked), [n], "{what}");
            }
            assert_eq!(copies(&a1, space), [0; 0]);
            assert_eq!(a1.ring.mls_turn_in(asked), None, "asked once");

            assert_eq!(w.fetch(&mut [&mut b2]), Vec::<Vec<u8>>::new());
            for e in 0..=newest {
                assert!(key(&b2, space, e).is_some(), "epoch {e}, {what}");
                assert_eq!(key(&b2, space, e), key(&a1, space, e));
            }
        }
    }

    /// A missing tree found so is uploaded also after a restart in between; one that is there isn't.
    #[test]
    fn a_kept_tree_goes_once_the_server_has_one() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (_, [mut a1, ..], n) = left_waiting(&alice, &bob);
        let space = a1.ring.mls_spaces()[0];
        let turn = TREE_CHECK_MS + TURN_MS * TREE_KEEPERS as u64;
        assert_eq!(a1.ring.mls_trees_to_check(0), []);
        assert_eq!(a1.ring.mls_trees_to_check(5 * turn), [(space, n)]);
        a1.ring.mls_tree_checked(&mut a1.store, space, n, false).unwrap();
        restart(&mut a1, &alice);
        assert_eq!(copies(&a1, space), [0; 0]);
        assert_eq!(a1.ring.mls_uploads(), [(space, n)]);
        assert!(a1.ring.mls_tree_bytes(&a1.store, space, n).unwrap().is_some());

        let (_, [mut a1, ..], n) = left_waiting(&alice, &bob);
        let space = a1.ring.mls_spaces()[0];
        assert_eq!(a1.ring.mls_trees_to_check(5 * turn), []);
        assert_eq!(a1.ring.mls_trees_to_check(0), [], "the clock was set back");
        assert_eq!(a1.ring.mls_trees_to_check(turn), [(space, n)], "its turn is counted from then");
        a1.ring.mls_tree_checked(&mut a1.store, space, n, true).unwrap();
        assert_eq!((copies(&a1, space), a1.ring.mls_uploads()), (vec![], vec![]));
        restart(&mut a1, &alice);
        assert_eq!(a1.ring.mls_trees_to_check(10 * turn), []);
        assert_eq!(a1.ring.mls_turn_in(10 * turn), None);
    }

    /// The trees a device keeps for its account's other devices are bounded: none the server would have dropped by now,
    /// and together no more than one of the largest the server takes.
    #[test]
    fn kept_trees_are_bounded() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, mut a2, ..], n) = left_waiting(&alice, &bob);
        let space = w.space;
        w.catch_up(&mut a2);
        for e in n + 1..=n + 3 {
            let commit = rotate(&a2, space, false);
            w.post(&mut [&mut a2, &mut a1], commit);
            assert_eq!(copies(&a1, space), (n..=e).collect::<Vec<_>>());
        }
        // The second kept is as big as can be: it goes with the one before, not the newer ones.
        a1.ring.mls.lock().spaces.get_mut(&space).unwrap().trees.get_mut(&(n + 1)).unwrap().size = MAX_MLS_TREE_BYTES;
        let commit = rotate(&a2, space, false);
        w.post(&mut [&mut a2, &mut a1], commit);
        assert_eq!(copies(&a1, space), [n + 2, n + 3, n + 4]);
        // The server keeps the newest 16 epochs' trees.
        for _ in 0..MLS_TREES_KEPT - 2 {
            let commit = rotate(&a1, space, false);
            w.post(&mut [&mut a1], commit);
        }
        assert_eq!(a1.ring.log(space).unwrap().epoch(), n + 2 + MLS_TREES_KEPT);
        assert_eq!(copies(&a1, space), [n + 3, n + 4]);
    }

    /// The devices of an account ask one after the other, all of them long before a device that waits for the tree
    /// gives up, and only the first in the group keep it at all.
    #[test]
    fn an_accounts_devices_ask_for_a_tree_in_turn() {
        let alice = Arc::new(AccountKeys::generate().unwrap());
        let mut devs: Vec<Dev> = (0..TREE_KEEPERS + 3).map(|_| dev(&alice)).collect();
        for d in &devs {
            d.ring.set_group_keys_policy(GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0));
        }
        let space = SpaceId::new_v7(9);
        let mut w = World { space, trees: BTreeMap::new(), log: devs[0].ring.create_events(space, 1).unwrap() };
        for d in &mut devs[1..] {
            w.catch_up(d);
            w.log.push(d.ring.device_event(1).unwrap());
        }
        let mut all: Vec<&mut Dev> = devs.iter_mut().collect();
        w.post(&mut all, Vec::new());
        post_packages(&mut w, &mut all[1..]);
        w.post(&mut all, Vec::new());
        let switch = all[0].ring.switch_events(space).unwrap().unwrap();
        w.post(&mut all, switch);
        w.fetch(&mut all[1..]);
        let commit = rotate(all[0], space, false);
        w.post(&mut all, commit);
        let mut turns = Vec::new();
        for d in &all[1..] {
            assert_eq!(d.ring.mls_trees_to_check(0), []);
            turns.extend(d.ring.mls_turn_in(0));
        }
        turns.sort_unstable();
        let first = turns[0];
        assert!(first >= TREE_CHECK_MS && *turns.last().unwrap() < WELCOME_WAIT_MS / 4);
        assert!(turns.windows(2).all(|t| t[1] - t[0] >= TURN_MS), "{turns:?}");
        assert!((TREE_KEEPERS - 1..=TREE_KEEPERS).contains(&turns.len()), "{} keep it", turns.len());

        // The committer is revoked: the first 16 ask at once, the others soon after. One the server had it from before
        // doesn't ask again.
        let newest = all[0].ring.log(space).unwrap().epoch();
        let gone = all[0].store.device_id();
        let answered = all.iter().skip(2).position(|d| copies(d, space) == [newest]).unwrap() + 2;
        // (One past the first 16 posts the revocation, and takes it back as its own commit.)
        let last = all.iter().skip(1).position(|d| copies(d, space).is_empty()).unwrap() + 1;
        let d = &mut *all[answered];
        d.ring.mls_tree_checked(&mut d.store, space, newest, true).unwrap();
        let stay = all.iter().skip(1).map(|d| {
            let p = d.ring.device_keys_ref().public();
            (d.store.device_id(), Recipient { boxk: p.boxk, pq: p.pq })
        });
        let stay: Vec<_> = stay.collect();
        let d = &mut *all[last];
        d.ring.note_revoked(&mut d.store, &[gone]).unwrap();
        d.ring.rotate_box(&mut d.store, &stay).unwrap();
        let rekey = d.ring.rekey_events(space).unwrap().unwrap();
        w.post(&mut all[1..], rekey);
        let mut waits = Vec::new();
        for (i, d) in all.iter().enumerate().skip(1) {
            let due = d.ring.mls_trees_to_check(1_000).contains(&(space, newest));
            assert_eq!(copies(d, space).contains(&newest), i != answered);
            if i != answered {
                waits.push(if due { 0 } else { d.ring.mls_turn_in(1_000).unwrap() });
            }
        }
        waits.sort_unstable();
        assert_eq!(waits.len(), TREE_KEEPERS + 1);
        assert!(waits[TREE_KEEPERS - 2] == 0 && *waits.last().unwrap() == TURN_MS, "{waits:?}");
        // The revoked one doesn't count among the first 16, though its leaf may still be there.
        let log = all[1].ring.log(space).unwrap();
        let inner = all[1].ring.mls.lock();
        let places = |revoked: &BTreeSet<DeviceId>| inner.spaces[&space].place(&log, revoked).unwrap();
        let before = inner.spaces[&space].group.as_ref().unwrap().leaves();
        let own = Leaf { account: all[1].ring.account().identity_public(), device: all[1].ring.device_id() };
        let others: BTreeSet<DeviceId> = before.iter().filter(|l| **l != own).map(|l| l.device).collect();
        assert_eq!(places(&others), 0);
        assert_eq!(places(&BTreeSet::new()), before.iter().position(|l| *l == own).unwrap());
    }

    /// What a device keeps for an epoch is the tree its committer uploads: for commits that queued behind its welcome,
    /// after a commit of its own that lost, and where the store failed in between.
    #[test]
    fn a_kept_tree_is_its_committers() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, mut a2, mut b1, _]) = switched(&alice, &bob);
        let space = w.space;
        // A third device of Alice's waits with its welcome while the others commit.
        let mut a3 = dev(&alice);
        w.catch_up(&mut a3);
        w.log.push(a3.ring.device_event(1).unwrap());
        w.catch_up(&mut a3);
        post_packages(&mut w, &mut [&mut a3]);
        w.catch_up(&mut a2);
        w.catch_up(&mut a1);
        let add = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut a2, &mut b1, &mut a3], add);
        let n = a1.ring.log(space).unwrap().epoch();
        for by_bob in [false, false, true, false] {
            let _lost = rotate(&a2, space, false);
            let commit = rotate(if by_bob { &b1 } else { &a1 }, space, false);
            w.post(&mut [&mut a1, &mut a2, &mut b1, &mut a3], commit);
        }
        w.fetch(&mut [&mut a3]);
        assert_eq!(copies(&a2, space), [n, n + 1, n + 2, n + 4]);
        assert_eq!(copies(&a3, space), [n + 1, n + 2, n + 4]);
        for d in [&a2, &a3] {
            for e in copies(d, space) {
                assert!(d.store.mls_row(space, COPY, &epoch_id(e)).unwrap().as_ref() == w.trees.get(&e), "epoch {e}");
            }
        }
    }

    #[test]
    fn a_failed_write_loses_no_kept_tree() {
        let bob = Arc::new(AccountKeys::generate().unwrap());
        let (mut w, mut a1, mut b1, disk) = with_store_on_disk(&bob);
        let space = w.space;
        w.fetch(&mut [&mut b1]);
        let mut b2 = dev(&bob);
        w.catch_up(&mut b2);
        w.log.push(b2.ring.device_event(1).unwrap());
        w.catch_up(&mut b2);
        post_packages(&mut w, &mut [&mut b2]);
        w.catch_up(&mut a1);
        w.catch_up(&mut b1);
        let add = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut b1, &mut b2], add);
        w.fetch(&mut [&mut b2]);
        let commit = rotate(&b2, space, false);
        w.post(&mut [&mut b2, &mut a1], commit);
        let n = b2.ring.log(space).unwrap().epoch();
        for what in ["INSERT ON _ts_key_mls WHEN NEW.kind = 16", "INSERT ON _ts_key_mls WHEN NEW.kind = 1", KEY_WRITE] {
            disk.fail(what);
            let at = b1.ring.key_cursor(space).unwrap().0 as usize;
            let failed = w
                .log
                .iter()
                .enumerate()
                .skip(at)
                .any(|(i, e)| b1.ring.receive(&mut b1.store, space, Seq(i as u64 + 1), e).is_err());
            disk.heal();
            assert!(failed, "{what}");
            assert_eq!(copies(&b1, space), [0; 0], "{what}");
        }
        w.catch_up(&mut b1);
        assert_eq!(copies(&b1, space), [n]);
        assert_eq!(b1.store.mls_row(space, COPY, &epoch_id(n)).unwrap().as_ref(), w.trees.get(&n));
        // What the server said can't be stored: asked again.
        disk.fail("INSERT ON _ts_key_mls WHEN NEW.kind = 10");
        assert!(b1.ring.mls_tree_checked(&mut b1.store, space, n, false).is_err());
        disk.heal();
        assert_eq!((copies(&b1, space), b1.ring.mls_uploads()), (vec![n], vec![]));
        b1.ring.mls_tree_checked(&mut b1.store, space, n, false).unwrap();
        assert_eq!((copies(&b1, space), b1.ring.mls_uploads()), (vec![], vec![(space, n)]));
    }

    /// The bounds hold for trees the server has none of and takes none of either, this device's own commits' too, and
    /// for those an earlier build left; the newest own one stays, however big.
    #[test]
    fn trees_owed_to_a_server_that_takes_none_are_bounded() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, mut a2, ..], _) = left_waiting(&alice, &bob);
        let space = w.space;
        w.catch_up(&mut a2);
        for i in 0..2 * MLS_TREES_KEPT {
            let commit = rotate(if i % 3 == 0 { &a1 } else { &a2 }, space, false);
            w.log.extend(commit);
            read_only(&w, &mut a1);
            read_only(&w, &mut a2);
            let now = u64::from(i) * 1_000_000;
            a1.ring.mls_trees_to_check(now);
            for (s, e) in a1.ring.mls_trees_to_check(now + 500_000) {
                a1.ring.mls_tree_checked(&mut a1.store, s, e, false).unwrap();
            }
        }
        let newest = a1.ring.log(space).unwrap().epoch();
        let kept: Vec<u32> = (newest - MLS_TREES_KEPT + 1..=newest).collect();
        assert_eq!((copies(&a1, space), trees(&a1, space, true)), (vec![], kept.clone()));
        a1.store.mls_write(space, &[], &[(UPLOAD, epoch_id(3), Some(vec![0; 10]))]).unwrap();
        restart(&mut a1, &alice);
        assert_eq!(trees(&a1, space, true), kept);

        let big = |d: &mut Dev, e: u32| {
            d.ring.mls.lock().spaces.get_mut(&space).unwrap().trees.get_mut(&e).unwrap().size = 2 * MAX_MLS_TREE_BYTES;
        };
        big(&mut a1, newest);
        let commit = rotate(&a1, space, false);
        w.log.extend(commit);
        read_only(&w, &mut a1);
        assert_eq!(trees(&a1, space, true), [newest + 1], "the older ones went");
        big(&mut a1, newest + 1);
        a1.ring.mls.lock().spaces.get_mut(&space).unwrap().bound_trees(&mut Vec::new());
        assert_eq!(trees(&a1, space, true), [newest + 1], "its own newest one stays");
    }

    /// A tree this device owes the server isn't given up for the copies of others' newer ones, which the server probably
    /// has; only once no copy but the newest tree is left.
    #[test]
    fn an_owed_tree_stays_while_copies_can_go() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, mut a2, ..], _) = left_waiting(&alice, &bob);
        let space = w.space;
        w.catch_up(&mut a2);
        let own = rotate(&a1, space, false);
        w.log.extend(own);
        read_only(&w, &mut a1);
        w.catch_up(&mut a2);
        let n = a1.ring.log(space).unwrap().epoch();
        assert_eq!(trees(&a1, space, true), [n]);
        let size = |d: &mut Dev, size: usize| {
            for t in d.ring.mls.lock().spaces.get_mut(&space).unwrap().trees.values_mut() {
                t.size = size;
            }
        };
        for _ in 0..6 {
            size(&mut a1, 43 * MAX_MLS_TREE_BYTES / 240);
            let commit = rotate(&a2, space, false);
            w.post(&mut [&mut a2], commit);
            read_only(&w, &mut a1);
        }
        assert_eq!(trees(&a1, space, true), [n]);
        let kept = copies(&a1, space);
        assert!(kept.len() >= 4 && kept.last() == Some(&(n + 6)) && !kept.contains(&(n + 1)), "{kept:?}");
        // With nothing else left to drop it goes too, and the newest stays.
        size(&mut a1, MAX_MLS_TREE_BYTES);
        let commit = rotate(&a2, space, false);
        w.post(&mut [&mut a2], commit);
        read_only(&w, &mut a1);
        assert_eq!((trees(&a1, space, true), copies(&a1, space)), (vec![], vec![n + 7]));
    }

    /// A tree an earlier build kept, without the hash of its commit, doesn't outlast a restore: the restored log may
    /// have another commit for that epoch.
    #[test]
    fn a_tree_kept_without_its_commits_hash_goes_at_a_restore() {
        for (owed, others) in [(false, false), (true, false), (false, true), (true, true)] {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (w, [mut a1, ..], n) = left_waiting(&alice, &bob);
            let space = w.space;
            if owed {
                a1.ring.mls_tree_checked(&mut a1.store, space, n, false).unwrap();
            }
            {
                let mut inner = a1.ring.mls.lock();
                let sp = inner.spaces.get_mut(&space).unwrap();
                sp.meta.commits.retain(|e, _| others && *e != n);
                let meta = sp.meta.to_row().unwrap();
                a1.store.mls_write(space, &[], &[(META, Vec::new(), Some(meta))]).unwrap();
            }
            restart(&mut a1, &alice);
            assert_eq!(trees(&a1, space, owed), [n]);
            a1.ring.restore(&mut a1.store).unwrap();
            assert_eq!((copies(&a1, space), trees(&a1, space, true)), (vec![], vec![]));
            read_only(&w, &mut a1);
            restart(&mut a1, &alice);
            assert_eq!((copies(&a1, space), a1.ring.mls_uploads()), (vec![], vec![]));
        }
    }

    /// Trees that go again before they are written don't stay among the writes: a batch of commits that queued behind a
    /// welcome would hold them all in memory.
    #[test]
    fn a_dropped_tree_is_not_written() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (w, [a1, ..], _) = left_waiting(&alice, &bob);
        let mut inner = a1.ring.mls.lock();
        let sp = inner.spaces.get_mut(&w.space).unwrap();
        let mut rows = Vec::new();
        for e in 100..140 {
            sp.drop_old_trees(e, &mut rows);
            sp.keep_tree(e, false, 0, &mut rows);
            let last = sp.trees.last_key_value().map(|(e, _)| *e).unwrap();
            sp.trees.get_mut(&last).unwrap().size = MAX_MLS_TREE_BYTES / 4;
        }
        let written = rows.iter().filter(|(_, _, tree)| tree.is_some()).count();
        assert_eq!((written, sp.trees.len()), (4, 4));
    }

    /// A server restore loses a commit of Alice's second device, and her third, which never saw it, starts the epoch by
    /// another one. Her first device kept the lost commit's tree: it neither asks for it nor uploads it, and keeps the
    /// new one's from then on. (With the wrong tree Bob's device couldn't join by its welcome.)
    #[test]
    fn a_tree_kept_from_a_commit_a_restore_lost_never_goes_up() {
        for (own, owed, restarted) in
            [(false, false, false), (false, true, false), (true, true, false), (false, true, true)]
        {
            let what = format!("its own: {own}, owed: {owed}, restarted: {restarted}");
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, mut a2, mut b1, mut b2]) = switched(&alice, &bob);
            let space = w.space;
            let mut a3 = dev(&alice);
            for d in [&mut a3, &mut b2] {
                w.catch_up(d);
                w.log.push(d.ring.device_event(1).unwrap());
                w.catch_up(d);
            }
            post_packages(&mut w, &mut [&mut a3]);
            w.catch_up(&mut a1);
            let add = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
            w.post(&mut [&mut a1, &mut a2, &mut a3, &mut b1], add);
            w.fetch(&mut [&mut a3]);
            post_packages(&mut w, &mut [&mut b2]);
            for d in [&mut a1, &mut a2, &mut a3, &mut b1] {
                w.catch_up(d);
            }
            let backup = w.log.clone();
            let lost = rotate(if own { &a1 } else { &a2 }, space, false);
            w.log.extend(lost);
            read_only(&w, &mut a1);
            let n = a1.ring.log(space).unwrap().epoch();
            if owed && !own {
                a1.ring.mls_tree_checked(&mut a1.store, space, n, false).unwrap();
            }
            assert_eq!(trees(&a1, space, owed).last(), Some(&n), "{what}");

            // Restored. The third device's upload is slow.
            w.log = backup;
            let add = a3.ring.mls_commit_events(space, 0).unwrap().unwrap();
            w.log.extend(add);
            read_only(&w, &mut a3);
            w.catch_up(&mut b2);
            assert_eq!(a3.ring.log(space).unwrap().epoch(), n);
            assert_eq!(b2.ring.mls_trees_wanted(), [(space, n)]);

            // The first device learns of it, and reads the log again.
            a1.ring.restore(&mut a1.store).unwrap();
            if restarted {
                restart(&mut a1, &alice);
            }
            let asks = |d: &Dev| {
                d.ring.mls_trees_to_check(0);
                d.ring.mls_trees_to_check(1_000_000).iter().any(|(_, e)| *e == n)
            };
            assert!(!asks(&a1) && !a1.ring.mls_uploads().contains(&(space, n)), "{what}: not before it has read it");
            assert_eq!(a1.ring.mls_tree_bytes(&a1.store, space, n).unwrap(), None, "{what}");
            // It finds the fork, takes the server's log and reads that from the start: the lost commit's tree goes then.
            for _ in 0..2 {
                read_only(&w, &mut a1);
                assert!(!asks(&a1) && !a1.ring.mls_uploads().contains(&(space, n)), "{what}");
                a1.ring.caught_up(&mut a1.store, space).unwrap();
            }
            assert!(!asks(&a1) && !a1.ring.mls_uploads().contains(&(space, n)), "{what}");
            assert!(!trees(&a1, space, owed).contains(&n), "{what}");

            w.catch_up(&mut a3);
            w.fetch(&mut [&mut b2]);
            assert!(key(&b2, space, n).is_some(), "{what}");
        }
    }

    /// After a restore that lost nothing the kept trees go on as before, once the log was read again.
    #[test]
    fn a_kept_tree_goes_up_after_a_restore_that_kept_its_commit() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, .., mut b2], n) = left_waiting(&alice, &bob);
        a1.ring.restore(&mut a1.store).unwrap();
        a1.ring.mls_trees_to_check(0);
        assert_eq!(a1.ring.mls_trees_to_check(1_000_000), []);
        read_only(&w, &mut a1);
        check_trees(&mut w, &mut a1, 1_000_000);
        assert_eq!(check_trees(&mut w, &mut a1, 2_000_000), [n]);
        w.fetch(&mut [&mut b2]);
        assert!(key(&b2, w.space, n).is_some());
    }

    /// A device back after a long time drops the trees of epochs the server keeps none for any more as it reads the
    /// log, phase-1 rotations included, and asks for none of them.
    #[test]
    fn trees_the_server_keeps_no_more_are_not_asked_for() {
        for phase1 in [false, true] {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, mut a2, ..], n) = left_waiting(&alice, &bob);
            let space = w.space;
            w.catch_up(&mut a2);
            let commit = rotate(&a2, space, false);
            w.post(&mut [&mut a1, &mut a2], commit);
            for _ in 0..MLS_TREES_KEPT - 1 {
                let commit = rotate(&a2, space, phase1);
                w.post(&mut [&mut a2], commit);
            }
            restart(&mut a1, &alice);
            assert_eq!(a1.ring.mls_trees_to_check(0), [], "the log may be behind: not at once");
            assert_eq!(copies(&a1, space), [n, n + 1]);
            read_only(&w, &mut a1);
            assert_eq!(a1.ring.log(space).unwrap().epoch(), n + MLS_TREES_KEPT);
            let due: Vec<u32> = a1.ring.mls_trees_to_check(1_000_000).into_iter().map(|(_, e)| e).collect();
            assert!(!due.contains(&n) && due.contains(&(n + 1)), "phase 1: {phase1}: {due:?}");
            assert!(!copies(&a1, space).contains(&n));
        }
    }

    /// After a server restore an admin's device wraps the newest epoch's key to every member again, an MLS epoch's too. A
    /// device that isn't in the group yet holds that key then and not the ones before it: it opens those once it joins.
    #[test]
    fn a_device_given_an_mls_epochs_key_still_opens_the_ones_before_it_when_it_joins() {
        let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut w, [mut a1, mut a2, mut b1, mut b2]) = switched(&alice, &bob);
        let space = w.space;
        let first = a1.ring.log(space).unwrap().epoch();
        for _ in 0..2 {
            let commit = rotate(&a1, space, false);
            w.post(&mut [&mut a1, &mut a2, &mut b1], commit);
        }
        // The server lost nothing.
        assert_eq!(a1.ring.restore(&mut a1.store).unwrap(), [space]);
        w.catch_up(&mut a1);
        a1.ring.caught_up(&mut a1.store, space).unwrap();
        let wraps = a1.ring.wrap_events(space);
        w.post(&mut [&mut a1, &mut a2, &mut b1, &mut b2], wraps);
        assert_eq!([0, 1, 2].map(|i| key(&b2, space, first + i).is_some()), [false, false, true]);

        w.log.push(b2.ring.device_event(1).unwrap());
        w.catch_up(&mut b2);
        post_packages(&mut w, &mut [&mut b2]);
        w.catch_up(&mut a1);
        let add = a1.ring.mls_commit_events(space, 0).unwrap().unwrap();
        w.post(&mut [&mut a1, &mut a2, &mut b1, &mut b2], add);
        assert_eq!(w.fetch(&mut [&mut b2]), Vec::<Vec<u8>>::new());
        for e in 0..=first + 3 {
            assert!(key(&b2, space, e).is_some(), "epoch {e}");
            assert_eq!(key(&b2, space, e), key(&a1, space, e));
        }
    }

    /// A device out of step whose account leaves or is removed wants no tree: the server gives it none. Added back, it
    /// joins again.
    #[test]
    fn a_device_out_of_step_wants_no_tree_once_its_account_is_out() {
        for left in [false, true] {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut a1, mut a2, mut b1, _]) = switched(&alice, &bob);
            let space = w.space;
            let n = a1.ring.log(space).unwrap().epoch();
            out_of_step(&b1, space);
            assert_eq!(b1.ring.mls_trees_wanted(), [(space, n)]);
            let out = if left {
                b1.ring.leave_events(space).unwrap()
            } else {
                a1.ring.remove_events(space, bob.identity_public()).unwrap()
            };
            w.post(&mut [&mut a1, &mut a2, &mut b1], out);
            assert_eq!(b1.ring.mls_trees_wanted(), [], "left: {left}");
            if left {
                let rotation = a1.ring.rotate_events(space).unwrap().unwrap();
                w.post(&mut [&mut a1, &mut a2, &mut b1], rotation);
                assert_eq!(b1.ring.mls_trees_wanted(), []);
            }
            let tree = w.trees[&n].clone();
            for t in [None, Some(tree.as_slice())] {
                assert!(b1.ring.mls_tree(&mut b1.store, space, n, t).unwrap().is_none());
            }

            let add = a1.ring.add_events(space, &b1.ring.card().unwrap(), 2).unwrap();
            w.post(&mut [&mut a1, &mut a2, &mut b1], add);
            let join = w.fetch(&mut [&mut b1]);
            w.post(&mut [&mut a1, &mut a2, &mut b1], join);
            let e = a1.ring.log(space).unwrap().epoch();
            assert!(key(&b1, space, e).is_some(), "left: {left}");
            assert_eq!(key(&b1, space, e), key(&a1, space, e));
        }
    }

    fn listed(space: SpaceId) -> teisync_foundation::SpaceGrant {
        teisync_foundation::SpaceGrant {
            space,
            kind: "notes".into(),
            mode: teisync_foundation::SpaceMode::Private,
            status: teisync_foundation::SpaceStatus::Active,
            role: 1,
            parent: None,
        }
    }

    /// The space's list has it, and the server says it was restored: `d` reads its log again.
    fn restored(w: &mut World, d: &mut Dev) {
        let g = listed(w.space);
        d.store.set_grants(teisync_foundation::AccountId::from_bytes([1; 16]), &[g]).unwrap();
        d.ring.restore(&mut d.store).unwrap();
        for _ in 0..3 {
            w.catch_up(d);
            d.ring.caught_up(&mut d.store, w.space).unwrap();
        }
    }

    /// Alice's phone started `epochs` MLS epochs, a restore lost them, and her laptop started the first again. The phone's
    /// group took commits the server doesn't have: it takes the server's log and joins the group again at once, from
    /// the laptop's group info. Not for lost phase-1 epochs, which leave the group as it was. The laptop's key of the
    /// epoch started twice doesn't reach the phone: it wasn't in the group then, and its own commit can't link back to
    /// a key it doesn't hold.
    #[test]
    fn a_device_joins_again_when_a_restore_lost_the_epochs_its_group_took() {
        for (epochs, phase1, restarts) in [(1, false, false), (3, false, true), (1, true, false)] {
            let [alice, bob] = [(); 2].map(|()| Arc::new(AccountKeys::generate().unwrap()));
            let (mut w, [mut phone, mut laptop, mut b1, _]) = switched(&alice, &bob);
            let space = w.space;
            let n = phone.ring.log(space).unwrap().epoch();
            let (backup, trees) = (w.log.len(), w.trees.clone());
            for _ in 0..epochs {
                let lost = rotate(&phone, space, phase1);
                w.post(&mut [&mut phone], lost);
            }
            w.log.truncate(backup);
            w.trees = trees;
            let again = rotate(&laptop, space, false);
            w.post(&mut [&mut laptop, &mut b1], again);

            restored(&mut w, &mut phone);
            if restarts {
                restart(&mut phone, &alice);
            }
            let joins = w.fetch(&mut [&mut phone]);
            assert_eq!(joins.is_empty(), phase1);
            w.log.extend(joins.clone());
            let mut changed = Vec::new();
            for e in &joins {
                let seq = Seq(phone.ring.key_cursor(space).unwrap().0 + 1);
                changed.push(phone.ring.receive(&mut phone.store, space, seq, e).unwrap());
            }
            assert!(phase1 || changed[1], "its own commit brings a key: what waits to be sealed goes now");
            w.post(&mut [&mut phone, &mut laptop, &mut b1], vec![]);
            let newest = laptop.ring.log(space).unwrap().epoch();
            assert_eq!(newest, if phase1 { n + 1 } else { n + 2 });
            for d in [&phone, &b1] {
                assert_eq!(key(d, space, newest), key(&laptop, space, newest));
                assert_eq!(d.ring.current(space).unwrap().epoch, newest, "it seals again");
            }
            assert_eq!(phone.ring.mls_uploads(), vec![], "it owes no tree of a lost epoch");
            assert_eq!(key(&phone, space, n + 1).is_some(), phase1);
            // And the group goes on, whoever commits.
            let next = rotate(&phone, space, false);
            w.log.extend(next);
            for d in [&mut phone, &mut laptop, &mut b1] {
                w.catch_up(d);
                assert_eq!(d.ring.current(space).unwrap().epoch, newest + 1);
            }
            assert_eq!(key(&phone, space, newest + 1), key(&laptop, space, newest + 1));
            assert_eq!(key(&b1, space, newest + 1), key(&laptop, space, newest + 1));
        }
    }

    fn commits(events: &[Vec<u8>]) -> bool {
        events.iter().any(|e| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Mls(_))))
    }

    /// The devices sync, join and commit what is due, a few times over; then all seal under one epoch's key.
    fn settle(w: &mut World, devs: &mut [&mut Dev], what: &str) {
        for _ in 0..4 {
            for d in devs.iter_mut() {
                w.catch_up(d);
                d.ring.caught_up(&mut d.store, w.space).unwrap();
                w.catch_up(d);
            }
            for i in 0..devs.len() {
                let joins = w.fetch(&mut [&mut *devs[i]]);
                w.post(devs, joins);
                if let Some(due) = devs[i].ring.mls_commit_events(w.space, 0).unwrap() {
                    w.post(devs, due);
                }
            }
        }
        let newest = devs[0].ring.log(w.space).unwrap().epoch();
        for (i, d) in devs.iter().enumerate() {
            let held = d.ring.current(w.space).map(|k| k.epoch);
            assert_eq!(held, Some(newest), "device {i} seals under the newest epoch, {what}");
            assert_eq!(key(d, w.space, newest), key(devs[0], w.space, newest), "{what}");
        }
    }

    /// Alice's phone and laptop, Bob's device and Carol's in an MLS group; `disk` keeps the phone's store. The phone
    /// removed Bob, a restore lost that, and the laptop started an epoch with Bob still in.
    fn a_lost_removal(disk: &Disk) -> (World, [Dev; 4], SignPublic, Arc<AccountKeys>) {
        let [alice, bob, carol] = [(); 3].map(|()| Arc::new(AccountKeys::generate().unwrap()));
        let (mut phone, mut laptop, mut b1, mut c1) = (disk.open(&alice), dev(&alice), dev(&bob), dev(&carol));
        let space = SpaceId::new_v7(9);
        let mut w = World { space, trees: BTreeMap::new(), log: phone.ring.create_events(space, 1).unwrap() };
        w.catch_up(&mut phone);
        for who in [&b1, &c1] {
            let add = phone.ring.add_events(space, &who.ring.card().unwrap(), 2).unwrap();
            w.post(&mut [&mut phone], add);
        }
        for d in [&mut laptop, &mut b1, &mut c1] {
            w.log.push(d.ring.device_event(1).unwrap());
        }
        let mut all = [&mut phone, &mut laptop, &mut b1, &mut c1];
        w.post(&mut all, vec![]);
        post_packages(&mut w, &mut all[1..]);
        w.catch_up(all[0]);
        let switch = all[0].ring.switch_events(space).unwrap().unwrap();
        w.post(&mut all, switch);
        settle(&mut w, &mut all, "before");

        let (backup, trees) = (w.log.len(), w.trees.clone());
        let removal = phone.ring.remove_events(space, bob.identity_public()).unwrap();
        assert!(commits(&removal));
        w.post(&mut [&mut phone], removal);
        w.log.truncate(backup);
        w.trees = trees;
        let again = rotate(&laptop, space, false);
        w.post(&mut [&mut laptop, &mut b1, &mut c1], again);
        (w, [phone, laptop, b1, c1], bob.identity_public(), alice)
    }

    /// The phone removes Bob again on the restored server's log. Its group is on an epoch that log lost, so the
    /// removal carries no commit, which nobody could follow: it is a phase-1 rotation, and the group goes on.
    #[test]
    fn a_removal_made_again_after_a_restore_keeps_the_group_together() {
        let disk = Disk::new();
        let (mut w, [mut phone, mut laptop, b1, mut c1], bob, _) = a_lost_removal(&disk);
        let space = w.space;
        restored(&mut w, &mut phone);
        assert_eq!(phone.ring.removal_requests(), vec![(space, bob)]);
        let removal = phone.ring.remove_events(space, bob).unwrap();
        assert!(!commits(&removal));
        w.post(&mut [&mut laptop, &mut c1], removal);
        settle(&mut w, &mut [&mut phone, &mut laptop, &mut c1], "after the removal");
        let next = rotate(&phone, space, false);
        assert!(commits(&next), "the phone commits again");
        w.post(&mut [&mut phone, &mut laptop, &mut c1], next);
        settle(&mut w, &mut [&mut phone, &mut laptop, &mut c1], "after its next commit");
        let newest = laptop.ring.log(space).unwrap().epoch();
        assert!(key(&b1, space, newest).is_none());
    }

    /// A commit the phone posted on the restored server's log before it took that log as its own stays kept: when it
    /// comes back the phone moves to its group and uploads the tree, so the others can join.
    #[test]
    fn a_commit_posted_on_the_branch_stays_when_the_branch_is_taken() {
        let disk = Disk::new();
        let (mut w, [mut phone, mut laptop, _, mut c1], bob, _) = a_lost_removal(&disk);
        let space = w.space;
        // Built before it knew of the restore, for the epoch after the lost one.
        let built: Vec<_> = rotate(&phone, space, false).split_off(1);
        restored(&mut w, &mut phone);
        let mut removal = phone.ring.remove_events(space, bob).unwrap();
        removal.truncate(2);
        removal.extend(built);
        assert!(phone.ring.mls_keep(&mut phone.store, space, &removal).unwrap());
        w.post(&mut [&mut phone], removal);
        phone.ring.caught_up(&mut phone.store, space).unwrap();
        w.catch_up(&mut phone);
        let newest = phone.ring.log(space).unwrap().epoch();
        assert!(w.trees.contains_key(&newest), "its tree is at the server");
        settle(&mut w, &mut [&mut phone, &mut laptop, &mut c1], "once it is taken");
    }

    /// The phone's store fails while it takes the restored server's log: it takes it at the next handshake, also
    /// after a restart.
    #[test]
    fn a_failed_write_while_taking_the_branch_is_made_up_for_at_the_next_handshake() {
        for write in [
            "INSERT ON _ts_key_mls",
            "DELETE ON _ts_key_epoch",
            "INSERT ON _ts_meta WHEN NEW.k = 'key:received-wraps'",
            "INSERT ON _ts_meta WHEN NEW.k = 'key:restore-set-aside'",
            "DELETE ON _ts_key_member",
            "INSERT ON _ts_key_member",
        ] {
            for restarts in [false, true] {
                let what = format!("{write}, restarts: {restarts}");
                let disk = Disk::new();
                let (mut w, [mut phone, mut laptop, _, mut c1], bob, alice) = a_lost_removal(&disk);
                let space = w.space;
                restored(&mut w, &mut phone);
                let removal = phone.ring.remove_events(space, bob).unwrap();
                w.post(&mut [&mut laptop, &mut c1], removal);
                disk.fail(write);
                let mut failed = 0;
                while let Some(e) = w.log.get(phone.ring.key_cursor(space).unwrap().0 as usize) {
                    let seq = Seq(phone.ring.key_cursor(space).unwrap().0 + 1);
                    failed += u32::from(phone.ring.receive(&mut phone.store, space, seq, e).is_err());
                }
                disk.heal();
                assert_eq!(failed, 1, "{what}");
                if restarts {
                    drop(phone);
                    phone = disk.open(&alice);
                }
                assert!(phone.ring.current(space).is_none(), "{what}: it seals nothing yet");
                Keyring::granted(&phone.ring, &mut phone.store, &[listed(space)]).unwrap();
                w.catch_up(&mut phone);
                phone.ring.caught_up(&mut phone.store, space).unwrap();
                assert!(phone.ring.current(space).is_some(), "{what}: with nothing new from the others");
                settle(&mut w, &mut [&mut phone, &mut laptop, &mut c1], &what);
                let kept = phone.store.keyring_secret("restore-set-aside").unwrap();
                assert!(kept.is_some_and(|k| !k.is_empty()), "the lost epoch's key stays kept, {what}");
            }
        }
    }

    /// How far a device is with a restored server's log is stored with the event that says so: when that write fails and
    /// the app restarts, it reads the event again. At each event of a removal made again on the server's branch (and as
    /// the device takes the branch, its cursor back at 0), and of one the members post back.
    #[test]
    fn a_failed_write_while_reading_a_restored_servers_log_loses_no_entry() {
        for relayed in [false, true] {
            let mut failures = 0;
            for at in 0.. {
                let disk = Disk::new();
                let (mut w, [mut phone, mut laptop, _, mut c1], bob, alice) = a_lost_removal(&disk);
                let space = w.space;
                let have;
                if relayed {
                    // The laptop's epoch is the one a second restore loses; the phone has read it.
                    restored(&mut w, &mut phone);
                    let removal = phone.ring.remove_events(space, bob).unwrap();
                    w.post(&mut [&mut phone, &mut laptop, &mut c1], removal.clone());
                    phone.ring.caught_up(&mut phone.store, space).unwrap();
                    w.catch_up(&mut phone);
                    let back = w.log.len() - removal.len();
                    w.log.truncate(back);
                    restored(&mut w, &mut phone);
                    have = back;
                    let relay = phone.ring.relay_events(space).unwrap().unwrap();
                    assert_eq!(relay.len(), 2, "the removal and its epoch");
                    w.log.extend(relay);
                } else {
                    restored(&mut w, &mut phone);
                    have = w.log.len();
                    let removal = phone.ring.remove_events(space, bob).unwrap();
                    w.post(&mut [&mut laptop, &mut c1], removal);
                }
                let cursor = if at == 0 { 0 } else { have + at };
                if cursor > w.log.len() {
                    break;
                }
                disk.fail(&format!(
                    "INSERT ON _ts_meta WHEN NEW.k = 'key:restore-resync' \
                     AND (SELECT max(cursor) FROM _ts_key_space) = {cursor}"
                ));
                // Up to the head, and the end of the pull's answer.
                loop {
                    let have = phone.ring.key_cursor(space).unwrap().0;
                    let (next, seq) = (w.log.get(have as usize), Seq(have + 1));
                    let failed = match next {
                        Some(e) => phone.ring.receive(&mut phone.store, space, seq, e).is_err(),
                        None => phone.ring.caught_up(&mut phone.store, space).is_err(),
                    };
                    if failed {
                        failures += 1;
                        disk.heal();
                        drop(phone);
                        phone = disk.open(&alice);
                        Keyring::granted(&phone.ring, &mut phone.store, &[listed(space)]).unwrap();
                    } else if next.is_none() {
                        break;
                    }
                }
                let what = format!("at {cursor}, relayed: {relayed}");
                assert!(!phone.ring.resyncs(space), "{what}: in step");
                if relayed {
                    assert!(phone.ring.current(space).is_some(), "{what}: it seals again");
                    assert!(phone.ring.wrap_spaces().contains(&space), "{what}: the keys go back too");
                } else {
                    settle(&mut w, &mut [&mut phone, &mut laptop, &mut c1], &what);
                }
            }
            // Each of the two entries; and taking the branch, and the end of the answer that reads it again.
            assert_eq!(failures, if relayed { 2 } else { 4 }, "relayed: {relayed}");
        }
    }

    /// Bob's device read a restored server's log to its head, and the store fails as it notes that the space is in step:
    /// the keys it was given still go back to the server, also when the app restarts in between.
    #[test]
    fn a_failed_write_at_the_end_of_a_restored_servers_log_forgets_no_key() {
        for restarts in [false, true] {
            for name in ["restore-resync", "restore-wraps"] {
                let what = format!("{name}, restarts: {restarts}");
                let bob = Arc::new(AccountKeys::generate().unwrap());
                let (mut w, _, mut b1, disk) = with_store_on_disk(&bob);
                let space = w.space;
                w.fetch(&mut [&mut b1]);
                let account = teisync_foundation::AccountId::from_bytes([1; 16]);
                b1.store.set_grants(account, &[listed(space)]).unwrap();
                b1.ring.restore(&mut b1.store).unwrap();
                w.catch_up(&mut b1);
                assert_eq!(b1.ring.wrap_spaces(), []);
                disk.fail(&format!("INSERT ON _ts_meta WHEN NEW.k = 'key:{name}'"));
                assert!(b1.ring.caught_up(&mut b1.store, space).is_err(), "{what}");
                disk.heal();
                if restarts {
                    drop(b1);
                    b1 = disk.open(&bob);
                }
                assert_eq!(b1.ring.resyncing(), [space], "{what}: not in step yet");
                b1.ring.caught_up(&mut b1.store, space).unwrap();
                for reopened in [false, true] {
                    if reopened {
                        drop(b1);
                        b1 = disk.open(&bob);
                    }
                    assert!(!b1.ring.resyncs(space), "{what}");
                    assert_eq!(b1.ring.wrap_spaces(), [space], "{what}: its keys go back");
                    assert_eq!(b1.ring.recert_spaces(), [space], "{what}: and its certificate");
                }
            }
        }
    }

    /// A phone whose log forks from a restored server's takes the server's in the middle of a pull's answer, and reads it
    /// from the start on the same connection. As it does when the events come one by one.
    #[test]
    fn a_device_that_takes_the_servers_log_during_a_pull_reads_it_from_the_start() {
        use crate::{Action as Do, Event, Incoming, Outgoing, SyncEngine};
        for live in [false, true] {
            let disk = Disk::new();
            let (mut w, [mut phone, mut laptop, _, mut c1], bob, alice) = a_lost_removal(&disk);
            let space = w.space;
            restored(&mut w, &mut phone);
            let have = phone.ring.key_cursor(space).unwrap();
            let removal = phone.ring.remove_events(space, bob).unwrap();
            w.post(&mut [&mut laptop, &mut c1], removal);
            drop(phone);
            let Dev { ring, mut store } = disk.open(&alice);
            let ring = Arc::new(ring);
            store.note_backend_epoch([0; 16]).unwrap();
            let mut engine = SyncEngine::new(1).with_keyring(ring.clone());
            let head = Seq(w.log.len() as u64);
            let after = |from: Seq| {
                w.log.iter().enumerate().skip(from.0 as usize).map(|(i, e)| {
                    let seq = Seq(i as u64 + 1);
                    Event::Received(Incoming::KeyEvent { space, seq, prev: Seq(i as u64), payload: e.clone() })
                })
            };
            let welcome = Incoming::Welcome {
                server_ms: 1,
                account: teisync_foundation::AccountId::from_bytes([1; 16]),
                spaces: vec![listed(space)],
                feed: None,
                backend_epoch: [0; 16],
            };
            let mut events =
                std::collections::VecDeque::from([Event::Start, Event::Connected, Event::Received(welcome)]);
            if live {
                events.extend(after(have));
            } else {
                events.push_back(Event::Received(Incoming::KeyPoke { space, seq: head }));
            }
            let mut pulls = Vec::new();
            while let Some(ev) = events.pop_front() {
                for a in engine.handle(&mut store, 1, ev).unwrap() {
                    if let Do::Send(Outgoing::PullKeys { after: from, .. }) = a {
                        pulls.push(from);
                        assert!(pulls.len() < 5, "{pulls:?}");
                        events.extend(after(from));
                        let end = Incoming::KeyEvent { space, seq: head, prev: head, payload: Vec::new() };
                        events.push_back(Event::Received(end));
                    }
                }
            }
            assert_eq!(pulls, if live { vec![Seq::ZERO] } else { vec![have, Seq::ZERO] });
            assert_eq!(ring.key_cursor(space), Some(head), "live: {live}");
            assert!(ring.current(space).is_some(), "it seals again, live: {live}");
        }
    }
}
