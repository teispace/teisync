//! A space's MLS group on mls-rs (#186, `docs/research/mls-spike.md`): the [`MlsGroup`] the key log drives.
//!
//! - **Suite.** `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (0x0003, [`SUITE`]) on aws-lc-rs. Post-quantum
//!   protection comes from the scheduled phase-1 rotation mixed into every MLS epoch key ([`crate::mls::epoch_key`]).
//! - **Leaves are devices.** A leaf's credential is a certificate of the device by its account (an MLS basic
//!   credential whose identifier is [`DeviceCert::to_bytes`]; teisync makes a format-1 one, without the ML-KEM key
//!   MLS doesn't use, which keeps a leaf about 1.2 KB smaller), and its signature key is the device signing key the
//!   certificate names. Every
//!   leaf that enters the tree is checked ([`Identity`]): the certificate verifies under its account, and certifies
//!   the leaf's signature key. A leaf's identity for MLS is its account and device.
//! - **Plaintext handshakes.** Commits are `PublicMessage`s with their proposals by value and always an update path
//!   (the key log signs and orders them; teisync sends no MLS application messages). Welcomes and group infos leave
//!   the ratchet tree out: it travels on its own channel ([`RsGroup::tree`]).
//! - **State.** [`RsGroup::save`] is the group's state without its ratchet tree, as opaque bytes for the device's key
//!   store; the tree is stored apart, in pages of [`TREE_PAGE_NODES`] nodes ([`RsGroup::tree_pages`]), so a commit
//!   rewrites only the pages it changed instead of the whole tree (megabytes at 12,500 leaves).
//! - **Inspect, check, apply.** [`MlsGroup::inspect_commit`] processes the commit on a copy of the group and reads
//!   what changed from the leaves before and after; teisync checks that against the membership log
//!   ([`crate::mls::check_commit`]); [`MlsGroup::apply_commit`] then takes the copy.

use std::sync::Mutex;

use mls_rs::client_builder::{
    BaseConfig, IntoConfigOutput, WithCryptoProvider, WithGroupStateStorage, WithIdentityProvider, WithKeyPackageRepo,
    WithMlsRules,
};
use mls_rs::error::IntoAnyError;
use mls_rs::identity::basic::BasicCredential;
use mls_rs::identity::{Credential, CredentialType, SigningIdentity};
use mls_rs::mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs::mls_rules::{CommitOptions, DefaultMlsRules};
use mls_rs::storage_provider::in_memory::{InMemoryGroupStateStorage, InMemoryKeyPackageStorage};
use mls_rs::time::MlsTime;
use mls_rs::{CipherSuite, Client, ExtensionList, Group, GroupStateStorage, IdentityProvider, MlsMessage};
use mls_rs_core::group::GroupState;
use mls_rs_core::identity::MemberValidationContext;
use mls_rs_core::key_package::KeyPackageData;
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use teisync_foundation::SpaceId;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::keys::{DeviceCert, DeviceKeys, SignPublic};
use crate::mls::{CommitInfo, Leaf, MlsGroup};
use crate::prim::{Secret32, sha256};

/// The RFC 9420 ciphersuite: `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`.
pub const SUITE: u16 = 0x0003;

const CIPHER_SUITE: CipherSuite = CipherSuite::CURVE25519_CHACHA;

/// How many tree nodes one stored page of the ratchet tree holds.
pub const TREE_PAGE_NODES: usize = 32;

type Config = IntoConfigOutput<
    WithMlsRules<
        DefaultMlsRules,
        WithCryptoProvider<
            AwsLcCryptoProvider,
            WithIdentityProvider<
                Identity,
                WithGroupStateStorage<
                    InMemoryGroupStateStorage,
                    WithKeyPackageRepo<InMemoryKeyPackageStorage, BaseConfig>,
                >,
            >,
        >,
    >,
>;

fn mls_err<E>(_: E) -> CryptoError {
    CryptoError::Malformed("MLS")
}

/// The MLS group id of a space's group: the space id, then the space epoch the group started at (a space may switch
/// to MLS, back, and to MLS again: each switch makes a new group).
pub fn group_id(space: SpaceId, start: u32) -> Vec<u8> {
    [space.as_bytes().as_slice(), &start.to_be_bytes()].concat()
}

/// Why the identity check refused a leaf.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct IdentityError(&'static str);

impl IntoAnyError for IdentityError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}

/// The leaf a signing identity names: its credential is a device certificate that verifies, and that certifies the
/// identity's signature key.
pub fn leaf_of(si: &SigningIdentity) -> Result<Leaf, CryptoError> {
    let (leaf, sign) = leaf_unchecked(si)?;
    let cert = cert_of(si)?;
    let (device, public) = cert.verify()?;
    if device != leaf.device || public.sign != sign || si.signature_key.as_bytes() != sign.0 {
        return Err(CryptoError::Malformed("an MLS leaf whose key its certificate doesn't name"));
    }
    Ok(leaf)
}

fn cert_of(si: &SigningIdentity) -> Result<DeviceCert, CryptoError> {
    match &si.credential {
        Credential::Basic(b) => DeviceCert::from_bytes(&b.identifier),
        _ => Err(CryptoError::Malformed("an MLS credential that isn't a device certificate")),
    }
}

/// The leaf and its certified signing key, read without checking the certificate's signature (it was checked when
/// the leaf entered the tree).
fn leaf_unchecked(si: &SigningIdentity) -> Result<(Leaf, SignPublic), CryptoError> {
    let cert = cert_of(si)?;
    let (device, sign) = cert.unverified_device();
    Ok((Leaf { account: cert.account, device }, sign))
}

/// The MLS identity provider: leaves are certified devices.
#[derive(Clone, Copy, Debug, Default)]
pub struct Identity;

impl IdentityProvider for Identity {
    type Error = IdentityError;

    fn validate_member(
        &self,
        signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _context: MemberValidationContext<'_>,
    ) -> Result<(), Self::Error> {
        leaf_of(signing_identity).map(|_| ()).map_err(|_| IdentityError("a leaf without a valid device certificate"))
    }

    fn validate_external_sender(
        &self,
        _signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _extensions: Option<&ExtensionList>,
    ) -> Result<(), Self::Error> {
        Err(IdentityError("no external senders"))
    }

    fn identity(&self, signing_identity: &SigningIdentity, _: &ExtensionList) -> Result<Vec<u8>, Self::Error> {
        // The credential's bytes as they are: mls-rs asks for every leaf's identity when it checks a tree (a joiner's,
        // an add's), so reading certificates here made joins quadratic in the leaves. A device's credential bytes don't
        // change (a format-1 certificate with a fixed time, deterministic signatures), and teisync's own checks find a
        // device twice by its account and id (`mls::check_commit`).
        match &signing_identity.credential {
            Credential::Basic(b) => Ok(b.identifier.clone()),
            _ => Err(IdentityError("a leaf without a device certificate")),
        }
    }

    fn valid_successor(
        &self,
        predecessor: &SigningIdentity,
        successor: &SigningIdentity,
        _: &ExtensionList,
    ) -> Result<bool, Self::Error> {
        // An external commit may take out only the joining device's own earlier leaf.
        let (Ok((a, _)), Ok((b, _))) = (leaf_unchecked(predecessor), leaf_unchecked(successor)) else {
            return Ok(false);
        };
        Ok(a == b)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![CredentialType::BASIC]
    }
}

/// The leaf a key package (MLS bytes) is for, its certificate checked. Members read the key packages devices post
/// in the key log with it before they add one.
pub fn key_package_leaf(message: &[u8]) -> Result<Leaf, CryptoError> {
    let m = MlsMessage::from_bytes(message).map_err(mls_err)?;
    let kp = m.into_key_package().ok_or(CryptoError::Malformed("not an MLS key package"))?;
    if kp.cipher_suite != CIPHER_SUITE {
        return Err(CryptoError::Malformed("a key package of another ciphersuite"));
    }
    leaf_of(kp.signing_identity())
}

/// Checks a key package (MLS bytes) as far as a member can before adding it: [`key_package_leaf`], and that it hasn't
/// expired at `now_ms` (Unix ms). Its signature is checked when a commit adds it; a package that fails there is
/// dropped ([`RsGroup::commit`] reports which).
pub fn check_key_package(message: &[u8], now_ms: u64) -> Result<Leaf, CryptoError> {
    let leaf = key_package_leaf(message)?;
    let m = MlsMessage::from_bytes(message).map_err(mls_err)?;
    let kp = m.into_key_package().ok_or(CryptoError::Malformed("not an MLS key package"))?;
    let expires = kp.expiration().map_err(mls_err)?.seconds_since_epoch();
    if expires.saturating_mul(1000) < now_ms {
        return Err(CryptoError::Malformed("an expired key package"));
    }
    Ok(leaf)
}

/// Whether `welcome` (MLS bytes) carries the group's secrets for the key package whose secret is `secret` (from
/// [`MlsDevice::key_package`]): a welcome to other devices (of the same account, or to everyone added at once) doesn't
/// open here.
pub fn welcome_for(welcome: &[u8], secret: &[u8]) -> bool {
    let Ok((id, _)) = <(Vec<u8>, KeyPackageData)>::mls_decode(&mut &*secret) else { return false };
    let Ok(m) = MlsMessage::from_bytes(welcome) else { return false };
    m.welcome_key_package_references().iter().any(|r| r.as_ref() == id.as_slice())
}

/// A key package of this device, made by [`MlsDevice::key_package`].
pub struct KeyPackageOut {
    /// The MLS `KeyPackage` message, to post in the key log.
    pub message: Vec<u8>,
    /// Its private keys, to keep (sealed) until a welcome uses them.
    pub secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for KeyPackageOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPackageOut").field("message", &self.message.len()).finish_non_exhaustive()
    }
}

/// What a commit made by [`RsGroup::commit`] produced, to post with the epoch's `Rotate`.
#[derive(Clone, Debug)]
pub struct Committed {
    /// The commit (`PublicMessage`).
    pub commit: Vec<u8>,
    /// The welcome for the devices it adds (one for all of them), if any.
    pub welcome: Option<Vec<u8>>,
    /// The group info of the new epoch, for external joins.
    pub group_info: Vec<u8>,
}

/// This device as an MLS client: its certificate as the credential, its signing key as the leaf's.
pub struct MlsDevice {
    leaf: Leaf,
    identity: SigningIdentity,
    signer: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for MlsDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsDevice").field("device", &self.leaf.device).finish_non_exhaustive()
    }
}

fn rules() -> DefaultMlsRules {
    DefaultMlsRules::new().with_commit_options(
        CommitOptions::new()
            .with_path_required(true)
            .with_ratchet_tree_extension(false)
            .with_single_welcome_message(true)
            .with_allow_external_commit(true)
            .with_always_out_of_band_ratchet_tree(true),
    )
}

impl MlsDevice {
    /// The MLS client of a device with `keys` and `cert` (its certificate, which must certify `keys`).
    pub fn new(keys: &DeviceKeys, cert: &DeviceCert) -> Result<Self, CryptoError> {
        let (device, public) = cert.verify()?;
        let sign = keys.sign_public();
        if public.sign != sign {
            return Err(CryptoError::Malformed("a certificate for another device key"));
        }
        let credential = BasicCredential::new(cert.to_bytes()?).into_credential();
        let identity = SigningIdentity::new(credential, sign.0.to_vec().into());
        let signer = Zeroizing::new([keys.seeds().0.expose().as_slice(), &sign.0].concat());
        Ok(Self { leaf: Leaf { account: cert.account, device }, identity, signer })
    }

    /// This device's leaf.
    pub fn leaf(&self) -> Leaf {
        self.leaf
    }

    fn client(&self, key_packages: InMemoryKeyPackageStorage, storage: InMemoryGroupStateStorage) -> Client<Config> {
        Client::builder()
            .key_package_repo(key_packages)
            .group_state_storage(storage)
            .identity_provider(Identity)
            .crypto_provider(AwsLcCryptoProvider::new())
            .mls_rules(rules())
            .signing_identity(self.identity.clone(), self.signer.to_vec().into(), CIPHER_SUITE)
            .build()
    }

    /// A new key package, for others to add this device to a group with (valid for the library's default lifetime
    /// from now, by the system clock).
    pub fn key_package(&self) -> Result<KeyPackageOut, CryptoError> {
        let kps = InMemoryKeyPackageStorage::new();
        let client = self.client(kps.clone(), InMemoryGroupStateStorage::new());
        let message =
            client.generate_key_package_message(ExtensionList::new(), ExtensionList::new(), None).map_err(mls_err)?;
        let (id, data) = kps.key_packages().pop().ok_or(CryptoError::Malformed("MLS key package"))?;
        let mut secret = Zeroizing::new(Vec::new());
        (id, data).mls_encode(&mut secret).map_err(mls_err)?;
        Ok(KeyPackageOut { message: message.to_bytes().map_err(mls_err)?, secret })
    }

    /// A new group of this device alone, for `space`'s MLS keys from space epoch `start` on.
    pub fn create(&self, space: SpaceId, start: u32) -> Result<RsGroup, CryptoError> {
        let storage = InMemoryGroupStateStorage::new();
        let client = self.client(InMemoryKeyPackageStorage::new(), storage.clone());
        let group = client
            .create_group_with_id(group_id(space, start), ExtensionList::new(), ExtensionList::new(), None)
            .map_err(mls_err)?;
        Ok(RsGroup::new(group, storage))
    }

    /// Joins a group from a welcome to this device's key package (`secret`, from [`MlsDevice::key_package`]), with
    /// the group's ratchet tree at the welcome's epoch (fetched apart).
    pub fn join(&self, welcome: &[u8], tree: &[u8], secret: &[u8]) -> Result<RsGroup, CryptoError> {
        let kps = InMemoryKeyPackageStorage::new();
        let (id, data) = <(Vec<u8>, KeyPackageData)>::mls_decode(&mut &*secret)
            .map_err(|_| CryptoError::Malformed("MLS key package secret"))?;
        kps.insert(id, data);
        let storage = InMemoryGroupStateStorage::new();
        let client = self.client(kps, storage.clone());
        let welcome = MlsMessage::from_bytes(welcome).map_err(mls_err)?;
        let tree = mls_rs::group::ExportedTree::from_bytes(tree).map_err(mls_err)?;
        let (group, _) = client.join_group(Some(tree), &welcome, None).map_err(mls_err)?;
        Ok(RsGroup::new(group, storage))
    }

    /// Joins a group by an external commit, from its newest group info and ratchet tree. `stale`: this device's
    /// earlier leaf, still in the group (its state was lost), which the commit takes out. Returns the group (at the
    /// commit's epoch, once the key log accepts the commit) and the commit to post.
    pub fn join_external(&self, group_info: &[u8], tree: &[u8]) -> Result<(RsGroup, Vec<u8>), CryptoError> {
        let storage = InMemoryGroupStateStorage::new();
        let client = self.client(InMemoryKeyPackageStorage::new(), storage.clone());
        let info = MlsMessage::from_bytes(group_info).map_err(mls_err)?;
        let tree = mls_rs::group::ExportedTree::from_bytes(tree).map_err(mls_err)?.into_owned();
        let stale = tree
            .roster()
            .members_iter()
            .find(|m| leaf_unchecked(&m.signing_identity).is_ok_and(|(l, _)| l == self.leaf));
        let mut b = client.external_commit_builder().map_err(mls_err)?.with_tree_data(tree);
        if let Some(m) = stale {
            b = b.with_removal(m.index);
        }
        let (group, commit) = b.build(info).map_err(mls_err)?;
        Ok((RsGroup::new(group, storage), commit.to_bytes().map_err(mls_err)?))
    }

    /// Loads a group from its state ([`RsGroup::save`]) and its ratchet tree ([`RsGroup::tree_pages`], joined).
    pub fn load(&self, state: &[u8], tree: &[u8]) -> Result<RsGroup, CryptoError> {
        let (id, data) =
            <(Vec<u8>, Vec<u8>)>::mls_decode(&mut &*state).map_err(|_| CryptoError::Malformed("MLS group state"))?;
        let mut storage = InMemoryGroupStateStorage::new();
        storage.write(GroupState { id: id.clone(), data: data.into() }, Vec::new(), Vec::new()).map_err(mls_err)?;
        let client = self.client(InMemoryKeyPackageStorage::new(), storage.clone());
        let tree = mls_rs::group::ExportedTree::from_bytes(tree).map_err(mls_err)?;
        let group = client.load_group_with_ratchet_tree(&id, tree).map_err(mls_err)?;
        Ok(RsGroup::new(group, storage))
    }
}

/// A commit read on a copy of the group, kept until it is applied.
struct Inspected {
    hash: [u8; 32],
    /// The commit removes this device: the copy stays at the old epoch.
    removed: bool,
    group: Box<Group<Config>>,
    info: CommitInfo,
}

/// A space's MLS group on this device.
pub struct RsGroup {
    group: Group<Config>,
    /// A commit removed this device.
    removed: bool,
    storage: InMemoryGroupStateStorage,
    inspected: Mutex<Option<Inspected>>,
}

impl std::fmt::Debug for RsGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsGroup").field("epoch", &self.group.current_epoch()).finish_non_exhaustive()
    }
}

fn leaves_of(group: &Group<Config>) -> Vec<(u32, Leaf)> {
    group
        .roster()
        .members_iter()
        .filter_map(|m| leaf_unchecked(&m.signing_identity).ok().map(|(l, _)| (m.index, l)))
        .collect()
}

impl RsGroup {
    fn new(group: Group<Config>, storage: InMemoryGroupStateStorage) -> Self {
        Self { group, storage, removed: false, inspected: Mutex::new(None) }
    }

    /// Whether a commit removed this device from the group.
    pub fn removed(&self) -> bool {
        self.removed
    }

    /// The group's MLS epoch.
    pub fn mls_epoch(&self) -> u64 {
        self.group.current_epoch()
    }

    /// The MLS group id ([`group_id`]).
    pub fn group_id(&self) -> &[u8] {
        self.group.group_id()
    }

    /// This device's leaf in the group.
    pub fn own_leaf(&self) -> Result<Leaf, CryptoError> {
        let si = self.group.current_member_signing_identity().map_err(mls_err)?;
        leaf_unchecked(si).map(|(l, _)| l)
    }

    /// How many leaves the group has.
    pub fn leaf_count(&self) -> usize {
        self.group.roster().members_iter().count()
    }

    /// A commit that adds the devices of `adds` (key packages, MLS bytes) and removes `removes`, with an update path
    /// for this device. It stays pending here: the group moves to the next epoch when the key log brings the commit
    /// back ([`MlsGroup::inspect_commit`], [`MlsGroup::apply_commit`]), or drops it ([`Self::clear_pending`]).
    pub fn commit(&mut self, adds: &[Vec<u8>], removes: &[Leaf]) -> Result<Committed, CryptoError> {
        let leaves = leaves_of(&self.group);
        self.group.clear_pending_commit();
        let mut b = self.group.commit_builder();
        for kp in adds {
            b = b.add_member(MlsMessage::from_bytes(kp).map_err(mls_err)?).map_err(mls_err)?;
        }
        for leaf in removes {
            let (index, _) =
                leaves.iter().find(|(_, l)| l == leaf).ok_or(CryptoError::Malformed("a leaf not in the group"))?;
            b = b.remove_member(*index).map_err(mls_err)?;
        }
        let out = b.build().map_err(mls_err)?;
        let group_info = match &out.external_commit_group_info {
            Some(g) => g.to_bytes().map_err(mls_err)?,
            None => return Err(CryptoError::Malformed("MLS commit without a group info")),
        };
        let welcome = out.welcome_messages.first().map(MlsMessage::to_bytes).transpose().map_err(mls_err)?;
        Ok(Committed { commit: out.commit_message.to_bytes().map_err(mls_err)?, welcome, group_info })
    }

    /// The group as it will be once the commit made here ([`Self::commit`]) is applied: its exporter gives the next
    /// epoch's key before the key log brings the commit back (for the commit's chain link and the epoch's policy).
    pub fn next_epoch(&self) -> Result<RsGroup, CryptoError> {
        let mut next = self.group.clone();
        next.apply_pending_commit().map_err(mls_err)?;
        Ok(RsGroup::new(next, self.storage.clone()))
    }

    /// How many HPKE encryptions a commit from this device makes now: the sizes of the resolutions of its copath
    /// (RFC 9420 §7.9 and appendix C). About one per level in a warm tree; up to every other leaf in a cold one
    /// (straight after a bulk add, or after removals blanked paths).
    pub fn commit_fanout(&self) -> usize {
        let tree = self.group.export_tree();
        let nodes = tree.nodes();
        let mut x = 2 * self.group.current_member_index() as usize;
        let mut total = 0;
        if nodes.len() < 2 {
            return 0;
        }
        let root = (1usize << (usize::BITS - 1 - nodes.len().leading_zeros())) - 1;
        while x != root {
            let p = tree_parent(x);
            let sibling = if x < p { tree_right(p) } else { tree_left(p) };
            total += resolution(nodes, sibling);
            x = p;
        }
        total
    }

    /// Whether this device warms its block of the tree: it holds the first occupied leaf of its block of
    /// [`WARM_BLOCK`] leaves, and the block's root node is blank (or has gathered more than half a block of unmerged
    /// leaves). Its empty commit with an update path fills the block's root and the nodes above it, so a commit from
    /// any other block then encrypts to that block once instead of to each of its leaves (spike §3.3). After a switch
    /// or a bulk add that is about one commit per block; afterwards commits fan out to about one node per level plus
    /// the committer's own block ([`Self::commit_fanout`]).
    pub fn warm_up_due(&self) -> bool {
        let me = self.group.current_member_index();
        let block = me / WARM_BLOCK;
        let first = self.group.roster().members_iter().map(|m| m.index).filter(|i| i / WARM_BLOCK == block).min();
        if first != Some(me) || self.leaf_count() <= 1 {
            return false;
        }
        let tree = self.group.export_tree();
        let nodes = tree.nodes();
        // The block's root: the ancestor of this leaf at the block's level, or the tree's root in a smaller tree.
        let level = WARM_BLOCK.trailing_zeros();
        let mut x = 2 * me as usize;
        let root = (1usize << (usize::BITS - 1 - nodes.len().leading_zeros())) - 1;
        while tree_level(x) < level && x != root {
            x = tree_parent(x);
        }
        match nodes.get(x) {
            Some(Some(mls_rs::group::Node::Parent(p))) => p.unmerged_leaves.len() > WARM_BLOCK as usize / 2,
            Some(Some(mls_rs::group::Node::Leaf(_))) => false,
            _ => true,
        }
    }

    /// Drops a commit made here that the key log didn't take.
    pub fn clear_pending(&mut self) {
        self.group.clear_pending_commit();
    }

    /// The group info of the current epoch, for external joins.
    pub fn group_info(&self) -> Result<Vec<u8>, CryptoError> {
        self.group.group_info_message_allowing_ext_commit(false).map_err(mls_err)?.to_bytes().map_err(mls_err)
    }

    /// The public ratchet tree of the current epoch (MLS bytes), for joiners.
    pub fn tree(&self) -> Result<Vec<u8>, CryptoError> {
        self.group.export_tree().to_bytes().map_err(mls_err)
    }

    /// The ratchet tree in pages of [`TREE_PAGE_NODES`] nodes, for the key store: a commit changes the pages of its
    /// path and of the leaves it adds or removes, so only those are written again. [`join_tree_pages`] joins them.
    pub fn tree_pages(&self) -> Result<Vec<Vec<u8>>, CryptoError> {
        let tree = self.group.export_tree();
        let mut pages = Vec::new();
        let mut page = Vec::new();
        for (i, node) in tree.nodes().iter().enumerate() {
            node.mls_encode(&mut page).map_err(mls_err)?;
            if (i + 1) % TREE_PAGE_NODES == 0 {
                pages.push(std::mem::take(&mut page));
            }
        }
        if !page.is_empty() {
            pages.push(page);
        }
        Ok(pages)
    }

    /// The group's state without its ratchet tree, for the key store (seal it: it holds the epoch's secrets).
    pub fn save(&mut self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.group.write_to_storage_without_ratchet_tree().map_err(mls_err)?;
        let id = self.group.group_id().to_vec();
        let data = self.storage.state(&id).map_err(mls_err)?.ok_or(CryptoError::Malformed("MLS group state"))?;
        let mut out = Zeroizing::new(Vec::new());
        (id, data.to_vec()).mls_encode(&mut out).map_err(mls_err)?;
        Ok(out)
    }
}

/// The leaves of a block that one device warms ([`RsGroup::warm_up_due`]).
pub const WARM_BLOCK: u32 = 64;

/// The fan-out above which a block's first device sends an empty commit with an update path, which fills its path
/// so later commits encrypt to about one node per level (spike §3.3: a cold commit at 12,500 leaves is about 1 MB
/// with the classic suite).
pub const WARM_FANOUT: usize = 2 * WARM_BLOCK as usize;

fn tree_level(x: usize) -> u32 {
    x.trailing_ones()
}

fn tree_left(x: usize) -> usize {
    x ^ (1 << (tree_level(x) - 1))
}

fn tree_right(x: usize) -> usize {
    x ^ (3 << (tree_level(x) - 1))
}

fn tree_parent(x: usize) -> usize {
    let k = tree_level(x);
    let b = (x >> (k + 1)) & 1;
    (x | (1 << k)) ^ (b << (k + 1))
}

fn resolution(nodes: &[Option<mls_rs::group::Node>], x: usize) -> usize {
    match nodes.get(x) {
        Some(Some(mls_rs::group::Node::Parent(p))) => 1 + p.unmerged_leaves.len(),
        Some(Some(mls_rs::group::Node::Leaf(_))) => 1,
        _ if tree_level(x) == 0 => 0,
        _ => resolution(nodes, tree_left(x)) + resolution(nodes, tree_right(x)),
    }
}

/// The hash a key store keeps of a tree page, to tell which pages a commit changed.
pub fn page_hash(page: &[u8]) -> [u8; 32] {
    sha256(&[page])
}

/// Joins the pages of [`RsGroup::tree_pages`] into the tree's MLS bytes.
pub fn join_tree_pages(pages: &[Vec<u8>]) -> Vec<u8> {
    let len: usize = pages.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(len + 4);
    // An MLS vector: its length in bytes as a variable-length integer (RFC 9420 §2.1.2), then the nodes.
    match len {
        0..=0x3f => out.push(len as u8),
        0x40..=0x3fff => out.extend_from_slice(&(0x4000 | len as u16).to_be_bytes()),
        _ => out.extend_from_slice(&(0x8000_0000 | len as u32).to_be_bytes()),
    }
    for p in pages {
        out.extend_from_slice(p);
    }
    out
}

impl MlsGroup for RsGroup {
    fn leaves(&self) -> Vec<Leaf> {
        leaves_of(&self.group).into_iter().map(|(_, l)| l).collect()
    }

    fn inspect_commit(&self, commit: &[u8]) -> Result<CommitInfo, CryptoError> {
        let hash = sha256(&[commit]);
        let mut cached = self.inspected.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(i) = cached.as_ref().filter(|i| i.hash == hash) {
            return Ok(i.info.clone());
        }
        let before = leaves_of(&self.group);
        let mut copy = Box::new(self.group.clone());
        let message = MlsMessage::from_bytes(commit).map_err(mls_err)?;
        let received = copy.process_incoming_message(message).map_err(mls_err)?;
        let mls_rs::group::ReceivedMessage::Commit(d) = received else {
            return Err(CryptoError::Malformed("not an MLS commit"));
        };
        let (new_epoch, self_removed) = match d.effect {
            mls_rs::group::CommitEffect::NewEpoch(e) => (e, false),
            mls_rs::group::CommitEffect::Removed { new_epoch, .. } => (new_epoch, true),
            mls_rs::group::CommitEffect::ReInit(_) => return Err(CryptoError::Malformed("an MLS reinit")),
        };
        let after = leaves_of(&copy);
        let committer = if d.is_external {
            after.iter().find(|(i, _)| *i == d.committer)
        } else {
            before.iter().find(|(i, _)| *i == d.committer)
        }
        .map(|(_, l)| *l)
        .ok_or(CryptoError::Malformed("an MLS commit from an unknown leaf"))?;
        let mut adds = Vec::new();
        let mut removes = Vec::new();
        for p in &new_epoch.applied_proposals {
            match &p.proposal {
                mls_rs::group::proposal::Proposal::Add(a) => {
                    adds.push(leaf_unchecked(a.key_package().signing_identity())?.0);
                }
                mls_rs::group::proposal::Proposal::Remove(r) => {
                    let leaf = before.iter().find(|(i, _)| *i == r.to_remove()).map(|(_, l)| *l);
                    removes.push(leaf.ok_or(CryptoError::Malformed("an MLS remove of an empty leaf"))?);
                }
                _ => {}
            }
        }
        if d.is_external {
            adds.push(committer);
        }
        let info = CommitInfo { committer, external: d.is_external, adds, removes };
        *cached = Some(Inspected { hash, group: copy, info: info.clone(), removed: self_removed });
        Ok(info)
    }

    fn apply_commit(&mut self, commit: &[u8]) -> Result<(), CryptoError> {
        self.inspect_commit(commit)?;
        let hash = sha256(&[commit]);
        let taken = self.inspected.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let i = taken.filter(|i| i.hash == hash).ok_or(CryptoError::Malformed("MLS commit"))?;
        if i.removed {
            // Out of the group: it keeps no state of the new epoch, and exports nothing any more.
            self.removed = true;
            return Ok(());
        }
        self.group = *i.group;
        Ok(())
    }

    fn export_secret(&self, label: &str, context: &[u8]) -> Result<Secret32, CryptoError> {
        if self.removed {
            return Err(CryptoError::Chain("this device was removed from the group"));
        }
        let s = self.group.export_secret(label.as_bytes(), context, 32).map_err(mls_err)?;
        let bytes: [u8; 32] = s.as_bytes().try_into().map_err(|_| CryptoError::Malformed("MLS exporter"))?;
        Ok(Secret32(bytes))
    }
}

#[cfg(test)]
mod tests {
    use teisync_foundation::DeviceId;

    use super::*;
    use crate::keys::{AccountKeys, EpochKey};
    use crate::membership::{Action, GroupKeys, Log};
    use crate::mls::{ChainLink, MlsEvent, MlsKind, apply_commit, check_leaves, epoch_key};

    struct Dev {
        mls: MlsDevice,
        kp: KeyPackageOut,
    }

    fn device(account: &AccountKeys, n: u8) -> Dev {
        let keys = DeviceKeys::generate().unwrap();
        let cert = account.certify(DeviceId::from_bytes([n; 16]), &keys.public(), 1);
        let mls = MlsDevice::new(&keys, &cert).unwrap();
        let kp = mls.key_package().unwrap();
        Dev { mls, kp }
    }

    fn step(log: &mut Log, who: &AccountKeys, a: Action) {
        let e = log.sign(who, a).unwrap();
        log.apply(e).unwrap();
    }

    fn event(log: &Log, who: &AccountKeys, kind: MlsKind, message: Vec<u8>) -> MlsEvent {
        MlsEvent::new(who, log.space().unwrap(), log.epoch(), kind, message).unwrap()
    }

    fn commit_kind(prev: Option<ChainLink>) -> MlsKind {
        MlsKind::Commit { external: false, prev }
    }

    #[test]
    fn devices_switch_join_by_welcome_and_derive_one_key() {
        let space = SpaceId::new_v7(9);
        let (alice, bob) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        step(&mut log, &alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 });
        step(&mut log, &alice, Action::Rotate { epoch: 1 });
        let anchor = EpochKey::generate(space, 1).unwrap();
        let (a1, b1, b2) = (device(&alice, 1), device(&bob, 1), device(&bob, 2));
        assert_eq!(key_package_leaf(&b1.kp.message).unwrap(), b1.mls.leaf());

        // The switch: Alice's device makes the group and adds Bob's two devices from their key packages.
        step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Mls { suite: SUITE } });
        step(&mut log, &alice, Action::Rotate { epoch: 2 });
        let mut ga = a1.mls.create(space, 2).unwrap();
        let out = ga.commit(&[b1.kp.message.clone(), b2.kp.message.clone()], &[]).unwrap();
        let ev = event(&log, &alice, commit_kind(None), out.commit.clone());
        let key = apply_commit(&mut ga, &log, &ev, |_| true, &anchor).unwrap();
        assert_eq!(ga.leaf_count(), 3);
        // The tree travels apart, in pages.
        let pages = ga.tree_pages().unwrap();
        let tree = join_tree_pages(&pages);
        assert_eq!(tree, ga.tree().unwrap());
        let welcome = out.welcome.unwrap();
        let mut gb1 = b1.mls.join(&welcome, &tree, &b1.kp.secret).unwrap();
        let gb2 = b2.mls.join(&welcome, &tree, &b2.kp.secret).unwrap();
        check_leaves(&log, &gb1.leaves(), |_| true).unwrap();
        for g in [&gb1, &gb2] {
            assert_eq!(epoch_key(g, space, 2, &anchor).unwrap().secret(), key.secret());
        }
        // A device the welcome doesn't name can't join with it.
        let b3 = device(&bob, 3);
        assert!(b3.mls.join(&welcome, &tree, &b3.kp.secret).is_err());

        // Bob's laptop removes his phone (his own account's device): every remaining device follows.
        step(&mut log, &bob, Action::Rotate { epoch: 3 });
        let out = gb1.commit(&[], &[b2.mls.leaf()]).unwrap();
        let link = ChainLink::seal(&EpochKey::generate(space, 3).unwrap(), &key).unwrap();
        let ev = event(&log, &bob, commit_kind(Some(link)), out.commit);
        let k3 = apply_commit(&mut ga, &log, &ev, |_| true, &anchor).unwrap();
        // Bob's laptop applies its own commit when the key log brings it back.
        assert_eq!(apply_commit(&mut gb1, &log, &ev, |_| true, &anchor).unwrap().secret(), k3.secret());
        assert_eq!(ga.leaves().len(), 2);
        assert!(!ga.leaves().contains(&b2.mls.leaf()));

        // State and tree saved apart load into a group that exports the same key.
        let pages_before = ga.tree_pages().unwrap();
        let state = ga.save().unwrap();
        let again = a1.mls.load(&state, &join_tree_pages(&pages_before)).unwrap();
        assert_eq!(epoch_key(&again, space, 3, &anchor).unwrap().secret(), k3.secret());
        assert_eq!(again.leaves(), ga.leaves());
    }

    #[test]
    fn commits_that_disagree_with_the_log_are_refused_and_leave_the_group_as_it_was() {
        let space = SpaceId::new_v7(10);
        let (alice, bob, carol) =
            (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        step(&mut log, &alice, Action::Add { account: bob.identity_public(), boxk: bob.box_public(), role: 2 });
        step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Mls { suite: SUITE } });
        step(&mut log, &alice, Action::Rotate { epoch: 1 });
        let anchor = EpochKey::generate(space, 0).unwrap();
        let (a1, b1, c1) = (device(&alice, 1), device(&bob, 1), device(&carol, 1));
        let mut ga = a1.mls.create(space, 1).unwrap();
        let out = ga.commit(std::slice::from_ref(&b1.kp.message), &[]).unwrap();
        let ev = event(&log, &alice, commit_kind(None), out.commit);
        apply_commit(&mut ga, &log, &ev, |_| true, &anchor).unwrap();
        let mut gb = b1.mls.join(&out.welcome.unwrap(), &ga.tree().unwrap(), &b1.kp.secret).unwrap();
        // Bob adds Carol, whom the log doesn't name: Alice's device refuses it and stays at its epoch.
        step(&mut log, &bob, Action::Rotate { epoch: 2 });
        let out = gb.commit(std::slice::from_ref(&c1.kp.message), &[]).unwrap();
        let ev = event(&log, &bob, commit_kind(None), out.commit);
        let before = ga.mls_epoch();
        assert_eq!(
            apply_commit(&mut ga, &log, &ev, |_| true, &anchor).err(),
            Some(CryptoError::Chain("the commit adds a device the log doesn't name"))
        );
        assert_eq!(ga.mls_epoch(), before);
        assert_eq!(ga.leaves().len(), 2);
        gb.clear_pending();
        // A key package whose certificate names another key isn't one.
        let other = DeviceKeys::generate().unwrap();
        let cert = carol.certify(DeviceId::from_bytes([7; 16]), &other.public(), 1);
        assert!(MlsDevice::new(&DeviceKeys::generate().unwrap(), &cert).is_err());
    }

    #[test]
    fn an_accepted_invitee_joins_by_an_external_commit() {
        let space = SpaceId::new_v7(11);
        let (alice, carol) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let mut log = Log::genesis(space, &alice).unwrap();
        step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Mls { suite: SUITE } });
        step(&mut log, &alice, Action::Rotate { epoch: 1 });
        let anchor = EpochKey::generate(space, 0).unwrap();
        let a1 = device(&alice, 1);
        let mut ga = a1.mls.create(space, 1).unwrap();
        let out = ga.commit(&[], &[]).unwrap();
        apply_commit(&mut ga, &log, &event(&log, &alice, commit_kind(None), out.commit), |_| true, &anchor).unwrap();
        // Carol accepts an invitation, then her device joins from the newest group info and tree.
        let invite = Action::Invite { account: carol.identity_public(), boxk: carol.box_public(), role: 2 };
        step(&mut log, &alice, invite);
        step(&mut log, &carol, Action::Accept);
        step(&mut log, &carol, Action::Rotate { epoch: 2 });
        let c1 = device(&carol, 1);
        let (gc, commit) = c1.mls.join_external(&ga.group_info().unwrap(), &ga.tree().unwrap()).unwrap();
        let ev = event(&log, &carol, MlsKind::Commit { external: true, prev: None }, commit);
        let key = apply_commit(&mut ga, &log, &ev, |_| true, &anchor).unwrap();
        assert!(ga.leaves().contains(&c1.mls.leaf()));
        assert_eq!(epoch_key(&gc, space, 2, &anchor).unwrap().secret(), key.secret());
    }

    #[test]
    fn a_commit_rewrites_few_tree_pages() {
        let space = SpaceId::new_v7(12);
        let alice = AccountKeys::generate().unwrap();
        let mut log = Log::genesis(space, &alice).unwrap();
        let others: Vec<AccountKeys> = (0..60).map(|_| AccountKeys::generate().unwrap()).collect();
        for o in &others {
            step(&mut log, &alice, Action::Add { account: o.identity_public(), boxk: o.box_public(), role: 2 });
        }
        let a1 = device(&alice, 1);
        let mut ga = a1.mls.create(space, 1).unwrap();
        let devices: Vec<Dev> = others.iter().map(|o| device(o, 1)).collect();
        let kps: Vec<Vec<u8>> = devices.iter().map(|d| d.kp.message.clone()).collect();
        let bulk = ga.commit(&kps, &[]).unwrap();
        ga.group.apply_pending_commit().unwrap();
        // Straight after the bulk add a member's commit encrypts to about every other leaf; once it committed, to
        // about one node per level.
        let d = &devices[40];
        let mut g = d.mls.join(&bulk.welcome.unwrap(), &ga.tree().unwrap(), &d.kp.secret).unwrap();
        let cold = ga.commit_fanout();
        assert!(cold > 30, "cold: {cold}");
        // The block's first leaf, the creator, filled the block's root with its own commit: nothing to warm.
        assert!(!ga.warm_up_due() && !g.warm_up_due());
        // Once a device of the other half committed, the creator's commits encrypt to that half once.
        let out = g.commit(&[], &[]).unwrap();
        ga.group.process_incoming_message(MlsMessage::from_bytes(&out.commit).unwrap()).unwrap();
        assert!(ga.commit_fanout() + 20 < cold, "warm: {} cold: {cold}", ga.commit_fanout());
        let before = ga.tree_pages().unwrap();
        ga.commit(&[], &[devices[40].mls.leaf()]).unwrap();
        ga.group.apply_pending_commit().unwrap();
        let after = ga.tree_pages().unwrap();
        let changed = before.iter().zip(&after).filter(|(a, b)| a != b).count();
        assert!(before.len() >= 4, "{} pages", before.len());
        assert!(changed < before.len(), "{changed} of {} pages changed", before.len());
    }
}
