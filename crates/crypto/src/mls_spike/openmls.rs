//! The spike on OpenMLS 0.10 (RustCrypto or libcrux provider). See the parent module for the scenario.
//!
//! OpenMLS keeps every piece of a member's state (the group, the tree, its own leaf and path keys, key package
//! private keys, the signer if asked) in the provider's `StorageProvider`, a key-value store of opaque bytes. The
//! spike uses `openmls_memory_storage::MemoryStorage`, a `HashMap<Vec<u8>, Vec<u8>>`, so the bytes that a commit
//! writes and the size of a member's state can be read straight off the map.

use std::collections::HashMap;
use std::time::Instant;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, LeafNodeIndex, LeafNodeParameters, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
    PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolMessage, RatchetTreeIn, StagedWelcome, Welcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::OpenMlsProvider;

use super::{
    EPOCH_LABEL, Exercise, Measurement, Params, SpikeError, Suite, Tree, epoch_context, err, median, warm_committers,
};

/// The crypto provider under OpenMLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// `openmls_rust_crypto` (RustCrypto: dalek, chacha20poly1305, hpke-rs on RustCrypto, ml-kem).
    #[cfg(feature = "mls-spike-openmls")]
    RustCrypto,
    /// `openmls_libcrux_crypto` (libcrux, formally verified primitives).
    #[cfg(feature = "mls-spike-openmls-libcrux")]
    Libcrux,
}

impl Provider {
    fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "mls-spike-openmls")]
            Self::RustCrypto => "OpenMLS 0.10 + RustCrypto",
            #[cfg(feature = "mls-spike-openmls-libcrux")]
            Self::Libcrux => "OpenMLS 0.10 + libcrux",
        }
    }
}

/// The ciphersuite of a [`Suite`] in OpenMLS.
pub fn ciphersuite(suite: Suite) -> Ciphersuite {
    match suite {
        Suite::Classic => Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        Suite::PostQuantum => Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
    }
}

/// Runs the scenario of the parent module.
pub fn measure(provider: Provider, params: Params) -> Result<Measurement, SpikeError> {
    match provider {
        #[cfg(feature = "mls-spike-openmls")]
        Provider::RustCrypto => run::<openmls_rust_crypto::OpenMlsRustCrypto>(provider, params),
        #[cfg(feature = "mls-spike-openmls-libcrux")]
        Provider::Libcrux => run::<openmls_libcrux_crypto::Provider>(provider, params),
    }
}

/// A small group's whole life: create, add, remove, every member's epoch key, state saved and loaded.
pub fn exercise(provider: Provider, suite: Suite) -> Result<Exercise, SpikeError> {
    match provider {
        #[cfg(feature = "mls-spike-openmls")]
        Provider::RustCrypto => exercise_on::<openmls_rust_crypto::OpenMlsRustCrypto>(suite),
        #[cfg(feature = "mls-spike-openmls-libcrux")]
        Provider::Libcrux => exercise_on::<openmls_libcrux_crypto::Provider>(suite),
    }
}

/// A device: its provider (crypto and storage), signer and credential.
struct Device<P> {
    provider: P,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

impl<P: OpenMlsProvider<StorageProvider = MemoryStorage> + Default> Device<P> {
    fn new(cs: Ciphersuite, id: usize) -> Result<Self, SpikeError> {
        let signer = SignatureKeyPair::new(cs.signature_algorithm()).map_err(err)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new((id as u64).to_be_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self { provider: P::default(), signer, credential })
    }

    fn key_package(&self, cs: Ciphersuite) -> Result<KeyPackage, SpikeError> {
        let bundle =
            KeyPackage::builder().build(cs, &self.provider, &self.signer, self.credential.clone()).map_err(err)?;
        Ok(bundle.key_package().clone())
    }

    fn join(&self, config: &MlsGroupJoinConfig, welcome: &[u8], tree: &[u8]) -> Result<MlsGroup, SpikeError> {
        let welcome = welcome_in(welcome)?;
        let tree = RatchetTreeIn::tls_deserialize_exact(tree).map_err(err)?;
        StagedWelcome::new_from_welcome(&self.provider, config, welcome, Some(tree))
            .map_err(err)?
            .into_group(&self.provider)
            .map_err(err)
    }

    fn state(&self) -> HashMap<Vec<u8>, Vec<u8>> {
        self.provider.storage().values.read().map(|v| v.clone()).unwrap_or_default()
    }
}

fn welcome_in(bytes: &[u8]) -> Result<Welcome, SpikeError> {
    match MlsMessageIn::tls_deserialize_exact(bytes).map_err(err)?.extract() {
        MlsMessageBodyIn::Welcome(w) => Ok(w),
        _ => Err(SpikeError("not a Welcome".into())),
    }
}

fn protocol_in(bytes: &[u8]) -> Result<ProtocolMessage, SpikeError> {
    match MlsMessageIn::tls_deserialize_exact(bytes).map_err(err)?.extract() {
        MlsMessageBodyIn::PublicMessage(m) => Ok(m.into()),
        MlsMessageBodyIn::PrivateMessage(m) => Ok(m.into()),
        _ => Err(SpikeError("not a protocol message".into())),
    }
}

fn out_bytes(m: &MlsMessageOut) -> Result<Vec<u8>, SpikeError> {
    m.to_bytes().map_err(err)
}

/// Processes and merges a commit someone else made.
fn apply<P: OpenMlsProvider>(group: &mut MlsGroup, provider: &P, commit: &[u8]) -> Result<(), SpikeError> {
    let processed = group.process_message(provider, protocol_in(commit)?).map_err(err)?;
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            group.merge_staged_commit(provider, *staged).map_err(err)
        }
        _ => Err(SpikeError("expected a commit".into())),
    }
}

fn tree_bytes(group: &MlsGroup) -> Result<Vec<u8>, SpikeError> {
    group.export_ratchet_tree().tls_serialize_detached().map_err(err)
}

fn config(cs: Ciphersuite) -> MlsGroupCreateConfig {
    // Commits as PublicMessage: the server can check them against the membership log, and they carry nothing
    // secret beyond the HPKE ciphertexts. The ratchet tree travels next to a Welcome, not inside it.
    MlsGroupCreateConfig::builder()
        .ciphersuite(cs)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .max_past_epochs(0)
        .build()
}

fn bytes_written(before: &HashMap<Vec<u8>, Vec<u8>>, after: &HashMap<Vec<u8>, Vec<u8>>) -> usize {
    after.iter().filter(|(k, v)| before.get(*k) != Some(*v)).map(|(k, v)| k.len() + v.len()).sum()
}

fn state_size(state: &HashMap<Vec<u8>, Vec<u8>>) -> usize {
    state.iter().map(|(k, v)| k.len() + v.len()).sum()
}

#[allow(clippy::too_many_lines)]
fn run<P>(provider: Provider, params: Params) -> Result<Measurement, SpikeError>
where
    P: OpenMlsProvider<StorageProvider = MemoryStorage> + Default,
{
    let cs = ciphersuite(params.suite);
    let config = config(cs);
    let n = params.leaves;
    let receiver = n - 1;
    let warm = if params.tree == Tree::Warm { warm_committers(n, params.removed) } else { Vec::new() };
    // Devices that act get their own provider; the rest are a "crowd" sharing one storage, since only their key
    // packages are needed.
    let mut tracked: Vec<usize> = warm.clone();
    tracked.push(receiver);

    let started = Instant::now();
    let creator = Device::<P>::new(cs, 0)?;
    let mut group =
        MlsGroup::new(&creator.provider, &creator.signer, &config, creator.credential.clone()).map_err(err)?;
    let crowd = P::default();
    let mut members: HashMap<usize, Device<P>> = HashMap::new();
    let mut key_packages = Vec::with_capacity(n - 1);
    for i in 1..n {
        let device = Device::<P>::new(cs, i)?;
        if tracked.contains(&i) {
            key_packages.push(device.key_package(cs)?);
            members.insert(i, device);
        } else {
            let bundle =
                KeyPackage::builder().build(cs, &crowd, &device.signer, device.credential.clone()).map_err(err)?;
            key_packages.push(bundle.key_package().clone());
        }
    }
    let key_package_bytes = key_packages
        .first()
        .map(|k| k.tls_serialize_detached().map(|b| b.len()))
        .transpose()
        .map_err(err)?
        .unwrap_or_default();
    let (_, welcome, _) = group.add_members(&creator.provider, &creator.signer, &key_packages).map_err(err)?;
    group.merge_pending_commit(&creator.provider).map_err(err)?;
    let welcome = out_bytes(&welcome)?;
    let tree = tree_bytes(&group)?;
    let mut groups: HashMap<usize, MlsGroup> = HashMap::new();
    for (&i, device) in &members {
        groups.insert(i, device.join(config.join_config(), &welcome, &tree)?);
    }

    // Warm-up: one update commit from each subtree off leaf 0's path; everyone tracked processes it.
    for &c in &warm {
        let (Some(device), Some(g)) = (members.get(&c), groups.get_mut(&c)) else {
            return Err(SpikeError(format!("warm committer {c} missing")));
        };
        let commit =
            g.self_update(&device.provider, &device.signer, LeafNodeParameters::default()).map_err(err)?.into_commit();
        g.merge_pending_commit(&device.provider).map_err(err)?;
        let commit = out_bytes(&commit)?;
        apply(&mut group, &creator.provider, &commit)?;
        for (&j, other) in &mut groups {
            if j != c {
                let d = members.get(&j).ok_or_else(|| SpikeError("member missing".into()))?;
                apply(other, &d.provider, &commit)?;
            }
        }
    }
    let build = started.elapsed();

    // The measured remove: leaves 1..=removed, one account's devices.
    let removed: Vec<LeafNodeIndex> = (1..=params.removed).map(|i| LeafNodeIndex::new(i as u32)).collect();
    let mut timings = Vec::with_capacity(params.samples);
    let mut commit = None;
    for s in 0..params.samples.max(1) {
        let t = Instant::now();
        let (c, _, _) = group.remove_members(&creator.provider, &creator.signer, &removed).map_err(err)?;
        timings.push(t.elapsed());
        if s + 1 < params.samples {
            group.clear_pending_commit(creator.provider.storage()).map_err(err)?;
        } else {
            commit = Some(c);
        }
    }
    let commit = commit.ok_or_else(|| SpikeError("no commit".into()))?;
    let before = creator.state();
    let t = Instant::now();
    group.merge_pending_commit(&creator.provider).map_err(err)?;
    let merge = t.elapsed();
    let after = creator.state();
    let commit = out_bytes(&commit)?;

    let (Some(rd), Some(rg)) = (members.get(&receiver), groups.get_mut(&receiver)) else {
        return Err(SpikeError("receiver missing".into()));
    };
    let t = Instant::now();
    apply(rg, &rd.provider, &commit)?;
    let process = t.elapsed();
    let ours = group.export_secret(creator.provider.crypto(), EPOCH_LABEL, &epoch_context(1), 32).map_err(err)?;
    let theirs = rg.export_secret(rd.provider.crypto(), EPOCH_LABEL, &epoch_context(1), 32).map_err(err)?;
    if ours.as_slice() != theirs.as_slice() {
        return Err(SpikeError("epoch keys differ".into()));
    }

    let group_info = group.export_group_info(creator.provider.crypto(), &creator.signer, false).map_err(err)?;
    let group_info_bytes = out_bytes(&group_info)?.len();
    let tree_bytes = tree_bytes(&group)?.len();

    // An account of `added` devices joins: the add commit and its Welcome.
    let mut new_kps = Vec::with_capacity(params.added);
    for i in 0..params.added {
        new_kps.push(Device::<P>::new(cs, n + i)?.key_package(cs)?);
    }
    let (add_commit, add_welcome, _) = group.add_members(&creator.provider, &creator.signer, &new_kps).map_err(err)?;
    group.clear_pending_commit(creator.provider.storage()).map_err(err)?;

    Ok(Measurement {
        library: provider.name(),
        suite_id: u16::from(cs),
        params,
        build,
        commit: median(timings),
        merge,
        process,
        commit_bytes: commit.len(),
        add_commit_bytes: out_bytes(&add_commit)?.len(),
        welcome_bytes: out_bytes(&add_welcome)?.len(),
        group_info_bytes,
        tree_bytes,
        key_package_bytes,
        state_bytes: state_size(&after),
        state_write_bytes: bytes_written(&before, &after),
        state_without_tree_bytes: None,
    })
}

fn exercise_on<P>(suite: Suite) -> Result<Exercise, SpikeError>
where
    P: OpenMlsProvider<StorageProvider = MemoryStorage> + Default,
{
    let cs = ciphersuite(suite);
    let config = config(cs);
    let devices: Vec<Device<P>> = (0..4).map(|i| Device::<P>::new(cs, i)).collect::<Result<_, _>>()?;
    let [creator, rest @ ..] = devices.as_slice() else {
        return Err(SpikeError("no devices".into()));
    };
    let mut group =
        MlsGroup::new(&creator.provider, &creator.signer, &config, creator.credential.clone()).map_err(err)?;
    let kps = rest.iter().map(|d| d.key_package(cs)).collect::<Result<Vec<_>, _>>()?;
    let (_, welcome, _) = group.add_members(&creator.provider, &creator.signer, &kps).map_err(err)?;
    group.merge_pending_commit(&creator.provider).map_err(err)?;
    let welcome = out_bytes(&welcome)?;
    let tree = tree_bytes(&group)?;
    let mut groups =
        rest.iter().map(|d| d.join(config.join_config(), &welcome, &tree)).collect::<Result<Vec<_>, _>>()?;

    // Device 1 removes device 3 (the last one); devices 0 and 2 process the commit.
    let (Some(g1), Some(d1)) = (groups.first_mut(), rest.first()) else {
        return Err(SpikeError("no member".into()));
    };
    let (commit, _, _) = g1.remove_members(&d1.provider, &d1.signer, &[LeafNodeIndex::new(3)]).map_err(err)?;
    g1.merge_pending_commit(&d1.provider).map_err(err)?;
    let commit = out_bytes(&commit)?;
    apply(&mut group, &creator.provider, &commit)?;
    let (Some(g2), Some(d2)) = (groups.get_mut(1), rest.get(1)) else {
        return Err(SpikeError("no member".into()));
    };
    apply(g2, &d2.provider, &commit)?;
    groups.truncate(2);

    // Device 2 updates its own leaf (a commit with a path); everyone applies it. Then the GroupInfo an external
    // joiner would use. Both are here so the size probe links the code paths phase 2 needs.
    let (Some(g2), Some(d2)) = (groups.get_mut(1), rest.get(1)) else {
        return Err(SpikeError("no member".into()));
    };
    let update = g2.self_update(&d2.provider, &d2.signer, LeafNodeParameters::default()).map_err(err)?.into_commit();
    g2.merge_pending_commit(&d2.provider).map_err(err)?;
    let update = out_bytes(&update)?;
    apply(&mut group, &creator.provider, &update)?;
    if let (Some(g1), Some(d1)) = (groups.first_mut(), rest.first()) {
        apply(g1, &d1.provider, &update)?;
    }
    out_bytes(&group.export_group_info(creator.provider.crypto(), &creator.signer, true).map_err(err)?)?;

    let ctx = epoch_context(group.epoch().as_u64());
    let key = |g: &MlsGroup, p: &P| -> Result<[u8; 32], SpikeError> {
        let s = g.export_secret(p.crypto(), EPOCH_LABEL, &ctx, 32).map_err(err)?;
        s.as_slice().try_into().map_err(err)
    };
    let epoch_key = key(&group, &creator.provider)?;
    for (g, d) in groups.iter().zip(rest) {
        if key(g, &d.provider)? != epoch_key {
            return Err(SpikeError("members disagree on the epoch key".into()));
        }
    }

    // Device 2's whole state as opaque key-value bytes, loaded into a fresh provider.
    let state = d2.state();
    let state_bytes = state_size(&state);
    let fresh = P::default();
    {
        let mut values = fresh.storage().values.write().map_err(|_| SpikeError("storage lock".into()))?;
        values.extend(state);
    }
    let group_id = groups.get(1).map(|g| g.group_id().clone()).ok_or_else(|| SpikeError("no member".into()))?;
    let loaded = MlsGroup::load(fresh.storage(), &group_id)
        .map_err(err)?
        .ok_or_else(|| SpikeError("state not found after reload".into()))?;
    if key(&loaded, &fresh)? != epoch_key {
        return Err(SpikeError("reloaded state exports another key".into()));
    }
    Ok(Exercise { epoch_key, epoch: group.epoch().as_u64(), state_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn providers() -> Vec<Provider> {
        vec![
            #[cfg(feature = "mls-spike-openmls")]
            Provider::RustCrypto,
            #[cfg(feature = "mls-spike-openmls-libcrux")]
            Provider::Libcrux,
        ]
    }

    #[test]
    fn every_member_derives_the_same_epoch_key_and_state_round_trips() {
        for p in providers() {
            for suite in [Suite::Classic, Suite::PostQuantum] {
                let e = exercise(p, suite).unwrap_or_else(|e| panic!("{p:?} {suite:?}: {e}"));
                assert_eq!(e.epoch, 3);
                assert!(e.state_bytes > 0);
            }
        }
    }

    #[test]
    fn small_groups_measure_cold_and_warm() {
        for p in providers() {
            for tree in [Tree::Cold, Tree::Warm] {
                let params = Params { leaves: 40, removed: 3, added: 3, tree, suite: Suite::Classic, samples: 2 };
                let m = measure(p, params).unwrap_or_else(|e| panic!("{p:?} {tree:?}: {e}"));
                assert!(m.commit_bytes > 0 && m.welcome_bytes > 0 && m.group_info_bytes > 0);
                assert!(m.state_write_bytes > 0 && m.state_bytes >= m.state_write_bytes);
            }
        }
    }
}
