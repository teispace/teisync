//! The mls-rs side of the spike (mls-rs 0.58, AWS Labs), on aws-lc-rs or RustCrypto.
//!
//! Choices, so the numbers compare with the OpenMLS module:
//!
//! - **Commits are PublicMessages.** The crate builds mls-rs without its `private_message` feature, so every
//!   handshake message is a signed plaintext (there is no other option without that feature). The key log signs
//!   and orders commits anyway, and the server can then check a commit against the membership log.
//! - **The ratchet tree travels out of band** (`ratchet_tree_extension: false`): Welcome and GroupInfo sizes are
//!   without the tree, and `tree_bytes` is the tree on its own.
//! - **Every commit carries a path** (`path_required: true`), so the warm-up commits fill the tree.
//! - **State** goes to mls-rs's in-memory [`InMemoryGroupStateStorage`], which stores what mls-rs hands its
//!   `GroupStateStorage` trait: one opaque snapshot per group (the whole tree included) plus opaque prior-epoch
//!   records.

use std::collections::BTreeMap;
use std::time::Instant;

use mls_rs::client_builder::MlsConfig;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::mls_rules::{CommitOptions, DefaultMlsRules};
use mls_rs::storage_provider::in_memory::InMemoryGroupStateStorage;
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, ExtensionList, Group, GroupStateStorage, MlsMessage,
};

use super::{
    EPOCH_LABEL, Exercise, Measurement, Params, SpikeError, Suite, Tree, epoch_context, err, median, warm_committers,
};

/// The crypto provider mls-rs runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// `mls-rs-crypto-awslc` (aws-lc-rs, the crate's TLS provider), with its `post-quantum` feature.
    #[cfg(feature = "mls-spike-mlsrs-awslc")]
    AwsLc,
    /// `mls-rs-crypto-rustcrypto` (RustCrypto crates). No post-quantum suite.
    #[cfg(feature = "mls-spike-mlsrs-rustcrypto")]
    RustCrypto,
}

impl Provider {
    /// Every provider this build has.
    pub fn all() -> Vec<Self> {
        vec![
            #[cfg(feature = "mls-spike-mlsrs-awslc")]
            Self::AwsLc,
            #[cfg(feature = "mls-spike-mlsrs-rustcrypto")]
            Self::RustCrypto,
        ]
    }

    fn label(self) -> &'static str {
        match self {
            #[cfg(feature = "mls-spike-mlsrs-awslc")]
            Self::AwsLc => "mls-rs 0.58 + aws-lc-rs",
            #[cfg(feature = "mls-spike-mlsrs-rustcrypto")]
            Self::RustCrypto => "mls-rs 0.58 + RustCrypto",
        }
    }
}

/// The mls-rs code point for a [`Suite`].
pub fn cipher_suite(suite: Suite) -> Result<CipherSuite, SpikeError> {
    match suite {
        Suite::Classic => Ok(CipherSuite::CURVE25519_CHACHA),
        // `ML_KEM_768_X25519` exists only with mls-rs-core's `post-quantum` feature, which the aws-lc provider's
        // `post-quantum` feature turns on.
        #[cfg(feature = "mls-spike-mlsrs-awslc")]
        Suite::PostQuantum => Ok(CipherSuite::ML_KEM_768_X25519),
        #[cfg(not(feature = "mls-spike-mlsrs-awslc"))]
        Suite::PostQuantum => Err(SpikeError("mls-rs has a post-quantum suite only with mls-rs-crypto-awslc".into())),
    }
}

/// Runs the scenario of the module docs of [`super`] on mls-rs.
pub fn measure(provider: Provider, params: Params) -> Result<Measurement, SpikeError> {
    let suite = cipher_suite(params.suite)?;
    match provider {
        #[cfg(feature = "mls-spike-mlsrs-awslc")]
        Provider::AwsLc => run(&mls_rs_crypto_awslc::AwsLcCryptoProvider::new(), provider.label(), suite, params),
        #[cfg(feature = "mls-spike-mlsrs-rustcrypto")]
        Provider::RustCrypto => {
            run(&mls_rs_crypto_rustcrypto::RustCryptoProvider::new(), provider.label(), suite, params)
        }
    }
}

/// A 4-device group: create, add three, remove one, check that every remaining member exports the same epoch key,
/// and that a member's state saved by one client loads in a fresh one.
pub fn exercise(provider: Provider, suite: Suite) -> Result<Exercise, SpikeError> {
    let suite = cipher_suite(suite)?;
    match provider {
        #[cfg(feature = "mls-spike-mlsrs-awslc")]
        Provider::AwsLc => exercise_on(&mls_rs_crypto_awslc::AwsLcCryptoProvider::new(), suite),
        #[cfg(feature = "mls-spike-mlsrs-rustcrypto")]
        Provider::RustCrypto => exercise_on(&mls_rs_crypto_rustcrypto::RustCryptoProvider::new(), suite),
    }
}

/// A client for leaf `id`: its own signature key, a basic credential naming the leaf, its own storage.
fn client<P: CryptoProvider + Clone>(
    crypto: &P,
    suite: CipherSuite,
    id: usize,
    storage: InMemoryGroupStateStorage,
) -> Result<Client<impl MlsConfig + use<P>>, SpikeError> {
    let cs = crypto
        .cipher_suite_provider(suite)
        .ok_or_else(|| SpikeError(format!("cipher suite {} not supported", suite.raw_value())))?;
    let (secret, public) = cs.signature_key_generate().map_err(err)?;
    let credential = BasicCredential::new(format!("leaf {id}").into_bytes()).into_credential();
    let rules = DefaultMlsRules::new().with_commit_options(
        CommitOptions::new()
            .with_path_required(true)
            .with_ratchet_tree_extension(false)
            .with_single_welcome_message(true),
    );
    Ok(Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto.clone())
        .mls_rules(rules)
        .group_state_storage(storage)
        .signing_identity(SigningIdentity::new(credential, public), secret, suite)
        .build())
}

fn key_package<C: MlsConfig>(c: &Client<C>) -> Result<MlsMessage, SpikeError> {
    c.generate_key_package_message(ExtensionList::new(), ExtensionList::new(), None).map_err(err)
}

/// Sends `m` through bytes, as the key log would.
fn wire(m: &MlsMessage) -> Result<(MlsMessage, usize), SpikeError> {
    let bytes = m.to_bytes().map_err(err)?;
    Ok((MlsMessage::from_bytes(&bytes).map_err(err)?, bytes.len()))
}

fn epoch_key<C: MlsConfig>(g: &Group<C>) -> Result<[u8; 32], SpikeError> {
    let secret = g.export_secret(EPOCH_LABEL.as_bytes(), &epoch_context(g.current_epoch()), 32).map_err(err)?;
    secret.as_bytes().try_into().map_err(err)
}

/// What the storage holds for `group_id`: the snapshot and the records of this epoch and the one before.
fn stored_bytes(storage: &InMemoryGroupStateStorage, group_id: &[u8], epoch: u64) -> Result<usize, SpikeError> {
    let state = storage.state(group_id).map_err(err)?.map_or(0, |s| s.len());
    let mut records = 0;
    for e in [epoch.saturating_sub(1), epoch] {
        records += storage.epoch(group_id, e).map_err(err)?.map_or(0, |r| r.len());
    }
    Ok(state + records)
}

#[allow(clippy::too_many_lines)]
fn run<P: CryptoProvider + Clone>(
    crypto: &P,
    library: &'static str,
    suite: CipherSuite,
    params: Params,
) -> Result<Measurement, SpikeError> {
    let leaves = params.leaves;
    if leaves < params.removed + 3 {
        return Err(SpikeError(format!("{leaves} leaves are too few to remove {}", params.removed)));
    }
    let receiver = leaves - 1;
    let mut acting: Vec<usize> = vec![receiver];
    if params.tree == Tree::Warm {
        acting.extend(warm_committers(leaves, params.removed));
    }
    acting.sort_unstable();
    acting.dedup();

    let start = Instant::now();

    // Leaf 0 creates the group; every other leaf publishes a key package. Only the acting leaves keep a client.
    let storage0 = InMemoryGroupStateStorage::new();
    let creator = client(crypto, suite, 0, storage0.clone())?;
    let mut committer = creator.group_builder().map_err(err)?.build().map_err(err)?;
    let mut clients = BTreeMap::new();
    let mut builder = committer.commit_builder();
    for leaf in 1..leaves {
        let c = client(crypto, suite, leaf, InMemoryGroupStateStorage::new())?;
        builder = builder.add_member(key_package(&c)?).map_err(err)?;
        if acting.binary_search(&leaf).is_ok() {
            clients.insert(leaf, c);
        }
    }
    let bulk = builder.build().map_err(err)?;
    committer.apply_pending_commit().map_err(err)?;
    let welcome = bulk.welcome_messages.first().ok_or_else(|| SpikeError("no welcome".into()))?;
    let tree = bulk.ratchet_tree.ok_or_else(|| SpikeError("no out-of-band tree".into()))?;

    let mut tracked = BTreeMap::new();
    for (leaf, c) in clients {
        let (group, _) = c.join_group(Some(tree.clone()), welcome, None).map_err(err)?;
        if group.current_member_index() as usize != leaf {
            return Err(SpikeError(format!("leaf {leaf} joined at {}", group.current_member_index())));
        }
        tracked.insert(leaf, group);
    }

    // Warm: one update commit from inside each subtree on leaf 0's copath; everyone else tracked applies it.
    if params.tree == Tree::Warm {
        for leaf in warm_committers(leaves, params.removed) {
            let out = {
                let t = tracked.get_mut(&leaf).ok_or_else(|| SpikeError(format!("leaf {leaf} not tracked")))?;
                let out = t.commit(Vec::new()).map_err(err)?;
                t.apply_pending_commit().map_err(err)?;
                out
            };
            let (msg, _) = wire(&out.commit_message)?;
            committer.process_incoming_message(msg.clone()).map_err(err)?;
            for (other, t) in &mut tracked {
                if *other != leaf {
                    t.process_incoming_message(msg.clone()).map_err(err)?;
                }
            }
        }
    }
    let build = start.elapsed();

    // The measured remove: leaf 0 removes one account (leaves 1..=removed).
    let mut times = Vec::with_capacity(params.samples);
    let mut last = None;
    for i in 0..params.samples.max(1) {
        if i > 0 {
            committer.clear_pending_commit();
        }
        let t = Instant::now();
        let mut b = committer.commit_builder();
        for leaf in 1..=params.removed {
            b = b.remove_member(leaf as u32).map_err(err)?;
        }
        let out = b.build().map_err(err)?;
        times.push(t.elapsed());
        last = Some(out);
    }
    let remove = last.ok_or_else(|| SpikeError("no commit".into()))?;
    let commit = median(times);

    // Merge and process include writing the new state to storage, as OpenMLS's do (it writes on every merge).
    let t = Instant::now();
    committer.apply_pending_commit().map_err(err)?;
    committer.write_to_storage().map_err(err)?;
    let merge = t.elapsed();

    let (msg, commit_bytes) = wire(&remove.commit_message)?;
    let rx = tracked.get_mut(&receiver).ok_or_else(|| SpikeError("receiver not tracked".into()))?;
    let t = Instant::now();
    rx.process_incoming_message(msg).map_err(err)?;
    rx.write_to_storage().map_err(err)?;
    let process = t.elapsed();
    if epoch_key(rx)? != epoch_key(&committer)? {
        return Err(SpikeError("receiver and committer disagree on the epoch key".into()));
    }

    // Persisted state after the remove: mls-rs rewrites the whole snapshot (tree included) on every write.
    let state_bytes = stored_bytes(&storage0, committer.group_id(), committer.current_epoch())?;
    let state_write_bytes = state_bytes;
    committer.write_to_storage_without_ratchet_tree().map_err(err)?;
    let state_without_tree_bytes = Some(stored_bytes(&storage0, committer.group_id(), committer.current_epoch())?);
    let tree_bytes = committer.export_tree().to_bytes().map_err(err)?.len();
    let group_info_bytes =
        committer.group_info_message_allowing_ext_commit(false).map_err(err)?.to_bytes().map_err(err)?.len();

    // A new account of `added` devices joins: its add commit and Welcome.
    let mut b = committer.commit_builder();
    let mut key_package_bytes = 0;
    for i in 0..params.added {
        let c = client(crypto, suite, leaves + i, InMemoryGroupStateStorage::new())?;
        let kp = key_package(&c)?;
        key_package_bytes = kp.to_bytes().map_err(err)?.len();
        b = b.add_member(kp).map_err(err)?;
    }
    let add = b.build().map_err(err)?;
    let add_commit_bytes = add.commit_message.to_bytes().map_err(err)?.len();
    let welcome_bytes = match add.welcome_messages.first() {
        Some(w) => w.to_bytes().map_err(err)?.len(),
        None => 0,
    };
    committer.clear_pending_commit();

    Ok(Measurement {
        library,
        suite_id: suite.raw_value(),
        params,
        build,
        commit,
        merge,
        process,
        commit_bytes,
        add_commit_bytes,
        welcome_bytes,
        group_info_bytes,
        tree_bytes,
        key_package_bytes,
        state_bytes,
        state_write_bytes,
        state_without_tree_bytes,
    })
}

fn exercise_on<P: CryptoProvider + Clone>(crypto: &P, suite: CipherSuite) -> Result<Exercise, SpikeError> {
    let creator = client(crypto, suite, 0, InMemoryGroupStateStorage::new())?;
    let mut group = creator.group_builder().map_err(err)?.build().map_err(err)?;
    let mut joiners = Vec::new();
    let mut builder = group.commit_builder();
    for leaf in 1..4 {
        let storage = InMemoryGroupStateStorage::new();
        let c = client(crypto, suite, leaf, storage.clone())?;
        builder = builder.add_member(key_package(&c)?).map_err(err)?;
        joiners.push((c, storage));
    }
    let add = builder.build().map_err(err)?;
    group.apply_pending_commit().map_err(err)?;
    let (welcome, _) = wire(add.welcome_messages.first().ok_or_else(|| SpikeError("no welcome".into()))?)?;
    let tree = add.ratchet_tree.ok_or_else(|| SpikeError("no out-of-band tree".into()))?;
    let mut members = Vec::new();
    for (c, storage) in &joiners {
        let (g, _) = c.join_group(Some(tree.clone()), &welcome, None).map_err(err)?;
        members.push((g, storage.clone()));
    }

    // Remove leaf 3; leaves 1 and 2 apply the commit.
    let remove = group.commit_builder().remove_member(3).map_err(err)?.build().map_err(err)?;
    group.apply_pending_commit().map_err(err)?;
    let (msg, _) = wire(&remove.commit_message)?;
    members.truncate(2);
    for (g, _) in &mut members {
        g.process_incoming_message(msg.clone()).map_err(err)?;
    }

    // Leaf 2 updates its own leaf (a commit with a path); everyone applies it. Then the GroupInfo an external
    // joiner would use. Both are here so the size probe links the code paths phase 2 needs.
    let update = {
        let (g2, _) = members.get_mut(1).ok_or_else(|| SpikeError("no member".into()))?;
        let out = g2.commit(Vec::new()).map_err(err)?;
        g2.apply_pending_commit().map_err(err)?;
        out
    };
    let (msg, _) = wire(&update.commit_message)?;
    group.process_incoming_message(msg.clone()).map_err(err)?;
    if let Some((g1, _)) = members.first_mut() {
        g1.process_incoming_message(msg).map_err(err)?;
    }
    wire(&group.group_info_message_allowing_ext_commit(true).map_err(err)?)?;

    let key = epoch_key(&group)?;
    for (g, _) in &members {
        if epoch_key(g)? != key {
            return Err(SpikeError("members disagree on the epoch key".into()));
        }
    }

    // Leaf 1 saves its state, the group object is dropped, and a fresh client (new crypto provider instance, new
    // signature key) loads it from the bytes in the storage.
    let (mut g1, storage1) = members.swap_remove(0);
    g1.write_to_storage().map_err(err)?;
    let group_id = g1.group_id().to_vec();
    let epoch = g1.current_epoch();
    drop(g1);
    let state_bytes = stored_bytes(&storage1, &group_id, epoch)?;
    let fresh = client(crypto, suite, 1, storage1)?;
    let reloaded = fresh.load_group(&group_id).map_err(err)?;
    if epoch_key(&reloaded)? != key {
        return Err(SpikeError("the reloaded member exports another epoch key".into()));
    }

    Ok(Exercise { epoch_key: key, epoch, state_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suites(provider: Provider) -> Vec<Suite> {
        #[cfg(feature = "mls-spike-mlsrs-awslc")]
        if provider == Provider::AwsLc {
            return vec![Suite::Classic, Suite::PostQuantum];
        }
        let _ = provider;
        vec![Suite::Classic]
    }

    #[test]
    fn every_member_exports_the_same_epoch_key_and_state_reloads() {
        for provider in Provider::all() {
            for suite in suites(provider) {
                let e = exercise(provider, suite).unwrap();
                assert_eq!(e.epoch, 3, "{provider:?} {suite:?}");
                assert!(e.state_bytes > 0);
                assert_ne!(e.epoch_key, [0; 32]);
            }
        }
    }

    #[cfg(all(feature = "mls-spike-mlsrs-rustcrypto", not(feature = "mls-spike-mlsrs-awslc")))]
    #[test]
    fn rustcrypto_alone_has_no_post_quantum_suite() {
        assert!(exercise(Provider::RustCrypto, Suite::PostQuantum).is_err());
    }

    #[cfg(all(feature = "mls-spike-mlsrs-rustcrypto", feature = "mls-spike-mlsrs-awslc"))]
    #[test]
    fn rustcrypto_refuses_the_post_quantum_suite() {
        assert!(exercise(Provider::RustCrypto, Suite::PostQuantum).is_err());
    }

    #[test]
    fn a_small_group_measures_cold_and_warm() {
        for provider in Provider::all() {
            for suite in suites(provider) {
                for tree in [Tree::Cold, Tree::Warm] {
                    let p = Params { leaves: 40, removed: 3, added: 3, tree, suite, samples: 2 };
                    let m = measure(provider, p).unwrap();
                    assert!(m.commit_bytes > 0 && m.add_commit_bytes > 0 && m.welcome_bytes > 0);
                    assert!(m.group_info_bytes > 0 && m.tree_bytes > 0 && m.key_package_bytes > 0);
                    assert!(m.state_bytes > m.tree_bytes);
                    eprintln!("{m}");
                }
            }
        }
    }

    /// The warm tree's remove commit is smaller than the cold one's: it encrypts to one node per level.
    #[test]
    fn warm_commits_are_smaller_than_cold() {
        let provider = Provider::all()[0];
        let cold = measure(
            provider,
            Params { leaves: 64, removed: 3, added: 1, tree: Tree::Cold, suite: Suite::Classic, samples: 1 },
        )
        .unwrap();
        let warm = measure(
            provider,
            Params { leaves: 64, removed: 3, added: 1, tree: Tree::Warm, suite: Suite::Classic, samples: 1 },
        )
        .unwrap();
        assert!(warm.commit_bytes < cold.commit_bytes, "warm {} cold {}", warm.commit_bytes, cold.commit_bytes);
    }
}
