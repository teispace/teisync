//! Large private groups (#186): an MLS commit at 5,000 members with 12,500 device leaves (2.5 devices each), against
//! the #186 target of under one second on the committing device. Leaves are devices whose credentials are device
//! certificates, on mls-rs and aws-lc-rs with the classic suite 0x0003, as `teisync_crypto::mls_rs` runs them.
//!
//! The group is built as a switch builds it (one device adds every other one), then warmed the way
//! `RsGroup::warm_up_due` does it (one device in each subtree off the committer's path commits once), and the
//! numbers printed before the timings say what a commit, its processing and the key store's writes cost. Set
//! `TEISYNC_MLS_LEAVES` for another size (default 12,500).
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::hint::black_box;
use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use teisync_crypto::keys::{AccountKeys, DeviceKeys, DevicePublic};
use teisync_crypto::mls::MlsGroup;
use teisync_crypto::mls_rs::{KeyPackageOut, MlsDevice, RsGroup, page_hash};
use teisync_foundation::{DeviceId, SpaceId};

struct Dev {
    mls: MlsDevice,
    kp: KeyPackageOut,
}

fn leaves() -> usize {
    std::env::var("TEISYNC_MLS_LEAVES").ok().and_then(|v| v.parse().ok()).unwrap_or(12_500)
}

/// `n` devices of `n / 2.5` accounts (two or three each).
fn devices(n: usize) -> Vec<Dev> {
    let mut out = Vec::with_capacity(n);
    let mut account = AccountKeys::generate().unwrap();
    for i in 0..n {
        // Accounts of 2, 3, 2, 3, … devices: 2.5 on average.
        if i > 0 && (i % 5 == 0 || i % 5 == 2) {
            account = AccountKeys::generate().unwrap();
        }
        let keys = DeviceKeys::generate().unwrap();
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        // The leaf's credential is a format-1 certificate (no ML-KEM key), as `teisync_client` makes it.
        let public = DevicePublic { pq: None, ..keys.public() };
        let cert = account.certify(DeviceId::from_bytes(id), &public, 1);
        let mls = MlsDevice::new(&keys, &cert).unwrap();
        let kp = mls.key_package().unwrap();
        out.push(Dev { mls, kp });
    }
    out
}

fn kib(b: usize) -> String {
    format!("{:.1} KiB", b as f64 / 1024.0)
}

fn mls(c: &mut Criterion) {
    let n = leaves();
    let space = SpaceId::new_v7(1);
    let started = Instant::now();
    let devs = devices(n);
    let made = started.elapsed();

    // The switch: device 0 makes the group and adds every other device in one commit (a bulk add; the key log takes
    // it in chunks, which builds the same tree).
    let started = Instant::now();
    let mut g0 = devs[0].mls.create(space, 1).unwrap();
    let kps: Vec<Vec<u8>> = devs[1..].iter().map(|d| d.kp.message.clone()).collect();
    let bulk = g0.commit(&kps, &[]).unwrap();
    g0.apply_commit(&bulk.commit).unwrap();
    let built = started.elapsed();
    let tree = g0.tree().unwrap();
    let welcome = bulk.welcome.unwrap();

    // Cold: a remove commit straight after the bulk add.
    let account: Vec<_> = (n / 4..n / 4 + 3).map(|i| devs[i].mls.leaf()).collect();
    let cold = g0.commit(&[], &account).unwrap();
    let cold_fanout = g0.commit_fanout();
    g0.clear_pending();

    // Warm: one device in each subtree off device 0's path joins and commits once; the others apply it.
    let started = Instant::now();
    let mut warmers: Vec<(usize, RsGroup)> = Vec::new();
    let mut first = 1;
    while first < n {
        let joined = devs[first].mls.join(&welcome, &tree, &devs[first].kp.secret).unwrap();
        warmers.push((first, joined));
        first *= 2;
    }
    for i in 0..warmers.len() {
        let out = warmers[i].1.commit(&[], &[]).unwrap();
        g0.apply_commit(&out.commit).unwrap();
        for (_, g) in &mut warmers {
            g.apply_commit(&out.commit).unwrap();
        }
    }
    let warmed = started.elapsed();
    let receiver = warmers.pop().unwrap().1;

    // The measured remove: one account's three devices.
    let pages_before: Vec<[u8; 32]> = g0.tree_pages().unwrap().iter().map(|p| page_hash(p)).collect();
    let started = Instant::now();
    let out = g0.commit(&[], &account).unwrap();
    let commit_time = started.elapsed();
    let started = Instant::now();
    let mut rx = receiver;
    rx.apply_commit(&out.commit).unwrap();
    let process = started.elapsed();
    g0.apply_commit(&out.commit).unwrap();
    let started = Instant::now();
    let state = g0.save().unwrap();
    let pages = g0.tree_pages().unwrap();
    let changed: usize = pages
        .iter()
        .enumerate()
        .filter(|(i, p)| pages_before.get(*i) != Some(&page_hash(p)))
        .map(|(_, p)| p.len())
        .sum();
    let saved = started.elapsed();
    let add = g0.commit(&[], &[]).unwrap();
    g0.clear_pending();
    println!(
        "mls: {n} leaves ({} accounts), suite 0x0003 on aws-lc-rs\n  \
         devices and key packages made in {made:.2?}; group built (bulk add) in {built:.2?}; warmed with {} commits \
         in {warmed:.2?}\n  \
         remove commit (3 devices): cold {} (fan-out {cold_fanout}), warm {} built in {commit_time:.2?} (fan-out {})\n  \
         processing it on another device: {process:.2?}\n  \
         key store after it: state {} (sealed), tree {} in {} pages, of which {} rewritten; saved in {saved:.2?}\n  \
         group info {}, empty update commit {}",
        n * 2 / 5,
        warmers.len() + 1,
        kib(cold.commit.len()),
        kib(out.commit.len()),
        g0.commit_fanout(),
        kib(state.len()),
        kib(tree.len()),
        pages.len(),
        kib(changed),
        kib(out.group_info.len()),
        kib(add.commit.len()),
    );

    let other: Vec<_> = (n / 2..n / 2 + 3).map(|i| devs[i].mls.leaf()).collect();
    let mut group = c.benchmark_group("mls");
    group.sample_size(10);
    group.bench_function(format!("remove commit, 3 of {n} leaves (warm)"), |b| {
        b.iter(|| {
            let out = g0.commit(&[], black_box(&other)).unwrap();
            g0.clear_pending();
            out
        });
    });
    group.finish();
}

criterion_group!(benches, mls);
criterion_main!(benches);
