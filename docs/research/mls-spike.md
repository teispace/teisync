# Research: MLS library spike (OpenMLS or mls-rs)

Status: spike report, 2026-12-25 (#186). It answers §4 of `docs/research/mls-phase2.md` with measurements and the
post-quantum (PQ) question the owner left to the spike (#186, decision 3). The code that reproduces the chosen
library's numbers is in `crates/crypto/src/mls_spike/`, behind the off-by-default features `mls-spike` and
`mls-spike-pq`; §8 says how to run it. The OpenMLS and mls-rs-on-RustCrypto code that produced the other rows was
removed after the decision; it is in the first commit of #428. No design text changes here, and the default build is
unchanged (§6).

## Decision

The owner decided on 2026-12-25 (recorded on #186):

1. **Library: mls-rs on aws-lc-rs**, as recommended below: the fastest for the devices that process commits, the
   smallest addition to the mobile libraries, and the only candidate that can keep the ratchet tree outside its
   saved state.
2. **Suite: classic 0x0003, plus the scheduled weekly phase-1 PQ rotation** in MLS spaces, not the PQ MLS suite for
   now. At 12,500 leaves a PQ remove commit, which every device downloads, is about 17× larger than a classic one
   (30,291 against 1,816 bytes on a warm tree; 14.6 MB against 1.0 MB on a cold one), and so is the per-removal
   download traffic, about 375 MB against 23 MB across all devices. The joiner's ratchet tree is 7× larger
   (17.3 MB against 2.4 MB). The weekly phase-1 rotation (hybrid X25519 + ML-KEM-768 wraps) still caps how long
   anything rests on classical crypto alone. mls-rs's PQ suite stays measurable behind `mls-spike-pq`.
3. **Android size budget raised to 4.5 MB** (#429), so mls-rs's +212 KB fits (§4).

## 1. Summary

**Recommendation: mls-rs (0.58) on aws-lc-rs**, with its X25519 + ML-KEM-768 suite. It is faster where devices
spend time (processing a commit is 2.5–6× faster than OpenMLS), it adds a third of what OpenMLS adds to the mobile
libraries (+212 KB against +633 KB on Android) because aws-lc is linked already, it keeps state in four
opaque-bytes storage calls and can keep the tree outside them, and it has no published security advisory. Its
costs: the iOS build needs bindgen, and its aws-lc provider pins aws-lc exactly (§6). The one thing OpenMLS does
better is PQ standards: it ships the draft's own code point. §7 weighs that.

**PQ answer: yes, both do, in released versions, but neither on an IANA-registered code point** (none exists yet:
draft-ietf-mls-pq-ciphersuites-09 is in IESG evaluation, and the IANA MLS registry lists only RFC 9420's suites).

| | X25519 + ML-KEM-768 suite | Code point | Gate |
|---|---|---|---|
| OpenMLS 0.10.0 (2026-12-22) | `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` | 0x0010, the draft's own | Feature `draft-ietf-mls-pq-ciphersuites`, both providers |
| mls-rs 0.58.2 (2026-12-19) | `ML_KEM_768_X25519` (X-Wing, AES-128-GCM, SHA-256, Ed25519) | 65100 (0xfe4c), private use | Feature `post-quantum` of `mls-rs-crypto-awslc` 0.28.2; not in the RustCrypto provider |

Both suites are the same construction as the draft's 0x0010 (X25519 + ML-KEM-768 hybrid KEM, AES-128-GCM,
SHA-256, Ed25519). teisync's groups only ever contain teisync devices, so the code point matters only for interop,
which teisync doesn't need. With mls-rs we would register our own `CipherSuiteProvider` under 0x0010 once the draft
is an RFC, since its crypto provider trait is open. Per the owner's rule ("if a supported PQ suite exists, use it"),
**phase 2 can run on a PQ suite from the start**, and the fallback (0x0003 plus a weekly phase-1 PQ rotation) isn't
needed.

**Key numbers** (5,000 accounts, 12,500 device leaves, remove of one 3-device account, Apple M5 Pro, release
build; ranges are "warm tree – cold tree", §3):

| | mls-rs + aws-lc-rs, PQ | OpenMLS + RustCrypto, PQ |
|---|---|---|
| Remove commit, single thread | 23–466 ms | 39–644 ms |
| Same on a mid-range phone (×4, rough) | 0.1–1.9 s | 0.16–2.6 s |
| Processing that commit (each other device) | 20–43 ms | 122–162 ms |
| Commit size (every device downloads all of it) | 30 KB – 14.6 MB | 30 KB – 14.6 MB |
| Ratchet tree (a joiner downloads it) | 17.3 MB | 17.1 MB |
| State written per epoch | 34 MB (17 MB with the tree kept outside) | 64 MB (JSON in the stock storage) |
| Android library, compressed | +212 KB | +633 KB |
| iOS library, compressed | +190 KB | +566 KB |

Three findings matter more than the choice of library:

1. **No candidate fits the Android size budget as it stands.** `main`'s Android library was 4,184,282 bytes
   compressed on 2026-12-24 against a 4,250,000-byte budget: 66 KB of room. The smallest candidate adds 212 KB.
   **Owner:** raise the Android budget by about 0.25 MB, or ship MLS as an opt-in feature that an app pays for in
   its own size (as image `variants` are), which conflicts with switching spaces to MLS automatically. Or find
   about 150 KB elsewhere first (§4). *Decided: the budget is now 4.5 MB (see Decision).*
2. **A tree straight after the switch is cold, and a cold PQ commit is 14.6 MB**, which every one of the 12,500
   devices downloads. Phase 2 has to warm the tree after a switch (§3.3).
3. **Per-epoch state is tens of MB at 12,500 PQ leaves.** The key store must keep the ratchet tree outside the
   library's snapshot and write it incrementally, or each epoch rewrites 17–64 MB on a phone (§5).

## 2. Setup

- Candidates: OpenMLS 0.10.0 with `openmls_rust_crypto` 0.7.0 or `openmls_libcrux_crypto` 0.5.0; mls-rs 0.58.2
  with `mls-rs-crypto-awslc` 0.28.2 or `mls-rs-crypto-rustcrypto` 0.24.0.
- Suites: 0x0003 (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`, the suite the research note named) and
  each library's PQ suite (§1).
- Both run with plaintext commits (`PublicMessage`, which the key log signs and orders anyway) and the ratchet tree
  out of band. Each leaf has its own Ed25519 key and a basic credential. Both use rayon (OpenMLS always; mls-rs
  with its `rayon` feature).
- Scenario (`mls_spike/mod.rs`): leaf 0 creates the group and adds 12,499 key packages in one commit (as a switch
  from phase 1 would). It then removes leaves 1–3 (one account with three devices) and the last leaf processes the
  commit. Then an account of three devices is added, for the Welcome. The commit is made five times and discarded,
  and the median is kept. "Merge" and "process" include writing the new state to the library's storage.
- Two tree states bracket reality:
  - **Cold**: straight after the bulk add, every parent node off leaf 0's path is blank, so a commit encrypts a
    path secret to about every leaf: 12,499 HPKE encryptions.
  - **Warm**: one member in each subtree that hangs off leaf 0's path committed an update first (12 commits), so
    leaf 0's copath is filled and its commit encrypts to one node per level: 14 HPKE encryptions.
- Machine: Apple M5 Pro (5 performance and 10 efficiency cores, 24 GB), macOS, Rust 1.100, release profile
  (`opt-level 3`, thin LTO). Other agents were running builds on the same machine (load average 3–8), so treat the
  times as ±20%. Byte counts are exact.

## 3. Commit time and sizes

### 3.1 Time (ms; 12,500 leaves)

"Parallel" uses rayon on all 15 cores; "1 thread" sets `RAYON_NUM_THREADS=1`, which is closer to a phone.

| Candidate | Suite | Tree | Commit, parallel | Commit, 1 thread | Merge | Process | Build the group (s) |
|---|---|---|---|---|---|---|---|
| mls-rs + aws-lc-rs | 0x0003 | cold | 43.9 | 303.5 | 15.5 | 12.0 | 0.5 |
| mls-rs + aws-lc-rs | 0x0003 | warm | 11.6 | 11.5 | 15.3 | 9.9 | 2.8 |
| mls-rs + aws-lc-rs | PQ 0xfe4c | cold | 99.8 | 465.6 | 40.1 | 41.1 | 1.0 |
| mls-rs + aws-lc-rs | PQ 0xfe4c | warm | 20.8 | 23.1 | 37.7 | 18.9 | 7.8 |
| mls-rs + RustCrypto | 0x0003 | cold | 47.8 | 371.6 | 14.7 | 11.9 | 0.9 |
| mls-rs + RustCrypto | 0x0003 | warm | 11.7 | 11.5 | 14.5 | 10.1 | 3.3 |
| mls-rs + RustCrypto | PQ | — | not supported | | | | |
| OpenMLS + RustCrypto | 0x0003 | cold | 50.7 | 379.4 | 13.3 | 29.5 | 18.8 |
| OpenMLS + RustCrypto | 0x0003 | warm | 12.1 | 12.8 | 12.3 | 23.7 | 33.6 |
| OpenMLS + RustCrypto | PQ 0x0010 | cold | 120.9 | 644.0 | 88.0 | 149.2 | 20.0 |
| OpenMLS + RustCrypto | PQ 0x0010 | warm | 38.0 | 38.9 | 89.8 | 121.9 | 59.8 |
| OpenMLS + libcrux | 0x0003 | cold | 112.0 | 663.9 | 14.2 | 60.9 | 22.3 |
| OpenMLS + libcrux | 0x0003 | warm | 33.0 | 33.2 | 12.1 | 43.8 | 40.0 |
| OpenMLS + libcrux | PQ 0x0010 | cold | 266.8 | 888.3 | 88.7 | 289.6 | 21.0 |
| OpenMLS + libcrux | PQ 0x0010 | warm | 124.1 | 125.3 | 82.3 | 201.3 | 81.9 |

Notes:

- **The #186 target (a commit under 1 s on the poster) holds on this Mac in every case.** On a phone it holds for a
  warm tree with room to spare. For a cold PQ tree it is borderline: a mid-range phone's big core is roughly 3–4×
  slower than an M5 performance core, so 466–644 ms single-threaded becomes about 1.9–2.6 s, or under 1 s when the
  HPKE encryptions spread over the phone's cores (both libraries do that).
- **Processing** is what all 12,499 other devices pay for each commit. mls-rs is 2.5× (classic) to 6× (PQ, warm)
  faster. Much of OpenMLS's time is its storage write (§5): the stock storage serialises the whole tree as JSON on
  every merge, which is why merging its own PQ commit takes 88 ms.
- **Building the group** (the switch from phase 1, done once per space by one device) takes OpenMLS 19–23 s and
  mls-rs 0.5–2 s, from 12,500 key packages.
- libcrux is slower than RustCrypto under OpenMLS on this ARM machine (its X25519 and ML-KEM are portable code
  here). It isn't a reason to prefer OpenMLS.

### 3.2 Sizes (bytes; 12,500 leaves)

| | 0x0003, mls-rs | 0x0003, OpenMLS | PQ, mls-rs | PQ, OpenMLS |
|---|---|---|---|---|
| Remove commit, warm tree | 1,816 | 1,786 | 30,291 | 30,261 |
| Remove commit, cold tree | 1,025,518 | 1,025,488 | 14,649,075 | 14,649,045 |
| Add commit for 3 devices (warm) | 2,755 | 2,671 | 40,710 | 40,626 |
| Welcome for 3 devices, without the tree | 698 | 682 | 3,965 | 3,949 |
| GroupInfo, without the tree | 256 | 240 | 1,443 | 1,427 |
| Ratchet tree | 2,407,957 | 2,194,109 | 17,337,772 | 17,123,924 |
| Key package | 298 | 276 | 2,668 | 2,646 |

The wire formats are RFC 9420's, so the two libraries agree within a few bytes. What the numbers mean for phase 2:

- A warm PQ remove commit is 30 KB. Phase 1 posts 6.5 MB for the same removal (`mls-phase2.md` §1), but each
  member then downloads only its own 1.3 KB wrap. With MLS every device downloads the whole commit: 12,500 ×
  30 KB ≈ 375 MB of server egress per commit, against about 16 MB for phase 1 (12,500 devices × one 1.3 KB wrap).
  The poster's upload and CPU drop, but total traffic goes up. The server should serve commits from a cache or CDN,
  and the simulation (§5 of the research note) should count egress.
- A joiner needs the ratchet tree: 17 MB at 12,500 PQ leaves, 2.4 MB classic. The server can store the current
  public tree next to the key log; it contains only public keys.

### 3.3 The cold tree after a switch

A bulk add fills only the committer's path. Until devices commit, every commit encrypts to about every leaf: 1 MB
(classic) or 14.6 MB (PQ) that every device downloads. This is MLS's normal behaviour, not a library defect, and
it decides how a switch must be done. Our warm scenario needed only 12 update commits to make leaf 0's commits
small, but other committers need their own copaths filled. Filling every subtree of 64 leaves takes about 200
update commits (12,500 / 64), after which any commit encrypts to at most about 70 nodes (≈ 80 KB PQ). Phase 2's
switch (#186 step "the switch") should plan this warm-up, for example by having devices commit an update path when
they first see the switch, spread over time, and the simulation should measure it.

## 4. Binary size

Measured as the `budgets` job measures (`docs/benchmarks.md`): `release-small` (`opt-level z`, fat LTO, stripped),
one crate type with `cargo rustc --crate-type cdylib`, SQLite3 Multiple Ciphers, the mobile C flags, and deflate
level 9. The library must call into MLS or the linker drops it, so the measurement adds one exported probe
function to the C ABI that runs `mls_spike::*::exercise` (create, add, Welcome join, remove, process, update,
GroupInfo, exporter, state save and load) on both suites. The probe is a local patch and isn't committed, since it
would touch the C ABI crate (§8).

| Candidate | Android arm64 (`libteisync_jni.so`) | Δ compressed | Δ raw | iOS arm64 (`libteisync_capi.dylib`) | Δ compressed | Δ raw |
|---|---|---|---|---|---|---|
| Today (no MLS) | 4,246,122 | — | — | 3,846,957 | — | — |
| mls-rs + aws-lc-rs | 4,458,491 | **+212,369** | +374,400 | 4,037,266 | **+190,309** | +345,216 |
| mls-rs + RustCrypto | 4,512,809 | +266,687 | +484,864 | 4,080,277 | +233,320 | +380,160 |
| OpenMLS + RustCrypto | 4,879,125 | +633,003 | +1,203,072 | 4,413,438 | +566,481 | +1,006,432 |
| OpenMLS + libcrux | 5,035,903 | +789,781 | +1,517,568 | 4,555,065 | +708,108 | +1,286,072 |

Compressed is deflate -9, bytes. Android: NDK 30, API 24, 16 KB pages. iOS: target `aarch64-apple-ios`, deployment
target 15.0. A host `aarch64-apple-darwin` dylib gives the same order and deltas within 20 KB (+194 KB for mls-rs
on aws-lc-rs, +572 KB for OpenMLS on RustCrypto).

These local builds are 50–60 KB larger than CI's for the same code, so the deltas are what to compare. Against
CI's latest numbers for `main` (2026-12-24):

| | CI today | Budget | + mls-rs on aws-lc-rs | + OpenMLS on RustCrypto |
|---|---|---|---|---|
| Android | 4,184,282 | 4,250,000 | ≈ 4,396,700, **over by ≈ 147 KB** | ≈ 4,817,300, over by ≈ 567 KB |
| iOS | 3,795,246 | 4,000,000 (and the 10% regression gate at ≈ 3,864,600) | ≈ 3,985,600, under the budget, over the gate | ≈ 4,361,700, over |

- **mls-rs on aws-lc-rs is the smallest by far**, because aws-lc (and its ML-KEM, which rustls uses for its
  post-quantum key exchange) is already in both libraries. What it adds is mostly mls-rs itself.
- **OpenMLS costs about three times as much**, mostly a second set of primitives: RustCrypto's NIST curves,
  `ml-kem`, `x-wing`, ML-DSA and hpke-rs on the RustCrypto side; the whole libcrux stack on the libcrux side.
- A further saving to try if the budget stays: mls-rs on a small crypto provider of our own over the primitives
  teisync-crypto already links (dalek, ChaCha20-Poly1305, HKDF, `libcrux-ml-kem`). mls-rs's provider traits are
  public, and the RustCrypto provider's delta (+267 KB, which brings its own AES-GCM and NIST curves) suggests mls-rs
  itself is under 200 KB compressed.

Crates each candidate adds to the Android library (`cargo tree`, normal dependencies):

| Candidate | New crates | Notes |
|---|---|---|
| mls-rs + aws-lc-rs | 24 | aws-lc-rs and aws-lc-sys are already linked (rustls) |
| mls-rs + RustCrypto | 48 | p256, p384, aes-gcm and the RustCrypto elliptic-curve stack |
| OpenMLS + RustCrypto | 60 | also k256, p384, ml-dsa, ml-kem, x-wing, hpke-rs, a second libcrux-sha3 |
| OpenMLS + libcrux | 62 | the libcrux stack, a second libcrux-ml-kem (0.0.13 next to our 0.0.12) |

## 5. State persistence

Both keep a member's state as opaque bytes behind a storage trait, so both can live in the key store (the device
store's `_ts_*` tables, sealed at rest like the other device secrets). The difference is the interface, and what
gets rewritten on each epoch.

| | mls-rs | OpenMLS |
|---|---|---|
| Interface | `GroupStateStorage`: `state(group_id)`, `epoch(group_id, epoch)`, `write(state, inserts, updates)`, `max_epoch_id`; plus `KeyPackageStorage` and `PreSharedKeyStorage`. All values are opaque bytes the library encodes | `StorageProvider`: about 40 typed methods (tree, context, secrets, own leaf, key packages, proposals…), and the implementation chooses the encoding (the stock memory and SQLite storages use JSON) |
| Written per epoch | One snapshot of the whole group (binary): 4.6 MB classic, 34 MB PQ at 12,500 leaves | The whole tree as one value, plus small entries: 12 MB classic, 64 MB PQ with the stock JSON encoding, about the tree size (2.2 / 17 MB) with a binary one |
| Tree kept outside | Yes: `write_to_storage_without_ratchet_tree` and `Client::load_group_with_ratchet_tree`. The snapshot is then 2.2 MB classic and 17 MB PQ, because the `tree_index` feature keeps every leaf's keys and identity in it. Without `tree_index` that index isn't kept, and the checks on an add scan the tree instead (not measured) | No: `write_tree` writes the whole `TreeSync` on every merge |
| Stock SQLite storage | `mls-rs-provider-sqlite` (rusqlite 0.42) | `openmls_sqlite_storage` (rusqlite 0.41, `bundled`) |
| Fits our store | Yes, four calls into one `_ts_` table keyed by group and epoch | Yes, but ~40 methods to implement. The stock SQLite storage can't be used: its rusqlite links a second SQLite next to our libsqlite3-sys 0.40, and cargo refuses the graph |

Either way the integration should keep the public ratchet tree in its own table, update it node by node from each
commit, and hand it to the library on load. Otherwise a 12,500-leaf PQ space rewrites tens of MB on every epoch.
Only mls-rs allows that today.

Both libraries' exporter gives the epoch key of `mls-phase2.md` §3.1: `exercise` checks that every remaining
member derives the same `EK` from `MLS-Exporter("teisync/v1/epoch", space_id ‖ n, 32)`, and that a member's state
saved as opaque bytes and loaded into a fresh client exports the same key.

## 6. Crypto provider and supply chain

- **No `ring`.** `cargo tree -i ring` finds nothing with every spike feature on, and `cargo deny check`
  (`deny.toml` checks all features) passes: advisories, bans, licences and sources ok.
- **Which stack.** teisync-crypto itself is RustCrypto (dalek, chacha20poly1305, hpke) plus libcrux's ML-KEM, and
  aws-lc-rs is the TLS provider (and `share`). mls-rs on aws-lc-rs adds no new primitives library to the apps. Its
  `post-quantum` feature turns on aws-lc-rs's `unstable` feature (the provider's own code doesn't use anything
  from it), and feature unification turns that on for the whole build. mls-rs on RustCrypto has no PQ suite.
  OpenMLS on RustCrypto adds the RustCrypto NIST curves, ML-DSA, `ml-kem`, `x-wing` and hpke-rs next to our `hpke`
  and `libcrux-ml-kem`: a second ML-KEM implementation.
- **Default build unchanged.** mls-rs and mls-rs-crypto-awslc are optional dependencies of teisync-crypto, pulled
  only by its `mls-spike` and `mls-spike-pq` features. `cargo tree --workspace -e normal,build,dev` is identical to
  `main`, apart from paths. CI's `--all-features` jobs (Linux and macOS hosts, which have aws-lc's pre-generated
  bindings) compile mls-rs; no job builds the workspace with all features for iOS.
- **MSRV.** OpenMLS 0.10 needs Rust 1.94, above the workspace's `rust-version = "1.90"`. mls-rs needs 1.82.
- **mls-rs-crypto-awslc pins aws-lc exactly** (`aws-lc-rs = "=1.19.0"`, `aws-lc-sys = "=0.47.0"`), so our
  aws-lc-rs (rustls's provider) can only move when it releases. It also calls aws-lc-sys directly with that crate's
  default `all-bindings` feature, which has no pre-generated bindings for `aarch64-apple-ios`. **The iOS build then
  needs bindgen** (`bindgen-cli` on the path, with Xcode's libclang): without it aws-lc-sys's build script fails.
  The Android and macOS targets have pre-generated bindings. The Swift release script and the `budgets` iOS job
  would install `bindgen-cli`. A provider of our own (§4) would avoid both constraints.

## 7. Licence, maintenance, advisories

| | mls-rs | OpenMLS |
|---|---|---|
| Licence | Apache-2.0 OR MIT | MIT |
| Maintainer | AWS Labs | Phoenix R&D and CE Labs |
| Releases | About monthly; 0.58.2 on 2026-12-19, 0.58.0 on 2026-11-18, 0.57.0 on 2026-10-28 | 0.10.0 on 2026-12-22, 0.9.0 on 2026-08-25, with 0.7.x and 0.8.x patch releases in between |
| GitHub advisories | None published | 7: GHSA-qr9h-x63w-vqfm (2025-09, medium), GHSA-8x3w-qj7j-gqhf (2026-02, high: improper tag validation), GHSA-rrmv-c79f-cf5r and GHSA-w62v-gv48-63rh (2026-08, medium DoS), GHSA-gc79-23g3-8g52 (2026-10, high: unbounded recursion), GHSA-94v4-rg25-x625 and GHSA-p276-g3f3-wwgh (2026-10) |
| RustSec advisories on their crypto dependencies | aws-lc-sys (fixed in the versions we use) | hpke-rs 0.5 and older (4, fixed from 0.6), libcrux crates (several, fixed) |

OpenMLS's advisories show active review and quick fixes as much as risk. Most are decoding or DoS bugs in code
that parses messages from other members. mls-rs has had less public scrutiny, not necessarily fewer bugs.

**Weighing it.** The owner asked for size, commit time at 12,500 leaves, state storage and PQ support:

- **Size**: mls-rs on aws-lc-rs, +212 KB on Android against OpenMLS's +633 KB. Neither fits today's Android
  budget (§1).
- **Commit time**: both meet the target on a warm tree. mls-rs is ahead on processing, which every device pays.
- **State**: mls-rs, because it can keep the tree outside its snapshot and has a four-call storage interface.
- **PQ**: OpenMLS has the draft's code point. mls-rs has the same construction on a private one, behind an aws-lc
  feature called `unstable`. For a closed group of our own clients that difference doesn't matter. It is the
  thing to revisit if the draft's KEM changes before it becomes an RFC.

So mls-rs on aws-lc-rs, with `tree_index` decided by the simulation (it trades snapshot size for add and remove
speed). This report recommended its PQ suite; the owner chose 0x0003 plus the weekly phase-1 PQ rotation for the
traffic reasons in the Decision section. OpenMLS stays the fallback if a standard PQ MLS suite is wanted later and
mls-rs hasn't adopted one.

## 8. Reproducing

```sh
# Unit checks (small groups; `mls-spike-pq` adds the PQ suite):
cargo test -p teisync-crypto --features mls-spike-pq --lib mls_spike
# The mls-rs + aws-lc-rs rows at 12,500 leaves, classic and PQ (about 2 min on an M5 Pro):
cargo test -p teisync-crypto --release --features mls-spike-pq --test mls_spike -- --ignored --nocapture
RAYON_NUM_THREADS=1 cargo test -p teisync-crypto --release --features mls-spike-pq --test mls_spike -- --ignored --nocapture
# Narrower: MLS_SPIKE_LEAVES=1250 MLS_SPIKE_SUITES=classic MLS_SPIKE_TREES=warm
```

The size probe (§4) is this local patch to `crates/capi`, built as `docs/benchmarks.md` describes, with
`--features teisync-capi/spike-mls` (Android through teisync-jni). The other candidates' probes called their own
`exercise` the same way:

```rust
// crates/capi/Cargo.toml:
//   [features] spike-mls = ["dep:teisync-crypto", "teisync-crypto/mls-spike-pq"]
//   [dependencies] teisync-crypto = { workspace = true, optional = true }
#[unsafe(no_mangle)]
pub extern "C" fn tsync_mls_spike_probe(pq: bool) -> u64 {
    use teisync_crypto::mls_spike::{mlsrs, Suite};
    let suite = if pq { Suite::PostQuantum } else { Suite::Classic };
    mlsrs::exercise(suite).map(|e| e.epoch).unwrap_or(0)
}
```

## 9. Sources (versions checked)

- OpenMLS 0.10.0: [crate](https://crates.io/crates/openmls/0.10.0); PQ suites in
  [`openmls_traits` 0.7.0 `types.rs`](https://docs.rs/crate/openmls_traits/0.7.0/source/src/types.rs) (0x0010–0x0022
  behind `draft-ietf-mls-pq-ciphersuites`); supported by
  [`openmls_rust_crypto` 0.7.0 `provider.rs`](https://docs.rs/crate/openmls_rust_crypto/0.7.0/source/src/provider.rs)
  and [`openmls_libcrux_crypto` 0.5.0 `crypto.rs`](https://docs.rs/crate/openmls_libcrux_crypto/0.5.0/source/src/crypto.rs);
  [advisories](https://github.com/openmls/openmls/security/advisories).
- mls-rs 0.58.2: [crate](https://crates.io/crates/mls-rs/0.58.2); `ML_KEM_768_X25519 = 65100` and "So far, there
  are no official PQ cipher suites" in
  [`mls-rs-core` 0.27.0 `cipher_suite.rs`](https://docs.rs/crate/mls-rs-core/0.27.0/source/src/crypto/cipher_suite.rs);
  `supported_pq_cipher_suites` and `CombinedKem::new_xwing` in
  [`mls-rs-crypto-awslc` 0.28.2 `lib.rs`](https://docs.rs/crate/mls-rs-crypto-awslc/0.28.2/source/src/lib.rs);
  no PQ in [`mls-rs-crypto-rustcrypto` 0.24.0](https://docs.rs/crate/mls-rs-crypto-rustcrypto/0.24.0);
  [advisories](https://github.com/awslabs/mls-rs/security/advisories).
- [draft-ietf-mls-pq-ciphersuites-09](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/) (IESG
  evaluation, 2026-12) and the [IANA MLS registry](https://www.iana.org/assignments/mls/mls.xhtml) (RFC 9420 suites
  only).
