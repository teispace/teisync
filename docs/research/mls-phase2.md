# Research: large private groups (MLS, phase 2)

Status: research note, 2026-12-17 (#186). No code. It builds on `docs/research/security.md` §5.5 and design §7.3,
and it says what phase 2 must keep and what it may change. Decisions the owner must make are marked **Owner**.

## 1. The problem, in numbers

Phase 1 (design §7.3) wraps each new epoch key to every member account. Each wrap is signed, hybrid
(X25519 + ML-KEM-768) and stored in the space's key log (`SignedWrap`, `crates/crypto/src/delivery.rs`):

| Per wrap | Bytes, roughly |
|---|---|
| ML-KEM-768 ciphertext | 1,088 |
| X25519 encapsulated key | 32 |
| Sealed epoch key (32 B + tag) | 48 |
| Ids, epoch, author kid, Ed25519 signature | about 150 |
| **Total** | **about 1.3 KB** |

A rotation costs O(n) in members:

| Members | Wraps per rotation | Key-log bytes | Seal time on one phone (≈0.15 ms per hybrid seal) |
|---|---|---|---|
| 50 | 50 | 65 KB | <10 ms |
| 500 | 500 | 650 KB | ~75 ms |
| 5,000 | 5,000 | 6.5 MB | ~0.75 s, before signing and upload |

Rotations happen:

- on every removal and every leave;
- for every space an account is in when that account revokes a device or the backend removes one (#150);
- on a repin (#151).

In a 5,000-member club with steady churn, each of those events costs 6.5 MB. The poster uploads it, the server
stores it, and every member downloads only its own wrap (a wrap reaches only its account's sessions). The #186
target, "an add or remove commit stays under 1 s", fails at about 5,000 members on the poster's side alone. The key
log also grows without bound.

Adds are cheap already. An add wraps the current key to one account, and the backward chain (§5.4 of the research)
gives history. Only removal and rotation need sub-linear cost.

## 2. What must not change

These are frozen (design §7, [frozen]). Phase 2 has to keep them:

1. **The data envelope.** `SealedChange`, the snapshot pages, notices and file keys all stay keyed by
   `(space_id, epoch)` and the HKDF labels under `EK[n]`. Nothing already stored is re-encrypted.
2. **Key ids.** An epoch is still a number per space. MLS epochs map onto it one to one.
3. **The membership log stays the authority.**
   - Roles, invites, accept and decline, leave, delete, repin and reset are still signed log entries that the
     server replays and enforces.
   - MLS group membership must follow the log, never lead it.
4. **History for members.** New members read history through the backward chain, which MLS does not give. MLS
   deletes old epoch secrets for forward secrecy, so the chain stays our own.

## 3. Design

### 3.1 Epoch keys from the MLS exporter

For a space in MLS mode, each MLS epoch `e` gives
`EK[n] = MLS-Exporter("teisync/v1/epoch", space_id ‖ n, 32)`, where `n` is the space epoch the commit names.
Everything downstream of `EK[n]` is unchanged. A device in the group computes it locally. Nobody wraps anything.

### 3.2 Leaves are devices

- A leaf is a device, not an account. Its credential is the device certificate (`DeviceCert`, signed by the
  account's AIK), and its signature key is the DSK.
- Devices then get per-device post-compromise security. A revoked or removed device is removed as a leaf, so
  #150's account-box move is not needed for MLS spaces.
- Cost: a 5,000-member club with 2.5 devices each is a tree of 12,500 leaves. Commits are still O(log n) ≈ 14 path
  nodes.

**Owner:** devices as leaves (per-device PCS, bigger tree) or accounts as leaves (an account box shares one leaf
key across its devices: smaller tree, but a stolen device keeps the leaf until the account box moves). This note
recommends devices, as research §5.5 did.

### 3.3 Commits travel in the key log

- An MLS `Commit` (with its proposals by value) is a new `KeyPayload` kind in the existing key log. It is signed
  by the committer's device and accepted under the same compare-and-set on the log index (`409` on a stale index).
- The server orders it exactly as it orders `Rotate` today, which is all the MLS delivery service needs
  (RFC 9420 §14).
- `Welcome` messages go to the joiner's account sessions only, as a wrap does today.

Size: an UpdatePath at depth 14 is about 14 × (HPKE ciphertext + public key). With a classic suite that is around
2 KB. With a post-quantum hybrid suite (X-Wing, below) it is around 30 KB. Either way it is far below 6.5 MB, and
it's the same for every member.

### 3.4 Membership log ↔ MLS group

| Log entry | MLS |
|---|---|
| `Add` / `Accept` | Add proposals for each of the account's certified devices, in the same batch, then a Commit |
| `Invite` | Nothing yet: an invitee gets keys through a Welcome when it accepts (no admin needs to be online: see 3.6) |
| `Remove`, `Leave` | Remove proposals for each leaf of the account, then a Commit (by any remaining member, like today's leave rotation) |
| `SetRole` | Nothing in MLS: roles stay in the log |
| A new device of a member | Add proposal for its leaf by any device of the same account, or an external commit (3.6) |
| Device revoked or removed | Remove proposal for its leaf |
| `Repin`, `Reset` | Remove the account's old leaves and add the new ones in one Commit |
| `Delete` | Nothing: the space is erased |

Devices check both sides: a Commit whose adds and removes don't match the log entries in the same batch is
refused, so a member can't add a leaf the log doesn't name.

### 3.5 Ciphersuite

- Today: `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (0x0003). Phase 1 is already post-quantum hybrid
  (ML-KEM-768 wraps), though, and phase 2 must not step back.
- **Owner:** wait for the X-Wing (X25519 + ML-KEM-768) MLS ciphersuite to be registered and supported by the
  library, or ship phase 2 on 0x0003. Shipping on 0x0003 would leave large groups classic-only until a suite
  change, which is a new epoch, so no data migration. This note recommends waiting, or making MLS mode opt-in with
  the trade-off documented.

### 3.6 Offline admins and recovery

- **External commits** let a device join a group from a published `GroupInfo` with no member online. They cover
  an invitee accepting, and a recovered or linked device of an existing member.
- The `GroupInfo` is signed by the last committer and stored by the server. Devices accept an external join only
  when the log already names the account (an accepted invite or a membership), so the server can't use it to add
  anyone.

### 3.7 Switching a space

- `group_keys = hpke | mls` per space, set by a log entry `SetGroupKeys`.
- An admin switches at a rotation: the first MLS epoch's `EK` comes from the exporter, and the backward chain links
  it to the last phase-1 epoch. Switching back is a phase-1 `Rotate`.
- Small spaces can stay on phase 1 forever.
- **Owner:** whether the switch is automatic above a size (say 200 members) or the app's choice.

## 4. Library

| | OpenMLS | mls-rs |
|---|---|---|
| Licence | MIT | Apache-2.0 OR MIT |
| Crypto providers | RustCrypto, libcrux (formally verified) | RustCrypto, aws-lc-rs |
| Post-quantum | To check in the spike | To check in the spike |
| Notes | The research's first choice. Had a 2026 security fix in the 0.7 line | AWS-maintained. aws-lc-rs matches our one crypto provider |

**Recommendation:** spike both behind a `mls` feature in `crates/crypto`, measuring:

- binary size on iOS and Android (budget: under 4 MB compressed per platform, all features);
- commit time at 12,500 leaves on a mid-range phone;
- how each persists group state in our key store.

mls-rs on aws-lc-rs avoids a second crypto stack, which `deny.toml` now guards against for `ring`.

## 5. Testing

- **Simulation** (`crates/sim`): random adds, removes, leaves, device revokes and offline devices, with MLS and
  phase-1 spaces side by side. The invariant: every current member's device can open every change written after
  it joined, and no removed device can open any change written after its removal.
- **Interop:** the RFC 9420 test vectors for the chosen suite.
- **Benchmark** in `crates/bench`: a commit at 5,000 members and 12,500 leaves, against the #186 target of under
  1 s on the poster.

## 6. Order of work

1. Owner decisions in §3.2, §3.5 and §3.7.
2. Library spike (§4).
3. `KeyPayload` kinds for Commit, Welcome and GroupInfo, and the log ↔ MLS checks (§3.4). This is additive to the
   key log; the change set and data envelope don't change.
4. SDK: MLS spaces behind the `mls` feature; C ABI and bindings unchanged, since apps don't see group keys.
5. Simulation and benchmarks green, then the switch (§3.7).

## 7. Key-log integration (#186, library-agnostic)

Status: built, without an MLS library (the library spike is separate). The owner's decisions are in #186:
leaves are devices; a space switches to MLS on its own above about 200 members, with an app setting to turn the
switch off; post-quantum: if the chosen library has no PQ hybrid suite, MLS runs on `0x0003` with a scheduled
phase-1 rotation about weekly. Nothing here runs until an MLS implementation is compiled in.

### 7.1 Switching (`SetGroupKeys`)

- A membership entry `SetGroupKeys { keys }` (`GroupKeys::Hpke` or `GroupKeys::Mls { suite }`, the RFC 9420
  ciphersuite), by an admin. The next entry must be the same admin's `Rotate`: its epoch is the first under the new
  keys, so keys change how they travel only at an epoch boundary (`Log::group_keys_at`).
- Switching to MLS: the space must have no parent (an MLS space must switch back before it goes under one), and the
  batch carries the first epoch's MLS commit (it creates the group) and the welcome. Switching back to phase 1 is the
  same entry with `Hpke`, and that epoch's key is wrapped as in phase 1.
- In an MLS space **any member may `Rotate`**: the epoch's key comes from its commit, so a rotation hands out no
  keys. This covers a member adding its own new device and an accepted invitee joining by an external commit.

### 7.2 Key events (`KeyPayload::Mls`)

One new key payload, `MlsEvent { space, epoch, kind, message, author, sig }`, signed by the posting account's
identity under purpose `mls-event` (the kind is signed, so one kind can't pass as another). `message` is the MLS
bytes, opaque to teisync and the server. Kinds:

| Kind | What | Server checks (no MLS parsing) |
|---|---|---|
| `Commit { external, prev }` | starts space epoch `epoch` | the log's newest epoch is MLS, `epoch` is it, its `Rotate` is in the same batch and signed by the event's author, one commit per epoch |
| `Welcome { to }` | for joining devices of `to` (`None`: every member, at the switch) | signed by the epoch's committer; `to` is a member or invitee by the log; delivered to that account only |
| `GroupInfo` | for external joins | signed by the epoch's committer, for the newest epoch; the newest is read with `key_event_last` |
| `KeyPackage` (added in §8) | a device's key package, so any member can add it | from a member of the log (not an invitee: it can't be added before it accepts), at most one per author per batch, in a phase-1 or MLS space; not tied to an epoch's committer; key-event kind 11 |

A batch that starts an epoch in an MLS space carries that epoch's commit, or, from an admin, its wraps (a phase-1
rotation), never both; the first MLS epoch always has its commit. In MLS epochs only an admin's wraps count (history
hand-outs). Welcomes and the group info come in the batch of their epoch's commit: one group info per epoch, one
welcome per account (or one for everyone). MLS events may be up to 64 KiB (an update path at 12,500 leaves is about
2 KB classic, 30 KB with a PQ hybrid suite) and 256 KiB per post together; others stay at 3 KiB, checked by the
payload's tag before anything is read, and a post holds 3 MiB at most. Pulls page by `pull_bytes` as well as rows. The server stores them under new key-event kinds 8 (commit), 9 (welcome) and
10 (group info) in the existing `key_events` table: no migration.

MLS epochs map one to one onto space epochs; a phase-1 rotation of an MLS space is a space epoch with no MLS epoch.

### 7.3 Log ↔ MLS checks (`mls::check_commit`)

The MLS library sits behind `trait MlsGroup { leaves, inspect_commit, apply_commit, export_secret }`; leaves are
`(account, device)` read from the device certificate in the credential. Before a device applies a commit:

- its signer started the epoch (`Log::rotator`), and the MLS sender is a device of that account;
- the sender's account is a member by the log; a regular commit's sender is a leaf of the group and a certified,
  not revoked, device;
- an **external commit** adds only its sender's own certified device (and may remove only its own stale leaf), and
  only for an account the log already names as a member (an accepted invite or a membership): a server that
  publishes a group info can't add anyone;
- every added leaf is a certified device of a member; every removed leaf is of an account that left, a device no
  longer certified (revoked), or the committer's own account's;
- afterwards every leaf is a certified, not revoked, device of a member: a `Remove` whose commit keeps the account's
  devices is refused, and so is any commit that keeps a device revoked since the last one.

A device that joins from a welcome checks the group's leaves the same way (`mls::check_leaves`).

### 7.4 Epoch keys and history

`EK[n] = HKDF-SHA256(salt = EK[a].subkey("mls"), ikm = MLS-Exporter("teisync/v1/epoch", space ‖ n, 32),
info = "teisync/v1/epoch" ‖ space ‖ n)`, where `a` is the space's newest phase-1 epoch before `n` (the last epoch
before the switch, or the latest scheduled post-quantum rotation). This differs from §3.1 (exporter only) on
purpose: with `0x0003`, someone who records today and later breaks X25519 learns the exporter output, but not the
anchor, which went out in hybrid wraps. The weekly phase-1 rotation then really caps how long MLS epochs rest on the
classic suite alone, in the spirit of draft-ietf-mls-combiner. A joining account needs the anchor: the admin who adds
or invites it wraps the anchor to it (one hybrid wrap, as an add does today), and its account's later devices get
it like any wrap.

History: a commit may carry `prev`, a `ChainLink`: the previous epoch's key sealed under the new epoch key's `prev`
subkey (XChaCha20-Poly1305, associated data `teisync/v1/prev ‖ space ‖ n ‖ prev`). The switch's commit links the
first MLS epoch to the last phase-1 epoch. A phase-1 rotation of an MLS space carries no link, so the next commit's
goes back to the last MLS epoch (a member's devices have the phase-1 keys between by their wraps): a device that joins
later would otherwise find the MLS epochs before the rotation closed. Not past an invitation without history, whose
account opens the commit's key too: there it links to the phase-1 epoch that invitation started. (An invitation with
history whose author's own rotation is the next log entry looks the same and also ends the chain.) An external commit
whose author lacks the key carries none (§8.8: one whose author holds it carries the link); an admin can still hand out
old keys with wraps.

### 7.5 Policy

`GroupKeysPolicy { auto_mls, mls_threshold: 200, pq_rotation: 7 days }` (`auto_mls` off by default until the owner
signs off the wire additions of §8; apps turn it on) (client crate; `Config::group_keys`
in the SDK): an admin's device switches a space with more members than the threshold and no parent, and starts a
phase-1 rotation of an MLS space when the newest phase-1 epoch is older than `pq_rotation`. Both are off while
`group_keys::MLS_SUITE` is `None`, i.e. until the library's feature sets it.

### 7.6 Still open

(As of #427. §8 covers the library, its state, the device side, the tree's channel, the policy's wiring and the
benchmark; §8.7 says what is still open.)

- The library (spike), its persistence of group state, and the code that builds commits, welcomes and group infos.
- The ratchet tree: a joiner needs it, and at 12,500 leaves with device certificates as credentials it is several
  MB, far over 64 KiB. It needs its own delivery (a blob, or rebuilt from the log), decided with the library.
- Device-side processing of `KeyPayload::Mls` (devices skip it today), the anchor wrap on adds, the time of the last
  phase-1 epoch for the scheduled rotation, and the wiring of `GroupKeysPolicy` into the background key task.
- The app setting through the C ABI and the Swift and Kotlin wrappers: done (§8.5, `OpenRequest.auto_mls`).
- Simulation with MLS and phase-1 spaces side by side, and the commit benchmark (§5).

## 8. mls-rs integration (#186)

Status: built behind the `mls` feature of `teisync-crypto` (on in the SDK's defaults, so in the C ABI and the mobile
libraries). The automatic switch (`GroupKeysPolicy::auto_mls`) is off by default until the owner signs off the wire
additions below: with it off no space moves to MLS and no device posts a key package to a phase-1 space. The owner's decisions after the spike: mls-rs on aws-lc-rs, suite `0x0003` for each change, plus the
scheduled phase-1 rotation (§7.4, §7.5) as the post-quantum anchor.

### 8.1 What runs where

- **`teisync_crypto::mls_rs`**: `MlsDevice` (a device as an MLS client) and `RsGroup` (the `MlsGroup` of §7.3). A
  leaf's credential is a format-1 certificate of the device by its account (a basic credential holding
  `DeviceCert::to_bytes`; format 1 leaves out the ML-KEM key, 1.2 KB a leaf), its signature key the device signing
  key. The identity check verifies the certificate and that it certifies the leaf's key. Commits are plaintext, always
  with an update path; welcomes and group infos leave the tree out. mls-rs is built without its `rfc_compliant` set
  (no private messages, PSKs, by-reference proposals or prior epochs) and without `tree_index` (see 8.4).
  `inspect_commit` processes the commit on a copy of the group and reads its applied proposals; `apply_commit` takes
  the copy. A commit that removes the device leaves it without the new epoch.
- **`teisync_client` (`mls` feature)**: the keyring keeps one group per MLS space and applies every commit of the key
  log through `mls::apply_commit`. Each new epoch of an MLS space this device starts carries its commit (removals of
  accounts that left, of devices no longer certified, and of this account's devices it didn't keep at its last
  revocation; additions of waiting key packages), unless it is an admin's phase-1 rotation: the scheduled
  post-quantum one, or an invitation without history (whose key the invitee then holds as its anchor, with no
  history). Any member's device may commit, so a revocation by a non-admin works as in phase 1.
- **The SDK's background task** posts this device's key packages, fetches the trees it needs to join, uploads the
  trees of the epochs it committed (and, when the server lacks them, of those another device of its account did), and,
  on an admin's device, switches a space above the threshold and runs the
  scheduled phase-1 rotation (the timer starts when a device first sees the newest phase-1 epoch); any device in the
  group adds waiting devices (an admin's any account's, others their own account's) and warms its block of the tree.

### 8.2 Key packages (new key-event kind)

Adds need each device's key package, which no earlier design named. A device posts one (`MlsKind::KeyPackage`,
signed by its account) in each space it belongs in the group of and isn't: an MLS space, or a phase-1 space the policy
would switch (more members than the threshold). Every device keeps the packages of member devices not in the group
yet (stored apart by account and device, removed once the device is in), so whoever commits next adds them; a
package counts only for a device its own account certified in the space when it arrives. The server stores them as
key-event kind 11 for everyone, from their own account only (never relayed), and at most 4 per active device of the
account within 30 days (every member downloads each one): a burst is refused, a device that posts again now and then
never is. A device whose package no commit took within 16
epochs joins by an external commit instead. One that can't (the newest group info never came, or the join from it failed)
posts a package again, also when its last one is used up or expired, and goes back to waiting for a commit to take it.

### 8.3 The ratchet tree's channel

A joiner needs the tree of its welcome's epoch; at 12,500 leaves it is 4.3 MB (format-1 certificates as credentials),
far over a key event. The committer of each MLS epoch stores it on the server after its commit lands:
`PUT /v1/spaces/{space}/mls/tree/{epoch}` (raw bytes, up to 24 MiB). The server checks, without reading MLS, that
the poster started that MLS epoch (its `Rotate`) and is a member, and keeps the newest 16 epochs' trees per space
(table `mls_trees`, migrations 0050 Postgres/SQLite and 0046 MySQL). The gateway checks the poster before it reads
the body. Members and invitees read it with `GET`. A
welcome whose tree isn't there yet waits (a 404 means "not yet", for up to 10 minutes and until the server would have
pruned it); one whose tree
doesn't fit, or a group that fell out of step, is replaced by an external commit from the newest group info no commit
superseded (a phase-1 epoch may have come after it) and its tree, until the server refuses that join for good
(after a conflict it is built again once the log synced: a phase-1 rotation leaves the group info the newest). A missing tree of
that group info is waited for as long as a welcome's, across restarts; then the device waits for the next one. A device
whose account isn't a member any more asks for none (the server gives it none), nor does one while the log owes an
epoch. The external joiner posts the new epoch's group info and uploads its tree like any committer. A device keeps the tree of each epoch it committed
in its key store until the upload went through (it survives a restart), and uploads it right after the commit's post.
A committer that goes away before that (revoked, offline, wiped) never does. The server takes the tree from any device of
its account, so each of these that takes the commit keeps the epoch's tree in its key store too. 30 s later (5 s more
for each of the account's devices before it in the group) it asks the server once, with `HEAD`, whether it has the tree,
and uploads its copy if not; the copy goes once the server has the tree or wants none. A failure is tried again as the
task's others are; with nothing kept it asks for nothing. After a restart it waits for its turn only (5 s at least, for
the log to catch up), not the 30 s. The account's first 16 devices in the group do this, revoked ones not counted. Once
the log names the committer revoked they ask at once, and so, seconds later, does any other device of the account that
was still at the committer's epoch then. The trees a device keeps for the server, of its own commits too, are of the newest
16 epochs of the space's log (what the server keeps) and at most 24 MiB in all (at 12,500 leaves the newest five), the
oldest dropped first, and copies of other devices' trees before those it owes the server; the newest one stays,
whatever its size. After a server restore, which may have lost the commit, a kept tree is neither asked for nor
uploaded until the log read again shows that commit, by its hash; it goes when the log has another one for its epoch,
or at once when an earlier build kept it without the hash.
A device takes only a welcome that names its own key package, and only the first.

The cost moves to the committer's upload (4.3 MB at 12,500 leaves, about 100 KB at the 200-member switch). Uploading
only what changed (pages, below) is the obvious next step.

### 8.4 State on the device

The group's state goes to the key store without its tree, sealed under the account's vault key: about 1 KB without
`tree_index` (2.2 MB with it at 12,500 leaves, spike §5). The tree is stored in pages of 32 nodes, and a commit
rewrites only the pages whose bytes changed. Key packages of others, chain links, a waiting welcome and the commits
queued behind it, and this device's own key-package secret (sealed) are rows of the same table (`_ts_key_mls`).

### 8.5 The switch and the cold tree

The switch's first commit (and each later add commit) adds as many key packages as keep the commit and its welcome
under the 64 KiB key-event limit (at most 100), halving until they fit; the rest come in later commits. Right after
it the tree is cold: a commit from another device encrypts to about every leaf (1 MB at 12,500 leaves). The
warm-up: in each block of 64 leaves the device holding the first occupied leaf sends one empty commit when the block's
root node is blank (or carries more than half a block of unmerged leaves). That fills the block's path, after which
any commit encrypts to its own block's leaves and about one node per level. At the 200-member switch (about 500
leaves) that is about 8 commits; at 12,500 leaves about 200, spread over the devices that come online.

Who turns it on: Rust apps set the policy with `Config::group_keys`; apps on the C ABI set the switch with
`OpenRequest.auto_mls` (field 12, `optional bool`), which Swift and Kotlin take as `autoMls` at open. Absent leaves
the engine's default (off); `true` turns the switch on at the default threshold (200 members); `false` keeps every
space in phase 1. The threshold and the rotation interval stay at their defaults there.

### 8.6 Measurements

`cargo bench -p teisync-bench --bench mls` (Apple M5 Pro, release, 12,500 leaves of 5,000 accounts; other builds
were running on the machine):

| | |
|---|---|
| Remove commit of one account's 3 devices, warm tree | 10.8 ms to build, 4.5 KiB |
| Same, cold (straight after the bulk add) | 1,002 KiB, fan-out 12,499 |
| Processing it on another device (copy, check, apply) | 11.5 ms |
| Key store after it: state / pages rewritten / whole tree | 1.0 KiB / 67 KiB / 4,322 KiB in 782 pages |
| Group info; an empty update commit | 0.2 KiB; 4.5 KiB |
| Bulk add of 12,499 devices (the switch, in one commit) | 2.2 s |
| A welcome join of the whole tree (14 joins with their warm-up commits) | about 5 s each |

The #186 target (an add or remove commit under 1 s on the poster) holds with a wide margin on a warm tree, also at
the roughly 4x of a mid-range phone.

### 8.7 Still open

- **Simulation** (done): `crates/sim` runs an MLS private space beside the phase-1 one in 60% of the seeds that have a
  private space and no server restore, under the simulator's faults (drops, cuts, partitions, stalls, device and
  server restarts, offline devices, clock skew). Server restores with an MLS space are still open: a restored server
  loses commits the devices' groups moved on with. The admin's
  device switches it, the second account joins it by key packages and a commit, devices fetch and upload trees and
  join by welcomes or external commits, and a revocation goes in its log. After healing every member device holds
  the newest epoch's key and the same state (so it opened every change written there), and the revoked device, fed the
  whole key log, opens nothing from the revocation's epoch on.
- **Joining is slow at 12,500 leaves** (about 5 s on the Mac): mls-rs checks the whole tree without `tree_index`.
- **Revocation** (done, §8.8): devices revoked in an MLS space are published in its log, and every member keeps them
  out. What stays as in phase 1: a revoked device that can still sign in as the account (or a colluding server) can
  certify a new device id and post its key package, and can post an external commit that every device refuses but
  that still takes its epoch until the devices join again.
- **A key package's signature** is checked only when a commit adds it; one that fails is left out of the commit and
  dropped (its certificate, suite and lifetime are checked when it arrives). The server caps packages per account,
  not per device (it doesn't read them); devices keep the newest per device.
- **Old builds and offline devices**: a member device without the `mls` feature, or one that never posts a key
  package, can't read the space's MLS epochs until it is added; the switch doesn't wait for every device.
- A device keeps each commit it posts in its key store until the key log settles the epoch: the group's next state and
  the tree pages it changes. A restart, or a post whose answer was lost and that the device tries again, so doesn't
  lose the commit the log took (only its account's devices can upload the epoch's tree). Once the server took one it refuses the
  others for that epoch, so tries whose outcome isn't known pile up only while it doesn't answer: the SDK posts another
  only when it does, and a device keeps at most eight, the first always. The simulation does both. A commit goes once
  the log has another entry in its place. A device takes its own back by the checks every member makes, and stores the
  group with the epoch's key in one transaction, for others' commits too; a join by a welcome is stored with the
  commits that came after it. When a write fails, the device drops what it holds of the space's group and reads it from
  the store again, so what comes again finds what it found the first time.
- Tree uploads are whole trees; incremental uploads, and serving commits from a cache or CDN (spike §3.2), remain.
- iOS builds need `bindgen-cli` (aws-lc-sys has no pre-generated bindings there with `all-bindings`); CI installs it.

### 8.8 Revoked devices in the log

A revoked device keeps the account's root key. Before this, only its own account's devices knew it was revoked: they
took its leaf out and refused it, while the others would add a key package it posted or take its external commit,
and each device of the account refused other members' commits that kept it until its removal landed (falling out of
step meanwhile). Now:

- **The entry.** `Action::RevokeDevices { devices }` (membership postcard tag 17): a member names devices of its own
  account it revoked, 1 to 32 (`MAX_REVOKED_DEVICES`), each once and never again (a device the server revoked can't
  register again), only in an MLS space (a phase-1 space leaves a revoked device out by the new box key, and builds
  without MLS can't read the log of an MLS space anyway). The log keeps them per account (moved along a `Repin`) and
  owes a new epoch, which any member may start.
- **Who posts it.** The revoking device, in the rekey of each MLS space (`SetBox`, `RevokeDevices`, `Rotate` and the
  commit that takes the leaves out). A revocation from before the space switched, or a rekey that didn't get through,
  goes with the next commit of any of the account's devices (`mls_commit_events`).
- **Server.** The log's rules, and every device it names must be one the server revoked for the signer's account,
  also when a member relays the entry (a revoked device that can still sign in, or a member relaying an entry signed
  with a stolen root key, can't put the account's active devices out). A relay after a restore that lost the
  revocation is refused until the server has it again.
- **Found by the simulation, fixed with it.**
  - A device builds no switch, commit or rekey while its last post to the space is on its way. Built then, it replaced the pending commit that the log kept.
  - Nor does it start an epoch that is due then (#443). A rekey comes back entry by entry, and its `RevokeDevices` alone leaves an epoch due; the commit built for it replaced the rekey's own.
  - A device commits only once it holds the previous epoch's key. A `Rotate` can arrive before its commit when a batch is split across pull pages.
  - The admin whose switch lost drops the group it made, so it takes the winner's welcome.
  - An external commit carries a chain link when its author holds the previous epoch's key.
  - A device out of step posts no external commit while the group still has a leaf the log doesn't keep (a device revoked in a phase-1 epoch): it can't take that leaf out, so every member refused the commit, fell out of step too, and all joined again without end. Any member's device now takes such leaves out (an admin's and the group's first at once, the others in turn, seconds later, if they are still there); the device joins from the group info that comes with it.
  - Nor does it post one once the log started a newer epoch than the group info's whose commit or key isn't here yet: the `Rotate` comes first, maybe in an earlier page, and a join built from the older group puts every other device out of step. A phase-1 epoch's key without a commit shows that the group stayed as it was. The usual seeds (1–1000) make no external join at all; `Config::out_of_step` puts devices out of step, with nothing written in that space, as such a device never gets the keys of the epochs it missed.
  - The SDK tells its engine about keys gained when a fetched tree completes a join.
  - A device added by a commit whose author was revoked before it uploaded the epoch's tree waited for that tree for good, or joined by an external commit without the keys of the epochs between. Another device of the author's account that took the commit uploads the tree now, a little later, if the server has none by then (8.3): also when other commits came in between, and when the author is only offline. Where no such device comes online within the 10 minutes, or the account has no other device in the group, the added device still joins by an external commit, without those keys.
- **Devices.** `check_commit` and `check_leaves` treat a device the log names revoked as no device of the group: every
  commit after the entry removes it, no add or external commit brings it back, and a welcome into a group that keeps
  it doesn't check out. Key packages of such devices are dropped. A device named there posts no key package and asks
  for no tree. The devices an account revoked that its log doesn't name yet count for what its own devices commit,
  not for checking which leaves others' commits keep, so every member checks those the same way; a commit sent by one of
  them is still refused by the account's own devices when it takes another of them out (a revoked phone can't do that
  before the entry lands). Any other commit of it they take, as every member does: refused, they fell out of step and
  never got the key of what was written in that epoch (simulation seed 675).
