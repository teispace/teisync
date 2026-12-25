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
first MLS epoch to the last phase-1 epoch. A commit that adds an account without history, and an external commit
(its author lacks the previous key), carry none; an admin can still hand out old keys with wraps.

### 7.5 Policy

`GroupKeysPolicy { auto_mls: true, mls_threshold: 200, pq_rotation: 7 days }` (client crate; `Config::group_keys`
in the SDK): an admin's device switches a space with more members than the threshold and no parent, and starts a
phase-1 rotation of an MLS space when the newest phase-1 epoch is older than `pq_rotation`. Both are off while
`group_keys::MLS_SUITE` is `None`, i.e. until the library's feature sets it.

### 7.6 Still open

- The library (spike), its persistence of group state, and the code that builds commits, welcomes and group infos.
- The ratchet tree: a joiner needs it, and at 12,500 leaves with device certificates as credentials it is several
  MB, far over 64 KiB. It needs its own delivery (a blob, or rebuilt from the log), decided with the library.
- Device-side processing of `KeyPayload::Mls` (devices skip it today), the anchor wrap on adds, the time of the last
  phase-1 epoch for the scheduled rotation, and the wiring of `GroupKeysPolicy` into the background key task.
- The app setting through the C ABI and the Swift and Kotlin wrappers (a client.v1 `OpenRequest` field).
- Simulation with MLS and phase-1 spaces side by side, and the commit benchmark (§5).
