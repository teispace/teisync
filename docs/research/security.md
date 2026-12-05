# Research: security and end-to-end encryption

Status: research note for design review, 2026-12-05. Feeds `design.md` §3 (space mode), §4 (sealed changes), §6
(security), the `crypto` crate and stage S2/S4/S5. Facts about other systems come from their published docs,
whitepapers and code (sources at the end of each section and in §14). Recommendations are marked **Decision** and
items that are costly to change after the first private space ships are marked **[expensive later]**.

## 0. Summary

1. **One data-key model for ever:** every private byte is encrypted under a **space epoch key** named
   `(space_id, epoch)`, or under a **file key** wrapped by one. How epoch keys *reach* devices (HPKE wraps now, MLS
   later) can change without re-encrypting any data. This is what avoids a migration.
2. **Change-level encryption:** each mutation is one AEAD envelope (XChaCha20-Poly1305), signed by the writing
   device (Ed25519) over the ciphertext. Snapshots are encrypted per record page. Field-level only for fields the
   schema exposes on purpose.
3. **Account root key (ARK)** is random, never derived from a password; recovery methods each hold an envelope of
   it (recovery code, passkey PRF, trusted device, security key, optional social or escrow).
4. **Device keys** are software Ed25519/X25519 keys sealed by a hardware key (Secure Enclave P-256, Android
   Keystore/StrongBox AES), because the secure hardware does not do Curve25519.
5. **Phase 1 (S2):** symmetric epoch keys wrapped with HPKE (RFC 9180) to each member account; membership log
   signed by admins; lazy rotation on removal. **Phase 2 (S4):** MLS (OpenMLS) for large or chatty groups, with its
   exporter feeding the same epoch keys.
6. **Encryption at rest:** SQLite3 Multiple Ciphers (MIT, no OpenSSL, builds for wasm) in its SQLCipher-v4
   compatible or ChaCha20-Poly1305 scheme, keyed by a random DB key in the Keychain/Keystore.

## 1. Threat model (brief)

| Adversary | Can | Must not be able to | Out of scope |
|---|---|---|---|
| Curious or compromised **server / operator / host** | Read everything stored and in transit inside TLS; drop, delay, reorder or replay; add rows; serve old state; see metadata (§7) | Read private content; forge a change as a member; add a device or member silently; roll a device back undetected for long | Availability (it can always refuse service); metadata in §7.2 |
| **Network** attacker | Observe and tamper with traffic | Anything beyond what TLS 1.3 + the server-level guarantees allow | Traffic analysis of volume and timing |
| **Stolen device**, locked | Copy the flash | Read the database or keys (hardware-bound KEKs, data protection class) | Nation-state hardware extraction |
| **Stolen device**, unlocked / malware with app sandbox access | Read what the app can read now | Keep reading **new** data after revoke (epoch rotation, ARK rotation) | Data already on the device |
| **Malicious member** of a space | Read what their role allows; write junk | Forge another member's changes; read after removal; break other members' state (devices re-validate every change) | Copying what they could read before removal |
| **Account takeover** of the sign-in (SIM swap, phished password, OIDC compromise) | Sign in | Unlock keys: signing in and unlocking are separate; new devices are announced; holds on slow methods | — |
| **Supply chain** | Ship a bad crate or build | Go unnoticed: `cargo-deny`, `cargo-vet`, reproducible builds, signed releases | A compromised app store binary (the classic E2EE limit; key transparency narrows it) |
| **Future quantum** adversary recording traffic now | Store wrapped keys | Unwrap them later, once hybrid KEMs are on (§10) | — |

Properties we claim per private space: confidentiality and integrity of content; authenticity of each change's
device; membership controlled by members, not the server; forward secrecy **per epoch** (not per message, on
purpose: history must stay readable by members, see §5.4); post-compromise security after the next rotation.

## 2. What we studied, and what each teaches

| System | Key model (one line) | Lesson for teisync |
|---|---|---|
| **Matrix / vodozemac** (Apache-2.0, Least Authority audit 2022) | Olm (Double Ratchet) between devices; Megolm group session per sender, keys sent over Olm to each device; cross-signing (master, self-signing, user-signing keys); server-side key backup encrypted to a recovery key; "4S" secret storage | Undecryptable messages (UTDs) were Element's top bug class for years because **keys travel separately from data** and races lose them. teisync puts key records **in the same ordered log** as data and the server refuses a change whose epoch is not yet published. Cross-signing is the right device-trust model. Megolm rotation is O(devices) Olm sends |
| **MLS** RFC 9420; **OpenMLS** (MIT), **mls-rs** (AWS, Apache-2.0 OR MIT) | Ratchet tree group key agreement; commits O(log n); epochs; exporter secrets; needs a delivery service that orders commits | Our server already gives a total order per space, which is exactly MLS's delivery-service requirement. MLS forward secrecy deletes old epoch secrets, which conflicts with syncing history to new devices: use the **exporter** to derive persistent epoch data keys (§5.4) |
| **Signal** (libsignal AGPL-3.0) | X3DH→PQXDH (2023), Double Ratchet, triple ratchet with SPQR (2025); sealed sender; SVR2/SVR3 (PIN-protected secret in SGX/multi-TEE); Secure Backups (2025) with a 64-character recovery key | Sealed sender hides the sender from the server, but our server must check write rights, so it must know the writer (§7). PIN + enclave with attempt limits is the model for an optional escrow. Code is AGPL: ideas only |
| **WhatsApp** | Per-device identity keys, client fan-out; E2EE backups with a 64-digit key or a password checked by OPAQUE in an HSM Backup Key Vault with attempt limits; passkey-protected backups (2025); key transparency with AKD | Escrow via OPAQUE + HSM is proven at scale; **AKD** (Meta's key-transparency library, MIT OR Apache-2.0) is the later answer to "server adds a fake device" |
| **Apple iCloud / ADP** | CloudKit: per-record key → zone key → service key; Standard: service keys escrowed in Apple HSMs; ADP: service keys only in iCloud Keychain on trusted devices; recovery contact or recovery key required to enable ADP | Exactly our two protection levels. Per-record keys wrapped by zone keys = our per-file keys wrapped by epoch keys. ADP requires ≥1 recovery method before enabling: copy that rule |
| **1Password** | Two-secret key derivation (account password + 128-bit Secret Key) for the account unlock key; SRP for auth; vault keys wrapped to the user's public key | The Secret Key idea: a high-entropy secret on every device makes server-side brute force useless. Our ARK is random for the same reason. SRP/OPAQUE keeps the password off the server |
| **Bitwarden** | Master password → Argon2id/PBKDF2 → master key → user symmetric key; org key shared by RSA; emergency access with a waiting period; trusted-device encryption with admin approval | Emergency access = a pre-wrapped key released after a waiting period the owner can veto. Trusted-device encryption shows ARK need not come from a password |
| **Proton Drive / Pass** | OpenPGP; per-node key pair and passphrase wrapped by the parent node key or share key; files in ≤4 MB blocks, each block a SEIPD packet; moving to v6 PKESK + v2 SEIPD (AEAD) for 4x speed | Per-file keys wrapped by a parent key; block-level AEAD; **format version in every object** so they could change the format without breaking readers. OpenPGP is too heavy for us |
| **Ente** (AGPL, Cure53 audit) | masterKey random, wrapped by a password-derived KEK (Argon2id) and a recovery key; collectionKey per album wrapped by masterKey or the recipient's public key; fileKey per file wrapped by collectionKey; files via libsodium secretstream (XChaCha20-Poly1305) in chunks; thumbnails encrypted separately | The cleanest public reference for our file hierarchy (files.md). Changing the password never re-encrypts files |
| **Keybase** | Per-user keys (PUK) and per-team keys with **generations**, rotated when a device is revoked; signed sigchains; Merkle root published to a blockchain | Generations = our epochs; rotate the user key on device revoke; signed membership chains the server can't forge |
| **Tresorit** | Per-file keys, tresor (folder) keys, group key agreement for sharing; lazy re-encryption on revoke | Lazy rotation: new data under the new key; old data stays under the old one (the removed member could read it anyway) |
| **Keyhive / Beelay** | Capability-based E2EE, membership synced before data, continuous group key agreement | Same "membership first" idea; pre-production, ideas only |

Sources: [vodozemac](https://github.com/matrix-org/vodozemac), [Least Authority audit of
vodozemac](https://matrix.org/media/Least%20Authority%20-%20Matrix%20vodozemac%20Final%20Audit%20Report.pdf),
[Matrix E2EE guide](https://matrix-org.github.io/matrix-rust-sdk/matrix_sdk_crypto/),
[RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), [RFC 9750 MLS architecture](https://www.rfc-editor.org/rfc/rfc9750),
[OpenMLS](https://github.com/openmls/openmls), [OpenMLS book](https://book.openmls.tech/),
[mls-rs](https://github.com/awslabs/mls-rs), [Signal docs](https://signal.org/docs/),
[Signal SVR3 (OSDI '24)](https://www.usenix.org/conference/osdi24/presentation/connell),
[WhatsApp encrypted backups](https://engineering.fb.com/2021/09/10/security/whatsapp-e2ee-backups/),
[AKD](https://github.com/facebook/akd), [Apple Platform Security: ADP](https://support.apple.com/guide/security/advanced-data-protection-for-icloud-sec973254c5f/web),
[1Password security design](https://1passwordstatic.com/files/security/1password-white-paper.pdf),
[Bitwarden security whitepaper](https://bitwarden.com/help/bitwarden-security-white-paper/),
[Proton Drive security](https://proton.me/blog/protondrive-security), [Proton Drive cryptography
update](https://proton.me/blog/drive-cryptography-update), [Ente architecture](https://ente.io/architecture),
[Cure53 Ente audit](https://cure53.de/audit-report_ente-crypto.pdf), [Keybase docs: teams and PUK](https://book.keybase.io/docs/teams),
[Keyhive](https://www.inkandswitch.com/keyhive/notebook/).

## 3. Key hierarchy (recommended)

```
Account Root Key  ARK (32 random bytes, per account; never from a password)
├─ HKDF → account identity key  AIK   Ed25519   signs the device list (cross-signing) and recovery records
├─ HKDF → account box key       ABK   X25519    HPKE recipient for space invites and epoch keys (Phase 1)
├─ HKDF → account vault key     AVK   32 B      wraps the account's key ring backup (all epoch keys it holds)
└─ wrapped by each recovery method's KEK (§6) and for each device (device box key)

Device (per install; "this device only")
├─ device signing key  DSK  Ed25519   signs every change; certified by AIK
├─ device box key      DBK  X25519    HPKE recipient (receives ARK on link; push payload key)
└─ sealed at rest by a hardware KEK (Secure Enclave P-256 ECIES / Android Keystore AES-GCM)
   and the DB key DBK_at_rest (32 B random) for SQLite encryption

Space (per space)
├─ epoch key  EK[n]  32 random bytes (Phase 1) or MLS exporter output (Phase 2), n = 0, 1, 2 …
│   ├─ HKDF(EK[n], "change")     → change key       encrypts mutations (§4)
│   ├─ HKDF(EK[n], "snapshot")   → snapshot key     encrypts compacted pages
│   ├─ HKDF(EK[n], "ephemeral")  → ephemeral key    live location, presence, typing
│   ├─ HKDF(EK[n], "wrap")       → file-key wrap    wraps per-file keys (files.md)
│   └─ HKDF(EK[n], "prev")       → wraps EK[n-1]    the backward key chain (§5.4)
└─ space chunk secret (optional, files.md §5)  per-space, for keyed CDC and dedupe ids

File (per blob)
└─ file key FK  32 random bytes; inside the encrypted change that references it (and wrapped by "wrap")
   └─ HKDF(FK, "chunk" ‖ i) → chunk keys
```

**Decisions**

- **ARK random, not password-derived.** Passwords belong to sign-in (any OIDC). Every unlock path is an envelope
  of a random key, like Ente's masterKey and 1Password's Secret Key. This keeps recovery methods independent and
  lets the app add or drop methods without re-encrypting anything.
- **Personal space = a space with one member.** No special case; its epoch keys are wrapped to the owner's ABK.
- **Wrap epoch keys to member accounts (ABK), not to each device, in Phase 1.** A member's new device gets ARK once
  (recovery or link) and then reads every space. Fewer wraps (one per member, not per device), and other members
  never learn a member's device list. Cost: revoking a compromised device must rotate ARK and the epochs of that
  account's spaces ("lock everything", §5.3). MLS (Phase 2) moves to per-device leaves where groups need it.
- **Key identifiers** everywhere: `key_id = (space_id, epoch)` for epoch keys; `kid = first 16 bytes of
  SHA-256(public key)` for asymmetric keys. Every ciphertext names its key **[expensive later]**.
- **Domain separation:** every HKDF `info` and AEAD AAD starts with `"teisync/v1/<purpose>"`.
- **Zeroise** all secrets (`zeroize`, `secrecy`); keys never cross the FFI as bytes except to the host `KeyStore`
  port, which stores opaque sealed blobs.

## 4. What is encrypted, and how

### 4.1 Granularity: change-level, record pages for snapshots

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Field-level (each value its own ciphertext) | Server can index exposed fields; fine-grained sharing | 16–40 B overhead per field; leaks which fields changed and their sizes; many AEAD calls; easy to misuse | Only for **exposed metadata** the schema names |
| Record-level (record blob re-encrypted on each change) | Simple; good for snapshots | Per-field merge needs the whole record; every edit rewrites it | **Snapshots** and support/transfer grants |
| **Change-level** (one envelope per mutation) | Matches the mutation log; one AEAD per write; merge stays on devices; server orders opaque blobs | Server sees one size per mutation | **Decision** for the log |

### 4.2 Sealed change envelope **[expensive later]**

```
SealedChange (protobuf; cleartext header is visible to the server and authenticated)
  header:
    v            u8      envelope version (1)
    suite        u16     0x0001 = XChaCha20-Poly1305 + Ed25519 + HKDF-SHA-256
    space_id     16 B    random UUID
    epoch        u32
    change_id    16 B    random (idempotency key)
    device_id    16 B    the writer's device (needed for permission checks, §7)
    collection   16 B    blinded: HMAC-SHA-256(space collection key, collection name)[..16]
    prev_hash    32 B    hash of this device's previous SealedChange in this space (hash chain)
    exposed      bytes   optional exposed-metadata fields, plaintext, listed in the privacy manifest
    size_class   u8      padded size bucket
  nonce          24 B    random
  ciphertext     AEAD(change key, nonce, plaintext = padded(zstd(mutation)), aad = header bytes)
  sig            64 B    Ed25519 by the device signing key over (header ‖ nonce ‖ ciphertext)
```

- **XChaCha20-Poly1305, random 192-bit nonces.** Many devices share one epoch key with no coordination; AES-GCM's
  96-bit random nonce caps a key at about 2^32 messages, XChaCha removes the concern. Fast in software everywhere
  including wasm, constant-time without AES hardware. AES-256-GCM kept as an alternative suite id.
- **Encrypt-then-sign with the device key.** AEAD under a shared key proves only "a member wrote this"; the
  signature proves *which device*, which the server checks against membership and role, and which other members
  check against the certified device list. Signing the ciphertext (not the plaintext) lets the server verify
  without keys. Inside the plaintext, the mutation also carries `device_id` so a ciphertext can't be re-signed by
  another member and replayed as theirs (the AAD binds the header including `device_id`).
- **Compress then pad then encrypt.** zstd with trained dictionaries (design §1), then pad to a size bucket
  (Padmé-style, ≤12% overhead) so sizes leak less. Compression side channels need attacker-chosen data mixed with
  secrets in one message; acceptable for mutations; the app can turn compression off per collection.
- **Per-device hash chain** (`prev_hash`) plus member-to-member fingerprints catch a server that withholds or
  reorders one device's changes (design §9).
- **Replay:** `change_id` is unique per space; devices keep the applied set; the server rejects duplicates.

### 4.3 Readable spaces

TLS 1.3 to the server; server-side encryption at rest (database volume and object storage SSE); field visibility
per role enforced by the server. Changes are still **signed by the device** (cheap, and it gives an audit trail
that a server bug can't forge). A collection can be forced `private` inside a readable space: those changes use the
space's epoch keys, which then exist for that space even though most of it is readable.

### 4.4 Snapshots

A member device compacts the log into pages of records (≈256 KiB plaintext), each page AEAD-encrypted under the
snapshot key of the current epoch, with AAD = (space_id, epoch, snapshot_id, page index, page count) and a signed
snapshot manifest listing page hashes and the log position it covers. The server stores and serves pages without
reading; any member can verify.

## 5. Membership and rotation

### 5.1 Membership log (both phases) **[expensive later]**

Membership is a **signed, server-readable sub-log** of the space, ordered with the data log:
`member.add`, `member.remove`, `member.role`, `epoch.new`, `device.certify`, `device.revoke`. Each entry is signed by
an admin's device and carries the AIK certificate chain. The server enforces it (it needs roles to accept writes);
devices verify it, so **the server can't add a member or device on its own**: an unsigned or wrongly signed entry is
rejected by every device and shown as a warning.

### 5.2 Phase 1: symmetric epoch keys wrapped with HPKE

- **Add a member:** an admin device fetches the invitee's ABK (from their account record, checked against their
  AIK signature and, later, key transparency), seals the current `EK[n]` with **HPKE** (RFC 9180, mode Base,
  DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305; `info` = "teisync/v1/epoch-wrap" ‖ space_id ‖ epoch)
  and appends `member.add` plus the wrap to the log. The newcomer reads all history through the backward chain
  (§5.4), or the admin can choose "from now on" (start at a fresh epoch, no chain) per space policy.
- **Remove a member or revoke a device:** the remover generates `EK[n+1]`, wraps it to every remaining member's
  ABK, and appends `member.remove` + `epoch.new` atomically. The server refuses new changes under epoch `n` once
  `n+1` exists (with a short grace for devices that were offline: they re-seal pending changes under `n+1` on
  rebase, which they can only do if they are still members).
- **Lazy rotation (Tresorit, Keybase):** history is **not** re-encrypted. A removed member could already read it.
  Optional "re-key history" exists for compromise cases and runs on a member device in the background.
- **Cost:** one HPKE seal (~0.1 ms) per remaining member; a 50-member club rotates in milliseconds and ~5 KB of log.
  Phase 1 is fine up to a few hundred members.
- **Concurrent rotations:** two admins rotate at once → the server's order decides; the second `epoch.new` must
  name the first as its parent or is rejected and retried (compare-and-set on epoch number).

### 5.3 Device revoke and "lock everything"

Revoke device D of account A: (1) A's other device appends `device.revoke` (signed by AIK); (2) **rotate ARK**:
new ARK', new AIK'/ABK' certified by the old AIK, re-wrapped for A's remaining devices and recovery envelopes
(recovery envelopes must be re-made: the recovery code changes unless the method wraps a stable KEK, see §6.1);
(3) rotate `EK` in every space A belongs to. The server also blocks D's token at once. Lost-but-not-compromised
devices (phone fell in a river) only need step 1 plus server block; the app asks "could someone have it unlocked?"

### 5.4 History for new members and new devices: the backward key chain

Forward secrecy and readable history pull against each other. Decision: keep **epoch keys**, not message keys.
Each `epoch.new` record carries `AEAD(HKDF(EK[n+1], "prev"), EK[n])`, so whoever holds the newest key can walk back
to every older epoch (Keybase's per-team key generations do the same). Policy per space: `history: all | from_join
| none` decides whether new members get the chain. Each account also keeps a **key ring backup** (all epoch keys it
holds, encrypted under AVK) so a recovered account doesn't depend on any single space's chain.

### 5.5 Phase 2: MLS (S4) without migrating data

- MLS (OpenMLS or mls-rs) replaces **only the distribution** of `EK[n]`: each MLS epoch exports
  `EK[n] = MLS-Exporter("teisync epoch key", space_id ‖ n, 32)`. Data envelopes are unchanged; old epochs stay
  readable through the backward chain, written by the committer in the first application message of each epoch.
- MLS leaves are **devices** (credential = device certificate chained to AIK). Add/remove is an MLS commit carried
  as a membership log entry; Welcome messages carry the joiner's path secrets.
- Use MLS where it pays: groups above ~50 members, chats with frequent membership change, or apps that want
  per-device forward secrecy and post-compromise security. Personal and small family spaces can stay on Phase 1
  forever. The space's `group_keys` setting (`hpke` | `mls`) is per space; switching is just a new epoch.
- MLS specifics to plan for: commits must be ordered (our server does it); a device offline for days must process
  every commit in order (they are in the log); external commits let a recovered account rejoin without an online
  admin; ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (0x0003), with
  X-Wing PQ hybrids once standardised (§10).
- OpenMLS facts: MIT; 0.7.x line received a 2026 security fix (advisory PT-2026-8221, fixed in 0.7.2) and 0.8/0.9
  are current; crypto providers `openmls_rust_crypto` (RustCrypto) or `openmls_libcrux_crypto` (formally verified
  libcrux). Binary cost and speed on phones are an S0 spike; expect low single-digit MB before LTO and stripping.
  mls-rs (AWS) is the backup choice with the same licences.

Sources: [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180), [rust-hpke](https://github.com/rozbb/rust-hpke),
[OpenMLS releases](https://github.com/openmls/openmls/releases), [PT-2026-8221](https://dbugs.ptsecurity.com/vulnerability/PT-2026-8221),
[Keybase PTK generations](https://book.keybase.io/docs/teams/crypto).

## 6. Recovery: every method is an envelope of ARK

```
RecoveryEnvelope (stored on the server, readable by it, useless without the method's secret)
  method_id   16 B   kind: code | passkey_prf | device_link | security_key | social | escrow
  kdf         params (salt, credential id, PRF salt, threshold …)
  wrapped     AEAD(KEK_method, ARK, aad = account_id ‖ method_id ‖ ark_version)
  sig         by AIK (so the server can't plant a fake envelope that a later device trusts)
```

| Method | KEK | Notes |
|---|---|---|
| **Recovery code** | `HKDF(code_entropy)`; no Argon2 needed (high entropy) | 128 bits minimum; shown as 24 BIP39 words *or* 26 Crockford base32 chars in groups + QR; "test my code" checks it locally against a verifier hash. A new code replaces the old from any unlocked device |
| **Passkey with PRF** | `HKDF(PRF(credential, salt))` | One envelope per credential. WebAuthn PRF (hmac-secret underneath). iOS/iPadOS 18+ native API, iCloud Keychain; cross-device (hybrid) PRF fixed in 18.4. Android: Google Password Manager passkeys support PRF across Chrome, Edge and Samsung Internet and in native apps through Credential Manager; third-party providers vary (1Password, Bitwarden support grew through 2025–26; test each). Firefox added Android PRF (bug 1958716). Windows Hello support is not dependable yet. **Never the only method**: a provider can lose or not sync PRF |
| **Trusted device (link)** | HPKE from old device to the new device's DBK | New device shows a QR with its DBK and a nonce; the old device scans, both show a 6-digit SAS (short authentication string) derived from the transcript; the old device seals ARK to the new DBK and certifies it with AIK. Same model as WhatsApp/Signal linking. Works without the server seeing keys |
| **Security key** | FIDO2 `hmac-secret` / PRF | Same code path as passkeys |
| **Social recovery** (optional) | Shamir split of a random `KEK_social`, t-of-n | Each share HPKE-sealed to a contact's ABK; contacts approve on their own device; waiting period + notices (recovery-and-access §3). Crate `vsss-rs` (Apache-2.0 OR MIT) |
| **Escrow / vault** (optional, an app plug-in) | Released by an HSM or TEE after OPAQUE PIN auth with an attempt limit | teisync defines the `RecoveryEscrow` trait and envelope; the operator runs the HSM side. OPAQUE via `opaque-ke` (MIT OR Apache-2.0, NCC-audited). Signal SVR and WhatsApp HSM vault are the references |
| **Emergency / legacy access** | A pre-wrapped copy of chosen spaces' keys to the contact's ABK, released by the server after a vetoable waiting period | Bitwarden's model; the server controls *timing*, never the key |

Rules (configurable by the app): require ≥2 methods before a private space grows past a size (Apple ADP requires one
before enabling); every recovery is announced to all devices and email; slow methods (social, escrow) get a hold
when another device was active recently; attempt limits on anything a server can rate-limit.

**Stable KEK trick to avoid rewrapping after ARK rotation:** envelopes wrap a per-method `recovery secret`, and a
separate server record holds `AEAD(recovery secret, ARK_current)`; rotating ARK updates that one small record per
method instead of asking the user for their code again. Only methods whose secret is gone (a revoked passkey) are
deleted.

Sources: [W3C WebAuthn L3 PRF](https://www.w3.org/TR/webauthn-3/#prf-extension), [Corbado PRF
support](https://www.corbado.com/blog/passkeys-prf-webauthn), [Apple forum: PRF in iOS
18](https://developer.apple.com/forums/thread/733413), [Chromium intent to ship
PRF](https://groups.google.com/a/chromium.org/g/blink-dev/c/iTNOgLwD2bI), [Mozilla bug
1958716](https://bugzilla.mozilla.org/show_bug.cgi?id=1958716), [opaque-ke](https://github.com/facebook/opaque-ke),
[vsss-rs](https://github.com/mikelodder7/vsss-rs).

## 7. What the server sees

### 7.1 Must see (to order, authorise and bill)

Space id; member accounts and roles; member device ids and their public keys and certificates; the membership log;
per change: change id, device id, epoch, blinded collection id, padded size, server receive time, sequence number;
blob ids, chunk addresses (random-looking hashes), ciphertext sizes; quotas; push tokens; IP addresses at the edge.

### 7.2 Accepted and documented leaks

Who shares a space with whom; how often and how much each device writes; rough data volume; when a device is online;
the number of collections (not their names). `exposed` fields, which the schema lists in the space's privacy
manifest. **UUIDv7 record ids leak creation time**: inside private spaces, record ids are inside the ciphertext, so
only change ids appear in headers, and those are random (UUIDv4) **[expensive later]**.

### 7.3 Minimisation we do from day one

Blinded collection ids; size buckets; encrypted push payloads (the push says "space X has news", the notification
extension decrypts the body with a per-device push key); no plaintext names for spaces (space name and avatar are
records inside the space); ephemeral channels (live location) relay ciphertext and store nothing; logs and traces
carry ids and sizes only.

### 7.4 Not doing (and why)

**Sealed sender** for writes: the server must check that the writer may write that collection. A group-signature or
anonymous-credential scheme could hide the device among members, but it costs a lot and no first app needs it.
Revisit for chat spaces only. **PIR / oblivious fetch:** out of scope.

## 8. Device keys and secure hardware

| Platform | Hardware | Curves it can hold | teisync use |
|---|---|---|---|
| iPhone, iPad, Mac (T2/Apple silicon) | Secure Enclave | P-256 (signing, ECDH); iOS 26 CryptoKit adds ML-KEM and ML-DSA, with Secure Enclave support | P-256 SE key, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, optional biometric gate; ECIES (`SecKeyCreateEncryptedData`, cofactor X9.63 SHA-256 AES-GCM) seals the device secret blob |
| Android 9+ | StrongBox (secure element) where present, else TEE (KeyMint) | StrongBox: AES, HMAC, P-256, RSA. Curve25519 in KeyMint is TEE-only and newer | Non-exportable AES-256-GCM key in StrongBox (fall back to TEE) seals the device secret; `setUnlockedDeviceRequired` off so background sync works |
| Windows / Linux | TPM 2.0 (Windows: CNG/NCrypt; Linux: tpm2-tss) or OS keyring | P-256, RSA | Same pattern via the `KeyStore` port; DPAPI or Secret Service as fallback |
| Browser | None | — | Non-extractable WebCrypto AES-GCM key in IndexedDB seals the device secret; "untrusted computer" mode keeps keys in memory only |

**Decision:** Ed25519/X25519 device keys live in software inside the core and are sealed at rest by a
hardware-bound key. Signing in hardware with P-256 would tie the wire format to the weakest platform and doesn't
help much (an attacker inside the app process can already ask the enclave to sign). The **notification extension**
gets a separate per-device push key shared through a keychain access group (iOS) so it never opens the main key
store. Background sync needs "after first unlock" accessibility; a per-space **"require unlock"** option can put
pinned-but-sensitive data (medical ID is the opposite: it must be readable when needed) under a biometric-gated key.

Sources: [Apple Secure Enclave](https://support.apple.com/guide/security/secure-enclave-sec59b0b31ff/web),
[CryptoKit](https://developer.apple.com/documentation/cryptokit), [Android Keystore and
StrongBox](https://developer.android.com/privacy-and-security/keystore).

## 9. Encryption at rest on the device

| Option | Licence | Crypto backend | wasm | Notes |
|---|---|---|---|---|
| **SQLCipher** (via `rusqlite` `bundled-sqlcipher[-vendored-openssl]`) | BSD-3 (Community) | OpenSSL / CommonCrypto / LibTomCrypt | Hard (needs a crypto lib) | The standard; AES-256-CBC + HMAC-SHA512 per page (v4); vendored OpenSSL adds ~2–3 MB |
| **SQLite3 Multiple Ciphers (sqlite3mc)** | MIT | Built in (no OpenSSL) | Yes (official WASM build) | Ciphers: ChaCha20-Poly1305 (default), AES-256-CBC, and **SQLCipher v1–v4 compatible** schemes; raw 32-byte key via `PRAGMA key = "x'…'"`; used from Rust by projects that build `libsqlite3-sys` against its amalgamation |
| libSQL / Turso encryption | MIT | Rust page-level (Turso engine; `--experimental-encryption`) | Partly | Young; ties us to a fork |
| Own VFS in Rust (encrypt pages in a custom VFS) | ours | RustCrypto | Yes | Full control, but we would own a crypto+storage design; journal and WAL headers need care |
| OS only (iOS Data Protection, Android FBE) | — | OS | — | Already on; protects a locked device but not an "after first unlock" backup or a rooted copy |

**Decision:** sqlite3mc in its SQLCipher-v4 compatible scheme (honours design.md's "SQLCipher-compatible", so
SQLCipher tools can open a support export) or its ChaCha20-Poly1305 scheme if the S0 benchmark favours it on
Android without AES hardware. One C amalgamation for every target including wasm/OPFS, no OpenSSL, MIT. Key: 32
random bytes from the `KeyStore` port, never derived from a PIN. The pending-mutation journal (design §9) uses the
same key. Cost on phones: typically 5–15% on page I/O; measure in S0.

Sources: [sqlite3mc](https://utelle.github.io/SQLite3MultipleCiphers/), [SQLCipher
design](https://www.zetetic.net/sqlcipher/design/), [rusqlite features](https://github.com/rusqlite/rusqlite),
[Turso encryption](https://turso.tech/blog/encrypting-sqlite-databases-with-turso).

## 10. Crates (all permissive; `cargo-deny` allow-list)

| Need | Crate | Licence | Notes |
|---|---|---|---|
| AEAD | `chacha20poly1305` (XChaCha20Poly1305, ChaCha20Poly1305) | MIT OR Apache-2.0 | RustCrypto; audited (NCC, 2020) |
| AEAD alt | `aes-gcm` | MIT OR Apache-2.0 | Suite alternative; NCC-audited |
| Signatures | `ed25519-dalek` 2.x | BSD-3-Clause | Use `verify_strict` |
| Key agreement | `x25519-dalek` 2.x | BSD-3-Clause | |
| KDF | `hkdf`, `sha2` | MIT OR Apache-2.0 | |
| Password hashing (only if an app wants password-based envelopes) | `argon2` | MIT OR Apache-2.0 | Argon2id, m=64 MiB, t=3 on phones; Ente and Bitwarden use Argon2id |
| HPKE | `hpke` (rozbb) | MIT OR Apache-2.0 | RFC 9180; X25519 + ChaCha20Poly1305; wasm-friendly. `hpke-rs` (Cryspen, MPL-2.0) is the alternative with libcrux and X-Wing |
| MLS | `openmls` + `openmls_rust_crypto` or `openmls_libcrux_crypto` | MIT | Phase 2; `mls-rs` (Apache-2.0 OR MIT) as backup |
| Olm/Megolm | `vodozemac` | Apache-2.0 | **Not needed.** Only if teisync ever bridges to Matrix |
| PAKE | `opaque-ke` | MIT OR Apache-2.0 | Escrow plug-in |
| Secret sharing | `vsss-rs` | Apache-2.0 OR MIT | Social recovery |
| Key transparency (later) | `akd` | MIT OR Apache-2.0 | WhatsApp's |
| Hashing | `blake3` | CC0-1.0 OR Apache-2.0 | Keyed hashes, fingerprints |
| Secrets | `zeroize`, `secrecy`, `subtle` | MIT OR Apache-2.0 | |
| Random | `getrandom` (with `js` / `wasm_js` feature on web), `rand_core` | MIT OR Apache-2.0 | OS RNG only |
| PQ (later) | `libcrux-ml-kem`, X-Wing via `hpke-rs` or `x-wing` | Apache-2.0 | Hybrid wraps |
| File format reference | `age` (rage) | MIT OR Apache-2.0 | Its STREAM payload is the model for files.md chunk format; usable directly for export files |
| Not allowed | `libsignal` (AGPL-3.0), Ente/Proton/Bitwarden code (AGPL/GPL) | — | Ideas only |

Avoid OpenSSL in the client (size, wasm). `ring`/`aws-lc-rs` only on the server where rustls needs them.

**Post-quantum.** Symmetric 256-bit keys are fine. Exposure is in X25519 wraps recorded today. Plan: suite ids leave
room for **X-Wing** (X25519 + ML-KEM-768) HPKE wraps and the MLS PQ hybrid suites; switch wraps to hybrid before
1.0 if the crates are audited by then (Signal PQXDH/SPQR and Apple PQ3 have shown the path). Because data is under
symmetric epoch keys, going PQ only means re-wrapping epoch keys, never re-encrypting data.

## 11. Phased path, no migration

| Stage | Adds | Data format change? |
|---|---|---|
| S2 | ARK, AIK/ABK, device keys sealed by hardware; membership log; epoch keys wrapped by HPKE to accounts; sealed changes; snapshots; recovery code + trusted-device link | — (defines v1 envelopes) |
| S3 | File keys and chunk format (files.md) | — |
| S4 | MLS for chosen spaces: epoch keys from the exporter; per-device leaves | **None**: new epochs only |
| S5 | Passkey PRF, security key, social, escrow plug-in, emergency access | New envelope kinds only |
| Later | Key transparency (AKD) for AIK and device lists; PQ hybrid wraps; optional sealed sender for chats | New suite ids; old ones still readable |

**Expensive-to-change decisions (decide in S2 design review):**
1. Envelope header layout and AAD contents, version and suite fields.
2. `key_id = (space_id, epoch)` naming and the backward key chain.
3. Random ARK with envelopes (vs password-derived).
4. Change-level encryption with device signatures over ciphertext.
5. Blinded collection ids and random change ids in headers.
6. Membership as a signed, ordered sub-log the server enforces but cannot author.
7. File key per blob, chunk address = SHA-256 of ciphertext (files.md).

## 12. Open questions for S0/S2 spikes

- OpenMLS vs mls-rs: binary size after LTO on iOS and Android, commit time for 6 and 500 members.
- PRF output stability across same-device, hybrid and synced-provider sign-ins (test matrix in CI on real devices).
- sqlite3mc vs SQLCipher speed on a 2019 Android without ARMv8 crypto extensions.
- Notification extension memory (24 MB on iOS) while decrypting a push with a separate push key.
- Whether apps need per-collection sub-grants inside one space (support grants work by re-encrypting copies, so
  probably not).

## 13. Testing the crypto

Known-answer vectors for every envelope (published in `docs/`), property tests (any device in the space decrypts;
a removed member can't decrypt epoch n+1), simulation of rotation during concurrent writes and long offline
periods, fuzzing of every decoder, `cargo-vet` on crypto crates, an external design review at S2 and audit before
1.0.

## 14. More sources

- [RustCrypto AEADs](https://github.com/RustCrypto/AEADs), [NCC audit of RustCrypto AES-GCM and
  ChaCha20Poly1305](https://research.nccgroup.com/2020/02/26/public-report-rustcrypto-aes-gcm-and-chacha20poly1305-implementation-review/)
- [XChaCha20 draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha), [Padmé padding (PURBs
  paper)](https://petsymposium.org/popets/2019/popets-2019-0056.pdf)
- [X-Wing KEM draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), [Signal SPQR](https://signal.org/blog/spqr/),
  [Apple iMessage PQ3](https://security.apple.com/blog/imessage-pq3/)
- [age format spec](https://age-encryption.org/v1)
