# Internal security review, December 2026 (#188)

Status: done on `main` at 654a7d91 (2026-12-23), with the fixes listed below. The external audit is a separate
step, tracked in #399; §6 says what it should look at first. The threat model this review checked against is
`docs/security-model.md`.

## 1. Scope

1. **Authentication** (`server/auth`, `server/gateway`, `server/bin`):
   - JWT and JWKS verification, with the issuer adapters (#323): algorithm allow-lists, key confusion, `kid`,
     JWKS refresh and caching, discovery, clock skew, audience, issuer and claim checks, and how a subject becomes an
     account id;
   - sessions and refresh tokens: rotation, reuse detection, device binding;
   - API keys (#328), support tokens (#330), the admin token and tenant-scoped admin tokens (#349);
   - share links (#259, #316) and the inspector (#345);
   - rate limits on the authentication paths (#192);
   - the sync handshake, and every HTTP route's guard and tenant scoping. Routes were enumerated from the routers
     and checked against `docs/openapi.json`: all 121 described operations are routed, and the 10 routes left out of
     the description are the probes, `/metrics`, `/v1/sync` and the reader and inspector pages, as
     `server/bin/src/openapi.rs` allows.
2. **Key handling** (`crates/crypto`, `crates/client`, `crates/store`, `crates/capi`):
   - account and device keys and certificates;
   - the membership log, epoch keys and wraps, including hybrid post-quantum wraps (#128);
   - sealing and opening of change sets, notices, share links, field keys (#171) and recovery (#234);
   - store encryption (#258) and what crosses the C ABI;
   - zeroization, randomness, nonces, AAD binding, and downgrades (rules policy and minimum versions, #353).
3. **Removal**: what happens when a member is removed, banned, expires or leaves, and when a device is revoked or
   removed by the backend (#150, #244).

**Method.** Each area was read end to end, from route or entry point to the storage call or the cryptographic
check, by three separate passes (auth, routes, keys). Every finding below was checked in the code a second time
before it was filed. Removal was tested rather than read: §4 lists the property tests.

## 2. Findings

Severity is for a public release that relies on private spaces. "Server" in an exploit means whoever controls the
server or holds a copy of its database.

| # | Severity | Area | Finding | Status |
|---|---|---|---|---|
| 1 | High | Removal | A device that was offline when a member was removed sealed its queued writes under the epoch the removed member holds, and the server took them. A removed member with a copy of the server's data (a backup, a colluding operator) could read them | Fixed (#386, landed with #396) |
| 2 | High | Invites | An invite code's claim acted more than once. A used claim (put in the key log again by a server, or read by a new admin device catching up the log) made an admin device invite the claimant again, with keys, after they had been removed or had left | Fixed (#386, landed with #396) |
| 3 | High | API keys | A full (not read-only) API key could reset the account's identity, change it or its box, read, replace or delete its recovery material, drive device links and recovery asks, and remove its devices: a leaked key could take over or wipe an account | Fixed (#387) |
| 4 | Medium | Removal | Between a rotation's log entry and the wrap of its key, or while a device waited for a new account box, a device sealed under the newest key it held, which the removed member or revoked device holds too | Fixed (#386, landed with #396) |
| 5 | Medium | Device certificates | Any member could certify another account's device id with its own key; every member's device then replaced that device's key, so the device's changes stopped opening | Fixed (#386, landed with #396) |
| 6 | Medium | Files | Anyone who knew a file's blob id could add it to a space of their own and then download it, or upload objects into it. The extra hold also kept the file from deletion and retention | Fixed (#390) |
| 7 | Medium | Removal | The admin API can remove or ban a member of a private space in the server's member table only. No `Remove` is signed and no new epoch starts, so the account keeps the current key, and remaining devices still wrap later epochs to it (it is still in the signed log). Only an honest server's delivery check stops it | Fixed (#396) |
| 8 | Medium | Sessions | A session exchanged with no device (none passed, none named by the issuer) is bound to none. Removing a device doesn't end it, there is no account-wide sign-out, and a refresh family has no absolute lifetime | Fixed (#392) |
| 9 | Low | Epoch keys | A second signed wrap of an epoch this device holds, with another key, replaced it (an admin or the epoch's rotator could split who reads what) | Fixed (#386, landed with #396) |
| 10 | Low | Notifications | Any active member, readers included, may send any class (`critical` too) to every member; an unknown recipient's error says whether an account is a member | Documented |
| 11 | Low | Rate limits | The address scope is off by default, so failed sign-ins, refreshes, unknown API keys and admin-token guesses are unlimited (secrets are 256-bit and admin tokens ≥ 32 characters: a load lever, not a guessing one) | Documented |
| 12 | Low | JWKS | The loopback filter on discovered `jwks_uri` compares host strings (`127.0.0.2`, `[::ffff:127.0.0.1]` and private addresses pass). The issuer is the operator's choice | Documented |
| 13 | Low | Membership | An admin may bind an ML-KEM key to a member's box before the member does; hybrid wraps to it then fail until the member moves its box (availability only) | Documented |
| 14 | Low | C ABI | The account root key in an open request, the reply buffers that carry it, and the device seeds while opened aren't zeroed when freed | Documented |
| 15 | Low | Invites | A removed member who still knows an unused code's secret could claim it under a new identity the log never named; only the server's single use of a code stops it (a colluding server could replay it). Retiring a code on the admin device once one claim acted closes it | Documented |
| 16 | Low | Memberships | An expired membership keeps HTTP access until the expiry sweep runs (every 2 s, 500 per pass) | Documented |
| 17 | Info | Support | An admin token may make a full API key bound to one of the user's registered devices, without the user's consent | Documented |
| 18 | Info | Probes | `/readyz` is public and unthrottled, and each call reaches the database and the bus | Documented |
| 19 | Info | Sessions | Changing the session seed during a refresh's 30 s grace ends that session's family; refresh tokens of a tenant removed from the configuration keep rotating (their access tokens are refused) | Documented |
| 20 | Info | Crypto hygiene | The invite escrow uses the raw epoch key with its own AAD instead of an HKDF subkey; HKDF `info` joins purpose and context without a separator (no collision among today's purposes); `sealed.rs` adds `4 + len` without `checked_add` (32-bit debug only) | Documented |
| 21 | Info | Share links | A link's live key is symmetric: a link holder with the server can forge a copy as any device of the space | Documented |
| 23 | Medium | Files | A file no space holds yet (uploaded, not committed) is taken by whoever commits it first: a member who sees the record before the upload finishes can plant objects under its id or commit it to a space of their own, and the owner's commit is then refused. The check also isn't in the commit's transaction. Binding a blob id to its first uploader (a storage change on every backend) closes both | Fixed (#395), except: a member who sees the record before the owner's device first asks to upload can still take the id (integrity and availability, not confidentiality: a sealed file won't open) |
| 24 | Low | Device certificates | A device id certified by another member after its owner was removed stays that member's if the owner is added back: the owner's device must take a new id (availability only) | Documented |
| 22 | Info | Docs | `docs/security-model.md` said device keys are sealed by the platform key store. Only the account root key is: device and epoch keys are sealed under the AVK in the device database | Fixed (this PR) |

### Fixes

- **1 and 4.** Three changes, each enough alone against an honest server:
  - **Server:** a sealed change under an epoch older than the space's, or under the current one while a rotation
    is due, is refused for now (`conflict`, retryable). The device seals it again under the new key
    (`Policies::stale`, `server/core/src/policy.rs`).
  - **Device, after a reconnect:** a private space with writes waiting pulls its key log to the end before it
    seals anything (`key_gate`, `crates/client/src/engine.rs`).
  - **Device, the keyring:** a device seals only with the key of the log's epoch, and nothing while it lacks that
    key (`current`, `crates/client/src/keys.rs`).
- **2.** A claim acts once:
  - every device remembers the invite ids of the genuine claims it saw in a space (their MAC checks), so the
    same invite's claim put in the log again is dropped;
  - a kept claim acts only while no entry since it came names the claimant (`checked_claim`).

  A former member still comes back by a new code.
- **3.** `rest::person`: only the person's own sign-in may reset or change the identity or the account box, read,
  write or delete recovery material and passkey wraps, use the contact set and recovery asks, link a device, or
  remove one.
- **5.** A device id another account certified in a space stays that account's, unless that account moved to a
  new identity (`Repin`).
- **6.** `may_take`: a file some space holds already is added or uploaded to only by someone who reads it there.
- **9.** The first key of an epoch stays.
- **7.** A backend's removal or ban of an account a private space's log names (a member or invitee, never an
  admin) puts a `RemovalRequest` in the key log. Members' devices seal nothing new there and the server takes no change under the current epoch until an
  admin's device removes the account, which starts a new epoch. The ban stays a ban.
- **8.**
  - Removing a device ends the account's sessions bound to no device, also when a retry or a racing refresh comes
    late.
  - `POST /v1/auth/logout-all` and `DELETE /v1/admin/accounts/{account}/sessions` end every sign-in of an account
    and close its connections.
  - A sign-in ends after `[sessions] max_family_secs` (180 days by default) however often it is refreshed.
- **23.** A blob id no space holds is bound to the account that first asked to upload it, and only that account
  commits it, checked in the commit's transaction. Left: the first to ask is not always the record's author (a
  member who sees the record before the owner's device asks can take the id); binding to the record's author, or
  asking for upload URLs before the record syncs, would close it.

## 3. What was checked and holds

Authentication:

- **Tokens.** No `alg: none`. `oct` keys are dropped from a JWKS, and a key's algorithms come from its type.
  `jwk`, `jku`, `x5c`, `x5u` and `crit` are refused before any key lookup.
- **Claims and keys.** `exp`, `nbf` and `iat` are checked with leeway. `iss` selects the tenant, and `aud` and the
  tenant claim are checked. Discovery is https only, with no redirects and an exact issuer match. A JWKS is
  refetched at most once per 30 s, and the check fails closed past `max_stale`.
- **Account ids.** Derived from the tenant, the issuer (no NUL) and the subject, with a separator: no collisions.
- **Refresh tokens.** Rotated on every use, and reuse ends the whole family. Only hashes are stored. The grace
  applies only while the successor is unused.
- **API keys and support.** API keys are hashed and compared in constant time, are refused after their tenant is
  removed, and can't become sessions. Support access is refused on every key, recovery, device, link and contact
  route.
- **Admin tokens.** Every admin route maps its tenant through `Scope`; a tenant token reaches no other tenant.
- **HTTP routes.** Every route but the probes, the share reader and the share open/status/follow routes is
  authenticated. Every data route re-checks an active membership. CORS is open only on the public share routes,
  which carry no credentials.

Keys:

- **Randomness and nonces.** Every key, nonce and Shamir coefficient comes from `getrandom`. XChaCha20-Poly1305
  nonces are random 24 bytes, and the header is the AAD.
- **Signatures.** Ed25519 `verify_strict`, over a postcard encoding of the header, the nonce and the ciphertext.
- **Hybrid wraps.** The combiner binds both ciphertexts and both public keys. Once the log binds an ML-KEM key, a
  classic wrap is refused on devices and on the server.
- **Rules policies.** Come from admins only, with versions only going up and minimums never going down.
- **Recovery, links and contacts.** Recovery and passkey envelopes are signed and bound to the account. The link
  SAS holds at one in a million per attempt. Shamir has no branches or tables, and shares are sealed to the asking
  device.
- **Store and logs.** The store is encrypted with sqlite3mc (SQLCipher v4) under a raw key that is zeroed after use.
  `Debug` redacts every secret type.

Removal: §4.

## 4. Removal: properties and the tests that prove them

| Property | Test |
|---|---|
| A removal starts a new epoch wrapped only to the remaining members; the removed member reads nothing written after | `server/bin/tests/private.rs`, `leave.rs`, `removal.rs`; `keys::tests::members_join_get_keys_and_lose_new_ones_when_removed` |
| A device offline during a removal seals its queued writes under the new epoch when it comes back; the server stores nothing of them under the old one; the remaining members read them; the removed member reads none | `server/bin/tests/removal.rs` |
| No device seals between a removal's new epoch and the arrival of its key | `keys::tests::a_remaining_member_seals_nothing_between_a_removals_new_epoch_and_its_key` |
| The server refuses, for now, a change sealed under a key someone removed holds | `policy::tests::a_change_sealed_under_a_key_someone_removed_holds_waits`; `removal.rs` |
| A member who leaves: a remaining member's device starts the next epoch, also when everyone else was offline | `server/bin/tests/leave.rs` |
| A removed member can't be invited back by a used code | `keys::tests::an_admin_device_invites_whoever_claims_a_code` |
| A revoked device, or one the backend removes: the account box moves, every private space starts a new epoch, the device reads nothing new and seals nothing | `server/bin/tests/revoke.rs`, `removed.rs`; `keys::tests::a_revoked_device_gets_no_key_of_the_next_epoch` |
| A removed device's sessions, connection and tokens stop at once; a removed member's live topic and presence clear | `server/bin/tests/end_access.rs` |
| Revoked API keys and support tokens stop on every route and close their connections | `server/bin/tests/api_keys.rs`, `support.rs` |
| A removed member loses the space on its devices and reads it from the start if it comes back | `server/bin/tests/left_space.rs` |
| A banned account can't ask to join again | `server/bin/tests/member_states.rs` |
| The app's backend bans a member of a private space while its only admin is away: members seal nothing new, the admin's device removes the member when it comes back (a new epoch), a write made meanwhile goes up under it, the banned member reads none, and stays banned | `server/bin/tests/removal.rs` `a_backend_ban_starts_a_new_epoch_from_an_admin_device`; `keys::tests::a_backend_removal_holds_writes_until_an_admin_device_removes_the_account` |
| Removing a device ends the account's sign-ins bound to no device; signing out everywhere ends every sign-in and closes the account's connections; a sign-in ends after its whole lifetime | `server/bin/tests/sessions.rs` `sign_ins_end_with_a_device_everywhere_and_after_their_lifetime`; `end_access.rs` `signing_out_everywhere_closes_the_accounts_connections` |

Findings 7, 8 and 23 were found open by this review and fixed in #396, #392 and #395. Finding 15
needs a colluding server.

## 5. Out of scope

- **Not reviewed here:**
  - the blob store's signed URLs (`server/blobstore/src/fs.rs`);
  - the MySQL and SQLite session rotation (Postgres was read);
  - the Swift and Kotlin wrappers;
  - the browser reader's script beyond its CSP;
  - the Docker and Kubernetes deployment files.
- **Accepted by design** (`docs/security-model.md` §7): R1 to R10, including the absence of key transparency (R3)
  and metadata (R4).
- **The external audit** (#399).

## 6. What the external audit should look at first

1. **The membership log and key delivery.** The hash chain, the role rules (`may_author`, `may_wrap`,
   `held_since`), parent and child spaces (`child.rs`, `rightly_started`), and identity moves (`Repin`, reset).
   Findings 2, 5 and 9 came from here.
2. **Removal under a dishonest server.** What a server that withholds or reorders key events can make a remaining
   device do (R1, R3), including the removal requests of finding 7's fix (a server can ask an admin's device to
   remove a member: the backend is trusted for membership).
3. **Sessions and files.** Finding 8's lifetime and sign-out, and finding 23's uploader binding.
4. **The hybrid KEM combiner and its wire form** (#128), and the downgrade rules for wraps and account boxes.
5. **The sealed change and its checks on devices** (`seal.rs` `open`): header and body agreement, the series and
   kv indexes, franking.
6. **Credentials.** API keys, support access and admin tokens against the routes each reaches, with finding 3's
   fix and finding 17.
7. **Recovery.** Recovery codes, passkey wraps, trusted contacts (Shamir and the asking device's code) and device
   linking.
8. **The C ABI boundary.** What crosses it and how long secrets live in memory (finding 14).
